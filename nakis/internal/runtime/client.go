package runtime

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/n-yarvex/nakis/internal/autotune"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/doh"
	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/nudp"
	"github.com/n-yarvex/nakis/internal/protocol"
	"github.com/n-yarvex/nakis/internal/resolver"
	"github.com/n-yarvex/nakis/internal/secure"
)

const (
	spawnCap   = 16
	raceStep   = 50 * time.Millisecond
	dnsTTL     = 30 * time.Second
	udpTimeout = 5 * time.Minute
	scoreCap   = 4096
	maxDrain   = 5 * time.Second
)

var errSkipped = errors.New("dial skipped")

var udpTimeouts = map[int]time.Duration{
	53: 10 * time.Second, 123: 10 * time.Second, 3478: 10 * time.Second, 443: 30 * time.Second,
}

func udpIdle(cur time.Duration, port int) time.Duration {
	t := udpTimeout
	if v, ok := udpTimeouts[port]; ok {
		t = v
	}
	if cur > t {
		return cur
	}
	return t
}

type tuning struct {
	poolHi int
	raceN  int
}

type carrier struct {
	sess     *nmux.Session
	seq      uint64
	reserved atomic.Int32
	opened   time.Time
}

func (c *carrier) alive() bool { return c.sess != nil && c.sess.Err() == nil }

type furPool struct {
	maxCarriers int
	maxStreams  int
	mu          sync.Mutex
	all         []*carrier
	closed      bool
	onAdd       func(*carrier)
	seq         atomic.Uint64
	changed     chan struct{}
}

func newFurPool(maxCarriers, maxStreams int) *furPool {
	return &furPool{maxCarriers: maxCarriers, maxStreams: maxStreams, changed: make(chan struct{})}
}

func (p *furPool) notifyLocked() {
	if p.changed == nil {
		p.changed = make(chan struct{})
		return
	}
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *furPool) notify() {
	p.mu.Lock()
	p.notifyLocked()
	p.mu.Unlock()
}

func (p *furPool) waitCh() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.changed
}

func (p *furPool) add(c *carrier) bool {
	if c == nil {
		return false
	}
	c.seq = p.seq.Add(1)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = c.sess.Close()
		return false
	}
	changed := false
	dead := p.all[:0]
	for _, old := range p.all {
		if old.alive() {
			dead = append(dead, old)
		} else {
			changed = true
			_ = old.sess.Close()
		}
	}
	p.all = dead
	if len(p.all) >= p.maxCarriers {
		for i, old := range p.all {
			if old.sess.NumStreams() == 0 && old.reserved.Load() == 0 {
				p.all = append(p.all[:i], p.all[i+1:]...)
				changed = true
				_ = old.sess.Close()
				break
			}
		}
	}
	if len(p.all) >= p.maxCarriers {
		if changed {
			p.notifyLocked()
		}
		p.mu.Unlock()
		_ = c.sess.Close()
		return false
	}
	p.all = append(p.all, c)
	onAdd := p.onAdd
	p.notifyLocked()
	p.mu.Unlock()
	if onAdd != nil {
		go onAdd(c)
	}
	return true
}

func (p *furPool) pick() *carrier {
	p.mu.Lock()
	defer p.mu.Unlock()
	var best *carrier
	var bestWait time.Duration
	var fallback *carrier
	var fallbackWait time.Duration
	var bestRTT time.Duration
	for _, c := range p.all {
		if !c.alive() || c.sess.Draining() {
			continue
		}
		if c.sess.NumStreams()+int(c.reserved.Load()) >= p.maxStreams {
			continue
		}
		r := c.sess.RTT()
		if r > 0 && (bestRTT == 0 || r < bestRTT) {
			bestRTT = r
		}
	}
	for _, c := range p.all {
		if !c.alive() || c.sess.Draining() {
			continue
		}
		n := c.sess.NumStreams() + int(c.reserved.Load())
		if n >= p.maxStreams {
			continue
		}
		rtt := c.sess.RTT()
		if rtt <= 0 {
			rtt = 100 * time.Millisecond
		}
		wait := rtt + time.Duration(n)*rtt/4
		if fallback == nil || wait < fallbackWait {
			fallback, fallbackWait = c, wait
		}
		if bestRTT > 0 && rtt > bestRTT*3/2+50*time.Millisecond {
			continue
		}
		if best == nil || wait < bestWait || (wait == bestWait && c.seq > best.seq) {
			best, bestWait = c, wait
		}
	}
	if best == nil {
		best = fallback
	}
	if best != nil {
		best.reserved.Add(1)
	}
	return best
}
func (p *furPool) drop(c *carrier) {
	p.mu.Lock()
	for i, x := range p.all {
		if x == c {
			p.all = append(p.all[:i], p.all[i+1:]...)
			break
		}
	}
	p.notifyLocked()
	p.mu.Unlock()
	_ = c.sess.Close()
}

func (p *furPool) counts() (total, idle int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	live := p.all[:0]
	removed := false
	for _, c := range p.all {
		if !c.alive() {
			removed = true
			_ = c.sess.Close()
			continue
		}
		live = append(live, c)
		if c.sess.NumStreams() == 0 && c.reserved.Load() == 0 {
			idle++
		}
	}
	p.all = live
	if removed {
		p.notifyLocked()
	}
	return len(live), idle
}

func (p *furPool) sweep(maxAge time.Duration, keepIdle int) {
	p.mu.Lock()
	var dead, old []*carrier
	now := time.Now()
	live := p.all[:0]
	for _, c := range p.all {
		if !c.alive() {
			dead = append(dead, c)
			continue
		}
		live = append(live, c)
		if c.sess.NumStreams() == 0 && c.reserved.Load() == 0 && now.Sub(c.opened) > maxAge {
			old = append(old, c)
		}
	}
	p.all = live
	if keepIdle > len(old) {
		keepIdle = len(old)
	}
	if keepIdle < 0 {
		keepIdle = 0
	}
	if len(old) > keepIdle {
		sort.Slice(old, func(i, j int) bool { return old[i].opened.After(old[j].opened) })
		drop := old[keepIdle:]
		keep := make(map[*carrier]bool, len(drop))
		for _, c := range drop {
			keep[c] = true
		}
		out := p.all[:0]
		for _, c := range p.all {
			if !keep[c] {
				out = append(out, c)
			}
		}
		p.all = out
		old = drop
	} else {
		old = nil
	}
	if len(dead)+len(old) > 0 {
		p.notifyLocked()
	}
	p.mu.Unlock()
	for _, c := range append(dead, old...) {
		_ = c.sess.Close()
	}
}

func (p *furPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	all := p.all
	p.all = nil
	p.notifyLocked()
	p.mu.Unlock()
	for _, c := range all {
		_ = c.sess.Close()
	}
}

type sessionRef struct {
	mu      sync.Mutex
	app     net.Conn
	cancel  context.CancelFunc
	stream  net.Conn
	aborted bool
}

func (s *sessionRef) bind(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aborted {
		return false
	}
	s.stream = c
	return true
}

func (s *sessionRef) abort() {
	s.mu.Lock()
	s.aborted = true
	st, cancel := s.stream, s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	_ = s.app.Close()
	if st != nil {
		abortStream(st)
	}
}

type Kitten struct {
	cfg     config.ClientConfig
	id      []byte
	tlsCfg  *tls.Config
	scout   *scout
	muxOpts nmux.Options
	tuner   *autotune.Machine
	pool    *furPool
	logger  *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	loop   sync.WaitGroup
	kick   chan struct{}
	work   sync.WaitGroup

	mu        sync.Mutex
	want      int
	used      int
	miss      int
	calm      int
	fails     int
	tuneFails int
	flying    int
	hold      time.Time
	hits      uint64
	misses    uint64
	tuneNow   atomic.Pointer[tuning]
	tuneFast  tuning
	tuneMid   tuning
	tuneSlow  tuning
	tuneLap   int

	smu     sync.Mutex
	active  map[*sessionRef]struct{}
	closing bool
	firstUp atomic.Bool
	pinged  atomic.Bool
}

func NewKitten(cfg config.ClientConfig, logger *slog.Logger) (*Kitten, error) {
	id, err := protocol.ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	isNudp := cfg.Transport == "nudp"
	var tlsCfg *tls.Config
	var nuKey nudp.Key
	if isNudp {
		nuKey, err = nudp.ParseKey(cfg.NUDPKey)
		if err != nil {
			return nil, err
		}
		cfg.MaxCarriers = 1
	} else {
		tlsCfg, err = secure.TLSClientConfig(secure.ClientOptions{
			ServerName: cfg.SNI,
			Pins:       cfg.TLSPins,
			ECHConfig:  cfg.ECHConfig,
		})
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	k := &Kitten{
		cfg:    cfg,
		id:     id,
		tlsCfg: tlsCfg,
		logger: logger,
		ctx:    ctx,
		cancel: cancel,
		pool:   newFurPool(cfg.MaxCarriers, cfg.MaxStreams),
		tuner:  autotune.New(autotune.BoundsFor(cfg.SendPack, cfg.Window, cfg.MaxWindow, cfg.MaxStreams)),
		want:   poolLoDefault,
		active: map[*sessionRef]struct{}{},
		kick:   make(chan struct{}, 1),
	}
	hi := max(cfg.MaxCarriers, 1)
	loHi := min(poolLoDefault+8, hi)
	k.tuneFast = tuning{poolHi: hi, raceN: 10}
	k.tuneMid = tuning{poolHi: hi, raceN: 3}
	k.tuneSlow = tuning{poolHi: max(loHi, min(poolLoDefault+8, hi)), raceN: 3}
	k.pool.onAdd = k.babysit
	k.muxOpts = clientMuxOptions(cfg, k.tuner)
	mid := k.tuneMid
	k.tuneNow.Store(&mid)
	k.scout = &scout{
		id:        id,
		tlsCfg:    tlsCfg,
		nudp:      isNudp,
		nudpKey:   nuKey,
		nudpSplit: cfg.NUDPSplit,
		handshake: handshakeTimeoutDefault,
		step:      raceStep,
		dns:       resolver.NewNames(5*time.Second, dohLookup(doh.New(cfg.DoH))),
		spare: func(c *carrier) {
			if !k.pool.add(c) {
				_ = c.sess.Close()
			}
		},
		book: map[string]*scoreCard{},
		mux:  k.muxOpts,
	}
	k.scout.dialer = net.Dialer{
		Timeout:   dialTimeoutDefault,
		KeepAlive: keepaliveDefault,
		Control:   congestion("bbr", nil),
	}
	for _, item := range strings.Split(cfg.Server, ",") {
		host, port, err := net.SplitHostPort(strings.TrimSpace(item))
		if err != nil {
			cancel()
			return nil, err
		}
		k.scout.servers = append(k.scout.servers, hostPort{host, port})
	}
	logger.Info("にゃ～クライアントの準備ができたよ", "server", cfg.Server, "transport", cfg.Transport, "ech", cfg.ECHConfig != "", "pinned", len(cfg.TLSPins) > 0)
	return k, nil
}

func (k *Kitten) pingHint(err error) {
	if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		return
	}
	if k.pinged.CompareAndSwap(false, true) {
		k.logger.Warn("サーバーがにゃっと返事する前に切れちゃった…uuid か機嫌を確認してね", "err", err)
		time.AfterFunc(30*time.Second, func() { k.pinged.Store(false) })
	}
}

func (k *Kitten) poke() {
	select {
	case k.kick <- struct{}{}:
	default:
	}
}

func (k *Kitten) Start() {
	k.loop.Add(1)
	go func() {
		defer k.loop.Done()
		k.run()
	}()
	k.poke()
}

func (k *Kitten) run() {
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	for {
		select {
		case <-k.ctx.Done():
			return
		case <-k.kick:
		case <-tk.C:
			k.tick()
		}
		k.topUp()
	}
}

func (k *Kitten) tick() {
	k.mu.Lock()
	need := k.used + 1
	k.used = 0
	prev := k.want
	switch {
	case k.miss > 0:
		k.want += max(k.miss*4, 4)
		k.calm = 0
	case need > k.want:
		k.want = need + need/2
		k.calm = 0
	default:
		k.calm++
		if k.calm >= 10 && k.want > poolLoDefault && k.want > need*2 {
			k.want = max(k.want-k.want/8, poolLoDefault)
			k.calm = 0
		}
	}
	k.want = min(max(k.want, poolLoDefault), min(k.tuneNow.Load().poolHi, k.cfg.MaxCarriers))
	k.miss = 0
	now := k.want
	k.mu.Unlock()
	if now != prev {
		k.logger.Debug("小さなトンネル池の欲しい本数を調整するね", "want", now, "was", prev)
	}
	k.pool.sweep(poolMaxAgeDefault, poolWarmIdle)
	k.retune()
}

func (k *Kitten) topUp() {
	total, idle := k.pool.counts()
	k.mu.Lock()
	if time.Now().Before(k.hold) {
		k.mu.Unlock()
		return
	}
	target := min(k.want, k.cfg.MaxCarriers)
	n := target - total
	if n == 0 && idle == 0 && total < k.cfg.MaxCarriers {
		n = 1
	}
	if n > spawnCap-k.flying {
		n = spawnCap - k.flying
	}
	if n <= 0 {
		k.mu.Unlock()
		return
	}
	k.flying += n
	k.mu.Unlock()
	for i := 0; i < n; i++ {
		go k.spawn()
	}
}

func (k *Kitten) spawn() {
	c, err := k.scout.dialOne(k.ctx)
	k.mu.Lock()
	k.flying--
	if err != nil {
		k.fails++
		k.tuneFails++
		k.hold = time.Now().Add(500 * time.Millisecond << uint(min(k.fails, 6)))
	} else {
		k.fails = 0
	}
	k.mu.Unlock()
	if err != nil {
		if k.ctx.Err() == nil {
			k.logger.Warn("うぅ…小トンネルが繋がらなかった、少し休んで再挑戦するにゃ", "err", err)
		}
		return
	}
	if !k.pool.add(c) {
		_ = c.sess.Close()
		return
	}
	if k.firstUp.CompareAndSwap(false, true) {
		k.logger.Info("最初の小トンネルが開通したよ、出発にゃ～")
	}
}

func (k *Kitten) lease(ctx context.Context) (*carrier, error) {
	for {
		// Capture the change channel before inspecting the pool so a
		// notification happening after pick/counts cannot be missed.
		ch := k.pool.waitCh()
		if c := k.pool.pick(); c != nil {
			k.mu.Lock()
			k.hits++
			k.mu.Unlock()
			return c, nil
		}
		total, _ := k.pool.counts()
		if total >= k.cfg.MaxCarriers {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-k.ctx.Done():
				return nil, k.ctx.Err()
			case <-ch:
			}
			continue
		}
		k.mu.Lock()
		k.miss++
		k.misses++
		k.mu.Unlock()
		c, err := k.scout.race(ctx, k.tuneNow.Load().raceN)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		// Reserve before publishing the carrier so pick() cannot hand it to
		// another caller without accounting for this lease.
		c.reserved.Add(1)
		if !k.pool.add(c) {
			c.reserved.Add(-1)
			_ = c.sess.Close()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-k.ctx.Done():
				return nil, k.ctx.Err()
			case <-ch:
			}
			continue
		}
		return c, nil
	}
}

func (k *Kitten) openStream(ctx context.Context, kind byte, addr []byte) (*nmux.Stream, *carrier, error) {
	var finalErr error
	for i := 0; i < 2; i++ {
		c, err := k.lease(ctx)
		if err != nil {
			return nil, nil, err
		}
		st, err := c.sess.Open(kind, addr)
		c.reserved.Add(-1)
		if err == nil {
			k.poke()
			return st, c, nil
		}
		finalErr = err
		k.pool.drop(c)
	}
	return nil, nil, finalErr
}

func (k *Kitten) beginSession(app net.Conn) (*sessionRef, bool) {
	k.smu.Lock()
	defer k.smu.Unlock()
	if k.closing {
		return nil, false
	}
	ref := &sessionRef{app: app}
	k.active[ref] = struct{}{}
	k.work.Add(1)
	return ref, true
}

func (k *Kitten) endSession(ref *sessionRef) {
	k.smu.Lock()
	delete(k.active, ref)
	k.smu.Unlock()
	k.work.Done()
}

func (k *Kitten) abortSessions() {
	k.smu.Lock()
	refs := make([]*sessionRef, 0, len(k.active))
	for r := range k.active {
		refs = append(refs, r)
	}
	k.smu.Unlock()
	for _, r := range refs {
		r.abort()
	}
}

func (k *Kitten) Shutdown(timeout time.Duration) {
	k.smu.Lock()
	k.closing = true
	k.smu.Unlock()
	k.cancel()
	done := make(chan struct{})
	go func() {
		k.loop.Wait()
		k.work.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		k.logger.Warn("まだ帰りたがらない子がいるから、先にそっと終わらせるね")
		k.abortSessions()
		select {
		case <-done:
		case <-time.After(maxDrain):
			k.logger.Error("何度言っても止まらない子がいるから、先に行くね")
		}
	}
	k.pool.closeAll()
}

func (k *Kitten) ServeSOCKS5(ctx context.Context, listenAddr string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return err
	}
	k.logger.Info("ふわふわの SOCKS5 小さな門が開いたよ", "addr", ln.Addr().String())
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var pause acceptPause
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !pause.wait(ctx, err) {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			continue
		}
		pause.reset()
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
		}
		ref, ok := k.beginSession(c)
		if !ok {
			_ = c.Close()
			continue
		}
		go func() {
			defer k.endSession(ref)
			k.handleSocks(ctx, c, ref)
		}()
	}
}

func (k *Kitten) handleSocks(parent context.Context, app net.Conn, ref *sessionRef) {
	defer app.Close()
	defer k.pool.notify()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ref.mu.Lock()
	ref.cancel = cancel
	ref.mu.Unlock()
	_ = app.SetDeadline(time.Now().Add(handshakeTimeoutDefault))
	req, err := SocksRequest(app)
	_ = app.SetDeadline(time.Time{})
	if err != nil {
		k.logger.Debug("SOCKS5 のあいさつが合わなかった子を、そっと見送ったよ", "remote", app.RemoteAddr().String(), "err", err)
		return
	}
	if req.cmd == 3 {
		k.handleUDP(ctx, app, ref, req)
		return
	}
	addr, err := protocol.EncodeAddr(req.host, req.port)
	if err != nil {
		_, _ = app.Write(replyNoAdr)
		return
	}
	k.mu.Lock()
	k.used++
	k.mu.Unlock()
	acqCtx, acqCancel := context.WithTimeout(ctx, acquireTimeoutDefault)
	st, car, err := k.openStream(acqCtx, nmux.KindStream, addr)
	acqCancel()
	if err != nil {
		if ctx.Err() == nil {
			k.logger.Warn("この小包、届けられなかったにゃ", "target", req.host+":"+strconv.Itoa(int(req.port)), "err", err)
		}
		_, _ = app.Write(replyBad)
		return
	}
	rstream := newReplayConn(k, ctx, addr, st, car)
	if !ref.bind(rstream) {
		_ = st.Abort()
		return
	}
	_ = rstream.SetDeadline(time.Now().Add(acquireTimeoutDefault))
	if err := rstream.WaitReply(); err != nil {
		_ = rstream.SetDeadline(time.Time{})
		if ctx.Err() == nil {
			k.logger.Debug("この小包、返事がもらえなかったにゃ", "target", req.host+":"+strconv.Itoa(int(req.port)), "err", err)
		}
		abortStream(rstream)
		_, _ = app.Write(socksReplyForError(err))
		return
	}
	_ = rstream.SetDeadline(time.Time{})
	if _, err := app.Write(replyOK); err != nil {
		abortStream(rstream)
		return
	}
	Relay(app, rstream)
}

func (k *Kitten) handleUDP(ctx context.Context, app net.Conn, ref *sessionRef, req socksReq) {
	defer k.pool.notify()
	local, lok := app.LocalAddr().(*net.TCPAddr)
	remote, rok := app.RemoteAddr().(*net.TCPAddr)
	if !lok || !rok {
		_, _ = app.Write(replyBad)
		return
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP})
	if err != nil {
		_, _ = app.Write(replyBad)
		return
	}
	defer relay.Close()
	k.mu.Lock()
	k.used++
	k.mu.Unlock()
	addr, err := protocol.EncodeAddr(protocol.UoTHost, 0)
	if err != nil {
		_, _ = app.Write(replyBad)
		return
	}
	acqCtx, acqCancel := context.WithTimeout(ctx, acquireTimeoutDefault)
	st, _, err := k.openStream(acqCtx, nmux.KindStream, addr)
	acqCancel()
	if err != nil {
		_, _ = app.Write(replyBad)
		return
	}
	st.SetNoCoalesce(true)
	if !ref.bind(st) {
		_ = st.Abort()
		return
	}
	_ = st.SetReadDeadline(time.Now().Add(acquireTimeoutDefault))
	if err := protocol.ReadReply(st); err != nil {
		_ = st.SetReadDeadline(time.Time{})
		if ctx.Err() == nil {
			k.logger.Debug("UDP の返事がもらえなかったにゃ", "err", err)
		}
		_ = st.Abort()
		_, _ = app.Write(socksReplyForError(err))
		return
	}
	_ = st.SetReadDeadline(time.Time{})
	if _, err := app.Write(socksBound(local.IP, relay.LocalAddr().(*net.UDPAddr).Port)); err != nil {
		abortStream(st)
		return
	}
	var peer atomic.Pointer[net.UDPAddr]
	var idleTimeout atomic.Int64
	var active atomic.Int64
	idleTimeout.Store(0)
	active.Store(time.Now().UnixNano())
	var wantPort uint16
	if ip, err := netip.ParseAddr(req.host); err == nil && !ip.IsUnspecified() {
		wantPort = req.port
	}
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		buf := make([]byte, 0xffff+300)
		var wmu sync.Mutex
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !from.IP.Equal(remote.IP) {
				continue
			}
			cur := peer.Load()
			if cur == nil {
				if wantPort != 0 && uint16(from.Port) != wantPort {
					continue
				}
				peer.CompareAndSwap(nil, from)
				cur = peer.Load()
			}
			if cur.Port != from.Port {
				continue
			}
			host, port, data, ok := parseSocksUDP(buf[:n])
			if !ok || port == 0 {
				continue
			}
			rec, err := protocol.EncodeUDPRecord(host, port, data)
			if err != nil {
				continue
			}
			active.Store(time.Now().UnixNano())
			idleTimeout.Store(int64(udpIdle(time.Duration(idleTimeout.Load()), int(port))))
			wmu.Lock()
			_, err = st.Write(rec)
			wmu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		br := bufio.NewReaderSize(st, 32<<10)
		rr := protocol.NewUDPRecordReader(br)
		buf := make([]byte, 0x10000)
		for {
			timeout := time.Duration(idleTimeout.Load())
			if timeout <= 0 {
				timeout = udpTimeout
			}
			_ = st.SetReadDeadline(time.Unix(0, active.Load()).Add(timeout))
			host, port, data, err := rr.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() && time.Since(time.Unix(0, active.Load())) < timeout {
					continue
				}
				return
			}
			active.Store(time.Now().UnixNano())
			to := peer.Load()
			if to == nil {
				continue
			}
			out, ok := socksUDPReply(host, port, data)
			if !ok {
				continue
			}
			_, _ = relay.WriteToUDP(out, to)
		}
	}()
	ctlDone := make(chan struct{})
	go func() {
		defer close(ctlDone)
		_, _ = io.Copy(io.Discard, app)
	}()
	select {
	case <-ctlDone:
	case <-downDone:
	case <-upDone:
	case <-ctx.Done():
	}
	_ = app.Close()
	_ = relay.Close()
	_ = st.Abort()
	<-upDone
	_ = st.CloseWrite()
	_ = st.Close()
	<-downDone
	<-ctlDone
}

type hostPort struct{ host, port string }

type scoreCard struct {
	lat       int64
	fails     int
	coolUntil time.Time
}

type scout struct {
	servers   []hostPort
	dialer    net.Dialer
	id        []byte
	tlsCfg    *tls.Config
	nudp      bool
	nudpKey   nudp.Key
	nudpSplit bool
	handshake time.Duration
	step      time.Duration
	dns       *resolver.NameCache
	spare     func(*carrier)

	bookMu sync.Mutex
	book   map[string]*scoreCard
	mux    nmux.Options
	rtt    int64
}

func (s *scout) avgRTT() int64 {
	s.bookMu.Lock()
	defer s.bookMu.Unlock()
	return s.rtt
}

func (s *scout) grade(addr string, d time.Duration, ok bool) {
	s.bookMu.Lock()
	defer s.bookMu.Unlock()
	card := s.book[addr]
	if card == nil {
		if len(s.book) >= scoreCap {
			for k := range s.book {
				delete(s.book, k)
				break
			}
		}
		card = &scoreCard{}
		s.book[addr] = card
	}
	if !ok {
		card.fails = min(card.fails+1, 10)
		card.coolUntil = time.Now().Add(min(time.Duration(card.fails)*2*time.Second, time.Minute))
		card.lat = min(card.lat*2+int64(time.Second), int64(30*time.Second))
		return
	}
	card.fails = 0
	card.coolUntil = time.Time{}
	if card.lat == 0 || card.lat >= int64(time.Second) {
		card.lat = int64(d)
	} else {
		card.lat += (int64(d) - card.lat) / 4
	}
	if d > 0 {
		if s.rtt == 0 {
			s.rtt = int64(d)
		} else {
			s.rtt += (int64(d) - s.rtt) / 8
		}
	}
}

func (s *scout) cost(addr string, now time.Time) int64 {
	card := s.book[addr]
	if card == nil {
		return int64(100 * time.Millisecond)
	}
	if now.Before(card.coolUntil) {
		return card.lat + int64(2*time.Second)
	}
	if card.lat > 0 {
		return card.lat
	}
	return int64(100 * time.Millisecond)
}

func (s *scout) candidates(ctx context.Context) ([]string, error) {
	var addrs []string
	var lastErr error
	for _, sv := range s.servers {
		ips, err := s.dns.Resolve(ctx, sv.host)
		if err != nil {
			lastErr = err
			continue
		}
		for _, ip := range resolver.Interleave(ips) {
			addrs = append(addrs, net.JoinHostPort(ip, sv.port))
		}
	}
	if len(addrs) == 0 {
		if lastErr == nil {
			lastErr = errors.New("no address")
		}
		return nil, lastErr
	}
	rand.Shuffle(len(addrs), func(i, j int) { addrs[i], addrs[j] = addrs[j], addrs[i] })
	now := time.Now()
	costs := make(map[string]int64, len(addrs))
	s.bookMu.Lock()
	for _, a := range addrs {
		costs[a] = s.cost(a, now)
	}
	s.bookMu.Unlock()
	sort.SliceStable(addrs, func(i, j int) bool { return costs[addrs[i]] < costs[addrs[j]] })
	return addrs, nil
}

func (s *scout) secure(ctx context.Context, raw net.Conn) (*carrier, error) {
	tc := tls.Client(raw, s.tlsCfg)
	hctx, cancel := context.WithTimeout(ctx, s.handshake)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	state := tc.ConnectionState()
	bind, err := state.ExportKeyingMaterial("nakis/bind", nil, 32)
	if err != nil {
		return nil, err
	}
	_ = tc.SetWriteDeadline(time.Now().Add(s.handshake))
	_, err = tc.Write(protocol.AuthHello(s.id, bind))
	_ = tc.SetWriteDeadline(time.Time{})
	if err != nil {
		return nil, err
	}
	_ = tc.SetReadDeadline(time.Now().Add(s.handshake))
	var ack [2]byte
	if _, err := io.ReadFull(tc, ack[:]); err != nil {
		_ = tc.Close()
		return nil, err
	}
	_ = tc.SetReadDeadline(time.Time{})
	if ack[0] != protocol.AuthVersion || ack[1] != 0 {
		_ = tc.Close()
		return nil, fmt.Errorf("auth refused: version=%d code=%d", ack[0], ack[1])
	}
	sess := nmux.ClientWith(tc, s.mux)
	return &carrier{sess: sess, opened: time.Now()}, nil
}
func (s *scout) dialTo(ctx context.Context, addr string) (*carrier, error) {
	start := time.Now()
	if s.nudp {
		c, err := s.dialNudp(ctx, addr)
		if err != nil {
			if ctx.Err() == nil {
				s.grade(addr, 0, false)
			}
			return nil, err
		}
		s.grade(addr, time.Since(start), true)
		return c, nil
	}
	raw, err := s.dialer.DialContext(ctx, "tcp", addr)
	if err == nil {
		tuneConn(raw)
	}
	if err != nil {
		if ctx.Err() == nil {
			s.grade(addr, 0, false)
		}
		return nil, err
	}
	c, err := s.secure(ctx, raw)
	if err != nil {
		_ = raw.Close()
		if ctx.Err() == nil {
			s.grade(addr, 0, false)
		}
		return nil, err
	}
	s.grade(addr, time.Since(start), true)
	return c, nil
}

func (s *scout) dialOne(ctx context.Context) (*carrier, error) {
	addrs, err := s.candidates(ctx)
	if err != nil {
		return nil, err
	}
	lastErr := errors.New("all dials failed")
	for _, a := range addrs {
		c, err := s.dialTo(ctx, a)
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

type raceResult struct {
	c   *carrier
	err error
}

func (s *scout) race(ctx context.Context, width int) (*carrier, error) {
	addrs, err := s.candidates(ctx)
	if err != nil {
		return nil, err
	}
	if len(addrs) > width {
		addrs = addrs[:width]
	}
	raceCtx, cancel := context.WithCancel(ctx)
	results := make(chan raceResult, len(addrs))
	for i, addr := range addrs {
		go func(i int, addr string) {
			res := raceResult{err: errSkipped}
			defer func() {
				if r := recover(); r != nil {
					res = raceResult{err: fmt.Errorf("dial panic: %v", r)}
				}
				results <- res
			}()
			if i >= 2 {
				t := time.NewTimer(time.Duration(i-1) * s.step)
				defer t.Stop()
				select {
				case <-t.C:
				case <-raceCtx.Done():
					return
				}
			}
			c, err := s.dialTo(raceCtx, addr)
			res = raceResult{c: c, err: err}
		}(i, addr)
	}
	var lastErr error
	for i := range addrs {
		r := <-results
		if r.err == nil {
			cancel()
			go s.adoptLosers(results, len(addrs)-i-1, cancel)
			return r.c, nil
		}
		if !errors.Is(r.err, errSkipped) {
			lastErr = r.err
		}
	}
	cancel()
	if lastErr == nil {
		lastErr = errors.New("all dials skipped")
	}
	return nil, lastErr
}

func (s *scout) adoptLosers(results <-chan raceResult, left int, cancel context.CancelFunc) {
	for ; left > 0; left-- {
		r := <-results
		if r.err != nil || r.c == nil {
			continue
		}
		if s.spare != nil {
			s.spare(r.c)
		} else {
			_ = r.c.sess.Close()
		}
	}
	cancel()
}

func congestion(name string, logger *slog.Logger) func(string, string, syscall.RawConn) error {
	if name == "" {
		return nil
	}
	return func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, name)
		}); err != nil {
			serr = err
		}
		if serr != nil && logger != nil {
			logger.Warn("別の渋滞回避アルゴリズムに切り替えたかったけど、システムの標準でいくね", "wanted", name, "err", serr)
		}
		return nil
	}
}

func approach(cur, target int) int {
	step := (target - cur) / 3
	if step == 0 {
		switch {
		case target > cur:
			step = 1
		case target < cur:
			step = -1
		}
	}
	return cur + step
}

func (k *Kitten) pickTuning(fails, total int, hitRate float64, rtt int64) tuning {
	switch {
	case fails >= 3:
		return k.tuneFast
	case total < 8:
		return k.tuneMid
	case hitRate < 0.5:
		return k.tuneFast
	case fails == 0 && hitRate > 0.9 && rtt > 0 && rtt < int64(300*time.Millisecond):
		return k.tuneSlow
	default:
		return k.tuneMid
	}
}

func (k *Kitten) retune() {
	k.mu.Lock()
	k.tuneLap++
	if k.tuneLap < 3 {
		k.mu.Unlock()
		return
	}
	k.tuneLap = 0
	fails := k.tuneFails
	k.tuneFails = 0
	hits, misses := k.hits, k.misses
	k.hits, k.misses = 0, 0
	k.mu.Unlock()
	total := int(hits + misses)
	rate := -1.0
	if total >= 8 {
		rate = float64(hits) / float64(total)
	}
	cur := k.tuneNow.Load()
	goal := k.pickTuning(fails, total, rate, k.scout.avgRTT())
	next := tuning{poolHi: approach(cur.poolHi, goal.poolHi), raceN: approach(cur.raceN, goal.raceN)}
	next.poolHi = min(max(next.poolHi, min(poolLoDefault+4, k.cfg.MaxCarriers)), k.cfg.MaxCarriers)
	next.raceN = min(max(next.raceN, 2), 12)
	k.tuneNow.Store(&next)
}

func (k *Kitten) babysit(c *carrier) {
	tk := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	ticks := 0
	for {
		select {
		case <-k.ctx.Done():
			return
		case <-c.sess.Done():
			k.pool.drop(c)
			return
		case <-tk.C:
			if !c.alive() {
				k.pool.drop(c)
				return
			}
			ticks++
			if ticks%3 == 0 {
				c.sess.PingNow()
			}
			info := c.sess.Info()
			if info.Streams == 0 && c.reserved.Load() == 0 && info.Idle > 55*time.Second {
				k.pool.drop(c)
				return
			}
		}
	}
}
