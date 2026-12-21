package runtime

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/n-yarvex/nakis/internal/autotune"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/doh"
	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/protocol"
	"github.com/n-yarvex/nakis/internal/resolver"
	"github.com/n-yarvex/nakis/internal/secure"
)

const (
	forceWait   = 5 * time.Second
	dialWidth   = 4
	dialStagger = 120 * time.Millisecond
)

type connMark struct{ busy atomic.Int32 }

type Lair struct {
	cfg       config.ServerConfig
	id        []byte
	uotMem    atomic.Int64
	streamMem atomic.Int64
	slots     chan struct{}
	hsSlots   chan struct{}
	names     *resolver.NameCache
	logger    *slog.Logger
	doh       *doh.Resolver
	tlsCfg    *tls.Config
	nudp      *nudpState
	tuner     *autotune.Machine
	muxOpts   nmux.Options

	mu       sync.Mutex
	conns    map[net.Conn]*connMark
	sessions map[*nmux.Session]struct{}
	closing  bool
	wg       sync.WaitGroup
}

func NewLair(cfg config.ServerConfig, logger *slog.Logger) (*Lair, error) {
	id, err := protocol.ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	l := &Lair{cfg: cfg, id: id, slots: make(chan struct{}, maxConnsDefault), hsSlots: make(chan struct{}, handshakeSlotLimit), logger: logger, conns: map[net.Conn]*connMark{}, sessions: map[*nmux.Session]struct{}{}}
	if cfg.Transport == "nudp" {
		l.nudp, err = newNudpState(cfg, id)
		if err != nil {
			return nil, err
		}
	} else {
		l.tlsCfg, err = secure.TLSServerConfig(secure.ServerOptions{CertFile: cfg.TLSCert, KeyFile: cfg.TLSKey, ECHKeys: cfg.ECHKeys})
		if err != nil {
			return nil, err
		}
	}
	l.doh = doh.NewWithSystemFallback(cfg.DoH)
	l.names = resolver.NewNames(5*time.Second, dohLookup(l.doh))
	l.tuner = autotune.New(autotune.BoundsFor(cfg.SendPack, cfg.Window, cfg.MaxWindow, cfg.MaxStreams))
	l.muxOpts = serverMuxOptions(cfg, l.tuner)
	l.muxOpts.Budget = l.chargeMem
	for _, addr := range cfg.DoH {
		logger.Info("行き先を調べる DNS のお手伝いさんが来たよ", "server", addr)
	}
	logger.Info("にゃんこ屋さんのサーバー、準備OKだよ", "listen", cfg.Listen, "transport", cfg.Transport, "ech_keys", len(cfg.ECHKeys), "doh", len(cfg.DoH))
	return l, nil
}

func (l *Lair) ListenAndServe(ctx context.Context) error {
	lc := net.ListenConfig{Control: congestion("bbr", nil)}
	ln, err := lc.Listen(ctx, "tcp", l.cfg.Listen)
	if err != nil {
		return err
	}
	return l.Serve(ctx, ln)
}

func (l *Lair) track(c net.Conn) (*connMark, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closing {
		return nil, false
	}
	m := &connMark{}
	l.conns[c] = m
	return m, true
}

func (l *Lair) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
}

func (l *Lair) Serve(ctx context.Context, ln net.Listener) error {
	l.logger.Info("玄関で耳を立てて小トンネルを待ってるにゃ", "addr", ln.Addr().String())
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stop:
		}
	}()
	defer l.drainAll()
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
			_ = tc.SetKeepAlivePeriod(keepaliveDefault)
		}
		select {
		case l.slots <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		mark, ok := l.track(c)
		if !ok {
			<-l.slots
			_ = c.Close()
			continue
		}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			defer l.untrack(c)
			defer func() { <-l.slots }()
			l.handleConn(ctx, c, mark)
		}()
	}
}

func (l *Lair) closeConns(onlyIdle bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !onlyIdle {
		l.closing = true
	}
	for c, m := range l.conns {
		if !onlyIdle || m.busy.Load() == 0 {
			_ = c.Close()
		}
	}
}

func (l *Lair) drainAll() {
	l.mu.Lock()
	l.closing = true
	for s := range l.sessions {
		s.GoAway()
	}
	l.mu.Unlock()
	done := make(chan struct{})
	go func() {
		l.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-time.After(shutdownGrace):
	}
	l.closeConns(true)
	select {
	case <-done:
		return
	case <-time.After(shutdownTimeoutDefault):
		l.logger.Warn("まだ配達中の小トンネルがあるから、もうちょっとだけ待つにゃ…")
	}
	l.closeConns(false)
	select {
	case <-done:
	case <-time.After(forceWait):
		l.logger.Error("時間切れだよ、居座ってる小トンネルには退出してもらうね")
	}
}

type authConn struct {
	net.Conn
	r *bufio.Reader
}

func (a *authConn) Read(p []byte) (int, error) { return a.r.Read(p) }

func (l *Lair) welcome(ctx context.Context, raw net.Conn) (*tls.Conn, *bufio.Reader, []byte, bool) {
	tc := tls.Server(raw, l.tlsCfg)
	hctx, cancel := context.WithTimeout(ctx, serverHandshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		return nil, nil, nil, false
	}
	state := tc.ConnectionState()
	bind, err := state.ExportKeyingMaterial("nakis/bind", nil, 32)
	if err != nil {
		return nil, nil, nil, false
	}
	return tc, bufio.NewReaderSize(tc, 16<<10), bind, true
}

func (l *Lair) handleConn(ctx context.Context, raw net.Conn, mark *connMark) {
	defer raw.Close()
	defer func() {
		if r := recover(); r != nil {
			l.logger.Error("あわわ、接続がサーバーをびっくりさせた（ちゃんと受け止めたよ）", "err", r)
		}
	}()
	select {
	case l.hsSlots <- struct{}{}:
	default:
		return
	}
	released := false
	release := func() {
		if !released {
			released = true
			<-l.hsSlots
		}
	}
	defer release()
	tuneConn(raw)
	if l.nudp != nil {
		l.handleNudp(ctx, raw, mark, release)
		return
	}
	tc, br, bind, ok := l.welcome(ctx, raw)
	if !ok {
		l.logger.Debug("TLS の握爪が合わなかった、クライアントが迷子かも", "remote", raw.RemoteAddr().String())
		return
	}
	defer tc.Close()
	_ = tc.SetReadDeadline(time.Now().Add(min(serverHandshakeTimeout, 3*time.Second)))
	peek, err := br.Peek(protocol.AuthSize + 1)
	if err != nil {
		_ = tc.Close()
		return
	}
	if !protocol.CheckAuth(l.id, bind, peek) {
		l.logger.Debug("合言葉が違う子がいたから、そっと戸を閉めたよ", "remote", raw.RemoteAddr().String())
		_ = tc.Close()
		return
	}
	_, _ = br.Discard(protocol.AuthSize + 1)
	_ = tc.SetReadDeadline(time.Time{})
	if _, err := tc.Write([]byte{protocol.AuthVersion, 0}); err != nil {
		return
	}
	release()
	_ = tc.SetReadDeadline(time.Time{})
	ac := &authConn{Conn: tc, r: br}
	sess := nmux.ServerWith(ac, l.muxOpts)
	defer sess.Close()
	l.serveSession(ctx, sess, mark)
}

func (l *Lair) serveSession(ctx context.Context, sess *nmux.Session, marks ...*connMark) {
	l.mu.Lock()
	l.sessions[sess] = struct{}{}
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.sessions, sess)
		l.mu.Unlock()
	}()
	var open atomic.Int32
	for {
		st, err := sess.Accept()
		if err != nil {
			return
		}
		l.mu.Lock()
		if l.closing {
			l.mu.Unlock()
			_ = st.Abort()
			continue
		}
		if open.Add(1) > int32(l.cfg.MaxStreams) {
			open.Add(-1)
			l.mu.Unlock()
			_ = st.Abort()
			continue
		}
		for _, m := range marks {
			if m != nil {
				m.busy.Add(1)
			}
		}
		l.mu.Unlock()
		go func(st *nmux.Stream) {
			defer func() {
				open.Add(-1)
				l.mu.Lock()
				for _, m := range marks {
					if m != nil {
						m.busy.Add(-1)
					}
				}
				l.mu.Unlock()
				if r := recover(); r != nil {
					l.logger.Error("小さなストリームがちょっと暴れたけど（ぎゅっと抱きしめたよ）", "err", r)
				}
			}()
			l.handleStream(ctx, st)
		}(st)
	}
}

func (l *Lair) chargeMem(delta int64) bool {
	for {
		cur := l.streamMem.Load()
		next := cur + delta
		if next < 0 {
			next = 0
		}
		if delta > 0 && next > 512<<20 {
			return false
		}
		if l.streamMem.CompareAndSwap(cur, next) {
			return true
		}
	}
}

func (l *Lair) handleStream(ctx context.Context, st *nmux.Stream) {
	defer st.Close()
	switch st.Kind() {
	case nmux.KindStream:
	default:
		_ = st.Abort()
		return
	}
	host, port, n, err := protocol.DecodeAddr(st.Addr())
	if err != nil || n != len(st.Addr()) {
		_, _ = st.Write(protocol.OopsBytes(0, "bad request"))
		_ = st.CloseWrite()
		return
	}
	if host == protocol.UoTHost {
		// UoT records must never be coalesced with other streams' data,
		// even for a rejected request.
		st.SetNoCoalesce(true)
		if port != 0 {
			_, _ = st.Write(protocol.OopsBytes(0, "bad request"))
			_ = st.CloseWrite()
			return
		}
		l.handleUoT(ctx, st)
		return
	}
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dctx, cancel := context.WithTimeout(ctx, serverDialTimeout)
	defer cancel()
	up, err := l.dialTarget(dctx, host, port)
	if err != nil {
		l.logger.Debug("ノックしたけど、行き先が返事をしてくれなかったにゃ", "target", target, "err", err)
		_, _ = st.Write(protocol.OopsBytes(errnoOf(err), oopsText(err)))
		_ = st.CloseWrite()
		return
	}
	if _, err := st.Write([]byte{protocol.Cozy}); err != nil {
		_ = up.Close()
		return
	}
	Relay(st, up)
}

func (l *Lair) udpAddr(ctx context.Context, host string, lock, unlock func(), cache map[string]netip.Addr) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.WithZone("").Unmap(), true
	}
	lock()
	ip, ok := cache[host]
	unlock()
	if ok {
		return ip, true
	}
	rctx, cancel := context.WithTimeout(ctx, serverDialTimeout)
	defer cancel()
	list, err := l.names.Resolve(rctx, host)
	if err != nil {
		return netip.Addr{}, false
	}
	var pick netip.Addr
	for _, item := range list {
		v, err := netip.ParseAddr(item)
		if err != nil {
			continue
		}
		v = v.WithZone("").Unmap()
		if blockedAddr(v) {
			continue
		}
		if !pick.IsValid() || (v.Is4() && !pick.Is4()) {
			pick = v
		}
	}
	if !pick.IsValid() {
		return netip.Addr{}, false
	}
	lock()
	if len(cache) > 256 {
		clear(cache)
	}
	cache[host] = pick
	unlock()
	return pick, true
}

func oopsText(err error) string {
	var dns *net.DNSError
	var errno syscall.Errno
	var ne net.Error
	switch {
	case errors.Is(err, errPrivate):
		return "target not allowed"
	case errors.Is(err, errUoTStreamLimit):
		return "udp stream limit reached"
	case errors.As(err, &dns) && dns.IsNotFound:
		return "name not found"
	case errors.As(err, &dns):
		return "name lookup failed"
	case errors.As(err, &errno):
		switch errno {
		case syscall.ECONNREFUSED:
			return "connection refused"
		case syscall.ENETUNREACH, syscall.EHOSTUNREACH:
			return "unreachable"
		case syscall.ETIMEDOUT:
			return "timed out"
		}
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	}
	return "connect failed"
}

func errnoOf(err error) byte {
	var e syscall.Errno
	if errors.As(err, &e) {
		return byte(e)
	}
	return 0
}

var errPrivate = errors.New("target address is private")

var blockedNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/96", "100::/64", "fec0::/10", "2001:2::/48", "2001:10::/28", "2001:20::/28", "2001:db8::/32", "3fff::/20", "64:ff9b:1::/48", "2002::/16", "2001::/32"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func blockedAddr(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if addr.Is6() && nat64.Contains(addr) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	for _, p := range blockedNets {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (l *Lair) dialer() *net.Dialer {
	cc := congestion("bbr", nil)
	return &net.Dialer{
		Timeout:   serverDialTimeout,
		KeepAlive: keepaliveDefault,
		Control: func(network, address string, rc syscall.RawConn) error {
			if host, _, err := net.SplitHostPort(address); err == nil && isPrivate(host) {
				return errPrivate
			}
			if cc != nil {
				return cc(network, address, rc)
			}
			return nil
		},
	}
}

func (l *Lair) addresses(ctx context.Context, host string) ([]string, error) {
	ips, err := l.names.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no usable address")
	}
	ips = resolver.Interleave(ips)
	if len(ips) > dialWidth {
		ips = ips[:dialWidth]
	}
	return ips, nil
}

func (l *Lair) dialTarget(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if strings.ContainsRune(host, '%') {
		return nil, errors.New("target address must not carry a zone")
	}
	ips, err := l.addresses(ctx, host)
	if err != nil {
		return nil, err
	}
	d := l.dialer()
	if len(ips) == 1 {
		return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0], fmt.Sprintf("%d", port)))
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		c   net.Conn
		err error
	}
	out := make(chan res, len(ips))
	for i, ip := range ips {
		go func(i int, ip string) {
			if i > 0 {
				t := time.NewTimer(time.Duration(i) * dialStagger)
				defer t.Stop()
				select {
				case <-t.C:
				case <-raceCtx.Done():
					out <- res{err: raceCtx.Err()}
					return
				}
			}
			c, err := d.DialContext(raceCtx, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
			out <- res{c: c, err: err}
		}(i, ip)
	}
	var last error
	for i := range ips {
		r := <-out
		if r.err == nil {
			cancel()
			go func(left int) {
				for ; left > 0; left-- {
					x := <-out
					if x.c != nil {
						_ = x.c.Close()
					}
				}
			}(len(ips) - i - 1)
			return r.c, nil
		}
		last = r.err
	}
	return nil, last
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

func isPrivate(host string) bool {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return true
	}
	return blockedAddr(addr)
}
