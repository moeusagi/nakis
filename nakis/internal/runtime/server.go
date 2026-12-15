package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/protocol"
	"github.com/n-yarvex/nakis/internal/resolver"
	"github.com/n-yarvex/nakis/internal/secure"
)

const (
	forceWait   = 5 * time.Second
	dialWidth   = 4
	dialStagger = 120 * time.Millisecond
	udpDestCap  = 4096
)

type connMark struct{ busy atomic.Int32 }

type Lair struct {
	cfg      config.ServerConfig
	id       []byte
	guard    bool
	slots    chan struct{}
	names    *resolver.NameCache
	logger   *slog.Logger
	resolver *resolver.DNSPool
	tlsCfg   *tls.Config
	muxOpts  nmux.Options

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
	l := &Lair{cfg: cfg, id: id, slots: make(chan struct{}, cfg.MaxConns), logger: logger, conns: map[net.Conn]*connMark{}, sessions: map[*nmux.Session]struct{}{}}
	l.tlsCfg, err = secure.TLSServerConfig(secure.ServerOptions{CertFile: cfg.TLSCert, KeyFile: cfg.TLSKey, ECHKeys: cfg.ECHKeys})
	if err != nil {
		return nil, err
	}
	l.resolver = resolver.NewDNSPool(cfg.DNS)
	lookup := net.DefaultResolver.LookupIPAddr
	if l.resolver != nil {
		lookup = l.resolver.LookupIPAddr
	}
	var ttlLookup resolver.LookupTTLFunc
	if l.resolver != nil {
		ttlLookup = l.resolver.LookupTTL
	}
	l.names = resolver.NewNamesWithTTL(60*time.Second, lookup, ttlLookup)
	l.muxOpts = serverMuxOptions(cfg)
	for _, addr := range cfg.DNS {
		logger.Info("looking up targets through " + addr)
	}
	logger.Info("server ready", "listen", cfg.Listen, "tls", cfg.TLS, "ech_keys", len(cfg.ECHKeys), "max_streams", cfg.MaxStreams)
	return l, nil
}

func (l *Lair) ListenAndServe(ctx context.Context) error {
	lc := net.ListenConfig{Control: congestion(l.cfg.Congestion, l.logger)}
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
	l.logger.Info("listening for tunnels", "addr", ln.Addr().String())
	go func() {
		<-ctx.Done()
		_ = ln.Close()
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
			_ = tc.SetKeepAlivePeriod(l.cfg.Keepalive.D())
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
	for s := range l.sessions {
		s.GoAway()
	}
	l.mu.Unlock()
	done := make(chan struct{})
	go func() {
		l.wg.Wait()
		close(done)
	}()
	l.closeConns(true)
	select {
	case <-done:
		return
	case <-time.After(l.cfg.ShutdownTimeout.D()):
		l.logger.Warn("some sessions outlived the shutdown wait; closing them")
	}
	l.closeConns(false)
	select {
	case <-done:
	case <-time.After(forceWait):
		l.logger.Error("some connections refused to stop; giving up")
	}
}

type authConn struct {
	net.Conn
	r *bufio.Reader
}

func (a *authConn) Read(p []byte) (int, error) { return a.r.Read(p) }

func (l *Lair) welcome(ctx context.Context, raw net.Conn) (*tls.Conn, *bufio.Reader, []byte, bool) {
	tc := tls.Server(raw, l.tlsCfg)
	hctx, cancel := context.WithTimeout(ctx, l.cfg.HandshakeTimeout.D())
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
			l.logger.Error("handleConn panic", "err", r)
		}
	}()
	tc, br, bind, ok := l.welcome(ctx, raw)
	if !ok {
		return
	}
	defer tc.Close()
	_ = tc.SetReadDeadline(time.Now().Add(min(l.cfg.HandshakeTimeout.D(), 3*time.Second)))
	peek, err := br.Peek(protocol.AuthSize)
	if err != nil {
		_ = tc.Close()
		return
	}
	if !protocol.Check(l.id, bind, peek) {
		l.fallback(tc, br)
		return
	}
	_, _ = br.Discard(protocol.AuthSize)
	_ = tc.SetReadDeadline(time.Time{})
	ac := &authConn{Conn: tc, r: br}
	sess := nmux.ServerWith(ac, l.muxOpts)
	defer sess.Close()
	l.mu.Lock()
	l.sessions[sess] = struct{}{}
	l.mu.Unlock()
	defer func() { l.mu.Lock(); delete(l.sessions, sess); l.mu.Unlock() }()
	var open atomic.Int32
	for {
		st, err := sess.Accept()
		if err != nil {
			return
		}
		if open.Add(1) > int32(l.cfg.MaxStreams) {
			_ = st.Abort()
			open.Add(-1)
			continue
		}
		mark.busy.Add(1)
		go func(st *nmux.Stream) {
			defer func() {
				open.Add(-1)
				mark.busy.Add(-1)
				if r := recover(); r != nil {
					l.logger.Error("stream panic", "err", r)
				}
			}()
			l.handleStream(ctx, st)
		}(st)
	}
}

func (l *Lair) fallback(tc net.Conn, br *bufio.Reader) {
	_ = tc.SetReadDeadline(time.Time{})
	if l.cfg.Fallback != "" {
		c, err := net.DialTimeout("tcp", l.cfg.Fallback, 5*time.Second)
		if err == nil {
			defer c.Close()
			defer tc.Close()
			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(c, br)
				closeWrite(c)
				close(done)
			}()
			_, _ = io.Copy(tc, c)
			<-done
			return
		}
	}
	peek, _ := br.Peek(br.Buffered())
	low := bytes.ToLower(peek)
	if bytes.HasPrefix(low, []byte("get ")) || bytes.HasPrefix(low, []byte("head ")) || bytes.HasPrefix(low, []byte("post ")) {
		_, _ = tc.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}
	_ = tc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_ = tc.Close()
}

func (l *Lair) handleStream(ctx context.Context, st *nmux.Stream) {
	defer st.Close()
	switch st.Kind() {
	case nmux.KindDatagram:
		l.handleDatagram(ctx, st)
		return
	case nmux.KindStream:
	default:
		_ = st.Abort()
		return
	}
	host, port, _, err := protocol.DecodeAddr(st.Addr())
	if err != nil {
		_, _ = st.Write(protocol.OopsBytes(0, "bad request"))
		_ = st.CloseWrite()
		return
	}
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dctx, cancel := context.WithTimeout(ctx, l.cfg.DialTimeout.D())
	defer cancel()
	up, err := l.dialTarget(dctx, host, port)
	if err != nil {
		l.logger.Debug("target connect failed", "target", target, "err", err)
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

func (l *Lair) handleDatagram(ctx context.Context, st *nmux.Stream) {
	if !l.cfg.UDP {
		_ = st.Abort()
		return
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		_ = st.Abort()
		return
	}
	defer pc.Close()
	var mu sync.Mutex
	sent := map[netip.AddrPort]struct{}{}
	note := func(ap netip.AddrPort) {
		mu.Lock()
		if len(sent) >= udpDestCap {
			for k := range sent {
				delete(sent, k)
				break
			}
		}
		sent[ap] = struct{}{}
		mu.Unlock()
	}
	allowed := func(ap netip.AddrPort) bool {
		mu.Lock()
		_, ok := sent[ap]
		mu.Unlock()
		return ok
	}
	replyDone := make(chan struct{})
	go func() {
		defer close(replyDone)
		buf := make([]byte, 0xffff)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			ua, ok := from.(*net.UDPAddr)
			if !ok {
				continue
			}
			ap := ua.AddrPort()
			ip := ap.Addr().WithZone("").Unmap()
			ap = netip.AddrPortFrom(ip, ap.Port())
			if !allowed(ap) {
				continue
			}
			d, err := protocol.EncodeDatagram(ip.String(), ap.Port(), buf[:n])
			if err != nil {
				continue
			}
			if len(d) > nmux.MaxDatagram {
				continue
			}
			if err := st.WriteDatagram(d); err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = pc.Close()
		<-replyDone
	}()
	var resolvedMu sync.Mutex
	resolved := map[string]netip.Addr{}
	for {
		_ = st.SetReadDeadline(time.Now().Add(l.cfg.UDPIdleTimeout.D()))
		p, err := st.ReadDatagram()
		if err != nil {
			return
		}
		host, port, data, err := protocol.DecodeDatagram(p)
		if err != nil || port == 0 {
			continue
		}
		ip, ok := l.udpAddr(ctx, host, resolvedMu.Lock, resolvedMu.Unlock, resolved)
		if !ok {
			continue
		}
		if !l.cfg.AllowPrivate && blockedAddr(ip) {
			continue
		}
		if _, err := pc.WriteTo(data, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port))); err != nil {
			continue
		}
		note(netip.AddrPortFrom(ip, port))
	}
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
	rctx, cancel := context.WithTimeout(ctx, l.cfg.DialTimeout.D())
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
		if !l.cfg.AllowPrivate && blockedAddr(v) {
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

var errPrivate = errors.New("target address is private; set allow_private to permit it")

var blockedNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "fec0::/10", "100.64.0.0/10"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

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
	cc := congestion(l.cfg.Congestion, l.logger)
	return &net.Dialer{
		Timeout:   l.cfg.DialTimeout.D(),
		KeepAlive: l.cfg.Keepalive.D(),
		Control: func(network, address string, rc syscall.RawConn) error {
			if !l.cfg.AllowPrivate {
				if host, _, err := net.SplitHostPort(address); err == nil && isPrivate(host) {
					return errPrivate
				}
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

var _ = binary.BigEndian
