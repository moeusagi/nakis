package runtime

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/protocol"
)

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			ch <- c
		}
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2 := <-ch
	t.Cleanup(func() { c1.Close(); c2.Close() })
	return c1, c2
}

func TestRelayHalfClose(t *testing.T) {
	local, localPeer := tcpPair(t)
	remote, remotePeer := tcpPair(t)
	done := make(chan struct{})
	go func() { Relay(local, remote); close(done) }()

	if _, err := localPeer.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := localPeer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = remotePeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(remotePeer)
	if err != nil {
		t.Fatalf("remote read: %v", err)
	}
	if string(got) != "request" {
		t.Fatalf("remote got %q", got)
	}
	if _, err := remotePeer.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	if err := remotePeer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = localPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err = io.ReadAll(localPeer)
	if err != nil {
		t.Fatalf("local read: %v", err)
	}
	if string(got) != "response" {
		t.Fatalf("local got %q", got)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay did not finish after both half-closes")
	}
}

func TestRelayNetErrClosedDoesNotAbortPeersOrHang(t *testing.T) {
	local, localPeer := tcpPair(t)
	remote, remotePeer := tcpPair(t)
	done := make(chan struct{})
	go func() { Relay(local, remote); close(done) }()
	_ = localPeer.(*net.TCPConn).SetLinger(0)
	_ = localPeer.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay hung after peer closed")
	}
	_ = remotePeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := remotePeer.Read(make([]byte, 8)); err == nil {
		t.Fatal("remote peer still open/readable after Relay finished")
	}
}

// ---- replay tests ----

type replayRig struct {
	k        *Kitten
	ctx      context.Context
	cancel   context.CancelFunc
	carriers []*carrier
	servers  []*nmux.Session
}

func newReplayRig(t *testing.T, handlers ...func(*nmux.Stream)) *replayRig {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	k := &Kitten{ctx: ctx, cancel: cancel, pool: newFurPool(4, 64), kick: make(chan struct{}, 8)}
	rig := &replayRig{k: k, ctx: ctx, cancel: cancel}
	for _, h := range handlers {
		c1, c2 := net.Pipe()
		opts := nmux.Options{WriteTimeout: time.Second, TickMin: time.Hour, ProbeAfter: time.Hour,
			SilentPing: time.Hour, PongTimeout: time.Hour, HalfCloseTimeout: time.Second}
		clientSess := nmux.ClientWith(c1, opts)
		serverSess := nmux.ServerWith(c2, opts)
		car := &carrier{sess: clientSess, opened: time.Now()}
		k.pool.add(car)
		rig.carriers = append(rig.carriers, car)
		rig.servers = append(rig.servers, serverSess)
		handle := h
		go func(srv *nmux.Session) {
			for {
				st, err := srv.Accept()
				if err != nil {
					return
				}
				if handle == nil {
					go func() { _, _ = io.Copy(io.Discard, st) }()
				} else {
					go handle(st)
				}
			}
		}(serverSess)
	}
	t.Cleanup(func() {
		cancel()
		for _, c := range rig.carriers {
			c.sess.Close()
		}
		for _, s := range rig.servers {
			s.Close()
		}
	})
	return rig
}

func TestWaitReplyRetriesBeforeFirstWriteOnDeadCarrier(t *testing.T) {
	rig := newReplayRig(t, nil, func(st *nmux.Stream) {
		_, _ = st.Write([]byte{protocol.Cozy})
		_ = st.CloseWrite()
	})
	st, err := rig.carriers[0].sess.Open(nmux.KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := newReplayConn(rig.k, rig.ctx, nil, st, rig.carriers[0])
	res := make(chan error, 1)
	go func() { res <- rc.WaitReply() }()
	time.Sleep(30 * time.Millisecond)
	_ = rig.servers[0].Close()
	select {
	case err := <-res:
		if err != nil {
			t.Fatalf("WaitReply after dead carrier = %v, want replay success", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WaitReply did not replay")
	}
	rc.mu.Lock()
	cur, replays := rc.cur, rc.replays
	rc.mu.Unlock()
	if cur == st || replays != 1 {
		t.Fatalf("replay state: cur changed=%v replays=%d", cur != st, replays)
	}
}

func TestWaitReplyRetriesClientHelloAndReplaysBytes(t *testing.T) {
	hello := append([]byte{0x16, 0x03, 0x01, 0x00, 0x05}, []byte("hello")...)
	gotHello := make(chan []byte, 1)
	rig := newReplayRig(t, nil, func(st *nmux.Stream) {
		b := make([]byte, len(hello))
		if _, err := io.ReadFull(st, b); err != nil {
			return
		}
		gotHello <- b
		_, _ = st.Write(append([]byte{protocol.Cozy}, []byte("world")...))
		_ = st.CloseWrite()
	})
	st, err := rig.carriers[0].sess.Open(nmux.KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := newReplayConn(rig.k, rig.ctx, nil, st, rig.carriers[0])
	if n, err := rc.Write(hello); err != nil || n != len(hello) {
		t.Fatalf("initial write: n=%d err=%v", n, err)
	}
	_ = rig.servers[0].Close()
	if err := rc.WaitReply(); err != nil {
		t.Fatalf("WaitReply replay = %v", err)
	}
	select {
	case b := <-gotHello:
		if !bytes.Equal(b, hello) {
			t.Fatalf("replayed hello = %x", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("new carrier did not receive replayed ClientHello")
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(rc, buf); err != nil {
		t.Fatalf("read payload after reply: %v", err)
	}
	if string(buf) != "world" {
		t.Fatalf("payload = %q", buf)
	}
}

func TestMewErrorIsPersistent(t *testing.T) {
	rig := newReplayRig(t, func(st *nmux.Stream) {
		_, _ = st.Write(protocol.OopsBytes(2, "target not allowed"))
		_ = st.CloseWrite()
	})
	st, car, err := rig.k.openStream(rig.ctx, nmux.KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := newReplayConn(rig.k, rig.ctx, nil, st, car)
	check := func(err error, where string) {
		t.Helper()
		var mew *protocol.MewError
		if !errors.As(err, &mew) || mew.Code != 2 || mew.Msg != "target not allowed" {
			t.Fatalf("%s: err = %v, want MewError", where, err)
		}
	}
	check(rc.WaitReply(), "first WaitReply")
	check(rc.WaitReply(), "second WaitReply")
	_, err = rc.Read(make([]byte, 4))
	check(err, "Read after Oops")
}

func TestWriteAfterCloseWriteRejected(t *testing.T) {
	rig := newReplayRig(t, nil)
	st, car, err := rig.k.openStream(rig.ctx, nmux.KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := newReplayConn(rig.k, rig.ctx, nil, st, car)
	if _, err := rc.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := rc.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := rc.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after CloseWrite = %v, want io.ErrClosedPipe", err)
	}
}

func TestAliveCarrierNonEOFResetIsNotReplayed(t *testing.T) {
	rig := newReplayRig(t, func(st *nmux.Stream) { _ = st.Abort() })
	st, err := rig.carriers[0].sess.Open(nmux.KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := newReplayConn(rig.k, rig.ctx, nil, st, rig.carriers[0])
	err = rc.WaitReply()
	if err == nil {
		t.Fatal("WaitReply unexpectedly succeeded after reset")
	}
	rc.mu.Lock()
	replays := rc.replays
	rc.mu.Unlock()
	if replays != 0 {
		t.Fatalf("replays = %d, want 0 for alive carrier reset", replays)
	}
}

func TestConcurrentWaitReplySerialized(t *testing.T) {
	rig := newReplayRig(t, func(st *nmux.Stream) {
		_, _ = st.Write([]byte{protocol.Cozy})
		_ = st.CloseWrite()
	})
	st, car, err := rig.k.openStream(rig.ctx, nmux.KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := newReplayConn(rig.k, rig.ctx, nil, st, car)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- rc.WaitReply()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("WaitReply: %v", err)
		}
	}
}

// ---- SOCKS tests ----

type bufConn struct {
	in  *bytes.Reader
	out bytes.Buffer
}

func (c *bufConn) Read(p []byte) (int, error)       { return c.in.Read(p) }
func (c *bufConn) Write(p []byte) (int, error)      { return c.out.Write(p) }
func (c *bufConn) Close() error                     { return nil }
func (c *bufConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *bufConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *bufConn) SetDeadline(time.Time) error      { return nil }
func (c *bufConn) SetReadDeadline(time.Time) error  { return nil }
func (c *bufConn) SetWriteDeadline(time.Time) error { return nil }

func socksInput(req []byte) []byte {
	return append([]byte{5, 1, 0}, req...)
}

func TestSocksRequestValidation(t *testing.T) {
	validTCP := []byte{5, 1, 0, 1, 1, 2, 3, 4, 0, 80}
	conn := &bufConn{in: bytes.NewReader(socksInput(validTCP))}
	req, err := SocksRequest(conn)
	if err != nil {
		t.Fatal(err)
	}
	if req.cmd != 1 || req.host != "1.2.3.4" || req.port != 80 {
		t.Fatalf("request = %+v", req)
	}
	if got := conn.out.Bytes(); !bytes.Equal(got, []byte{5, 0}) {
		t.Fatalf("auth reply = %x", got)
	}

	validUDP := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	conn = &bufConn{in: bytes.NewReader(socksInput(validUDP))}
	req, err = SocksRequest(conn)
	if err != nil {
		t.Fatal(err)
	}
	if req.cmd != 3 || req.host != "0.0.0.0" || req.port != 0 {
		t.Fatalf("UDP request = %+v", req)
	}

	tests := []struct {
		name string
		req  []byte
		want []byte
	}{
		{"reserved-nonzero", []byte{5, 1, 1, 1, 1, 2, 3, 4, 0, 80}, replyBad},
		{"bad-atyp", []byte{5, 1, 0, 9, 1, 2, 3, 4, 0, 80}, replyNoAdr},
		{"tcp-port-zero", []byte{5, 1, 0, 1, 1, 2, 3, 4, 0, 0}, replyBad},
		{"bad-command", []byte{5, 2, 0, 1, 1, 2, 3, 4, 0, 80}, replyNoCmd},
		{"domain-zero-length", []byte{5, 1, 0, 3, 0, 0, 80}, replyNoAdr},
		{"domain-invalid", []byte{5, 1, 0, 3, 2, '/', 'x', 0, 80}, replyNoAdr},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := &bufConn{in: bytes.NewReader(socksInput(tc.req))}
			_, err := SocksRequest(conn)
			if err == nil {
				t.Fatal("expected error")
			}
			out := conn.out.Bytes()
			if len(out) != 12 || !bytes.Equal(out[2:], tc.want) {
				t.Fatalf("reply = %x, want %x", out, tc.want)
			}
		})
	}

	noAuth := &bufConn{in: bytes.NewReader([]byte{5, 1, 2})}
	if _, err := SocksRequest(noAuth); err == nil {
		t.Fatal("expected no-auth error")
	}
	if got := noAuth.out.Bytes(); !bytes.Equal(got, []byte{5, 0xff}) {
		t.Fatalf("no-auth reply = %x", got)
	}
}

func TestParseSocksUDPValidation(t *testing.T) {
	validV4 := []byte{0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 'd', 'a', 't', 'a'}
	host, port, data, ok := parseSocksUDP(validV4)
	if !ok || host != "1.2.3.4" || port != 53 || string(data) != "data" {
		t.Fatalf("valid parse = %q %d %q %v", host, port, data, ok)
	}
	domain := []byte{0, 0, 0, 3, 11}
	domain = append(domain, []byte("example.com")...)
	domain = append(domain, 0, 53, 'x')
	host, port, data, ok = parseSocksUDP(domain)
	if !ok || host != "example.com" || port != 53 || string(data) != "x" {
		t.Fatalf("domain parse = %q %d %q %v", host, port, data, ok)
	}
	validV6 := make([]byte, 0, 4+16+2+1)
	validV6 = append(validV6, 0, 0, 0, 4, 0x20, 0x01, 0x0d, 0xb8)
	validV6 = append(validV6, make([]byte, 11)...)
	validV6 = append(validV6, 0x01, 0x00, 0x35, 'z')
	host, port, data, ok = parseSocksUDP(validV6)
	if !ok || host != "2001:db8::1" || port != 53 || string(data) != "z" {
		t.Fatalf("v6 parse = %q %d %q %v", host, port, data, ok)
	}

	bad := [][]byte{
		{1, 0, 0, 1, 1, 2, 3, 4, 0, 53, 'x'},
		{0, 1, 0, 1, 1, 2, 3, 4, 0, 53, 'x'},
		{0, 0, 1, 1, 1, 2, 3, 4, 0, 53, 'x'},
		{0, 0, 0, 9, 1, 2, 3, 4, 0, 53},
		{0, 0, 0, 1, 1, 2, 3, 4, 0, 0, 'x'},
		{0, 0, 0, 3, 0, 0, 53},
		{0, 0, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'},
	}
	for i, b := range bad {
		if _, _, _, ok := parseSocksUDP(b); ok {
			t.Fatalf("bad packet %d accepted: %x", i, b)
		}
	}
}

func TestSocksReplyMappingAndBound(t *testing.T) {
	cases := []struct {
		msg  string
		code byte
	}{
		{"target not allowed", 2},
		{"private network blocked", 2},
		{"connection refused", 5},
		{"host unreachable", 4},
		{"name not found", 4},
		{"name lookup failed", 4},
		{"connection timed out", 4},
		{"something else", 1},
	}
	for _, tc := range cases {
		got := socksReplyForError(&protocol.MewError{Code: 1, Msg: tc.msg})
		if got[1] != tc.code {
			t.Fatalf("msg %q -> code %d, want %d", tc.msg, got[1], tc.code)
		}
	}
	if got := socksReplyForError(errProto); got[1] != 8 {
		t.Fatalf("errProto -> %d", got[1])
	}
	if got := socksReplyForError(io.EOF); got[1] != 1 {
		t.Fatalf("EOF -> %d", got[1])
	}

	if b := socksBound(net.ParseIP("1.2.3.4"), 1080); !bytes.Equal(b, []byte{5, 0, 0, 1, 1, 2, 3, 4, 4, 0x38}) {
		t.Fatalf("v4 bound = %x", b)
	}
	if b := socksBound(net.ParseIP("2001:db8::1"), 1080); b[3] != 4 || len(b) != 22 {
		t.Fatalf("v6 bound = %x", b)
	}
	nilBound := socksBound(nil, 1080)
	if len(nilBound) != 10 || nilBound[3] != 1 || !bytes.Equal(nilBound[4:8], []byte{0, 0, 0, 0}) {
		t.Fatalf("nil IP bound fallback = %x", nilBound)
	}
}
