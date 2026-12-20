package nudp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func testKey() Key {
	var k Key
	for i := range k {
		k[i] = byte(i + 7)
	}
	return k
}

func testUUID() []byte {
	id := make([]byte, 16)
	for i := range id {
		id[i] = byte(i + 1)
	}
	return id
}

func testSession() [16]byte {
	var s [16]byte
	for i := range s {
		s[i] = byte(i + 0x40)
	}
	return s
}

func waitFor[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for result")
		var zero T
		return zero
	}
}

func writeAsync(t *testing.T, c net.Conn, p []byte) <-chan error {
	t.Helper()
	ch := make(chan error, 1)
	go func() {
		_, err := c.Write(p)
		ch <- err
	}()
	return ch
}

func setPipeDeadline(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
}

type recConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *recConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	c.mu.Lock()
	c.writes = append(c.writes, cp)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *recConn) writeSizes() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]int, len(c.writes))
	for i, p := range c.writes {
		out[i] = len(p)
	}
	return out
}

func TestParseKey(t *testing.T) {
	raw := testKey()
	good := base64.StdEncoding.EncodeToString(raw[:])
	k, err := ParseKey(good)
	if err != nil {
		t.Fatalf("ParseKey good: %v", err)
	}
	if k != raw {
		t.Fatal("ParseKey changed key bytes")
	}

	var zero Key
	emptyKey := base64.StdEncoding.EncodeToString(zero[:])
	short := base64.StdEncoding.EncodeToString(raw[:31])
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"blank", "   "},
		{"bad-base64", "!!!"},
		{"short", short},
		{"zero", emptyKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseKey(tc.in); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestKeySchedule(t *testing.T) {
	auth, err := deriveAuthKey(testKey(), testUUID())
	if err != nil {
		t.Fatalf("deriveAuthKey: %v", err)
	}
	cn, sn := [nonceSize]byte{1, 2, 3}, [nonceSize]byte{4, 5, 6}
	tr := makeTranscript(RoleFull, testSession(), cn, sn)
	k1 := deriveSessionKeys(auth, tr)
	k2 := deriveSessionKeys(auth, tr)
	if k1 != k2 {
		t.Fatal("session key derivation is not deterministic")
	}
	if k1.c2sKey == k1.s2cKey {
		t.Fatal("c2s and s2c keys must differ")
	}
	if k1.c2sNonce == k1.s2cNonce {
		t.Fatal("c2s and s2c nonces must differ")
	}
	tr2 := makeTranscript(RoleUp, testSession(), cn, sn)
	if k3 := deriveSessionKeys(auth, tr2); k3.c2sKey == k1.c2sKey || k3.s2cKey == k1.s2cKey {
		t.Fatal("role must be bound into the transcript")
	}
	otherKey := testKey()
	otherKey[0] ^= 1
	auth2, err := deriveAuthKey(otherKey, testUUID())
	if err != nil {
		t.Fatalf("deriveAuthKey other: %v", err)
	}
	if bytes.Equal(auth2, auth) {
		t.Fatal("PSK must change auth key")
	}
	otherUUID := testUUID()
	otherUUID[15] ^= 1
	auth3, err := deriveAuthKey(testKey(), otherUUID)
	if err != nil {
		t.Fatalf("deriveAuthKey uuid: %v", err)
	}
	if bytes.Equal(auth3, auth) {
		t.Fatal("UUID must change auth key")
	}
	if _, err := deriveAuthKey(testKey(), testUUID()[:15]); err == nil {
		t.Fatal("expected short UUID error")
	}
}

func buildHello(key Key, uuid []byte, role Role, session [16]byte, cn [nonceSize]byte) []byte {
	auth, err := deriveAuthKey(key, uuid)
	if err != nil {
		panic(err)
	}
	tr := makeTranscript(role, session, cn, [nonceSize]byte{})
	proof := hmacProof(auth, labelHello, tr)
	out := make([]byte, 0, helloSize)
	out = append(out, magic...)
	out = append(out, Version, byte(role), 0)
	out = append(out, session[:]...)
	out = append(out, cn[:]...)
	out = append(out, proof[:]...)
	return out
}

func TestAcceptRejectsMalformedHello(t *testing.T) {
	valid := buildHello(testKey(), testUUID(), RoleFull, testSession(), [nonceSize]byte{9, 8, 7})
	if len(valid) != helloSize {
		t.Fatalf("hello size = %d, want %d", len(valid), helloSize)
	}
	cases := []struct {
		name   string
		hello  []byte
		want   error
		anyErr bool
	}{
		{"truncated", valid[:20], nil, true},
		{"bad-magic", func() []byte { b := append([]byte(nil), valid...); b[0] = 'X'; return b }(), ErrProtocol, false},
		{"bad-version", func() []byte { b := append([]byte(nil), valid...); b[8] = 2; return b }(), ErrProtocol, false},
		{"bad-role", func() []byte { b := append([]byte(nil), valid...); b[9] = 3; return b }(), ErrProtocol, false},
		{"bad-flags", func() []byte { b := append([]byte(nil), valid...); b[10] = 1; return b }(), ErrProtocol, false},
		{"bad-proof", func() []byte { b := append([]byte(nil), valid...); b[len(b)-1] ^= 1; return b }(), ErrAuth, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cc, sc := net.Pipe()
			setPipeDeadline(cc)
			setPipeDeadline(sc)
			defer cc.Close()
			errCh := make(chan error, 1)
			go func() {
				_, err := Accept(context.Background(), sc, ServerConfig{Key: testKey(), UUID: testUUID(), Timeout: time.Second})
				errCh <- err
				sc.Close()
			}()
			go func() {
				_, _ = cc.Write(tc.hello)
				cc.Close()
			}()
			err := waitFor(t, errCh)
			if err == nil {
				t.Fatal("expected error")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFullHandshakeAndPackets(t *testing.T) {
	cc, sc := net.Pipe()
	setPipeDeadline(cc)
	setPipeDeadline(sc)
	t.Cleanup(func() { cc.Close(); sc.Close() })

	type srvRes struct {
		hs  *Handshake
		err error
	}
	srvCh := make(chan srvRes, 1)
	go func() {
		hs, err := Accept(context.Background(), sc, ServerConfig{Key: testKey(), UUID: testUUID(), Timeout: time.Second})
		srvCh <- srvRes{hs, err}
	}()

	session := testSession()
	cfg := DialConfig{Key: testKey(), UUID: testUUID(), Timeout: time.Second}
	clientHs, err := clientHandshake(context.Background(), cc, cfg, RoleFull, session)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	sr := waitFor(t, srvCh)
	if sr.err != nil {
		t.Fatalf("server handshake: %v", sr.err)
	}
	if clientHs.Role() != RoleFull || sr.hs.Role() != RoleFull {
		t.Fatal("unexpected role")
	}
	if clientHs.SessionID() != session || sr.hs.SessionID() != session {
		t.Fatal("session id mismatch")
	}

	clientConn, err := clientHs.FullConn()
	if err != nil {
		t.Fatalf("client FullConn: %v", err)
	}
	serverConn, err := sr.hs.FullConn()
	if err != nil {
		t.Fatalf("server FullConn: %v", err)
	}
	t.Cleanup(func() { clientConn.Close(); serverConn.Close() })
	if _, err := clientHs.FullConn(); err == nil {
		t.Fatal("second FullConn on client must fail")
	}
	if _, err := sr.hs.FullConn(); err == nil {
		t.Fatal("second FullConn on server must fail")
	}

	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))

	wch := writeAsync(t, clientConn, []byte("hello over nudp"))
	got := make([]byte, 15)
	if _, err := io.ReadFull(serverConn, got); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if err := waitFor(t, wch); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if string(got) != "hello over nudp" {
		t.Fatalf("got %q", got)
	}

	wch = writeAsync(t, serverConn, []byte("reply"))
	got2 := make([]byte, 5)
	if _, err := io.ReadFull(clientConn, got2); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if err := waitFor(t, wch); err != nil {
		t.Fatalf("server write: %v", err)
	}
	if string(got2) != "reply" {
		t.Fatalf("got %q", got2)
	}

	if err := clientConn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := clientConn.Write([]byte("after close")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close = %v", err)
	}
}

func TestHandshakeRejectsWrongKeyAndUUID(t *testing.T) {
	wrongKey := testKey()
	wrongKey[0] ^= 0xff
	wrongUUID := testUUID()
	wrongUUID[0] ^= 0xff

	cases := []struct {
		name string
		key  Key
		uuid []byte
	}{
		{"wrong-key", wrongKey, testUUID()},
		{"wrong-uuid", testKey(), wrongUUID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cc, sc := net.Pipe()
			setPipeDeadline(cc)
			setPipeDeadline(sc)
			srvCh := make(chan error, 1)
			go func() {
				_, err := Accept(context.Background(), sc, ServerConfig{Key: testKey(), UUID: testUUID(), Timeout: time.Second})
				srvCh <- err
				sc.Close()
			}()
			_, cerr := clientHandshake(context.Background(), cc, DialConfig{Key: tc.key, UUID: tc.uuid, Timeout: time.Second}, RoleFull, testSession())
			serr := waitFor(t, srvCh)
			cc.Close()
			if !errors.Is(serr, ErrAuth) {
				t.Fatalf("server err = %v, want ErrAuth", serr)
			}
			if cerr == nil {
				t.Fatal("client handshake unexpectedly succeeded")
			}
		})
	}
}

func TestHandshakeRejectsBadServerReply(t *testing.T) {
	key, uuid := testKey(), testUUID()
	auth, err := deriveAuthKey(key, uuid)
	if err != nil {
		t.Fatal(err)
	}
	session := testSession()
	cases := []struct {
		name   string
		mutate func(reply []byte)
		want   error
	}{
		{"version", func(r []byte) { r[0] = 2 }, ErrProtocol},
		{"status", func(r []byte) { r[1] = 1 }, ErrAuth},
		{"proof", func(r []byte) { r[serverSize-1] ^= 1 }, ErrAuth},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cc, sc := net.Pipe()
			setPipeDeadline(cc)
			setPipeDeadline(sc)
			errCh := make(chan error, 1)
			go func() {
				_, err := clientHandshake(context.Background(), cc, DialConfig{Key: key, UUID: uuid, Timeout: time.Second}, RoleFull, session)
				errCh <- err
				cc.Close()
			}()
			hello := make([]byte, helloSize)
			if _, err := io.ReadFull(sc, hello); err != nil {
				t.Fatalf("read hello: %v", err)
			}
			var cn [nonceSize]byte
			copy(cn[:], hello[27:27+nonceSize])
			var sn [nonceSize]byte
			for i := range sn {
				sn[i] = byte(0xa0 + i)
			}
			reply := make([]byte, serverSize)
			reply[0] = Version
			reply[1] = 0
			copy(reply[2:2+nonceSize], sn[:])
			tr := makeTranscript(RoleFull, session, cn, sn)
			proof := hmacProof(auth, labelReply, tr)
			copy(reply[2+nonceSize:], proof[:])
			tc.mutate(reply)
			if _, err := sc.Write(reply); err != nil {
				t.Fatalf("write reply: %v", err)
			}
			sc.Close()
			cerr := waitFor(t, errCh)
			if !errors.Is(cerr, tc.want) {
				t.Fatalf("client err = %v, want %v", cerr, tc.want)
			}
		})
	}
}

func manualClientHandshake(t *testing.T, cc, sc net.Conn, hello []byte) (*Handshake, []byte, []byte) {
	t.Helper()
	srvCh := make(chan struct {
		hs  *Handshake
		err error
	}, 1)
	go func() {
		hs, err := Accept(context.Background(), sc, ServerConfig{Key: testKey(), UUID: testUUID(), Timeout: time.Second})
		srvCh <- struct {
			hs  *Handshake
			err error
		}{hs, err}
	}()
	if _, err := cc.Write(hello); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	reply := make([]byte, serverSize)
	if _, err := io.ReadFull(cc, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if reply[0] != Version || reply[1] != 0 {
		t.Fatalf("unexpected reply header: %v", reply[:2])
	}
	var cn, sn [nonceSize]byte
	copy(cn[:], hello[27:27+nonceSize])
	copy(sn[:], reply[2:2+nonceSize])
	auth, err := deriveAuthKey(testKey(), testUUID())
	if err != nil {
		t.Fatal(err)
	}
	tr := makeTranscript(RoleFull, testSession(), cn, sn)
	confirm := hmacProof(auth, labelConfirm, tr)
	if _, err := cc.Write(confirm[:]); err != nil {
		t.Fatalf("write confirm: %v", err)
	}
	res := waitFor(t, srvCh)
	if res.err != nil {
		t.Fatalf("server handshake: %v", res.err)
	}
	return res.hs, reply, confirm[:]
}

func TestAcceptRejectsReplayedConfirm(t *testing.T) {
	cn := [nonceSize]byte{1, 2, 3, 4}
	hello := buildHello(testKey(), testUUID(), RoleFull, testSession(), cn)
	cc1, sc1 := net.Pipe()
	setPipeDeadline(cc1)
	setPipeDeadline(sc1)
	_, oldReply, oldConfirm := manualClientHandshake(t, cc1, sc1, hello)
	cc1.Close()
	sc1.Close()

	cc2, sc2 := net.Pipe()
	setPipeDeadline(cc2)
	setPipeDeadline(sc2)
	defer cc2.Close()
	defer sc2.Close()
	errCh := make(chan error, 1)
	go func() {
		_, err := Accept(context.Background(), sc2, ServerConfig{Key: testKey(), UUID: testUUID(), Timeout: time.Second})
		errCh <- err
	}()
	if _, err := cc2.Write(hello); err != nil {
		t.Fatalf("replay hello: %v", err)
	}
	newReply := make([]byte, serverSize)
	if _, err := io.ReadFull(cc2, newReply); err != nil {
		t.Fatalf("read new reply: %v", err)
	}
	if bytes.Equal(oldReply, newReply) {
		t.Fatal("server reused its nonce/reply")
	}
	if _, err := cc2.Write(oldConfirm); err != nil {
		t.Fatalf("replay confirm: %v", err)
	}
	if err := waitFor(t, errCh); !errors.Is(err, ErrAuth) {
		t.Fatalf("replayed confirm err = %v, want ErrAuth", err)
	}
}

func TestDialSplit(t *testing.T) {
	key, uuid := testKey(), testUUID()
	serverEnds := make(chan net.Conn, 2)
	var mu sync.Mutex
	var allServer []net.Conn
	t.Cleanup(func() {
		mu.Lock()
		for _, c := range allServer {
			c.Close()
		}
		mu.Unlock()
	})
	dial := func(ctx context.Context) (net.Conn, error) {
		c, s := net.Pipe()
		setPipeDeadline(c)
		setPipeDeadline(s)
		mu.Lock()
		allServer = append(allServer, s)
		mu.Unlock()
		serverEnds <- s
		return c, nil
	}
	type dialRes struct {
		conn net.Conn
		err  error
	}
	clientCh := make(chan dialRes, 1)
	go func() {
		conn, err := Dial(context.Background(), dial, DialConfig{Key: key, UUID: uuid, Split: true, Timeout: time.Second})
		clientCh <- dialRes{conn, err}
	}()
	type srvPair struct {
		conn net.Conn
		err  error
	}
	srvCh := make(chan srvPair, 1)
	go func() {
		ends := []net.Conn{<-serverEnds, <-serverEnds}
		type hsRes struct {
			hs  *Handshake
			err error
		}
		hsCh := make(chan hsRes, 2)
		for _, e := range ends {
			go func(e net.Conn) {
				hs, err := Accept(context.Background(), e, ServerConfig{Key: key, UUID: uuid, Timeout: time.Second})
				hsCh <- hsRes{hs, err}
			}(e)
		}
		a, b := <-hsCh, <-hsCh
		if a.err != nil || b.err != nil {
			srvCh <- srvPair{nil, errors.Join(a.err, b.err)}
			return
		}
		var up, down *Handshake
		for _, hs := range []*Handshake{a.hs, b.hs} {
			switch hs.Role() {
			case RoleUp:
				up = hs
			case RoleDown:
				down = hs
			default:
				srvCh <- srvPair{nil, ErrProtocol}
				return
			}
		}
		if up == nil || down == nil || up.SessionID() != down.SessionID() {
			srvCh <- srvPair{nil, ErrProtocol}
			return
		}
		conn, err := PairServer(up, down)
		srvCh <- srvPair{conn, err}
	}()

	cr := waitFor(t, clientCh)
	if cr.err != nil {
		t.Fatalf("client Dial split: %v", cr.err)
	}
	defer cr.conn.Close()
	sr := waitFor(t, srvCh)
	if sr.err != nil {
		t.Fatalf("server pair split: %v", sr.err)
	}
	defer sr.conn.Close()
	_ = cr.conn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = sr.conn.SetDeadline(time.Now().Add(3 * time.Second))

	wch := writeAsync(t, cr.conn, []byte("uplink"))
	got := make([]byte, 6)
	if _, err := io.ReadFull(sr.conn, got); err != nil {
		t.Fatalf("server read uplink: %v", err)
	}
	if err := waitFor(t, wch); err != nil {
		t.Fatalf("client write uplink: %v", err)
	}
	if string(got) != "uplink" {
		t.Fatalf("got %q", got)
	}
	wch = writeAsync(t, sr.conn, []byte("downlink"))
	got2 := make([]byte, 8)
	if _, err := io.ReadFull(cr.conn, got2); err != nil {
		t.Fatalf("client read downlink: %v", err)
	}
	if err := waitFor(t, wch); err != nil {
		t.Fatalf("server write downlink: %v", err)
	}
	if string(got2) != "downlink" {
		t.Fatalf("got %q", got2)
	}
}

func TestDialSplitDialFailure(t *testing.T) {
	var calls int
	var mu sync.Mutex
	dial := func(ctx context.Context) (net.Conn, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			return nil, errors.New("boom")
		}
		c, s := net.Pipe()
		_ = s.SetDeadline(time.Now().Add(time.Second))
		go func() {
			<-time.After(time.Second)
			s.Close()
		}()
		c.SetDeadline(time.Now().Add(time.Second))
		return c, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := Dial(ctx, dial, DialConfig{Key: testKey(), UUID: testUUID(), Split: true, Timeout: time.Second}); err == nil {
		t.Fatal("expected dial error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("split dial failure did not return promptly")
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 {
		t.Fatalf("dial calls = %d, want 2", calls)
	}
}

func TestDialRejectsBadUUID(t *testing.T) {
	called := false
	dial := func(ctx context.Context) (net.Conn, error) {
		called = true
		return nil, errors.New("should not dial")
	}
	if _, err := Dial(context.Background(), dial, DialConfig{Key: testKey(), UUID: testUUID()[:8]}); err == nil {
		t.Fatal("expected UUID error")
	}
	if called {
		t.Fatal("dial must not be called with invalid UUID")
	}
	if _, err := Dial(context.Background(), dial, DialConfig{Key: Key{}, UUID: testUUID()}); err == nil {
		t.Fatal("expected key error")
	}
	if called {
		t.Fatal("dial must not be called with missing key")
	}
}

func TestPairValidation(t *testing.T) {
	session := testSession()
	mk := func(role Role, client bool) *Handshake {
		return &Handshake{role: role, client: client, session: session}
	}
	cases := []struct {
		name string
		up   *Handshake
		down *Handshake
	}{
		{"nil", nil, mk(RoleDown, true)},
		{"wrong-role", mk(RoleDown, true), mk(RoleUp, true)},
		{"not-client", mk(RoleUp, false), mk(RoleDown, false)},
		{"used", func() *Handshake { h := mk(RoleUp, true); h.used = true; return h }(), mk(RoleDown, true)},
		{"session-mismatch", mk(RoleUp, true), func() *Handshake { h := mk(RoleDown, true); h.session[0] ^= 1; return h }()},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/client", func(t *testing.T) {
			if _, err := PairClient(tc.up, tc.down); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	serverCases := []struct {
		name string
		up   *Handshake
		down *Handshake
	}{
		{"nil", nil, mk(RoleDown, false)},
		{"wrong-role", mk(RoleDown, false), mk(RoleUp, false)},
		{"is-client", mk(RoleUp, true), mk(RoleDown, true)},
		{"session-mismatch", mk(RoleUp, false), func() *Handshake { h := mk(RoleDown, false); h.session[0] ^= 1; return h }()},
	}
	for _, tc := range serverCases {
		t.Run(tc.name+"/server", func(t *testing.T) {
			if _, err := PairServer(tc.up, tc.down); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if _, err := (&Handshake{role: RoleUp}).FullConn(); err == nil {
		t.Fatal("FullConn on half handshake must fail")
	}
}

func TestPacketCodec(t *testing.T) {
	var keyA [32]byte
	for i := range keyA {
		keyA[i] = byte(i + 1)
	}
	aead, err := newGCM(keyA)
	if err != nil {
		t.Fatalf("newGCM: %v", err)
	}
	var nonce [12]byte
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	s := sender{aead: aead, base: nonce}
	frame, err := s.encode(0, []byte("packet"))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if len(frame) < 2+minFrameLen {
		t.Fatalf("frame too short: %d", len(frame))
	}
	if got := int(binary.BigEndian.Uint16(frame[:2])); got != len(frame)-2 {
		t.Fatalf("length header = %d, want %d", got, len(frame)-2)
	}
	if s.seq != 0 {
		t.Fatalf("raw encode changed sender seq = %d", s.seq)
	}
	r := receiver{aead: aead, base: nonce}
	plain, err := r.decode(append([]byte(nil), frame[2:]...))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(plain) != "packet" {
		t.Fatalf("plain = %q", plain)
	}
	if r.seq != 1 {
		t.Fatalf("receiver seq = %d, want 1", r.seq)
	}
	if _, err := r.decode(frame[2:]); !errors.Is(err, ErrSequence) {
		t.Fatalf("replay err = %v, want ErrSequence", err)
	}
	if r.seq != 1 {
		t.Fatal("replay changed receiver sequence")
	}

	tampered := append([]byte(nil), frame[2:]...)
	tampered[len(tampered)-1] ^= 1
	r2 := receiver{aead: aead, base: nonce}
	if _, err := r2.decode(tampered); !errors.Is(err, ErrAuth) {
		t.Fatalf("tamper err = %v, want ErrAuth", err)
	}
	if r2.seq != 0 {
		t.Fatal("failed auth advanced receiver sequence")
	}
	if _, err := r2.decode(frame[2:]); err != nil {
		t.Fatalf("decode after failed auth: %v", err)
	}

	s2 := sender{aead: aead, base: nonce}
	f5, err := s2.encode(5, []byte("five"))
	if err != nil {
		t.Fatal(err)
	}
	r3 := receiver{aead: aead, base: nonce}
	if _, err := r3.decode(f5[2:]); !errors.Is(err, ErrSequence) {
		t.Fatalf("gap err = %v, want ErrSequence", err)
	}
	if r3.seq != 0 {
		t.Fatal("gap advanced receiver sequence")
	}

	s0 := sender{aead: aead, base: nonce}
	f0, err := s0.encode(0, []byte("zero"))
	if err != nil {
		t.Fatal(err)
	}
	badAAD := append([]byte(nil), f0[2:]...)
	binary.BigEndian.PutUint64(badAAD[8:16], 1)
	r4 := receiver{aead: aead, base: nonce}
	if _, err := r4.decode(badAAD); !errors.Is(err, ErrAuth) {
		t.Fatalf("bad AAD err = %v, want ErrAuth", err)
	}

	r5 := receiver{aead: aead, base: nonce}
	if _, err := r5.decode([]byte("short")); !errors.Is(err, ErrProtocol) {
		t.Fatalf("short frame err = %v, want ErrProtocol", err)
	}
	big := make([]byte, minFrameLen-8+1)
	if _, err := r5.decode(big); !errors.Is(err, ErrProtocol) {
		t.Fatalf("undersized frame err = %v, want ErrProtocol", err)
	}
	if _, err := s.encode(1, nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("empty encode err = %v, want ErrProtocol", err)
	}
	if _, err := s.encode(1, make([]byte, maxPlain+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize encode err = %v, want ErrTooLarge", err)
	}
	maxFrame, err := s.encode(2, make([]byte, maxPlain))
	if err != nil {
		t.Fatalf("max encode: %v", err)
	}
	if len(maxFrame) != 2+maxFrameLen {
		t.Fatalf("max frame len = %d, want %d", len(maxFrame), 2+maxFrameLen)
	}
}

func TestNonceAndAAD(t *testing.T) {
	var base [12]byte
	for i := range base {
		base[i] = byte(i)
	}
	n0 := makeNonce(base, 0)
	if !bytes.Equal(n0[:], base[:]) {
		t.Fatal("seq 0 must leave nonce unchanged")
	}
	n1 := makeNonce(base, 1)
	if !bytes.Equal(n1[:4], base[:4]) {
		t.Fatal("nonce prefix must be stable")
	}
	if bytes.Equal(n1[4:], base[4:]) {
		t.Fatal("nonce suffix must change with seq")
	}
	const seq = uint64(0x1122334455667788)
	nb := makeNonce(base, seq)
	want := binary.BigEndian.Uint64(base[4:]) ^ seq
	if binary.BigEndian.Uint64(nb[4:]) != want {
		t.Fatal("nonce xor is wrong")
	}
	a := makeAAD(1)
	if len(a) != 9 || a[0] != 1 {
		t.Fatalf("AAD = %x", a)
	}
	if binary.BigEndian.Uint64(a[1:]) != 1 {
		t.Fatalf("AAD seq = %x", a[1:])
	}
}

func newTestPacketPair(t *testing.T) (*Conn, *Conn, *recConn) {
	t.Helper()
	p1, p2 := net.Pipe()
	setPipeDeadline(p1)
	setPipeDeadline(p2)
	rec := &recConn{Conn: p1}
	var keyA, keyB [32]byte
	var nonceA, nonceB [12]byte
	for i := range keyA {
		keyA[i] = byte(i + 1)
		keyB[i] = byte(i + 65)
	}
	for i := range nonceA {
		nonceA[i] = byte(i + 11)
		nonceB[i] = byte(i + 21)
	}
	a, err := newConn(rec, keyA, nonceA, rec, keyB, nonceB, []net.Conn{rec})
	if err != nil {
		t.Fatal(err)
	}
	b, err := newConn(p2, keyB, nonceB, p2, keyA, nonceA, []net.Conn{p2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b, rec
}

func TestConnPacketizationPartialReadsAndClose(t *testing.T) {
	a, b, rec := newTestPacketPair(t)

	if n, err := a.Write(nil); n != 0 || err != nil {
		t.Fatalf("empty write = %d, %v", n, err)
	}
	if got := len(rec.writeSizes()); got != 0 {
		t.Fatalf("empty write produced %d raw writes", got)
	}

	wch := writeAsync(t, a, []byte("one"))
	var first [1]byte
	if _, err := b.Read(first[:]); err != nil {
		t.Fatalf("partial read 1: %v", err)
	}
	if first[0] != 'o' {
		t.Fatalf("first = %q", first[0])
	}
	var rest [2]byte
	if _, err := io.ReadFull(b, rest[:]); err != nil {
		t.Fatalf("partial read 2: %v", err)
	}
	if string(rest[:]) != "ne" {
		t.Fatalf("rest = %q", rest)
	}
	if err := waitFor(t, wch); err != nil {
		t.Fatalf("write one: %v", err)
	}

	wch = writeAsync(t, a, []byte("two"))
	buf := make([]byte, 16)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatalf("read two: %v", err)
	}
	if n != 3 || string(buf[:n]) != "two" {
		t.Fatalf("read two = %d %q", n, buf[:n])
	}
	if err := waitFor(t, wch); err != nil {
		t.Fatalf("write two: %v", err)
	}

	sizes := rec.writeSizes()
	want := []int{2 + 8 + 3 + 16, 2 + 8 + 3 + 16}
	if len(sizes) != len(want) || sizes[0] != want[0] || sizes[1] != want[1] {
		t.Fatalf("raw writes = %v, want %v", sizes, want)
	}

	if err := a.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := a.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close = %v", err)
	}
}

func rawReadErr(t *testing.T, raw []byte) error {
	t.Helper()
	p1, p2 := net.Pipe()
	setPipeDeadline(p1)
	setPipeDeadline(p2)
	var keyA, keyB [32]byte
	var nonceA, nonceB [12]byte
	c, err := newConn(p1, keyA, nonceA, p1, keyB, nonceB, []net.Conn{p1})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() {
		_, _ = p2.Write(raw)
		p2.Close()
	}()
	_, err = c.Read(make([]byte, 64))
	return err
}

func TestConnRejectsMalformedFrames(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"zero-length", []byte{0, 0}, ErrProtocol},
		{"undersized", []byte{0, minFrameLen - 1}, ErrProtocol},
		{"oversized", []byte{0xff, 0xff}, ErrProtocol},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := rawReadErr(t, tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	t.Run("truncated-payload", func(t *testing.T) {
		err := rawReadErr(t, []byte{0, minFrameLen, 1, 2, 3})
		if err == nil {
			t.Fatal("expected error for truncated payload")
		}
	})
}

func TestConnDeadline(t *testing.T) {
	a, _, _ := newTestPacketPair(t)
	if err := a.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	_, err := a.Read(make([]byte, 4))
	if err == nil {
		t.Fatal("expected timeout")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("err = %v, want timeout net.Error", err)
	}
}

func TestPairedConnDirection(t *testing.T) {
	upC, upS := net.Pipe()
	downC, downS := net.Pipe()
	for _, c := range []net.Conn{upC, upS, downC, downS} {
		setPipeDeadline(c)
	}
	var keyA, keyB [32]byte
	var nonceA, nonceB [12]byte
	for i := range keyA {
		keyA[i] = byte(i + 1)
		keyB[i] = byte(i + 101)
	}
	for i := range nonceA {
		nonceA[i] = byte(i + 2)
		nonceB[i] = byte(i + 3)
	}
	client, err := newPairedConn(upC, keyA, nonceA, downC, keyB, nonceB)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newPairedConn(downS, keyB, nonceB, upS, keyA, nonceA)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))

	wch := writeAsync(t, client, []byte("client-to-server"))
	got := make([]byte, 16)
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if err := waitFor(t, wch); err != nil {
		t.Fatal(err)
	}
	if string(got) != "client-to-server" {
		t.Fatalf("got %q", got)
	}
	wch = writeAsync(t, server, []byte("server-to-client"))
	got2 := make([]byte, 16)
	if _, err := io.ReadFull(client, got2); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if err := waitFor(t, wch); err != nil {
		t.Fatal(err)
	}
	if string(got2) != "server-to-client" {
		t.Fatalf("got %q", got2)
	}
}
