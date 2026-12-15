package runtime

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/protocol"
	"github.com/n-yarvex/nakis/internal/secure"
)

func spin(t *testing.T, uuid string) (*Lair, net.Listener) {
	t.Helper()
	certPEM, keyPEM, _, err := secure.NewCert("localhost", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	sc := config.DefaultServer()
	sc.UUID = uuid
	sc.TLSCert, sc.TLSKey = certPath, keyPath
	sc.AllowPrivate = true
	sc.Listen = "127.0.0.1:0"
	if err := sc.Tidy(); err != nil {
		t.Fatal(err)
	}
	l, err := NewLair(sc, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go l.Serve(ctx, ln)
	return l, ln
}

func kitten(t *testing.T, addr, uuid string) *Kitten {
	t.Helper()
	cc := config.DefaultClient()
	cc.UUID = uuid
	cc.Server = addr
	cc.AllowInsecure = true
	cc.PoolLo = 1
	cc.PoolHi = 2
	cc.MaxStreams = 4
	cc.PoolMaxAge = config.Span(20 * time.Second)
	if err := cc.Tidy(); err != nil {
		t.Fatal(err)
	}
	k, err := NewKitten(cc, nil)
	if err != nil {
		t.Fatal(err)
	}
	k.Start()
	t.Cleanup(func() { k.Shutdown(time.Second) })
	return k
}

const testUUID = "00112233-4455-6677-8899-aabbccddeeff"

func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func dialTarget(t *testing.T, addr string) []byte {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	b, err := protocol.EncodeAddr(host, uint16(n))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func waitCozy(st *nmux.Stream) error {
	var b [1]byte
	_ = st.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer st.SetReadDeadline(time.Time{})
	if _, err := io.ReadFull(st, b[:]); err != nil {
		return err
	}
	if b[0] != protocol.Cozy {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func TestTCPAndHalfClose(t *testing.T) {
	_, ln := spin(t, testUUID)
	k := kitten(t, ln.Addr().String(), testUUID)
	target := echoTCP(t)
	st, _, err := k.openStream(context.Background(), nmux.KindStream, dialTarget(t, target))
	if err != nil {
		t.Fatal(err)
	}
	if err := waitCozy(st); err != nil {
		t.Fatal(err)
	}
	msg := []byte("soft kitty warm kitty")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo %q %v", got, err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(st)
	if err != nil || len(rest) != 0 {
		t.Fatalf("tail %q %v", rest, err)
	}
	_ = st.Close()
}

func TestManyStreamsOneCarrier(t *testing.T) {
	_, ln := spin(t, testUUID)
	k := kitten(t, ln.Addr().String(), testUUID)
	target := echoTCP(t)
	addr := dialTarget(t, target)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func(i int) {
			st, _, err := k.openStream(context.Background(), nmux.KindStream, addr)
			if err != nil {
				errs <- err
				return
			}
			if err := waitCozy(st); err != nil {
				errs <- err
				return
			}
			msg := bytes.Repeat([]byte{byte('a' + i)}, 4096)
			if _, err := st.Write(msg); err != nil {
				errs <- err
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(st, got); err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, msg) {
				errs <- io.ErrShortBuffer
				return
			}
			_ = st.CloseWrite()
			_ = st.Close()
			errs <- nil
		}(i)
	}
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c := k.pool.pick(); c != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no live carrier")
}

func TestDatagramEcho(t *testing.T) {
	_, ln := spin(t, testUUID)
	k := kitten(t, ln.Addr().String(), testUUID)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	st, _, err := k.openStream(context.Background(), nmux.KindDatagram, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	host, portStr, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)
	msg := []byte("purr purr udp")
	d, err := protocol.EncodeDatagram(host, uint16(port), msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteDatagram(d); err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := st.ReadDatagram()
	if err != nil {
		t.Fatal(err)
	}
	_, _, payload, err := protocol.DecodeDatagram(got)
	if err != nil || !bytes.Equal(payload, msg) {
		t.Fatalf("datagram %q %v", payload, err)
	}
}

func TestPingKeepsRTT(t *testing.T) {
	_, ln := spin(t, testUUID)
	k := kitten(t, ln.Addr().String(), testUUID)
	target := echoTCP(t)
	st, c, err := k.openStream(context.Background(), nmux.KindStream, dialTarget(t, target))
	if err != nil {
		t.Fatal(err)
	}
	if err := waitCozy(st); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for c.sess.RTT() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if c.sess.RTT() == 0 {
		t.Fatal("ping/pong did not measure rtt")
	}
	_ = st.Close()
}

func TestSocksUDP(t *testing.T) {
	_, ln := spin(t, testUUID)
	k := kitten(t, ln.Addr().String(), testUUID)
	tmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksAddr := tmp.Addr().String()
	tmp.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go k.ServeSOCKS5(ctx, socksAddr)
	deadline := time.Now().Add(2 * time.Second)
	var c net.Conn
	for time.Now().Before(deadline) {
		c, err = net.Dial("tcp", socksAddr)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{5, 1, 0})
	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 5 || greet[1] != 0 {
		t.Fatalf("greet %v %v", greet, err)
	}
	_, _ = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
		t.Fatalf("assoc %v %v", rep, err)
	}
	bnd := &net.UDPAddr{IP: net.IPv4(rep[4], rep[5], rep[6], rep[7]), Port: int(rep[8])<<8 | int(rep[9])}
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	uc, err := net.DialUDP("udp", nil, bnd)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	port := echo.LocalAddr().(*net.UDPAddr).Port
	pkt := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port), 'm', 'e', 'o', 'w'}
	if _, err := uc.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 || !bytes.Equal(buf[n-4:n], []byte("meow")) {
		t.Fatalf("udp reply %q", buf[:n])
	}
}

func TestUdpIdleAndTuning(t *testing.T) {
	if udpIdle(0, 53) != 10*time.Second {
		t.Fatal("dns udp idle")
	}
	if udpIdle(30*time.Second, 53) != 30*time.Second {
		t.Fatal("udp idle shrank")
	}
	if udpIdle(0, 9876) != udpTimeout {
		t.Fatal("default udp idle")
	}
	if approach(10, 20) != 13 || approach(2, 2) != 2 {
		t.Fatal("approach")
	}
}
