package runtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/nudp"
	"github.com/n-yarvex/nakis/internal/protocol"
	"github.com/n-yarvex/nakis/internal/secure"
)

// The E2E suite runs a real Nakis server and client on one host. The server
// intentionally refuses private targets, so the echo targets it is asked to
// dial must be reachable on a public IP configured on this host.
//
//	NAKIS_E2E=1 NAKIS_E2E_IP=<public-ip> go test ./internal/runtime -run TestE2E -v

const e2eUUID = "00000000-0000-0000-0000-000000000001"

func e2eTargetIP(t *testing.T) string {
	t.Helper()
	if os.Getenv("NAKIS_E2E") != "1" {
		t.Skip("set NAKIS_E2E=1 and NAKIS_E2E_IP=<public ip on this host> to run end-to-end tests")
	}
	raw := os.Getenv("NAKIS_E2E_IP")
	if raw == "" {
		t.Fatal("NAKIS_E2E_IP must be set to a public IP address configured on this host")
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() {
		t.Fatalf("NAKIS_E2E_IP=%q is not an IPv4 address", raw)
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		t.Fatalf("NAKIS_E2E_IP=%q must be a public address: the server blocks private targets", raw)
	}
	return ip.String()
}

type e2eEnv struct {
	socksAddr  string
	serverAddr string
	serverIP   string
	kitten     *Kitten
}

func e2eFreeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func e2eWaitTCP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener %s did not come up: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type e2eOptions struct {
	useECH    bool
	transport string
	nudpKey   string
	nudpSplit bool
}

func e2eNudpKey(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i+1) + seed
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func e2eStart(t *testing.T, targetIP string, opt e2eOptions) *e2eEnv {
	t.Helper()
	isNudp := opt.transport == "nudp"
	var certFile, keyFile, pin, echConfig string
	if !isNudp {
		certPEM, keyPEM, p, err := secure.NewCert("nakis.test")
		if err != nil {
			t.Fatal(err)
		}
		pin = p
		dir := t.TempDir()
		certFile = filepath.Join(dir, "cert.pem")
		keyFile = filepath.Join(dir, "key.pem")
		if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	srvCfg := config.DefaultServer()
	srvCfg.UUID = e2eUUID
	srvCfg.Listen = "127.0.0.1:0"
	if isNudp {
		srvCfg.Transport = "nudp"
		srvCfg.NUDPKey = opt.nudpKey
	} else {
		srvCfg.TLSCert = certFile
		srvCfg.TLSKey = keyFile
		if opt.useECH {
			kit, err := secure.NewECH("nakis.test", 1)
			if err != nil {
				t.Fatal(err)
			}
			echConfig = kit.ConfigList
			srvCfg.ECHKeys = []config.ECHKey{{Config: kit.Config, Key: kit.PrivateKey, Retry: true}}
		}
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	lair, err := NewLair(srvCfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serverDone := make(chan error, 1)
	go func() { serverDone <- lair.Serve(ctx, ln) }()

	clientCfg := config.DefaultClient()
	clientCfg.Server = ln.Addr().String()
	clientCfg.UUID = e2eUUID
	clientCfg.Listen = "127.0.0.1:1080"
	if isNudp {
		clientCfg.Transport = "nudp"
		clientCfg.NUDPKey = opt.nudpKey
		clientCfg.NUDPSplit = opt.nudpSplit
	} else {
		clientCfg.SNI = "nakis.test"
		clientCfg.TLSPins = []string{pin}
		clientCfg.ECHConfig = echConfig
	}
	if err := clientCfg.Tidy(); err != nil {
		cancel()
		t.Fatalf("client config: %v", err)
	}
	kitten, err := NewKitten(clientCfg, logger)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	kitten.Start()
	socksAddr := e2eFreeTCPAddr(t)
	socksDone := make(chan error, 1)
	go func() { socksDone <- kitten.ServeSOCKS5(ctx, socksAddr) }()
	e2eWaitTCP(t, socksAddr, 5*time.Second)

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-socksDone:
			if err != nil {
				t.Errorf("SOCKS server returned %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("SOCKS server did not stop")
		}
		kitten.Shutdown(3 * time.Second)
		select {
		case err := <-serverDone:
			if err != nil {
				t.Errorf("Nakis server returned %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("Nakis server did not stop")
		}
	})
	return &e2eEnv{socksAddr: socksAddr, serverAddr: ln.Addr().String(), serverIP: targetIP, kitten: kitten}
}

func e2eReadSocksReply(c net.Conn) (byte, string, uint16, error) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return 0, "", 0, err
	}
	if h[0] != 5 || h[2] != 0 {
		return 0, "", 0, fmt.Errorf("bad SOCKS reply header %v", h)
	}
	host, _, err := readSocksAddr(c, h[3])
	if err != nil {
		return 0, "", 0, err
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return 0, "", 0, err
	}
	return h[1], host, binary.BigEndian.Uint16(pb[:]), nil
}

func e2eSocksOpen(socksAddr string, cmd byte, host string, port uint16) (net.Conn, byte, string, uint16, error) {
	c, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		return nil, 0, "", 0, err
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		_ = c.Close()
		return nil, 0, "", 0, err
	}
	var greeting [2]byte
	if _, err := io.ReadFull(c, greeting[:]); err != nil {
		_ = c.Close()
		return nil, 0, "", 0, err
	}
	if greeting != [2]byte{5, 0} {
		_ = c.Close()
		return nil, 0, "", 0, fmt.Errorf("bad SOCKS greeting %v", greeting)
	}
	addr, err := protocol.EncodeAddr(host, port)
	if err != nil {
		_ = c.Close()
		return nil, 0, "", 0, err
	}
	req := append([]byte{5, cmd, 0}, addr...)
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, 0, "", 0, err
	}
	rep, rhost, rport, err := e2eReadSocksReply(c)
	if err != nil {
		_ = c.Close()
		return nil, 0, "", 0, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, rep, rhost, rport, nil
}

func e2eSocksOpenOK(t *testing.T, socksAddr string, cmd byte, host string, port uint16) (net.Conn, string, uint16) {
	t.Helper()
	c, rep, rhost, rport, err := e2eSocksOpen(socksAddr, cmd, host, port)
	if err != nil {
		t.Fatalf("SOCKS command %d to %s:%d: %v", cmd, host, port, err)
	}
	if rep != 0 {
		_ = c.Close()
		t.Fatalf("SOCKS command %d to %s:%d rejected with reply %d", cmd, host, port, rep)
	}
	return c, rhost, rport
}

func e2eStartTCPEcho(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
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
	port := ln.Addr().(*net.TCPAddr).Port
	var once sync.Once
	closeFn := func() { once.Do(func() { _ = ln.Close() }) }
	t.Cleanup(closeFn)
	return port, closeFn
}

func e2eStartTCPAfterFIN(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				data, err := io.ReadAll(c)
				if err != nil {
					return
				}
				_, _ = c.Write(append([]byte("after-fin:"), data...))
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	var once sync.Once
	closeFn := func() { once.Do(func() { _ = ln.Close() }) }
	t.Cleanup(closeFn)
	return port, closeFn
}

func e2eStartUDPEcho(t *testing.T) (uint16, <-chan *net.UDPAddr, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	fromCh := make(chan *net.UDPAddr, 64)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if ua, ok := from.(*net.UDPAddr); ok {
				cp := *ua
				select {
				case fromCh <- &cp:
				default:
				}
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	var once sync.Once
	closeFn := func() { once.Do(func() { _ = pc.Close() }) }
	t.Cleanup(closeFn)
	return port, fromCh, closeFn
}

func e2ePattern(n int, seed int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*131 + seed*17 + i/251) % 256)
	}
	return b
}

func e2eTCPTransfer(socksAddr, targetIP string, port uint16, payload []byte) error {
	c, rep, _, _, err := e2eSocksOpen(socksAddr, 1, targetIP, port)
	if err != nil {
		return err
	}
	defer c.Close()
	if rep != 0 {
		return fmt.Errorf("SOCKS TCP rejected with reply %d", rep)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	writeErr := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		if err == nil {
			err = c.(*net.TCPConn).CloseWrite()
		}
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return errors.New("echo payload mismatch")
	}
	if err := <-writeErr; err != nil {
		return fmt.Errorf("write: %w", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var one [1]byte
	if _, err := c.Read(one[:]); !errors.Is(err, io.EOF) {
		return fmt.Errorf("expected EOF after echo close, got %v", err)
	}
	return nil
}

func e2eUDPExchange(socksAddr, targetIP string, port uint16, payloads [][]byte) error {
	ctl, rep, boundHost, boundPort, err := e2eSocksOpen(socksAddr, 3, "0.0.0.0", 0)
	if err != nil {
		return err
	}
	defer ctl.Close()
	if rep != 0 {
		return fmt.Errorf("SOCKS UDP rejected with reply %d", rep)
	}
	if boundPort == 0 {
		return errors.New("SOCKS UDP returned port 0")
	}
	if boundHost == "0.0.0.0" || boundHost == "::" {
		boundHost = "127.0.0.1"
	}
	relay := &net.UDPAddr{IP: net.ParseIP(boundHost), Port: int(boundPort)}
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer sender.Close()
	buf := make([]byte, 65535)
	for i, payload := range payloads {
		addr, err := protocol.EncodeAddr(targetIP, port)
		if err != nil {
			return err
		}
		pkt := append([]byte{0, 0, 0}, addr...)
		pkt = append(pkt, payload...)
		if _, err := sender.WriteToUDP(pkt, relay); err != nil {
			return fmt.Errorf("send %d: %w", i, err)
		}
		_ = sender.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := sender.ReadFromUDP(buf)
		if err != nil {
			return fmt.Errorf("recv %d: %w", i, err)
		}
		host, rport, data, ok := parseSocksUDP(buf[:n])
		if !ok {
			return fmt.Errorf("recv %d: malformed SOCKS UDP reply", i)
		}
		if host != targetIP || rport != port {
			return fmt.Errorf("recv %d: source %s:%d, want %s:%d", i, host, rport, targetIP, port)
		}
		if !bytes.Equal(data, payload) {
			return fmt.Errorf("recv %d: payload mismatch (%d vs %d bytes)", i, len(data), len(payload))
		}
	}
	return nil
}

func e2eTCPChecks(t *testing.T, env *e2eEnv, targetIP string) {
	t.Helper()
	port, _ := e2eStartTCPEcho(t)
	payload := e2ePattern(1<<20, 1)
	if err := e2eTCPTransfer(env.socksAddr, targetIP, uint16(port), payload); err != nil {
		t.Fatal(err)
	}

	// FIN from the SOCKS client must reach the target, and the target's
	// response after that FIN must still come back before the FIN.
	afterFINPort, _ := e2eStartTCPAfterFIN(t)
	conn, _, _ := e2eSocksOpenOK(t, env.socksAddr, 1, targetIP, uint16(afterFINPort))
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("hello-half-close")); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "after-fin:hello-half-close" {
		t.Fatalf("response after FIN = %q", got)
	}

	// Loopback targets must be rejected by the server before dialing.
	blockedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	go func() {
		for {
			c, err := blockedLn.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	blockedPort := blockedLn.Addr().(*net.TCPAddr).Port
	conn2, rep, _, _, err := e2eSocksOpen(env.socksAddr, 1, "127.0.0.1", uint16(blockedPort))
	if err != nil {
		_ = blockedLn.Close()
		t.Fatal(err)
	}
	_ = conn2.Close()
	time.Sleep(150 * time.Millisecond)
	_ = blockedLn.Close()
	if rep == 0 {
		t.Fatal("server allowed a loopback target")
	}
	if accepted.Load() != 0 {
		t.Fatalf("server connected to blocked loopback target %d time(s)", accepted.Load())
	}
}

func e2eUoTChecks(t *testing.T, env *e2eEnv, targetIP string) {
	t.Helper()
	port, fromCh, _ := e2eStartUDPEcho(t)

	ctl, rep, boundHost, boundPort, err := e2eSocksOpen(env.socksAddr, 3, "0.0.0.0", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	if rep != 0 {
		t.Fatalf("SOCKS UDP rejected with reply %d", rep)
	}
	if boundPort == 0 {
		t.Fatal("SOCKS UDP bound port is 0")
	}
	if boundHost == "0.0.0.0" || boundHost == "::" {
		boundHost = "127.0.0.1"
	}
	relay := &net.UDPAddr{IP: net.ParseIP(boundHost), Port: int(boundPort)}
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	send := func(data []byte) {
		t.Helper()
		addr, err := protocol.EncodeAddr(targetIP, port)
		if err != nil {
			t.Fatal(err)
		}
		pkt := append([]byte{0, 0, 0}, addr...)
		pkt = append(pkt, data...)
		if _, err := sender.WriteToUDP(pkt, relay); err != nil {
			t.Fatal(err)
		}
	}
	recv := func() (string, uint16, []byte) {
		t.Helper()
		_ = sender.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 65535)
		n, _, err := sender.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read SOCKS UDP reply: %v", err)
		}
		host, rport, data, ok := parseSocksUDP(buf[:n])
		if !ok {
			t.Fatal("malformed SOCKS UDP reply")
		}
		return host, rport, append([]byte(nil), data...)
	}

	send([]byte("udp-ping-1"))
	host, rport, data := recv()
	if host != targetIP || rport != port || string(data) != "udp-ping-1" {
		t.Fatalf("first UDP reply = %s:%d %q", host, rport, data)
	}
	var serverSrc *net.UDPAddr
	select {
	case from := <-fromCh:
		serverSrc = from
	case <-time.After(2 * time.Second):
		t.Fatal("echo server did not observe the server's UDP source")
	}

	// Full-cone check: a brand new UDP socket (different source port) sends
	// to the server's observed NAT-ted source. The server must forward its
	// reply back over the UoT stream and the client must deliver it.
	other, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	otherPort := uint16(other.LocalAddr().(*net.UDPAddr).Port)
	if _, err := other.WriteToUDP([]byte("unsolicited-fullcone"), serverSrc); err != nil {
		t.Fatal(err)
	}
	host2, port2, data2 := recv()
	if string(data2) != "unsolicited-fullcone" {
		t.Fatalf("unsolicited reply data = %q", data2)
	}
	if port2 != otherPort {
		t.Fatalf("unsolicited reply source port = %d, want %d (host %s)", port2, otherPort, host2)
	}

	// Large datagram: multiple stream frames, no coalescing with other
	// streams, and reassembly at the SOCKS UDP boundary.
	big := e2ePattern(8192, 9)
	send(big)
	_, _, data3 := recv()
	if !bytes.Equal(data3, big) {
		t.Fatalf("8 KiB UDP echo mismatch (%d bytes back)", len(data3))
	}
}

func e2eMixedChecks(t *testing.T, env *e2eEnv, targetIP string) {
	t.Helper()
	tcpPort, _ := e2eStartTCPEcho(t)
	udpPort, _, _ := e2eStartUDPEcho(t)

	const tcpWorkers = 4
	const udpWorkers = 4
	errCh := make(chan error, tcpWorkers+udpWorkers)
	var wg sync.WaitGroup
	for i := 0; i < tcpWorkers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := e2eTCPTransfer(env.socksAddr, targetIP, uint16(tcpPort), e2ePattern(128<<10, i)); err != nil {
				errCh <- fmt.Errorf("tcp worker %d: %w", i, err)
			}
		}(i)
	}
	for i := 0; i < udpWorkers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			payloads := make([][]byte, 12)
			for j := range payloads {
				payloads[j] = e2ePattern(1000+j*173, i*31+j)
			}
			if err := e2eUDPExchange(env.socksAddr, targetIP, udpPort, payloads); err != nil {
				errCh <- fmt.Errorf("udp worker %d: %w", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestE2EProduction(t *testing.T) {
	targetIP := e2eTargetIP(t)

	t.Run("tcp", func(t *testing.T) {
		env := e2eStart(t, targetIP, e2eOptions{})
		t.Run("tcp-echo-halfclose-and-blocked-targets", func(t *testing.T) {
			e2eTCPChecks(t, env, targetIP)
		})
		t.Run("uot-fullcone", func(t *testing.T) {
			e2eUoTChecks(t, env, targetIP)
		})
		t.Run("mixed-tcp-and-uot-load", func(t *testing.T) {
			e2eMixedChecks(t, env, targetIP)
		})
		t.Run("ech-handshake-and-tcp", func(t *testing.T) {
			echEnv := e2eStart(t, targetIP, e2eOptions{useECH: true})
			port, _ := e2eStartTCPEcho(t)
			if err := e2eTCPTransfer(echEnv.socksAddr, targetIP, uint16(port), e2ePattern(64<<10, 5)); err != nil {
				t.Fatal(err)
			}
		})
	})

	for _, tc := range []struct {
		name  string
		split bool
	}{
		{"nudp-full", false},
		{"nudp-split", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := e2eStart(t, targetIP, e2eOptions{transport: "nudp", nudpKey: e2eNudpKey(1), nudpSplit: tc.split})
			t.Run("tcp-echo-halfclose-and-blocked-targets", func(t *testing.T) {
				e2eTCPChecks(t, env, targetIP)
			})
			t.Run("uot-fullcone", func(t *testing.T) {
				e2eUoTChecks(t, env, targetIP)
			})
			t.Run("mixed-tcp-and-uot-load", func(t *testing.T) {
				e2eMixedChecks(t, env, targetIP)
			})
		})
	}

	t.Run("nudp-wrong-key", func(t *testing.T) {
		env := e2eStart(t, targetIP, e2eOptions{transport: "nudp", nudpKey: e2eNudpKey(1)})
		key, err := nudp.ParseKey(e2eNudpKey(2))
		if err != nil {
			t.Fatal(err)
		}
		id, err := protocol.ParseUUID(e2eUUID)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err = nudp.Dial(ctx, func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", env.serverAddr)
		}, nudp.DialConfig{Key: key, UUID: id, Timeout: 2 * time.Second})
		if err == nil {
			t.Fatal("wrong NUDP key was accepted")
		}
	})
}
