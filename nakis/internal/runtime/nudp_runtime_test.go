package runtime

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n-yarvex/nakis/internal/autotune"
	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/nudp"
	"github.com/n-yarvex/nakis/internal/protocol"
)

const runtimeNudpUUID = "00000000-0000-0000-0000-000000000002"

func runtimeNudpKey(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i+1) + seed
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func runtimeTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNudpMuxOptionsUsePacketMode(t *testing.T) {
	clientCfg := config.DefaultClient()
	clientCfg.UUID = runtimeNudpUUID
	clientCfg.Server = "127.0.0.1:1"
	clientCfg.Transport = "nudp"
	clientCfg.NUDPKey = runtimeNudpKey(1)
	clientCfg.NUDPSplit = true
	if err := clientCfg.Tidy(); err != nil {
		t.Fatal(err)
	}
	ctuner := autotune.New(autotune.BoundsFor(clientCfg.SendPack, clientCfg.Window, clientCfg.MaxWindow, clientCfg.MaxStreams))
	if o := clientMuxOptions(clientCfg, ctuner); !o.Packet {
		t.Fatal("NUDP client mux options did not enable packet mode")
	}

	serverCfg := config.DefaultServer()
	serverCfg.UUID = runtimeNudpUUID
	serverCfg.Listen = "127.0.0.1:1"
	serverCfg.Transport = "nudp"
	serverCfg.NUDPKey = runtimeNudpKey(1)
	if err := serverCfg.Tidy(); err != nil {
		t.Fatal(err)
	}
	stuner := autotune.New(autotune.BoundsFor(serverCfg.SendPack, serverCfg.Window, serverCfg.MaxWindow, serverCfg.MaxStreams))
	if o := serverMuxOptions(serverCfg, stuner); !o.Packet {
		t.Fatal("NUDP server mux options did not enable packet mode")
	}
}

func TestNudpStateRejectsDuplicateSessions(t *testing.T) {
	cfg := config.DefaultServer()
	cfg.UUID = runtimeNudpUUID
	cfg.Transport = "nudp"
	cfg.NUDPKey = runtimeNudpKey(2)
	id, err := protocol.ParseUUID(cfg.UUID)
	if err != nil {
		t.Fatal(err)
	}
	st, err := newNudpState(cfg, id)
	if err != nil {
		t.Fatal(err)
	}
	session := [16]byte{0xaa, 1, 2, 3}
	if !st.claimFull(session) {
		t.Fatal("fresh session id was rejected")
	}
	if st.claimFull(session) {
		t.Fatal("active session id was accepted twice")
	}
	st.release(session)
	if !st.claimFull(session) {
		t.Fatal("released session id was not reusable")
	}
	st.release(session)

	// A split half that is waiting for its partner reserves the id just like
	// an active session, so a full connection cannot race it.
	st.mu.Lock()
	st.pending[session] = &pendingHalf{}
	st.mu.Unlock()
	if st.claimFull(session) {
		t.Fatal("session id with pending split half was accepted")
	}
	st.mu.Lock()
	delete(st.pending, session)
	st.mu.Unlock()
}

type countingListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

func startRuntimeNudpServer(t *testing.T, key string) (*Lair, string, *countingListener, func()) {
	t.Helper()
	cfg := config.DefaultServer()
	cfg.UUID = runtimeNudpUUID
	cfg.Listen = "127.0.0.1:1080"
	cfg.Transport = "nudp"
	cfg.NUDPKey = key
	if err := cfg.Tidy(); err != nil {
		t.Fatal(err)
	}
	lair, err := NewLair(cfg, runtimeTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &countingListener{Listener: rawLn}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- lair.Serve(ctx, ln) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("NUDP server returned %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("NUDP server did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return lair, rawLn.Addr().String(), ln, stop
}

func startRuntimeNudpClient(t *testing.T, addr, key string, split bool) *Kitten {
	t.Helper()
	cfg := config.DefaultClient()
	cfg.UUID = runtimeNudpUUID
	cfg.Server = addr
	cfg.Listen = "127.0.0.1:1080"
	cfg.Transport = "nudp"
	cfg.NUDPKey = key
	cfg.NUDPSplit = split
	if err := cfg.Tidy(); err != nil {
		t.Fatal(err)
	}
	k, err := NewKitten(cfg, runtimeTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	k.Start()
	var once sync.Once
	stop := func() { once.Do(func() { k.Shutdown(3 * time.Second) }) }
	t.Cleanup(stop)
	return k
}

func waitRuntimeCarrier(t *testing.T, k *Kitten) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		total, _ := k.pool.counts()
		if total > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("NUDP carrier was not established")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitRuntimeNudpState(t *testing.T, lair *Lair, wantActive int) [][16]byte {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		lair.nudp.mu.Lock()
		ids := make([][16]byte, 0, len(lair.nudp.active))
		for id := range lair.nudp.active {
			ids = append(ids, id)
		}
		lair.nudp.mu.Unlock()
		if len(ids) == wantActive {
			return ids
		}
		if time.Now().After(deadline) {
			t.Fatalf("NUDP active sessions = %d, want %d", len(ids), wantActive)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRuntimeNudpCarrierFullAndSplit(t *testing.T) {
	key := runtimeNudpKey(3)
	for _, split := range []bool{false, true} {
		name := "full"
		if split {
			name = "split"
		}
		t.Run(name, func(t *testing.T) {
			lair, addr, ln, stopServer := startRuntimeNudpServer(t, key)
			k := startRuntimeNudpClient(t, addr, key, split)
			waitRuntimeCarrier(t, k)

			wantConns := int32(1)
			if split {
				wantConns = 2
			}
			deadline := time.Now().Add(2 * time.Second)
			for ln.accepted.Load() != wantConns {
				if time.Now().After(deadline) {
					t.Fatalf("accepted NUDP connections = %d, want %d", ln.accepted.Load(), wantConns)
				}
				time.Sleep(10 * time.Millisecond)
			}

			ids := waitRuntimeNudpState(t, lair, 1)
			if lair.nudp.claimFull(ids[0]) {
				t.Fatal("active runtime session id was accepted as a duplicate")
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			addrBytes, err := protocol.EncodeAddr("127.0.0.1", 1)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			st, _, err := k.openStream(ctx, nmux.KindStream, addrBytes)
			cancel()
			if err != nil {
				t.Fatalf("open stream over NUDP: %v", err)
			}
			_ = st.SetReadDeadline(time.Now().Add(3 * time.Second))
			err = protocol.ReadReply(st)
			_ = st.Close()
			var mew *protocol.MewError
			if !errors.As(err, &mew) || mew.Msg != "target not allowed" {
				t.Fatalf("blocked target reply = %v, want target not allowed", err)
			}

			k.Shutdown(3 * time.Second)
			waitRuntimeNudpState(t, lair, 0)
			stopServer()
		})
	}
}

func TestRuntimeNudpRejectsWrongKey(t *testing.T) {
	serverKey := runtimeNudpKey(4)
	wrongKey := runtimeNudpKey(5)
	_, addr, _, _ := startRuntimeNudpServer(t, serverKey)
	id, err := protocol.ParseUUID(runtimeNudpUUID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := nudp.ParseKey(wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, split := range []bool{false, true} {
		s := &scout{
			id:        id,
			nudp:      true,
			nudpKey:   key,
			nudpSplit: split,
			handshake: 2 * time.Second,
			dialer:    net.Dialer{Timeout: 2 * time.Second},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err := s.dialNudp(ctx, addr)
		cancel()
		if err == nil {
			t.Fatalf("split=%v: wrong key was accepted", split)
		}
	}
}
