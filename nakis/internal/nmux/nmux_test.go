package nmux

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func sessions(t *testing.T) (*Session, *Session) {
	a, b := net.Pipe()
	c, s := Client(a), Server(b)
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}

func TestStream(t *testing.T) {
	c, s := sessions(t)
	msg := make([]byte, 3<<20)
	rand.Read(msg)
	go func() { // echo server
		st, err := s.Accept()
		if err != nil || string(st.Addr()) != "example.com:443" {
			t.Error("accept", err)
			return
		}
		io.Copy(st, st)
		st.CloseWrite()
	}()
	st, err := c.Open(KindStream, []byte("example.com:443"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		st.Write(msg)
		st.CloseWrite()
	}()
	got, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatal("echo mismatch", err)
	}
	st.Close()
	time.Sleep(10 * time.Millisecond)
	if c.NumStreams() != 0 || s.NumStreams() != 0 {
		t.Fatal("streams not released", c.NumStreams(), s.NumStreams())
	}
}

// TestNoCollateralStall: a stream whose reader never reads must not slow
// any other stream of the session.
func TestNoCollateralStall(t *testing.T) {
	c, s := sessions(t)
	stalled, _ := c.Open(KindStream, nil)
	go stalled.Write(make([]byte, 8<<20)) // blocks once its window is full
	busy, _ := c.Open(KindStream, nil)
	go func() {
		busy.Write(make([]byte, 8<<20))
		busy.CloseWrite()
	}()
	s.Accept() // the stalled stream, never read
	st, _ := s.Accept()
	done := make(chan int64)
	go func() {
		n, _ := io.Copy(io.Discard, st)
		done <- n
	}()
	select {
	case n := <-done:
		if n != 8<<20 {
			t.Fatal("short read", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stream stalled behind an unread one")
	}
}

func TestDatagram(t *testing.T) {
	c, s := sessions(t)
	st, _ := c.Open(KindDatagram, nil)
	for _, d := range []string{"a", "bb", "ccc"} {
		st.WriteDatagram([]byte(d))
	}
	peer, _ := s.Accept()
	for _, want := range []string{"a", "bb", "ccc"} {
		if d, err := peer.ReadDatagram(); err != nil || string(d) != want {
			t.Fatalf("datagram %q %v", d, err)
		}
	}
}

// TestRetire: a client session that heard nothing for a minute takes no
// new stream, keeps the one it has, and ends once that has, after what
// it sent arrived.
func TestRetire(t *testing.T) {
	c, s := sessions(t)
	st, _ := c.Open(KindStream, nil)
	peer, _ := s.Accept()
	for c.rtt.Load() == 0 { // the first ping is answered
		time.Sleep(time.Millisecond)
	}
	c.lastRecv.Add(-int64(2 * retireAfter))
	if _, err := c.Open(KindStream, nil); err != ErrClosed {
		t.Fatal("a retired session opened a stream", err)
	}
	peer.CloseWrite()
	go func() {
		io.ReadAll(st)
		st.Write([]byte("last words"))
		st.Close()
	}()
	if got, _ := io.ReadAll(peer); string(got) != "last words" {
		t.Fatalf("read %q", got)
	}
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("the retired session lives on")
	}
	if c.Err() != ErrClosed {
		t.Fatal(c.Err())
	}
}

// TestIdle: a client session that had no stream for a minute ends.
func TestIdle(t *testing.T) {
	c, _ := sessions(t)
	c.check(c.empty + int64(retireAfter) + 1)
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("the idle session lives on")
	}
}

// TestSilentPeer: a session at rest is pinged after two minutes, and ends
// when the ping hears nothing back; a write after a silence pings at once.
func TestSilentPeer(t *testing.T) {
	a, b := net.Pipe()
	go io.Copy(io.Discard, b)
	sv := Server(a)
	defer sv.Close()
	start := sv.lastRecv.Load()
	sv.check(start + int64(silentPing) - 1)
	if sv.pinged.Load() != 0 {
		t.Fatal("pinged a session at rest")
	}
	sv.check(start + int64(silentPing) + 1)
	if sv.pinged.Load() == 0 {
		t.Fatal("no ping after two minutes")
	}
	sv.check(sv.pinged.Load() + int64(pongTimeout) + 1)
	if sv.Err() != errSilent {
		t.Fatal("silent peer not found out", sv.Err())
	}

	c, s := sessions(t)
	st, _ := c.Open(KindStream, nil)
	s.Accept()
	for c.rtt.Load() == 0 || s.rtt.Load() == 0 { // both first pings answered:
		time.Sleep(time.Millisecond) // nothing more comes in
	}
	c.lastRecv.Add(-int64(probeAfter) - 1)    // ten seconds ago, the
	p := c.pinged.Add(-int64(probeAfter) - 1) // first ping answered
	st.Write([]byte("x"))                     // the write loop pings, after Write returns
	for i := 0; c.pinged.Load() == p; i++ {
		if i == 5000 {
			t.Fatal("a write after a silence did not ping")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestServerOpens: the server opens even ids on a client that accepts
// streams; a client that does not takes such an open as a violation.
func TestServerOpens(t *testing.T) {
	a, b := net.Pipe()
	c, s := ClientAccepting(a), Server(b)
	t.Cleanup(func() { c.Close(); s.Close() })
	go func() {
		st, err := c.Accept()
		if err != nil {
			return
		}
		io.Copy(st, st)
		st.CloseWrite()
	}()
	st, err := s.Open(KindStream, []byte("name"))
	if err != nil || st.id != 2 {
		t.Fatal("open", err, st.id)
	}
	st.Write([]byte("ping"))
	st.CloseWrite()
	if got, err := io.ReadAll(st); err != nil || string(got) != "ping" {
		t.Fatalf("echo %q, %v", got, err)
	}

	c, s = sessions(t)
	s.Open(KindStream, nil)
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a client that accepts nothing took a stream")
	}
}
