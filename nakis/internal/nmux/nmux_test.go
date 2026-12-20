package nmux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/n-yarvex/nakis/internal/scheduler"
)

func testSession() *Session {
	return &Session{
		streams: map[uint32]*Stream{},
		wake:    make(chan struct{}, 8),
		agg:     scheduler.New(),
		done:    make(chan struct{}),
	}
}

func testStream(s *Session, id uint32, payload []byte) *Stream {
	st := &Stream{
		sess:     s,
		id:       id,
		kind:     KindStream,
		credit:   1 << 20,
		out:      payload,
		readable: make(chan struct{}, 1),
		writable: make(chan struct{}, 1),
	}
	st.noCoalesce.Store(true)
	s.streams[id] = st
	return st
}

type frameInfo struct {
	typ byte
	id  uint32
	len int
}

func parseFrames(t *testing.T, b []byte) []frameInfo {
	t.Helper()
	var out []frameInfo
	for len(b) > 0 {
		if len(b) < headerSize {
			t.Fatalf("short frame header: %d bytes", len(b))
		}
		n := int(binary.BigEndian.Uint16(b[5:]))
		if len(b) < headerSize+n {
			t.Fatalf("truncated frame: have %d need %d", len(b), headerSize+n)
		}
		out = append(out, frameInfo{b[0], binary.BigEndian.Uint32(b[1:]), n})
		b = b[headerSize+n:]
	}
	return out
}

func TestNoCoalesceFastQueueIsolatesEachFrame(t *testing.T) {
	s := testSession()
	a := testStream(s, 1, bytes.Repeat([]byte{'a'}, 300))
	b := testStream(s, 3, bytes.Repeat([]byte{'b'}, 300))
	normal := &Stream{sess: s, id: 5, kind: KindStream, credit: 1 << 20,
		out: bytes.Repeat([]byte{'n'}, 64), readable: make(chan struct{}, 1), writable: make(chan struct{}, 1)}
	s.streams[5] = normal

	s.wmu.Lock()
	s.urgent = appendFrame(s.urgent, framePing, 0, []byte("ping"), nil)
	s.wmu.Unlock()

	s.schedule(a)
	s.schedule(b)
	s.schedule(normal)
	if fast := s.fastCount(); fast != 2 {
		t.Fatalf("fast queue count = %d, want 2", fast)
	}

	regular := s.batch(nil, batchSize, maxPayload)
	frames := parseFrames(t, regular)
	if len(frames) != 2 {
		t.Fatalf("regular batch frames = %d, want urgent + one normal stream: %+v", len(frames), frames)
	}
	if frames[0].typ != framePing || frames[1].typ != frameData || frames[1].id != 5 {
		t.Fatalf("unexpected regular batch: %+v", frames)
	}
	if s.fastCount() != 2 {
		t.Fatalf("batch() consumed a fast stream")
	}

	first := parseFrames(t, s.batchFast(nil))
	if len(first) != 1 || first[0].id != 1 {
		t.Fatalf("first fast batch must contain exactly one frame from stream 1: %+v", first)
	}
	second := parseFrames(t, s.batchFast(nil))
	if len(second) != 1 || second[0].id != 3 {
		t.Fatalf("second fast batch must contain exactly one frame from stream 3: %+v", second)
	}
	if s.fastCount() != 0 {
		t.Fatalf("fast queue not drained")
	}
}

func TestNormalStreamBatchStillCoalescesTCP(t *testing.T) {
	s := testSession()
	mk := func(id uint32) *Stream {
		st := &Stream{sess: s, id: id, kind: KindStream, credit: 1 << 20,
			out: bytes.Repeat([]byte{'x'}, 200), readable: make(chan struct{}, 1), writable: make(chan struct{}, 1)}
		s.streams[id] = st
		return st
	}
	a, b := mk(1), mk(3)
	s.schedule(a)
	s.schedule(b)
	got := parseFrames(t, s.batch(nil, batchSize, maxPayload))
	if len(got) != 2 {
		t.Fatalf("TCP batching changed: got %d frames from two queued streams", len(got))
	}
	if got[0].id == got[1].id {
		t.Fatalf("expected frames from both streams, got same id twice")
	}
}

func TestFastBatchSingleFrameAndUrgentIndependent(t *testing.T) {
	s := testSession()
	a := testStream(s, 1, bytes.Repeat([]byte{'a'}, maxPayload*2+5))
	s.schedule(a)
	if frames := parseFrames(t, s.batchFast(nil)); len(frames) != 1 || frames[0].len != maxPayload {
		t.Fatalf("fast batch must cap at one mux frame: %+v", frames)
	}
	if s.fastCount() != 1 {
		t.Fatalf("stream should be re-queued for remaining payload")
	}
	if frames := parseFrames(t, s.batchFast(nil)); len(frames) != 1 || frames[0].id != 1 {
		t.Fatalf("second fast batch bad: %+v", frames)
	}
}

func acceptStream(t *testing.T, s *Session) *Stream {
	t.Helper()
	ch := make(chan *Stream, 1)
	errCh := make(chan error, 1)
	go func() {
		st, err := s.Accept()
		if err != nil {
			errCh <- err
			return
		}
		ch <- st
	}()
	select {
	case st := <-ch:
		return st
	case err := <-errCh:
		t.Fatalf("accept: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("accept timed out")
	}
	return nil
}

func testPair(t *testing.T, o Options) (*Session, *Session) {
	t.Helper()
	if o.WriteTimeout == 0 {
		o.WriteTimeout = 2 * time.Second
	}
	if o.TickMin == 0 {
		o.TickMin = time.Hour
		o.ProbeAfter = time.Hour
		o.SilentPing = time.Hour
		o.PongTimeout = time.Hour
	}
	if o.HalfCloseTimeout == 0 {
		o.HalfCloseTimeout = 2 * time.Second
	}
	c1, c2 := net.Pipe()
	client := ClientWith(c1, o)
	server := ServerWith(c2, o)
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

func TestWindowAdvertisementAndFlowControl(t *testing.T) {
	opts := Options{InitialWindow: 64 << 10, MaxWindow: 256 << 10}
	client, server := testPair(t, opts)
	cs, err := client.Open(KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	ss := acceptStream(t, server)

	deadline := time.Now().Add(2 * time.Second)
	for {
		cs.mu.Lock()
		credit := cs.credit
		cs.mu.Unlock()
		if credit == 64<<10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("client initial credit = %d, want %d", credit, 64<<10)
		}
		time.Sleep(time.Millisecond)
	}
	payload := make([]byte, 512<<10)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	got := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		b, err := io.ReadAll(ss)
		if err != nil {
			errCh <- err
			return
		}
		got <- b
	}()
	if _, err := cs.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := cs.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	select {
	case b := <-got:
		if !bytes.Equal(b, payload) {
			t.Fatalf("payload mismatch: got %d bytes", len(b))
		}
	case err := <-errCh:
		t.Fatalf("read: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("flow-controlled transfer timed out")
	}
}

func TestMinimumWindowAdvertisementIsSafe(t *testing.T) {
	opts := Options{InitialWindow: 16 << 10, MaxWindow: 16 << 10}
	client, server := testPair(t, opts)
	cs, err := client.Open(KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	ss := acceptStream(t, server)
	cs.mu.Lock()
	credit := cs.credit
	cs.mu.Unlock()
	if credit != safeInitialCredit {
		t.Fatalf("initial credit = %d, want safeInitialCredit %d", credit, safeInitialCredit)
	}
	payload := bytes.Repeat([]byte("small-window"), 2048)
	done := make(chan error, 1)
	go func() {
		_, err := cs.Write(payload)
		if err == nil {
			err = cs.CloseWrite()
		}
		done <- err
	}()
	got, err := io.ReadAll(ss)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: %d vs %d", len(got), len(payload))
	}
}

func TestFinNeverOvertakesData(t *testing.T) {
	for _, fast := range []bool{false, true} {
		for i := 0; i < 30; i++ {
			client, server := testPair(t, Options{})
			cs, err := client.Open(KindStream, nil)
			if err != nil {
				t.Fatal(err)
			}
			if fast {
				cs.SetNoCoalesce(true)
			}
			ss := acceptStream(t, server)
			payload := bytes.Repeat([]byte{byte(i)}, 8<<10)
			werr := make(chan error, 1)
			go func() {
				_, err := cs.Write(payload)
				if err == nil {
					err = cs.CloseWrite()
				}
				werr <- err
			}()
			got, err := io.ReadAll(ss)
			if err != nil {
				t.Fatalf("fast=%v iter=%d read: %v", fast, i, err)
			}
			if err := <-werr; err != nil {
				t.Fatalf("fast=%v iter=%d write: %v", fast, i, err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("fast=%v iter=%d data mismatch: got %d want %d", fast, i, len(got), len(payload))
			}
			client.Close()
			server.Close()
		}
	}
}

func TestHalfCloseCleanupWaitsForBufferedData(t *testing.T) {
	client, server := testPair(t, Options{})
	cs, err := client.Open(KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	ss := acceptStream(t, server)
	if _, err := cs.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := cs.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		ss.mu.Lock()
		finRecv := ss.finRecv
		ss.mu.Unlock()
		if finRecv {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("FIN not received")
		}
		time.Sleep(time.Millisecond)
	}
	if err := ss.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n := server.NumStreams(); n != 1 {
		t.Fatalf("server removed stream with unread data: %d", n)
	}
	if _, err := io.ReadAll(cs); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if n := client.NumStreams(); n != 0 {
		t.Fatalf("client should clean up after both FINs, have %d", n)
	}
	got, err := io.ReadAll(ss)
	if err != nil {
		t.Fatalf("server read buffered data: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("buffered data = %q", got)
	}
	deadline = time.Now().Add(2 * time.Second)
	for server.NumStreams() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("server stream still present after drain")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCloseAndAbortSemantics(t *testing.T) {
	t.Run("CloseWithoutFINResetsPeer", func(t *testing.T) {
		client, server := testPair(t, Options{})
		cs, err := client.Open(KindStream, nil)
		if err != nil {
			t.Fatal(err)
		}
		ss := acceptStream(t, server)
		if err := cs.Close(); err != nil {
			t.Fatal(err)
		}
		_ = ss.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = ss.Read(make([]byte, 8))
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("peer read after local Close = %v, want reset error", err)
		}
	})

	t.Run("CloseWriteThenPeerStillWrites", func(t *testing.T) {
		client, server := testPair(t, Options{})
		cs, err := client.Open(KindStream, nil)
		if err != nil {
			t.Fatal(err)
		}
		ss := acceptStream(t, server)
		if _, err := cs.Write([]byte("req")); err != nil {
			t.Fatal(err)
		}
		if err := cs.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		req, err := io.ReadAll(ss)
		if err != nil {
			t.Fatalf("server read request: %v", err)
		}
		if string(req) != "req" {
			t.Fatalf("request = %q", req)
		}
		if _, err := ss.Write([]byte("resp")); err != nil {
			t.Fatalf("server write after peer FIN: %v", err)
		}
		if err := ss.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		resp, err := io.ReadAll(cs)
		if err != nil {
			t.Fatalf("client read response: %v", err)
		}
		if string(resp) != "resp" {
			t.Fatalf("response = %q", resp)
		}
	})
}

func TestAbortPeerSeesReset(t *testing.T) {
	client, server := testPair(t, Options{})
	cs, err := client.Open(KindStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	ss := acceptStream(t, server)
	if err := cs.Abort(); err != nil {
		t.Fatal(err)
	}
	_ = ss.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = ss.Read(make([]byte, 8))
	if !errors.Is(err, ErrReset) {
		t.Fatalf("peer read after Abort = %v, want ErrReset", err)
	}
}

type fakeConn struct {
	mu        sync.Mutex
	deadlines []time.Duration
	closed    bool
}

func (c *fakeConn) Read([]byte) (int, error)        { return 0, io.EOF }
func (c *fakeConn) Write(p []byte) (int, error)     { return len(p), nil }
func (c *fakeConn) Close() error                    { c.mu.Lock(); c.closed = true; c.mu.Unlock(); return nil }
func (c *fakeConn) LocalAddr() net.Addr             { return nil }
func (c *fakeConn) RemoteAddr() net.Addr            { return nil }
func (c *fakeConn) SetDeadline(time.Time) error     { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error { return nil }
func (c *fakeConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	if !t.IsZero() {
		c.deadlines = append(c.deadlines, time.Until(t))
	}
	c.mu.Unlock()
	return nil
}

func TestWriteTimeoutNotShrunkByLowRTT(t *testing.T) {
	fc := &fakeConn{}
	s := &Session{conn: fc, writeTimeout: 400 * time.Millisecond}
	s.rtt.Store(int64(time.Millisecond))
	if err := s.writeChunk([]byte("x")); err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	if len(fc.deadlines) != 1 {
		fc.mu.Unlock()
		t.Fatalf("deadline count = %d", len(fc.deadlines))
	}
	d := fc.deadlines[0]
	fc.mu.Unlock()
	if d < 300*time.Millisecond {
		t.Fatalf("write deadline = %v, configured timeout was shrinking with RTT", d)
	}
}

func TestPingNowDoesNotExtendUnansweredPing(t *testing.T) {
	fc := &fakeConn{}
	s := &Session{
		conn:        fc,
		streams:     map[uint32]*Stream{},
		done:        make(chan struct{}),
		wake:        make(chan struct{}, 8),
		agg:         scheduler.New(),
		pongTimeout: 30 * time.Millisecond,
		silentPing:  time.Hour,
		tickMin:     time.Hour,
	}
	now := nanotime()
	pinged := now - int64(40*time.Millisecond)
	s.lastRecv.Store(pinged - 1)
	s.pinged.Store(pinged)

	s.PingNow()
	if got := s.pinged.Load(); got != pinged {
		t.Fatalf("PingNow extended pending ping: %d -> %d", pinged, got)
	}
	s.check(nanotime())
	if err := s.Err(); !errors.Is(err, errSilent) {
		t.Fatalf("check after unanswered ping = %v, want errSilent", err)
	}
	select {
	case <-s.Done():
	default:
		t.Fatal("session not closed after silent timeout")
	}
}

func TestWindowCreditOverflowRejected(t *testing.T) {
	s := testSession()
	st := testStream(s, 1, nil)
	if st.addCredit(maxStreamWindow) {
		t.Fatal("addCredit allowed credit beyond maxStreamWindow")
	}
	if err := s.handle(frameWindow, 1, []byte{0x40, 0, 0, 0}); err != nil {
		t.Fatalf("legal wire increment should refuse the stream, not fail session: %v", err)
	}
	if s.NumStreams() != 0 {
		t.Fatalf("overflowing stream still active")
	}
	st2 := testStream(s, 3, nil)
	st2.noCoalesce.Store(false)
	if err := s.handle(frameWindow, 3, []byte{0x40, 0, 0, 1}); !errors.Is(err, errProtocol) {
		t.Fatalf("handler accepted inc > 1<<30: %v", err)
	}
}

func TestNoCoalesceFlagRoutesScheduleToFastQueue(t *testing.T) {
	s := testSession()
	st := testStream(s, 1, []byte("abc"))
	s.schedule(st)
	if s.fastCount() != 1 || s.head != nil || s.tail != nil {
		t.Fatalf("noCoalesce stream not routed exclusively to fast queue")
	}
}
