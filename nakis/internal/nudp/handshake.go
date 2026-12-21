package nudp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// DefaultHandshakeTimeout bounds only the handshake. Replay protection is
// time-based: a handshake is accepted only while its epoch is within
// epochWindow of the receiver's clock, and the server keeps a small per-boot
// cache so an identical hello cannot be accepted twice inside that window.
const DefaultHandshakeTimeout = 10 * time.Second

// timeNow is the clock used for epoch selection and time-window checks. Tests
// replace it to exercise epoch rollover and stale peers.
var timeNow = time.Now

type ServerConfig struct {
	Key     Key
	UUID    []byte
	Timeout time.Duration
	// Replay rejects a session/role pair that was already accepted inside the
	// cache TTL. Pass nil to disable the in-memory duplicate guard (the epoch
	// window still applies).
	Replay *ReplayCache
}

type DialConfig struct {
	Key     Key
	UUID    []byte
	Split   bool
	Timeout time.Duration
}

// Handshake holds the result of an authenticated NUDP handshake. It owns the
// underlying TCP connection until it is turned into a Conn or paired.
type Handshake struct {
	role    Role
	session [sessionSize]byte
	k0      [32]byte
	raw     net.Conn
	client  bool
	used    bool
}

func (h *Handshake) Role() Role          { return h.role }
func (h *Handshake) SessionID() [16]byte { return h.session }

func makeAuthKey(key Key, uuid []byte) ([32]byte, error) {
	if len(uuid) != UUIDSize {
		return [32]byte{}, errors.New("nudp: uuid must be 16 bytes")
	}
	return deriveAuthKey(key, uuid)
}

func makeTranscript(magic [magicSize]byte, epoch uint64, role Role, session [sessionSize]byte, cnonce, snonce [nonceSize]byte) []byte {
	eb := epochBytes(epoch)
	t := make([]byte, 0, magicSize+1+1+epochSize+sessionSize+nonceSize+nonceSize)
	t = append(t, magic[:]...)
	t = append(t, Version, byte(role))
	t = append(t, eb[:]...)
	t = append(t, session[:]...)
	t = append(t, cnonce[:]...)
	t = append(t, snonce[:]...)
	return t
}

func randomBytes(dst []byte) error {
	_, err := rand.Read(dst)
	return err
}

func handshakeDeadline(ctx context.Context, raw net.Conn, timeout time.Duration) func() {
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = raw.SetDeadline(deadline)
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		select {
		case <-ctx.Done():
			_ = raw.SetDeadline(time.Now())
		case <-done:
		}
	}()
	return func() {
		close(done)
		<-exited
		_ = raw.SetDeadline(time.Time{})
	}
}

func readExact(raw net.Conn, dst []byte) error {
	if _, err := io.ReadFull(raw, dst); err != nil {
		return fmt.Errorf("nudp handshake: %w", err)
	}
	return nil
}

func writeExact(raw net.Conn, src []byte) error {
	for len(src) > 0 {
		n, err := raw.Write(src)
		if err != nil {
			return fmt.Errorf("nudp handshake: %w", err)
		}
		if n <= 0 {
			return fmt.Errorf("nudp handshake: %w", io.ErrShortWrite)
		}
		src = src[n:]
	}
	return nil
}

// Accept authenticates a server-side NUDP handshake. A stale or future epoch
// and a replayed session are both refused before any reply is written.
func Accept(ctx context.Context, raw net.Conn, cfg ServerConfig) (*Handshake, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	authKey, err := makeAuthKey(cfg.Key, cfg.UUID)
	if err != nil {
		return nil, err
	}
	stop := handshakeDeadline(ctx, raw, cfg.Timeout)
	defer stop()

	var head [helloHeadSize]byte
	if err := readExact(raw, head[:]); err != nil {
		return nil, err
	}
	var magic [magicSize]byte
	copy(magic[:], head[:magicSize])
	if head[magicSize] != Version {
		return nil, fmt.Errorf("%w: version %d", ErrProtocol, head[magicSize])
	}
	epoch := binary.BigEndian.Uint64(head[magicSize+1 : magicSize+1+epochSize])
	role := Role(head[magicSize+1+epochSize])
	if !role.valid() {
		return nil, ErrProtocol
	}
	nowEpoch := epochOf(timeNow())
	if !epochWithin(epoch, nowEpoch) {
		return nil, fmt.Errorf("%w: epoch %d now %d", ErrClock, epoch, nowEpoch)
	}
	ek := epochKey(authKey, epoch)

	var body [helloBodySize]byte
	if err := readExact(raw, body[:]); err != nil {
		return nil, err
	}
	off := 0
	var session [sessionSize]byte
	copy(session[:], body[off:off+sessionSize])
	off += sessionSize
	var cnonce [nonceSize]byte
	copy(cnonce[:], body[off:off+nonceSize])
	off += nonceSize
	proof := body[off : off+proofSize]
	if err := readPad(raw, maxHandshakePad); err != nil {
		return nil, err
	}

	empty := [nonceSize]byte{}
	clientTranscript := makeTranscript(magic, epoch, role, session, cnonce, empty)
	wantHello := hmacProof(authKey, labelHello, clientTranscript)
	if subtle.ConstantTimeCompare(proof, wantHello[:]) != 1 {
		return nil, ErrAuth
	}
	if cfg.Replay != nil && !cfg.Replay.Check(session, role, timeNow()) {
		return nil, ErrReplay
	}

	var snonce [nonceSize]byte
	if err := randomBytes(snonce[:]); err != nil {
		return nil, err
	}
	transcript := makeTranscript(magic, epoch, role, session, cnonce, snonce)
	reply := make([]byte, 0, replyHeadSize+1+maxHandshakePad)
	reply = append(reply, Version, 0)
	reply = append(reply, snonce[:]...)
	serverProof := hmacProof(authKey, labelReply, transcript)
	reply = append(reply, serverProof[:]...)
	reply = appendPad(reply, maxHandshakePad)
	if err := writeExact(raw, reply); err != nil {
		return nil, err
	}

	var confirm [confirmSize]byte
	if err := readExact(raw, confirm[:]); err != nil {
		return nil, err
	}
	if err := readPad(raw, maxHandshakePad); err != nil {
		return nil, err
	}
	wantConfirm := hmacProof(authKey, labelConfirm, transcript)
	if subtle.ConstantTimeCompare(confirm[:], wantConfirm[:]) != 1 {
		return nil, ErrAuth
	}

	return &Handshake{
		role:    role,
		session: session,
		k0:      deriveHandshakeKey(ek, transcript),
		raw:     raw,
	}, nil
}

func clientHandshake(ctx context.Context, raw net.Conn, cfg DialConfig, role Role, session [sessionSize]byte) (*Handshake, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	authKey, err := makeAuthKey(cfg.Key, cfg.UUID)
	if err != nil {
		return nil, err
	}
	stop := handshakeDeadline(ctx, raw, cfg.Timeout)
	defer stop()

	epoch := epochOf(timeNow())
	ek := epochKey(authKey, epoch)
	var magic [magicSize]byte
	if err := randomBytes(magic[:]); err != nil {
		return nil, err
	}
	var cnonce [nonceSize]byte
	if err := randomBytes(cnonce[:]); err != nil {
		return nil, err
	}
	empty := [nonceSize]byte{}
	clientTranscript := makeTranscript(magic, epoch, role, session, cnonce, empty)
	helloProof := hmacProof(authKey, labelHello, clientTranscript)
	eb := epochBytes(epoch)
	hello := make([]byte, 0, helloHeadSize+helloBodySize+1+maxHandshakePad)
	hello = append(hello, magic[:]...)
	hello = append(hello, Version)
	hello = append(hello, eb[:]...)
	hello = append(hello, byte(role))
	hello = append(hello, session[:]...)
	hello = append(hello, cnonce[:]...)
	hello = append(hello, helloProof[:]...)
	hello = appendPad(hello, maxHandshakePad)
	if err := writeExact(raw, hello); err != nil {
		return nil, err
	}

	var reply [replyHeadSize]byte
	if err := readExact(raw, reply[:]); err != nil {
		return nil, err
	}
	if reply[0] != Version {
		return nil, fmt.Errorf("%w: server version %d", ErrProtocol, reply[0])
	}
	if reply[1] != 0 {
		return nil, ErrAuth
	}
	var snonce [nonceSize]byte
	copy(snonce[:], reply[2:2+nonceSize])
	serverProof := reply[2+nonceSize:]
	transcript := makeTranscript(magic, epoch, role, session, cnonce, snonce)
	wantReply := hmacProof(authKey, labelReply, transcript)
	if subtle.ConstantTimeCompare(serverProof, wantReply[:]) != 1 {
		return nil, ErrAuth
	}
	if err := readPad(raw, maxHandshakePad); err != nil {
		return nil, err
	}

	confirm := hmacProof(authKey, labelConfirm, transcript)
	msg := make([]byte, 0, confirmSize+1+maxHandshakePad)
	msg = append(msg, confirm[:]...)
	msg = appendPad(msg, maxHandshakePad)
	if err := writeExact(raw, msg); err != nil {
		return nil, err
	}
	return &Handshake{
		role:    role,
		session: session,
		k0:      deriveHandshakeKey(ek, transcript),
		raw:     raw,
		client:  true,
	}, nil
}

// Dial opens one full-duplex NUDP connection, or a paired uplink/downlink pair
// when cfg.Split is set. The dial function is invoked once or twice.
func Dial(ctx context.Context, dial func(context.Context) (net.Conn, error), cfg DialConfig) (net.Conn, error) {
	if dial == nil {
		return nil, errors.New("nudp: nil dialer")
	}
	if len(cfg.UUID) != UUIDSize {
		return nil, errors.New("nudp: uuid must be 16 bytes")
	}
	if _, err := makeAuthKey(cfg.Key, cfg.UUID); err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultHandshakeTimeout
	}
	var session [sessionSize]byte
	if err := randomBytes(session[:]); err != nil {
		return nil, err
	}
	if !cfg.Split {
		raw, err := dial(ctx)
		if err != nil {
			return nil, err
		}
		hs, err := clientHandshake(ctx, raw, cfg, RoleFull, session)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		return hs.FullConn()
	}
	return dialSplit(ctx, dial, cfg, session)
}

type dialResult struct {
	c   net.Conn
	err error
}

type handshakeResult struct {
	hs  *Handshake
	err error
}

func dialSplit(ctx context.Context, dial func(context.Context) (net.Conn, error), cfg DialConfig, session [sessionSize]byte) (net.Conn, error) {
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan dialResult, 2)
	for i := 0; i < 2; i++ {
		go func() {
			c, err := dial(dctx)
			ch <- dialResult{c: c, err: err}
		}()
	}
	raws := make([]net.Conn, 2)
	var firstErr error
	for i := 0; i < 2; i++ {
		r := <-ch
		if r.err != nil {
			if r.c != nil {
				_ = r.c.Close()
			}
			if firstErr == nil {
				firstErr = r.err
			}
			cancel()
			continue
		}
		raws[i] = r.c
	}
	if firstErr != nil {
		for _, c := range raws {
			if c != nil {
				_ = c.Close()
			}
		}
		return nil, firstErr
	}

	hsCh := make(chan handshakeResult, 2)
	roles := [2]Role{RoleUp, RoleDown}
	for i := 0; i < 2; i++ {
		raw, role := raws[i], roles[i]
		go func() {
			hs, err := clientHandshake(ctx, raw, cfg, role, session)
			hsCh <- handshakeResult{hs: hs, err: err}
		}()
	}
	var ups, downs *Handshake
	for i := 0; i < 2; i++ {
		r := <-hsCh
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			for _, c := range raws {
				_ = c.Close()
			}
			continue
		}
		if r.hs.role == RoleUp {
			ups = r.hs
		} else {
			downs = r.hs
		}
	}
	if firstErr != nil {
		for _, c := range raws {
			_ = c.Close()
		}
		return nil, firstErr
	}
	conn, err := PairClient(ups, downs)
	if err != nil {
		for _, c := range raws {
			_ = c.Close()
		}
		return nil, err
	}
	return conn, nil
}

// FullConn turns a full-role handshake into a full-duplex net.Conn.
func (h *Handshake) FullConn() (net.Conn, error) {
	if h.role != RoleFull {
		return nil, fmt.Errorf("%w: role %s is not full", ErrProtocol, h.role)
	}
	if h.used {
		return nil, errors.New("nudp: handshake already used")
	}
	h.used = true
	return newFullConn(h)
}

// PairClient joins the client's uplink and downlink handshakes.
func PairClient(up, down *Handshake) (net.Conn, error) {
	if up == nil || down == nil || !up.client || !down.client || up.role != RoleUp || down.role != RoleDown || up.session != down.session {
		return nil, ErrProtocol
	}
	if up.used || down.used {
		return nil, errors.New("nudp: handshake already used")
	}
	up.used, down.used = true, true
	return newPairedConn(up.raw, up.k0, true, down.raw, down.k0, false)
}

// PairServer joins the server's uplink and downlink handshakes.
func PairServer(up, down *Handshake) (net.Conn, error) {
	if up == nil || down == nil || up.client || down.client || up.role != RoleUp || down.role != RoleDown || up.session != down.session {
		return nil, ErrProtocol
	}
	if up.used || down.used {
		return nil, errors.New("nudp: handshake already used")
	}
	up.used, down.used = true, true
	return newPairedConn(down.raw, down.k0, false, up.raw, up.k0, true)
}
