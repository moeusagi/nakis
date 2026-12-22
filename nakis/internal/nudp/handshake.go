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

	"github.com/n-yarvex/nakis/internal/paw"
)

const DefaultHandshakeTimeout = 10 * time.Second

var timeNow = time.Now

type Den struct {
	Key     paw.Key
	Timeout time.Duration
	Replay  *ReplayCache
}

type Call struct {
	Key     paw.Key
	Split   bool
	Timeout time.Duration
}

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

func sealPads(dst []byte, pads ...[]byte) []byte {
	for _, p := range pads {
		if len(p) > 0xff {
			p = p[:0xff]
		}
		dst = append(dst, byte(len(p)))
		dst = append(dst, p...)
	}
	return dst
}

func makeTranscript(magic [magicSize]byte, epoch uint64, role Role, session [sessionSize]byte, cnonce, snonce [nonceSize]byte, pads ...[]byte) []byte {
	eb := epochBytes(epoch)
	t := make([]byte, 0, magicSize+1+epochSize+sessionSize+nonceSize+nonceSize+64)
	t = append(t, magic[:]...)
	t = append(t, byte(role))
	t = append(t, eb[:]...)
	t = append(t, session[:]...)
	t = append(t, cnonce[:]...)
	t = append(t, snonce[:]...)
	return sealPads(t, pads...)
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

func Accept(ctx context.Context, raw net.Conn, cfg Den) (*Handshake, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	authKey, err := makeAuthKey(cfg.Key)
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
	epoch := binary.BigEndian.Uint64(head[magicSize : magicSize+epochSize])
	role := Role(head[magicSize+epochSize])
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
	helloPad, err := readPad(raw, maxHandshakePad)
	if err != nil {
		return nil, err
	}

	empty := [nonceSize]byte{}
	clientTranscript := makeTranscript(magic, epoch, role, session, cnonce, empty, helloPad)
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
	replyPad := padBytes(maxHandshakePad)
	transcript := makeTranscript(magic, epoch, role, session, cnonce, snonce, helloPad, replyPad)
	reply := make([]byte, 0, replyHeadSize+1+len(replyPad))
	reply = append(reply, 0)
	reply = append(reply, snonce[:]...)
	serverProof := hmacProof(authKey, labelReply, transcript)
	reply = append(reply, serverProof[:]...)
	reply = append(reply, byte(len(replyPad)))
	reply = append(reply, replyPad...)
	if err := writeExact(raw, reply); err != nil {
		return nil, err
	}

	var confirm [confirmSize]byte
	if err := readExact(raw, confirm[:]); err != nil {
		return nil, err
	}
	confirmPad, err := readPad(raw, maxHandshakePad)
	if err != nil {
		return nil, err
	}
	sealed := makeTranscript(magic, epoch, role, session, cnonce, snonce, helloPad, replyPad, confirmPad)
	wantConfirm := hmacProof(authKey, labelConfirm, sealed)
	if subtle.ConstantTimeCompare(confirm[:], wantConfirm[:]) != 1 {
		return nil, ErrAuth
	}

	return &Handshake{
		role:    role,
		session: session,
		k0:      deriveHandshakeKey(ek, sealed),
		raw:     raw,
	}, nil
}

func clientHandshake(ctx context.Context, raw net.Conn, cfg Call, role Role, session [sessionSize]byte) (*Handshake, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	authKey, err := makeAuthKey(cfg.Key)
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
	helloPad := padBytes(maxHandshakePad)
	clientTranscript := makeTranscript(magic, epoch, role, session, cnonce, empty, helloPad)
	helloProof := hmacProof(authKey, labelHello, clientTranscript)
	eb := epochBytes(epoch)
	hello := make([]byte, 0, helloHeadSize+helloBodySize+1+len(helloPad))
	hello = append(hello, magic[:]...)
	hello = append(hello, eb[:]...)
	hello = append(hello, byte(role))
	hello = append(hello, session[:]...)
	hello = append(hello, cnonce[:]...)
	hello = append(hello, helloProof[:]...)
	hello = append(hello, byte(len(helloPad)))
	hello = append(hello, helloPad...)
	if err := writeExact(raw, hello); err != nil {
		return nil, err
	}

	var reply [replyHeadSize]byte
	if err := readExact(raw, reply[:]); err != nil {
		return nil, err
	}
	if reply[0] != 0 {
		return nil, ErrAuth
	}
	var snonce [nonceSize]byte
	copy(snonce[:], reply[1:1+nonceSize])
	serverProof := reply[1+nonceSize:]
	replyPad, err := readPad(raw, maxHandshakePad)
	if err != nil {
		return nil, err
	}
	transcript := makeTranscript(magic, epoch, role, session, cnonce, snonce, helloPad, replyPad)
	wantReply := hmacProof(authKey, labelReply, transcript)
	if subtle.ConstantTimeCompare(serverProof, wantReply[:]) != 1 {
		return nil, ErrAuth
	}

	confirmPad := padBytes(maxHandshakePad)
	sealed := makeTranscript(magic, epoch, role, session, cnonce, snonce, helloPad, replyPad, confirmPad)
	confirm := hmacProof(authKey, labelConfirm, sealed)
	msg := make([]byte, 0, confirmSize+1+len(confirmPad))
	msg = append(msg, confirm[:]...)
	msg = append(msg, byte(len(confirmPad)))
	msg = append(msg, confirmPad...)
	if err := writeExact(raw, msg); err != nil {
		return nil, err
	}
	return &Handshake{
		role:    role,
		session: session,
		k0:      deriveHandshakeKey(ek, sealed),
		raw:     raw,
		client:  true,
	}, nil
}

func Dial(ctx context.Context, dial func(context.Context) (net.Conn, error), cfg Call) (net.Conn, error) {
	if dial == nil {
		return nil, errors.New("nudp: nil dialer")
	}
	if _, err := makeAuthKey(cfg.Key); err != nil {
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

func dialSplit(ctx context.Context, dial func(context.Context) (net.Conn, error), cfg Call, session [sessionSize]byte) (net.Conn, error) {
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
