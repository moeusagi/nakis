package nudp

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

type sender struct {
	raw   net.Conn
	k0    [32]byte
	dir   bool // true = client to server
	epoch uint64
	ready bool
	aead  cipher.AEAD
	base  [12]byte
	seq   uint64
	buf   []byte
	pt    []byte
	err   error
	mu    sync.Mutex
}

type receiver struct {
	raw     net.Conn
	k0      [32]byte
	dir     bool // direction of the traffic being decoded
	epoch   uint64
	ready   bool
	aead    cipher.AEAD
	base    [12]byte
	seq     uint64
	buf     []byte
	pt      []byte
	pending []byte
	err     error
	mu      sync.Mutex
}

// Conn is a packet-oriented net.Conn. Every Write becomes exactly one NUDP
// UoT packet carrying one mux frame; stream semantics come from nmux.
type Conn struct {
	sender   *sender
	receiver *receiver
	owned    []net.Conn
	closed   atomic.Bool
	once     sync.Once
	closeErr error
}

func newAEAD(key [32]byte) (cipher.AEAD, error) {
	return chacha20poly1305.New(key[:])
}

func newConn(sendRaw net.Conn, sendK0 [32]byte, sendC2S bool, recvRaw net.Conn, recvK0 [32]byte, recvC2S bool, owned []net.Conn) (*Conn, error) {
	return &Conn{
		sender:   &sender{raw: sendRaw, k0: sendK0, dir: sendC2S},
		receiver: &receiver{raw: recvRaw, k0: recvK0, dir: recvC2S},
		owned:    owned,
	}, nil
}

func newFullConn(h *Handshake) (*Conn, error) {
	if h.client {
		return newConn(h.raw, h.k0, true, h.raw, h.k0, false, []net.Conn{h.raw})
	}
	return newConn(h.raw, h.k0, false, h.raw, h.k0, true, []net.Conn{h.raw})
}

func newPairedConn(sendRaw net.Conn, sendK0 [32]byte, sendC2S bool, recvRaw net.Conn, recvK0 [32]byte, recvC2S bool) (*Conn, error) {
	owned := []net.Conn{sendRaw}
	if recvRaw != sendRaw {
		owned = append(owned, recvRaw)
	}
	return newConn(sendRaw, sendK0, sendC2S, recvRaw, recvK0, recvC2S, owned)
}

func makeNonce(base [12]byte, seq uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:], base[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= b[i]
	}
	return nonce
}

func makeAAD(epoch, seq uint64) [aadSize]byte {
	var aad [aadSize]byte
	aad[0] = Version
	binary.BigEndian.PutUint64(aad[1:1+epochSize], epoch)
	binary.BigEndian.PutUint64(aad[1+epochSize:], seq)
	return aad
}

func writeAll(w io.Writer, src []byte) error {
	for len(src) > 0 {
		n, err := w.Write(src)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		src = src[n:]
	}
	return nil
}

// setEpoch rotates the AEAD key and nonce base when the wall-clock epoch
// changes. The handshake already fixes k0, so both sides derive the same key
// for every epoch independently.
func (s *sender) setEpoch(epoch uint64) error {
	if s.ready && s.epoch == epoch {
		return nil
	}
	key, base := deriveDataMaterial(s.k0, s.dir, epoch)
	aead, err := newAEAD(key)
	if err != nil {
		return err
	}
	s.aead, s.base, s.epoch, s.ready = aead, base, epoch, true
	return nil
}

func (r *receiver) setEpoch(epoch uint64) error {
	if r.ready && r.epoch == epoch {
		return nil
	}
	key, base := deriveDataMaterial(r.k0, r.dir, epoch)
	aead, err := newAEAD(key)
	if err != nil {
		return err
	}
	r.aead, r.base, r.epoch, r.ready = aead, base, epoch, true
	return nil
}

// encode seals one UoT packet: u16 frame length, u64 epoch, u64 sequence,
// AEAD ciphertext over [1B pad length][payload][random padding].
func (s *sender) encode(epoch, seq uint64, p []byte) ([]byte, error) {
	if len(p) == 0 {
		return nil, fmt.Errorf("%w: empty packet", ErrProtocol)
	}
	if len(p) > maxPlain {
		return nil, fmt.Errorf("%w: payload %d", ErrTooLarge, len(p))
	}
	padLen := randomPadLen(maxDataPad)
	overhead := s.aead.Overhead()
	plainLen := 1 + len(p) + padLen
	frameLen := frameHeaderSize + plainLen + overhead
	if frameLen > 0xffff {
		return nil, fmt.Errorf("%w: frame %d", ErrTooLarge, frameLen)
	}
	if cap(s.pt) < plainLen {
		s.pt = make([]byte, plainLen)
	} else {
		s.pt = s.pt[:plainLen]
	}
	s.pt[0] = byte(padLen)
	copy(s.pt[1:], p)
	fillRandom(s.pt[1+len(p):])

	need := 2 + frameLen
	if cap(s.buf) < need {
		s.buf = make([]byte, need)
	} else {
		s.buf = s.buf[:need]
	}
	binary.BigEndian.PutUint16(s.buf[:2], uint16(frameLen))
	binary.BigEndian.PutUint64(s.buf[2:2+epochSize], epoch)
	binary.BigEndian.PutUint64(s.buf[2+epochSize:2+frameHeaderSize], seq)
	nonce := makeNonce(s.base, seq)
	aad := makeAAD(epoch, seq)
	sealed := s.aead.Seal(s.buf[:2+frameHeaderSize], nonce[:], s.pt, aad[:])
	return sealed, nil
}

func (s *sender) writePacket(p []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if s.seq == math.MaxUint64 {
		return ErrSequence
	}
	epoch := epochOf(timeNow())
	if err := s.setEpoch(epoch); err != nil {
		return err
	}
	frame, err := s.encode(epoch, s.seq, p)
	if err != nil {
		return err
	}
	if err := writeAll(s.raw, frame); err != nil {
		s.err = err
		return err
	}
	s.seq++
	return nil
}

// decode verifies one packet, advances the expected sequence only after
// successful authentication and strips the random padding. Any duplicate, gap
// or reordering fails; an epoch outside the clock window also fails.
func (r *receiver) decode(frame []byte) ([]byte, error) {
	if len(frame) < minFrameLen || len(frame) > maxFrameLen {
		return nil, fmt.Errorf("%w: frame length %d", ErrProtocol, len(frame))
	}
	epoch := binary.BigEndian.Uint64(frame[:epochSize])
	seq := binary.BigEndian.Uint64(frame[epochSize:frameHeaderSize])
	if seq != r.seq {
		return nil, fmt.Errorf("%w: got %d want %d", ErrSequence, seq, r.seq)
	}
	now := epochOf(timeNow())
	if !epochWithin(epoch, now) {
		return nil, fmt.Errorf("%w: epoch %d now %d", ErrClock, epoch, now)
	}
	if r.ready && epoch < r.epoch {
		return nil, fmt.Errorf("%w: epoch went backwards %d < %d", ErrProtocol, epoch, r.epoch)
	}
	if err := r.setEpoch(epoch); err != nil {
		return nil, err
	}
	nonce := makeNonce(r.base, seq)
	aad := makeAAD(epoch, seq)
	ciphertext := frame[frameHeaderSize:]
	plain, err := r.aead.Open(r.pt[:0], nonce[:], ciphertext, aad[:])
	if err != nil {
		return nil, ErrAuth
	}
	r.pt = plain[:0]
	if len(plain) < 2 {
		return nil, fmt.Errorf("%w: short plaintext %d", ErrProtocol, len(plain))
	}
	padLen := int(plain[0])
	if padLen > maxDataPad || padLen > len(plain)-1 {
		return nil, fmt.Errorf("%w: padding %d in %d", ErrProtocol, padLen, len(plain))
	}
	payload := plain[1 : len(plain)-padLen]
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrProtocol)
	}
	r.seq++
	return payload, nil
}

func (r *receiver) fill() error {
	if r.err != nil {
		return r.err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(r.raw, hdr[:]); err != nil {
		r.err = err
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < minFrameLen || n > maxFrameLen {
		r.err = fmt.Errorf("%w: frame length %d", ErrProtocol, n)
		return r.err
	}
	if cap(r.buf) < n {
		r.buf = make([]byte, n)
	} else {
		r.buf = r.buf[:n]
	}
	if _, err := io.ReadFull(r.raw, r.buf); err != nil {
		r.err = err
		return err
	}
	plain, err := r.decode(r.buf)
	if err != nil {
		r.err = err
		return err
	}
	r.pending = plain
	return nil
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	r := c.receiver
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 {
		if err := r.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.sender.writePacket(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *Conn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		for _, raw := range c.owned {
			if err := raw.Close(); err != nil && c.closeErr == nil {
				c.closeErr = err
			}
		}
	})
	return c.closeErr
}

func (c *Conn) LocalAddr() net.Addr  { return c.sender.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.sender.raw.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	err := c.sender.raw.SetDeadline(t)
	if e := c.receiver.raw.SetDeadline(t); err == nil {
		err = e
	}
	return err
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.receiver.raw.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.sender.raw.SetWriteDeadline(t)
}
