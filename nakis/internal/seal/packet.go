package seal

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
	dir   bool
	epoch uint64
	ready bool
	aead  cipher.AEAD
	base  [12]byte
	seq   uint64
	emask [epochSize]byte
	smask [seqSize]byte
	buf   []byte
	pt    []byte
	err   error
	mu    sync.Mutex
}

type receiver struct {
	raw     net.Conn
	k0      [32]byte
	dir     bool
	epoch   uint64
	ready   bool
	aead    cipher.AEAD
	base    [12]byte
	seq     uint64
	emask   [epochSize]byte
	smask   [seqSize]byte
	buf     []byte
	pt      []byte
	pending []byte
	err     error
	mu      sync.Mutex
}

type Conn struct {
	sender   *sender
	receiver *receiver
	raw      net.Conn
	closed   atomic.Bool
	once     sync.Once
	closeErr error
	wmu      sync.Mutex
}

func newAEAD(key [32]byte) (cipher.AEAD, error) {
	return chacha20poly1305.New(key[:])
}

func newConn(raw net.Conn, k0 [32]byte, client bool) (*Conn, error) {
	s := &sender{raw: raw, k0: k0, dir: client}
	s.emask = epochMask(k0, client)
	r := &receiver{raw: raw, k0: k0, dir: !client}
	r.emask = epochMask(k0, !client)
	return &Conn{sender: s, receiver: r, raw: raw}, nil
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
	aad[0] = aadTag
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
	s.smask = seqMask(s.k0, s.dir, epoch)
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
	r.smask = seqMask(r.k0, r.dir, epoch)
	return nil
}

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
	var eh [epochSize]byte
	binary.BigEndian.PutUint64(eh[:], epoch)
	xorInto(eh[:], s.emask[:])
	copy(s.buf[2:2+epochSize], eh[:])
	var sh [seqSize]byte
	binary.BigEndian.PutUint64(sh[:], seq)
	xorInto(sh[:], s.smask[:])
	copy(s.buf[2+epochSize:2+frameHeaderSize], sh[:])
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

func (r *receiver) decode(frame []byte) ([]byte, error) {
	if len(frame) < minFrameLen || len(frame) > maxFrameLen {
		return nil, fmt.Errorf("%w: frame length %d", ErrProtocol, len(frame))
	}
	xorInto(frame[:epochSize], r.emask[:])
	epoch := binary.BigEndian.Uint64(frame[:epochSize])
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
	xorInto(frame[epochSize:frameHeaderSize], r.smask[:])
	seq := binary.BigEndian.Uint64(frame[epochSize:frameHeaderSize])
	if seq != r.seq {
		return nil, fmt.Errorf("%w: got %d want %d", ErrSequence, seq, r.seq)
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
	c.wmu.Lock()
	defer c.wmu.Unlock()
	done := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxPlain {
			n = maxPlain
		}
		if err := c.sender.writePacket(p[:n]); err != nil {
			return done, err
		}
		done += n
		p = p[n:]
	}
	return done, nil
}

func (c *Conn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		c.closeErr = c.raw.Close()
	})
	return c.closeErr
}

func (c *Conn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	return c.raw.SetDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.raw.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.raw.SetWriteDeadline(t)
}
