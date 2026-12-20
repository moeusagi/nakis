package nudp

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type sender struct {
	raw  net.Conn
	aead cipher.AEAD
	base [12]byte
	seq  uint64
	buf  []byte
	err  error
	mu   sync.Mutex
}

type receiver struct {
	raw     net.Conn
	aead    cipher.AEAD
	base    [12]byte
	seq     uint64
	buf     []byte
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

func newGCM(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func newConn(sendRaw net.Conn, sendKey [32]byte, sendNonce [12]byte, recvRaw net.Conn, recvKey [32]byte, recvNonce [12]byte, owned []net.Conn) (*Conn, error) {
	saead, err := newGCM(sendKey)
	if err != nil {
		return nil, err
	}
	raead, err := newGCM(recvKey)
	if err != nil {
		return nil, err
	}
	return &Conn{
		sender:   &sender{raw: sendRaw, aead: saead, base: sendNonce},
		receiver: &receiver{raw: recvRaw, aead: raead, base: recvNonce},
		owned:    owned,
	}, nil
}

func newFullConn(h *Handshake) (*Conn, error) {
	if h.client {
		return newConn(h.raw, h.keys.c2sKey, h.keys.c2sNonce, h.raw, h.keys.s2cKey, h.keys.s2cNonce, []net.Conn{h.raw})
	}
	return newConn(h.raw, h.keys.s2cKey, h.keys.s2cNonce, h.raw, h.keys.c2sKey, h.keys.c2sNonce, []net.Conn{h.raw})
}

func newPairedConn(sendRaw net.Conn, sendKey [32]byte, sendNonce [12]byte, recvRaw net.Conn, recvKey [32]byte, recvNonce [12]byte) (*Conn, error) {
	owned := []net.Conn{sendRaw}
	if recvRaw != sendRaw {
		owned = append(owned, recvRaw)
	}
	return newConn(sendRaw, sendKey, sendNonce, recvRaw, recvKey, recvNonce, owned)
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

func makeAAD(seq uint64) [9]byte {
	var aad [9]byte
	aad[0] = Version
	binary.BigEndian.PutUint64(aad[1:], seq)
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

// encode seals one UoT packet: u16 frame length, u64 sequence, ciphertext.
func (s *sender) encode(seq uint64, p []byte) ([]byte, error) {
	if len(p) == 0 {
		return nil, fmt.Errorf("%w: empty packet", ErrProtocol)
	}
	if len(p) > maxPlain {
		return nil, fmt.Errorf("%w: payload %d", ErrTooLarge, len(p))
	}
	overhead := s.aead.Overhead()
	frameLen := 8 + len(p) + overhead
	if frameLen > 0xffff {
		return nil, fmt.Errorf("%w: frame %d", ErrTooLarge, frameLen)
	}
	need := 2 + frameLen
	if cap(s.buf) < need {
		s.buf = make([]byte, need)
	} else {
		s.buf = s.buf[:need]
	}
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	binary.BigEndian.PutUint16(s.buf[:2], uint16(frameLen))
	copy(s.buf[2:10], seqBytes[:])
	nonce := makeNonce(s.base, seq)
	aad := makeAAD(seq)
	sealed := s.aead.Seal(s.buf[:10], nonce[:], p, aad[:])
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
	frame, err := s.encode(s.seq, p)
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

// decode authenticates one packet and advances the expected sequence only
// after successful authentication. Any duplicate, gap or reordering fails.
func (r *receiver) decode(frame []byte) ([]byte, error) {
	if len(frame) < minFrameLen || len(frame) > maxFrameLen {
		return nil, fmt.Errorf("%w: frame length %d", ErrProtocol, len(frame))
	}
	seq := binary.BigEndian.Uint64(frame[:8])
	if seq != r.seq {
		return nil, fmt.Errorf("%w: got %d want %d", ErrSequence, seq, r.seq)
	}
	nonce := makeNonce(r.base, seq)
	aad := makeAAD(seq)
	ciphertext := frame[8:]
	plain, err := r.aead.Open(ciphertext[:0], nonce[:], ciphertext, aad[:])
	if err != nil {
		return nil, ErrAuth
	}
	r.seq++
	return plain, nil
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
