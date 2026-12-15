package runtime

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/protocol"
)

const (
	replayMaxBuf   = 64 << 10
	replayMaxTimes = 2
)

type replayConn struct {
	k    *Kitten
	ctx  context.Context
	addr []byte

	mu         sync.Mutex
	rmu        sync.Mutex
	cur        *nmux.Stream
	card       *carrier
	started    bool
	replayable bool
	answered   bool
	writeDone  bool
	closed     bool
	buf        []byte
	replays    int
}

func newReplayConn(k *Kitten, ctx context.Context, addr []byte, st *nmux.Stream, c *carrier) *replayConn {
	return &replayConn{k: k, ctx: ctx, addr: addr, cur: st, card: c}
}

func (c *replayConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		s := c.cur
		done := c.answered
		c.mu.Unlock()
		if s == nil {
			return 0, net.ErrClosed
		}
		if !done {
			cr := &countReader{r: s}
			err := protocol.ReadReply(cr)
			if err != nil {
				var mew *protocol.MewError
				if errors.As(err, &mew) {
					c.mu.Lock()
					c.answered = true
					c.buf = nil
					c.mu.Unlock()
					return 0, err
				}
				if cr.n == 0 && c.retry(s, err) {
					continue
				}
				return 0, err
			}
			c.mu.Lock()
			c.answered = true
			c.buf = nil
			c.mu.Unlock()
		}
		n, err := s.Read(p)
		if n > 0 {
			return n, err
		}
		if err != nil {
			if !c.isAnswered() && c.retry(s, err) {
				continue
			}
			return 0, err
		}
		return 0, nil
	}
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func (c *replayConn) isAnswered() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.answered
}

func (c *replayConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if !c.started {
		c.started = true
		if len(p) >= 2 && p[0] == 0x16 && p[1] == 0x03 {
			c.replayable = true
		}
	}
	if c.replayable && !c.answered {
		if len(c.buf)+len(p) <= replayMaxBuf {
			c.buf = append(c.buf, p...)
		} else {
			c.replayable = false
			c.buf = nil
		}
	}
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return 0, net.ErrClosed
	}
	_, err := s.Write(p)
	if err != nil {
		if c.retry(s, err) {
			return len(p), nil
		}
		return 0, err
	}
	return len(p), nil
}

func (c *replayConn) retry(failed *nmux.Stream, cause error) bool {
	c.mu.Lock()
	if c.closed || c.answered || !c.replayable || c.replays >= replayMaxTimes {
		c.mu.Unlock()
		return false
	}
	if c.cur != failed {
		c.mu.Unlock()
		return true
	}
	c.mu.Unlock()
	c.rmu.Lock()
	defer c.rmu.Unlock()
	c.mu.Lock()
	if c.closed || c.answered || !c.replayable || c.replays >= replayMaxTimes || c.cur != failed {
		ok := c.cur != failed && c.replayable
		c.mu.Unlock()
		return ok
	}
	card := c.card
	data := append([]byte(nil), c.buf...)
	writeDone := c.writeDone
	c.mu.Unlock()
	if card == nil {
		return false
	}
	if card.alive() && card.sess.Err() == nil && !errors.Is(cause, io.EOF) && !errors.Is(cause, net.ErrClosed) && !errors.Is(cause, nmux.ErrClosed) {
		return false
	}
	ns, nc, err := c.k.openStream(c.ctx, nmux.KindStream, c.addr)
	if err != nil {
		return false
	}
	if len(data) > 0 {
		if _, err := ns.Write(data); err != nil {
			_ = ns.Abort()
			return false
		}
	}
	if writeDone {
		_ = ns.CloseWrite()
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = ns.Abort()
		return false
	}
	c.cur = ns
	c.card = nc
	c.replays++
	c.mu.Unlock()
	return true
}

func (c *replayConn) CloseWrite() error {
	c.mu.Lock()
	c.writeDone = true
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.CloseWrite()
}

func (c *replayConn) Close() error {
	c.mu.Lock()
	c.closed = true
	s := c.cur
	c.mu.Unlock()
	if s != nil {
		return s.Close()
	}
	return nil
}

func (c *replayConn) Abort() error {
	c.mu.Lock()
	c.closed = true
	s := c.cur
	c.mu.Unlock()
	if s != nil {
		return s.Abort()
	}
	return nil
}

func (c *replayConn) LocalAddr() net.Addr {
	c.mu.Lock()
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.LocalAddr()
}

func (c *replayConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.RemoteAddr()
}

func (c *replayConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.SetDeadline(t)
}

func (c *replayConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.SetReadDeadline(t)
}

func (c *replayConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.SetWriteDeadline(t)
}
