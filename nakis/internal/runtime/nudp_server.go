package runtime

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/nmux"
	"github.com/n-yarvex/nakis/internal/nudp"
)

// pendingHalf holds the first half of a split NUDP session until its partner
// arrives. Only the partner goroutine serves the paired nmux session; this
// goroutine stays alive (keeping its TCP connection open) until that session
// ends, then reaps itself.
type pendingHalf struct {
	role  nudp.Role
	hs    *nudp.Handshake
	mark  *connMark
	ready chan struct{}
	done  chan struct{}
	err   error
}

type nudpState struct {
	key     nudp.Key
	uuid    []byte
	replay  *nudp.ReplayCache
	mu      sync.Mutex
	pending map[[16]byte]*pendingHalf
	active  map[[16]byte]struct{}
}

func newNudpState(cfg config.ServerConfig, id []byte) (*nudpState, error) {
	key, err := nudp.ParseKey(cfg.NUDPKey)
	if err != nil {
		return nil, err
	}
	return &nudpState{
		key:     key,
		uuid:    append([]byte(nil), id...),
		replay:  nudp.NewReplayCache(0),
		pending: make(map[[16]byte]*pendingHalf),
		active:  make(map[[16]byte]struct{}),
	}, nil
}

func (n *nudpState) claimFull(id [16]byte) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.active[id]; ok {
		return false
	}
	if _, ok := n.pending[id]; ok {
		return false
	}
	n.active[id] = struct{}{}
	return true
}

func (n *nudpState) release(id [16]byte) {
	n.mu.Lock()
	delete(n.active, id)
	n.mu.Unlock()
}

func (l *Lair) handleNudp(ctx context.Context, raw net.Conn, mark *connMark, release func()) {
	hs, err := nudp.Accept(ctx, raw, nudp.ServerConfig{
		Key:     l.nudp.key,
		UUID:    l.nudp.uuid,
		Timeout: serverHandshakeTimeout,
		Replay:  l.nudp.replay,
	})
	if err != nil {
		l.logger.Debug("NUDP の握爪が合わなかった、クライアントが迷子かも", "remote", raw.RemoteAddr().String(), "err", err)
		return
	}
	release()
	switch hs.Role() {
	case nudp.RoleFull:
		if !l.nudp.claimFull(hs.SessionID()) {
			return
		}
		defer l.nudp.release(hs.SessionID())
		conn, err := hs.FullConn()
		if err != nil {
			return
		}
		l.serveNudpConn(ctx, conn, mark)
	case nudp.RoleUp, nudp.RoleDown:
		l.serveNudpHalf(ctx, mark, hs)
	}
}

func (l *Lair) serveNudpConn(ctx context.Context, conn net.Conn, marks ...*connMark) {
	defer conn.Close()
	sess := nmux.ServerWith(conn, l.muxOpts)
	defer sess.Close()
	l.serveSession(ctx, sess, marks...)
}

func (l *Lair) serveNudpHalf(ctx context.Context, mark *connMark, hs *nudp.Handshake) {
	st := l.nudp
	id := hs.SessionID()

	st.mu.Lock()
	if _, busy := st.active[id]; busy {
		st.mu.Unlock()
		return
	}
	existing := st.pending[id]
	if existing == nil {
		p := &pendingHalf{
			role:  hs.Role(),
			hs:    hs,
			mark:  mark,
			ready: make(chan struct{}),
			done:  make(chan struct{}),
		}
		st.pending[id] = p
		st.mu.Unlock()

		timer := time.NewTimer(serverHandshakeTimeout)
		defer timer.Stop()
		select {
		case <-p.ready:
			if p.err != nil {
				return
			}
			<-p.done
			return
		case <-timer.C:
		case <-ctx.Done():
		}
		// A partner may have paired after the deadline fired. If we are
		// still the pending half, cancel; otherwise wait for the session.
		st.mu.Lock()
		_, stillPending := st.pending[id]
		if stillPending && st.pending[id] == p {
			delete(st.pending, id)
			st.mu.Unlock()
			return
		}
		st.mu.Unlock()
		<-p.ready
		if p.err != nil {
			return
		}
		<-p.done
		return
	}
	if existing.role == hs.Role() {
		st.mu.Unlock()
		return
	}
	delete(st.pending, id)
	if _, busy := st.active[id]; busy {
		// Should be unreachable because pending and active are mutually
		// exclusive, but never leave the first half waiting forever.
		existing.err = nudp.ErrProtocol
		close(existing.ready)
		st.mu.Unlock()
		return
	}
	var up, down *nudp.Handshake
	if existing.role == nudp.RoleUp {
		up, down = existing.hs, hs
	} else {
		up, down = hs, existing.hs
	}
	conn, err := nudp.PairServer(up, down)
	if err == nil {
		st.active[id] = struct{}{}
	}
	existing.err = err
	st.mu.Unlock()
	close(existing.ready)
	if err != nil {
		return
	}
	defer close(existing.done)
	defer l.nudp.release(id)
	defer conn.Close()
	sess := nmux.ServerWith(conn, l.muxOpts)
	defer sess.Close()
	l.serveSession(ctx, sess, existing.mark, mark)
}
