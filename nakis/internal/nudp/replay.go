package nudp

import (
	"sync"
	"time"
)

// ReplayCache remembers recently accepted session IDs for a bounded time, so a
// replayed hello cannot be accepted twice inside the clock tolerance window.
// Expired entries are dropped lazily on the next Check. It is safe for
// concurrent use, and a nil cache accepts everything.
type ReplayCache struct {
	ttl  time.Duration
	mu   sync.Mutex
	seen map[replayKey]time.Time
}

type replayKey struct {
	session [sessionSize]byte
	role    Role
}

// NewReplayCache returns a cache that remembers sessions for ttl. A
// non-positive ttl falls back to the time-window span (2*epochWindow+1 epochs).
func NewReplayCache(ttl time.Duration) *ReplayCache {
	if ttl <= 0 {
		ttl = time.Duration(2*epochWindow+1) * EpochSeconds * time.Second
	}
	return &ReplayCache{ttl: ttl, seen: make(map[replayKey]time.Time)}
}

// Check reports whether session/role is fresh and records it if so.
func (c *ReplayCache) Check(session [sessionSize]byte, role Role, now time.Time) bool {
	if c == nil {
		return true
	}
	k := replayKey{session: session, role: role}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, at := range c.seen {
		if now.Sub(at) >= c.ttl {
			delete(c.seen, key)
		}
	}
	if _, ok := c.seen[k]; ok {
		return false
	}
	c.seen[k] = now
	return true
}

// len reports how many sessions are currently remembered (for tests).
func (c *ReplayCache) len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}
