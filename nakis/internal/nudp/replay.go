package nudp

import (
	"sync"
	"time"
)

type ReplayCache struct {
	ttl  time.Duration
	mu   sync.Mutex
	seen map[replayKey]time.Time
}

type replayKey struct {
	session [sessionSize]byte
	role    Role
}

func NewReplayCache(ttl time.Duration) *ReplayCache {
	if ttl <= 0 {
		ttl = time.Duration(2*epochWindow+1) * EpochSeconds * time.Second
	}
	return &ReplayCache{ttl: ttl, seen: make(map[replayKey]time.Time)}
}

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

func (c *ReplayCache) len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}
