package nudp

import (
	"sync"
	"time"
)

const replayCeiling = 8192

type ReplayCache struct {
	ttl   time.Duration
	mu    sync.Mutex
	seen  map[replayKey]time.Time
	sweep time.Time
}

type replayKey struct {
	session [sessionSize]byte
	role    Role
}

func NewReplayCache(ttl time.Duration) *ReplayCache {
	if ttl <= 0 {
		ttl = time.Duration(2*epochWindow+1) * EpochSeconds * time.Second
	}
	return &ReplayCache{ttl: ttl, seen: make(map[replayKey]time.Time), sweep: time.Now()}
}

func (c *ReplayCache) Check(session [sessionSize]byte, role Role, now time.Time) bool {
	if c == nil {
		return true
	}
	k := replayKey{session: session, role: role}
	c.mu.Lock()
	defer c.mu.Unlock()
	if at, ok := c.seen[k]; ok && now.Sub(at) < c.ttl {
		return false
	}
	if now.Sub(c.sweep) >= c.ttl/4 || len(c.seen) >= replayCeiling {
		for key, at := range c.seen {
			if now.Sub(at) >= c.ttl {
				delete(c.seen, key)
			}
		}
		c.sweep = now
		if len(c.seen) >= replayCeiling {
			var oldest time.Time
			var drop replayKey
			for key, at := range c.seen {
				if oldest.IsZero() || at.Before(oldest) {
					oldest, drop = at, key
				}
			}
			if !oldest.IsZero() {
				delete(c.seen, drop)
			}
		}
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
