package reputation

import (
	"sync"
	"time"

	"github.com/redBorder/redborder-reputation/internal/store"
)

// cache keeps records read from the store for a short time, so that the
// same key asked by many sensors is read once.
type cache struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	entries map[string]cacheEntry
	now     func() time.Time
}

type cacheEntry struct {
	bins    store.Bins // nil: the record does not exist
	expires time.Time
}

func newCache(ttl time.Duration, max int) *cache {
	return &cache{ttl: ttl, max: max, entries: map[string]cacheEntry{}, now: time.Now}
}

func (c *cache) get(id string) (store.Bins, bool) {
	if c.ttl <= 0 {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if !ok || c.now().After(e.expires) {
		delete(c.entries, id)
		return nil, false
	}
	return e.bins, true
}

func (c *cache) set(id string, bins store.Bins) {
	if c.ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if len(c.entries) >= c.max {
		for k, e := range c.entries {
			if now.After(e.expires) {
				delete(c.entries, k)
			}
		}
		// still full: drop entries until there is room for a tenth of it
		for k := range c.entries {
			if len(c.entries) < c.max-c.max/10 {
				break
			}
			delete(c.entries, k)
		}
	}
	c.entries[id] = cacheEntry{bins: bins, expires: now.Add(c.ttl)}
}

func (c *cache) delete(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, id)
}
