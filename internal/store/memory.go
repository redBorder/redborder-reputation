package store

import (
	"context"
	"sync"
	"time"
)

// Memory is a Store kept in memory, for the tests.
type Memory struct {
	mu   sync.Mutex
	sets map[string]map[string]memRecord
	// Now gives the update time of the writes (time.Now by default).
	Now func() time.Time
}

type memRecord struct {
	bins    Bins
	updated time.Time
	hasKey  bool
}

// NewMemory returns an empty Memory store.
func NewMemory() *Memory {
	return &Memory{sets: map[string]map[string]memRecord{}, Now: time.Now}
}

// Get implements Store.
func (m *Memory) Get(_ context.Context, set, key string) (Bins, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.sets[set][key]
	if !ok {
		return nil, nil
	}
	return copyBins(rec.bins), nil
}

// Put implements Store.
func (m *Memory) Put(_ context.Context, set, key string, bins Bins) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.put(set, key, bins, true)
	return nil
}

// PutWithoutKey writes a record whose key a scan does not return, as the
// writers that do not send the key.
func (m *Memory) PutWithoutKey(set, key string, bins Bins) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.put(set, key, bins, false)
}

func (m *Memory) put(set, key string, bins Bins, hasKey bool) {
	if m.sets[set] == nil {
		m.sets[set] = map[string]memRecord{}
	}
	rec := m.sets[set][key]
	if rec.bins == nil {
		rec.bins = Bins{}
	}
	for k, v := range bins {
		rec.bins[k] = v
	}
	rec.updated = m.Now()
	rec.hasKey = rec.hasKey || hasKey
	m.sets[set][key] = rec
}

// Scan implements Store.
func (m *Memory) Scan(ctx context.Context, set string, since time.Time, fn func(string, Bins) error) error {
	m.mu.Lock()
	type item struct {
		key  string
		bins Bins
	}
	var items []item
	for key, rec := range m.sets[set] {
		if !since.IsZero() && !rec.updated.After(since) {
			continue
		}
		k := key
		if !rec.hasKey {
			k = ""
		}
		items = append(items, item{k, copyBins(rec.bins)})
	}
	m.mu.Unlock()
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(it.key, it.bins); err != nil {
			return err
		}
	}
	return nil
}

// Close implements Store.
func (m *Memory) Close() {}

func copyBins(b Bins) Bins {
	out := make(Bins, len(b))
	for k, v := range b {
		out[k] = v
	}
	return out
}
