// Package store reads and writes the reputation records (aerospike namespace
// malware, sets hashScores, urlScores, ipScores and controlFiles).
package store

import (
	"context"
	"time"
)

// Bins are the values of a record.
type Bins = map[string]any

// Store is what the service needs from the database.
type Store interface {
	// Get returns the bins of a record, or nil when it does not exist.
	Get(ctx context.Context, set, key string) (Bins, error)
	// Put writes (merges) bins in a record, creating it when needed.
	Put(ctx context.Context, set, key string, bins Bins) error
	// Scan calls fn for each record of a set updated after since (all of them
	// when since is zero). key is "" when the record does not keep it.
	Scan(ctx context.Context, set string, since time.Time, fn func(key string, bins Bins) error) error
	// Close releases the connection.
	Close()
}
