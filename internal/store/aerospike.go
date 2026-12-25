package store

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	as "github.com/aerospike/aerospike-client-go/v8"
	"github.com/aerospike/aerospike-client-go/v8/types"
)

// Aerospike is the Store of a cluster. One client is shared by every request.
type Aerospike struct {
	client    *as.Client
	namespace string
	timeout   time.Duration
}

// NewAerospike connects to the cluster. It does not fail when no node is up
// yet: the client keeps trying, and the requests fail until it connects.
func NewAerospike(hosts []string, namespace string, timeout time.Duration) (*Aerospike, error) {
	var list []*as.Host
	for _, h := range hosts {
		host, port, err := net.SplitHostPort(h)
		if err != nil {
			host, port = h, "3000"
		}
		p, err := strconv.Atoi(port)
		if err != nil {
			return nil, fmt.Errorf("aerospike host %q: %w", h, err)
		}
		list = append(list, as.NewHost(host, p))
	}
	policy := as.NewClientPolicy()
	policy.FailIfNotConnected = false
	policy.Timeout = 10 * time.Second
	client, err := as.NewClientWithPolicyAndHost(policy, list...)
	if err != nil {
		return nil, err
	}
	return &Aerospike{client: client, namespace: namespace, timeout: timeout}, nil
}

func (a *Aerospike) basePolicy(ctx context.Context) *as.BasePolicy {
	p := as.NewPolicy()
	p.TotalTimeout = a.deadline(ctx, a.timeout)
	p.SocketTimeout = p.TotalTimeout
	return p
}

// deadline is the timeout of a command: its default, or less when the
// request context ends before.
func (a *Aerospike) deadline(ctx context.Context, d time.Duration) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < d {
			if left < time.Millisecond {
				left = time.Millisecond
			}
			return left
		}
	}
	return d
}

// Get implements Store.
func (a *Aerospike) Get(ctx context.Context, set, key string) (Bins, error) {
	k, err := as.NewKey(a.namespace, set, key)
	if err != nil {
		return nil, err
	}
	rec, aerr := a.client.Get(a.basePolicy(ctx), k)
	if aerr != nil {
		if aerr.Matches(types.KEY_NOT_FOUND_ERROR) {
			return nil, nil
		}
		return nil, aerr
	}
	if rec == nil {
		return nil, nil
	}
	return Bins(rec.Bins), nil
}

// Put implements Store. The key is sent with the record, so that scans can
// return it.
func (a *Aerospike) Put(ctx context.Context, set, key string, bins Bins) error {
	k, err := as.NewKey(a.namespace, set, key)
	if err != nil {
		return err
	}
	wp := as.NewWritePolicy(0, 0)
	wp.SendKey = true
	wp.RecordExistsAction = as.UPDATE
	wp.TotalTimeout = a.deadline(ctx, a.timeout)
	wp.SocketTimeout = wp.TotalTimeout
	if aerr := a.client.Put(wp, k, as.BinMap(bins)); aerr != nil {
		return aerr
	}
	return nil
}

// Scan implements Store. since is applied on the server with a filter
// expression on the last update time of the records.
func (a *Aerospike) Scan(ctx context.Context, set string, since time.Time, fn func(string, Bins) error) error {
	sp := as.NewScanPolicy()
	sp.TotalTimeout = 0
	sp.SocketTimeout = 30 * time.Second
	if !since.IsZero() {
		sp.FilterExpression = as.ExpGreater(as.ExpLastUpdate(), as.ExpIntVal(since.UnixNano()))
	}
	rs, aerr := a.client.ScanAll(sp, a.namespace, set)
	if aerr != nil {
		return aerr
	}
	defer rs.Close()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case res, ok := <-rs.Results():
			if !ok {
				return nil
			}
			if res.Err != nil {
				return res.Err
			}
			key := ""
			if res.Record.Key != nil && res.Record.Key.Value() != nil {
				key = fmt.Sprint(res.Record.Key.Value().GetObject())
			}
			if err := fn(key, Bins(res.Record.Bins)); err != nil {
				return err
			}
		}
	}
}

// Close implements Store.
func (a *Aerospike) Close() { a.client.Close() }
