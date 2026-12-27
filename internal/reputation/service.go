// Package reputation answers the reputation of hashes, ips and urls from the
// score records, asking the online providers when needed, and builds the
// lists (total and incremental) that the clients copy.
package reputation

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redBorder/redborder-reputation/internal/providers"
	"github.com/redBorder/redborder-reputation/internal/score"
	"github.com/redBorder/redborder-reputation/internal/store"
)

// Kinds of key and their sets.
var Sets = map[string]string{
	providers.Hash: "hashScores",
	providers.IP:   "ipScores",
	providers.URL:  "urlScores",
}

// Kinds are the kinds of key, in the order of the lists.
var Kinds = []string{providers.Hash, providers.IP, providers.URL}

// ControlFiles is the set with the location of the analysed files.
const ControlFiles = "controlFiles"

// Bins written by the service, besides rt_<provider>, g_rt_score and score.
const (
	// BinRTTime is when the providers were asked (unix seconds). It does not
	// start with rt_, so it is not taken as a provider score.
	BinRTTime = "g_rt_time"
)

// Processes of a query.
const (
	// Agile asks the providers only for keys they were not asked about, or
	// were asked about longer than the recheck time ago.
	Agile = "agile"
	// Complete always asks the providers.
	Complete = "complete"
)

// ErrUnknownRelease is an incremental release that is not valid or is too old:
// the client has to do a full sync.
var ErrUnknownRelease = errors.New("unknown release")

// Item is a key to score.
type Item struct {
	Kind  string
	Value string
}

// Options of a query.
type Options struct {
	Process string // Agile or Complete
	Verbose bool   // every bin of the record, not only the score
}

// Config of the service.
type Config struct {
	CacheTTL        time.Duration
	CacheMaxEntries int
	Concurrency     int           // provider calls at the same time
	Recheck         time.Duration // see Agile
	MaxAge          time.Duration // oldest incremental release
	Overlap         time.Duration // subtracted from a release
}

// Service is the reputation engine.
type Service struct {
	store     store.Store
	providers []providers.Provider
	weights   atomic.Pointer[score.Weights]
	cache     *cache
	sem       chan struct{}
	cfg       Config
	log       *slog.Logger
	now       func() time.Time
}

// New returns a Service.
func New(st store.Store, provs []providers.Provider, w score.Weights, cfg Config, log *slog.Logger) *Service {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 1
	}
	if cfg.CacheMaxEntries <= 0 {
		cfg.CacheMaxEntries = 1
	}
	s := &Service{
		store:     st,
		providers: provs,
		cache:     newCache(cfg.CacheTTL, cfg.CacheMaxEntries),
		sem:       make(chan struct{}, cfg.Concurrency),
		cfg:       cfg,
		log:       log,
		now:       time.Now,
	}
	s.SetWeights(w)
	return s
}

// SetWeights replaces the weights (on reload).
func (s *Service) SetWeights(w score.Weights) {
	if w == nil {
		w = score.Weights{}
	}
	s.weights.Store(&w)
}

func (s *Service) weightsNow() score.Weights { return *s.weights.Load() }

// Query scores the items, each one in parallel. The answer of an item that
// does not finish before ctx ends is the score known so far.
func (s *Service) Query(ctx context.Context, items []Item, opt Options) []map[string]any {
	out := make([]map[string]any, len(items))
	var wg sync.WaitGroup
	for i, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = s.queryOne(ctx, it, opt)
		}()
	}
	wg.Wait()
	return out
}

func (s *Service) queryOne(ctx context.Context, it Item, opt Options) map[string]any {
	set := Sets[it.Kind]
	bins, err := s.record(ctx, set, it.Value)
	if err != nil {
		s.log.Warn("cannot read the record", "set", set, "key", it.Value, "error", err)
	}
	// The providers do not know internal ips: they score 0 and are not saved,
	// unless they have a record (a list entry of the webui).
	internal := it.Kind == providers.IP && providers.IsInternalIP(it.Value)
	// Without the record the providers are not asked: their scores would be saved
	// over a record that is not known (the score of a list entry, of vortex...)
	if err == nil && !internal && s.needsProviders(bins, it.Kind, opt) {
		bins = s.askProviders(ctx, it, bins)
	}
	res := map[string]any{}
	if opt.Verbose {
		for k, v := range bins {
			res[k] = v
		}
	}
	res[it.Kind] = it.Value
	res["score"] = score.Global(orEmpty(bins))
	if internal && res["score"] == score.Unknown {
		res["score"] = score.Clean
	}
	res["uploaded"] = it.Kind == providers.Hash && s.uploaded(ctx, it.Value)
	return res
}

func (s *Service) record(ctx context.Context, set, key string) (store.Bins, error) {
	id := set + "/" + key
	if bins, ok := s.cache.get(id); ok {
		return bins, nil
	}
	bins, err := s.store.Get(ctx, set, key)
	if err != nil {
		return nil, err
	}
	s.cache.set(id, bins)
	return bins, nil
}

func (s *Service) providersFor(kind string) []providers.Provider {
	var out []providers.Provider
	for _, p := range s.providers {
		if p.Supports(kind) {
			out = append(out, p)
		}
	}
	return out
}

func (s *Service) needsProviders(bins store.Bins, kind string, opt Options) bool {
	if len(s.providersFor(kind)) == 0 {
		return false
	}
	if opt.Process == Complete {
		return true
	}
	if score.ListType(bins) != "" {
		return false
	}
	t, ok := score.Number(bins[BinRTTime])
	return !ok || s.now().Sub(time.Unix(int64(t), 0)) > s.cfg.Recheck
}

type answer struct {
	name  string
	score int
	err   error
}

// askProviders asks every provider of the kind, saves their answers and the
// new scores, and returns the updated record.
func (s *Service) askProviders(ctx context.Context, it Item, bins store.Bins) store.Bins {
	ps := s.providersFor(it.Kind)
	answers := make(chan answer, len(ps))
	for _, p := range ps {
		go func() {
			select {
			case s.sem <- struct{}{}:
			case <-ctx.Done():
				answers <- answer{p.Name(), providers.NotFound, ctx.Err()}
				return
			}
			defer func() { <-s.sem }()
			sc, err := p.Score(ctx, it.Kind, it.Value)
			answers <- answer{p.Name(), sc, err}
		}()
	}
	update := store.Bins{}
	for range ps {
		a := <-answers
		if a.err != nil {
			s.log.Warn("provider did not answer", "provider", a.name, "kind", it.Kind, "key", it.Value, "error", a.err)
			continue
		}
		update["rt_"+a.name] = a.score
	}
	if len(update) == 0 {
		return bins
	}
	merged := store.Bins{}
	for k, v := range bins {
		merged[k] = v
	}
	for k, v := range update {
		merged[k] = v
	}
	g, ok := score.Section(merged, it.Kind, "rt", s.weightsNow())
	if !ok {
		g = score.Unknown
	}
	update[score.SectionBin("rt")] = g
	update[BinRTTime] = s.now().Unix()
	update[it.Kind] = it.Value
	merged[score.SectionBin("rt")] = g
	merged[BinRTTime] = update[BinRTTime]
	merged[it.Kind] = it.Value
	update["score"] = score.Global(merged)
	merged["score"] = update["score"]

	// save it even when the request is gone: the providers already answered
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	set := Sets[it.Kind]
	if err := s.store.Put(wctx, set, it.Value, update); err != nil {
		s.log.Error("cannot save the provider scores", "set", set, "key", it.Value, "error", err)
		s.cache.delete(set + "/" + it.Value)
		return merged
	}
	s.cache.set(set+"/"+it.Value, merged)
	return merged
}

// uploaded tells whether a file is in the malware bucket: controlFiles has
// its s3 locations (s3_uuids, written by vortex; s3_uri by older writers).
func (s *Service) uploaded(ctx context.Context, hash string) bool {
	ctl, err := s.record(ctx, ControlFiles, hash)
	if err != nil {
		s.log.Warn("cannot read controlFiles", "key", hash, "error", err)
		return false
	}
	return notEmpty(ctl["s3_uuids"]) || notEmpty(ctl["s3_uri"])
}

// Status tells whether the analysis of a file has finished: vortex wrote its
// file loaders score (g_fb_score) or its locations in controlFiles.
func (s *Service) Status(ctx context.Context, hash string) (bool, error) {
	bins, err := s.store.Get(ctx, Sets[providers.Hash], hash)
	if err != nil {
		return false, err
	}
	if v, ok := score.Number(bins[score.SectionBin("fb")]); ok && v >= 0 {
		return true, nil
	}
	ctl, err := s.store.Get(ctx, ControlFiles, hash)
	if err != nil {
		return false, err
	}
	return notEmpty(ctl["s3_uuids"]) || notEmpty(ctl["hdfs_uuids"]), nil
}

// List is the answer of /total and /incremental.
type List struct {
	LastRelease string           `json:"last_release"`
	Data        []map[string]any `json:"data"`
}

// Release returns the current release: a client that has every change up to
// now asks later for the changes since it.
func (s *Service) Release() string { return strconv.FormatInt(s.now().UnixMilli(), 10) }

// Total returns every scored key of the kinds.
func (s *Service) Total(ctx context.Context, kinds []string) (List, error) {
	return s.list(ctx, kinds, time.Time{})
}

// Incremental returns the keys of the kinds changed since a release.
func (s *Service) Incremental(ctx context.Context, release string, kinds []string) (List, error) {
	ms, err := strconv.ParseInt(release, 10, 64)
	if err != nil || ms <= 0 {
		return List{}, ErrUnknownRelease
	}
	since := time.UnixMilli(ms)
	if s.now().Sub(since) > s.cfg.MaxAge {
		return List{}, ErrUnknownRelease
	}
	return s.list(ctx, kinds, since.Add(-s.cfg.Overlap))
}

func (s *Service) list(ctx context.Context, kinds []string, since time.Time) (List, error) {
	l := List{LastRelease: s.Release(), Data: []map[string]any{}}
	for _, kind := range kinds {
		err := s.store.Scan(ctx, Sets[kind], since, func(key string, bins store.Bins) error {
			if key == "" {
				key, _ = bins[kind].(string)
			}
			if key == "" {
				return nil
			}
			sc := score.ForList(bins)
			if sc == score.Unknown {
				return nil
			}
			l.Data = append(l.Data, map[string]any{kind: key, "score": sc})
			return nil
		})
		if err != nil {
			return List{}, err
		}
	}
	return l, nil
}

func notEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case []string:
		return len(x) > 0
	}
	return true
}

func orEmpty(b store.Bins) store.Bins {
	if b == nil {
		return store.Bins{}
	}
	return b
}
