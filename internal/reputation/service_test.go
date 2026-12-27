package reputation

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redBorder/redborder-reputation/internal/providers"
	"github.com/redBorder/redborder-reputation/internal/score"
	"github.com/redBorder/redborder-reputation/internal/store"
)

type fakeProvider struct {
	name   string
	kinds  map[string]bool
	scores map[string]int
	err    error
	delay  time.Duration
	calls  atomic.Int32
}

func (f *fakeProvider) Name() string              { return f.name }
func (f *fakeProvider) Supports(kind string) bool { return f.kinds[kind] }
func (f *fakeProvider) Score(ctx context.Context, _, value string) (int, error) {
	f.calls.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return providers.NotFound, ctx.Err()
		}
	}
	if f.err != nil {
		return providers.NotFound, f.err
	}
	if s, ok := f.scores[value]; ok {
		return s, nil
	}
	return providers.NotFound, nil
}

var testWeights = score.Weights{"hash": {"rt_vt": 0.5, "rt_md": 0.5}, "ip": {"rt_otx": 1}}

func newService(st store.Store, provs ...providers.Provider) *Service {
	return New(st, provs, testWeights, Config{
		CacheTTL: time.Minute, CacheMaxEntries: 100, Concurrency: 4,
		Recheck: time.Hour, MaxAge: 24 * time.Hour, Overlap: time.Minute,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

const hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestQueryAsksProvidersAndSaves(t *testing.T) {
	st := store.NewMemory()
	vt := &fakeProvider{name: "vt", kinds: map[string]bool{"hash": true}, scores: map[string]int{hashA: 80}}
	md := &fakeProvider{name: "md", kinds: map[string]bool{"hash": true}, scores: map[string]int{hashA: 40}}
	s := newService(st, vt, md)

	res := s.Query(context.Background(), []Item{{"hash", hashA}}, Options{Process: Agile})
	if res[0]["score"] != 60 || res[0]["hash"] != hashA || res[0]["uploaded"] != false {
		t.Fatalf("result: %v", res[0])
	}
	bins, _ := st.Get(context.Background(), "hashScores", hashA)
	if bins["rt_vt"] != 80 || bins["rt_md"] != 40 || bins["g_rt_score"] != 60 || bins["score"] != 60 || bins["hash"] != hashA {
		t.Fatalf("saved: %v", bins)
	}
	// agile again: answered from the record, the providers are not asked
	s.Query(context.Background(), []Item{{"hash", hashA}}, Options{Process: Agile})
	if vt.calls.Load() != 1 {
		t.Errorf("vt asked %d times", vt.calls.Load())
	}
	// complete always asks
	s.Query(context.Background(), []Item{{"hash", hashA}}, Options{Process: Complete})
	if vt.calls.Load() != 2 {
		t.Errorf("complete: vt asked %d times", vt.calls.Load())
	}
}

func TestQueryKeepsVortexSection(t *testing.T) {
	st := store.NewMemory()
	_ = st.Put(context.Background(), "hashScores", hashA, store.Bins{"fb_yara": 100, "g_fb_score": 90, "score": 90})
	vt := &fakeProvider{name: "vt", kinds: map[string]bool{"hash": true}, scores: map[string]int{hashA: 10}}
	s := newService(st, vt)
	res := s.Query(context.Background(), []Item{{"hash", hashA}}, Options{Process: Agile})
	if res[0]["score"] != 90 {
		t.Errorf("the file loaders section must count: %v", res[0])
	}
	bins, _ := st.Get(context.Background(), "hashScores", hashA)
	if bins["g_fb_score"] != 90 || bins["fb_yara"] != 100 {
		t.Errorf("vortex bins changed: %v", bins)
	}
}

func TestQueryListsAndNoProviders(t *testing.T) {
	st := store.NewMemory()
	_ = st.Put(context.Background(), "ipScores", "1.2.3.4", store.Bins{"list_type": "black"})
	otx := &fakeProvider{name: "otx", kinds: map[string]bool{"ip": true}}
	s := newService(st, otx)
	res := s.Query(context.Background(), []Item{{"ip", "1.2.3.4"}, {"url", "http://x"}}, Options{Process: Agile})
	if res[0]["score"] != 100 || otx.calls.Load() != 0 {
		t.Errorf("a listed key is not asked: %v, %d calls", res[0], otx.calls.Load())
	}
	if res[1]["score"] != -1 || res[1]["url"] != "http://x" {
		t.Errorf("without providers an unknown key is -1: %v", res[1])
	}
}

func TestQueryProviderErrorsAreNotSaved(t *testing.T) {
	st := store.NewMemory()
	vt := &fakeProvider{name: "vt", kinds: map[string]bool{"hash": true}, err: errors.New("quota")}
	s := newService(st, vt)
	res := s.Query(context.Background(), []Item{{"hash", hashA}}, Options{Process: Agile})
	if res[0]["score"] != -1 {
		t.Errorf("result: %v", res[0])
	}
	if bins, _ := st.Get(context.Background(), "hashScores", hashA); bins != nil {
		t.Errorf("nothing must be saved: %v", bins)
	}
	s.Query(context.Background(), []Item{{"hash", hashA}}, Options{Process: Agile})
	if vt.calls.Load() != 2 {
		t.Error("it must be asked again")
	}
}

func TestQueryTimeoutGivesKnownScore(t *testing.T) {
	st := store.NewMemory()
	_ = st.Put(context.Background(), "hashScores", hashA, store.Bins{"g_fb_score": 20})
	slow := &fakeProvider{name: "vt", kinds: map[string]bool{"hash": true}, delay: time.Second, scores: map[string]int{hashA: 100}}
	s := newService(st, slow)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	res := s.Query(ctx, []Item{{"hash", hashA}}, Options{Process: Agile})
	if time.Since(start) > 500*time.Millisecond || res[0]["score"] != 20 {
		t.Errorf("result %v after %v", res[0], time.Since(start))
	}
}

func TestRecheck(t *testing.T) {
	st := store.NewMemory()
	otx := &fakeProvider{name: "otx", kinds: map[string]bool{"ip": true}, scores: map[string]int{"8.8.8.8": 0}}
	s := newService(st, otx)
	s.cache = newCache(0, 1) // no cache: read the record each time
	now := time.Now()
	s.now = func() time.Time { return now }
	s.Query(context.Background(), []Item{{"ip", "8.8.8.8"}}, Options{Process: Agile})
	s.now = func() time.Time { return now.Add(30 * time.Minute) }
	s.Query(context.Background(), []Item{{"ip", "8.8.8.8"}}, Options{Process: Agile})
	if otx.calls.Load() != 1 {
		t.Fatalf("within recheck: %d calls", otx.calls.Load())
	}
	s.now = func() time.Time { return now.Add(2 * time.Hour) }
	s.Query(context.Background(), []Item{{"ip", "8.8.8.8"}}, Options{Process: Agile})
	if otx.calls.Load() != 2 {
		t.Errorf("after recheck: %d calls", otx.calls.Load())
	}
}

func TestUploadedAndStatus(t *testing.T) {
	st := store.NewMemory()
	ctx := context.Background()
	_ = st.Put(ctx, "controlFiles", hashA, store.Bins{"s3_uuids": []any{"mdata/result/x"}})
	s := newService(st)
	if res := s.Query(ctx, []Item{{"hash", hashA}}, Options{Process: Agile}); res[0]["uploaded"] != true {
		t.Errorf("uploaded: %v", res[0])
	}
	if ok, err := s.Status(ctx, hashA); !ok || err != nil {
		t.Errorf("status with s3_uuids: %v %v", ok, err)
	}
	if ok, err := s.Status(ctx, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); ok || err != nil {
		t.Errorf("status of an unknown file: %v %v", ok, err)
	}
	_ = st.Put(ctx, "hashScores", "cccccccccccccccccccccccccccccccc", store.Bins{"g_fb_score": 0})
	if ok, _ := s.Status(ctx, "cccccccccccccccccccccccccccccccc"); !ok {
		t.Error("status with g_fb_score must be finished")
	}
}

func TestLists(t *testing.T) {
	st := store.NewMemory()
	ctx := context.Background()
	base := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	st.Now = func() time.Time { return base }
	_ = st.Put(ctx, "hashScores", hashA, store.Bins{"hash": hashA, "score": 70, "g_fb_score": 70})
	_ = st.Put(ctx, "ipScores", "1.1.1.1", store.Bins{"list_type": "white"})
	_ = st.Put(ctx, "urlScores", "http://u", store.Bins{"score": -1})                 // unknown: left out
	st.PutWithoutKey("hashScores", "nokey", store.Bins{"g_fb_score": 10})             // no key: left out
	st.PutWithoutKey("hashScores", "withbin", store.Bins{"hash": "dddd", "score": 5}) // key from the bin

	s := newService(st)
	s.now = func() time.Time { return base.Add(time.Hour) }
	total, err := s.Total(ctx, Kinds)
	if err != nil {
		t.Fatal(err)
	}
	if len(total.Data) != 3 || total.LastRelease != "1798196400000" {
		t.Fatalf("total: %+v", total)
	}
	got := map[string]any{}
	for _, e := range total.Data {
		for _, k := range Kinds {
			if v, ok := e[k]; ok {
				got[v.(string)] = e["score"]
			}
		}
	}
	if got[hashA] != 70 || got["1.1.1.1"] != -2 || got["dddd"] != 5 {
		t.Errorf("total data: %v", got)
	}

	// a change after the release is in the next incremental, the rest is not
	release := total.LastRelease
	st.Now = func() time.Time { return base.Add(2 * time.Hour) }
	_ = st.Put(ctx, "ipScores", "2.2.2.2", store.Bins{"list_type": "black"})
	s.now = func() time.Time { return base.Add(3 * time.Hour) }
	inc, err := s.Incremental(ctx, release, []string{"ip"})
	if err != nil || len(inc.Data) != 1 || inc.Data[0]["ip"] != "2.2.2.2" || inc.Data[0]["score"] != -3 {
		t.Fatalf("incremental: %+v %v", inc, err)
	}
	if _, err := s.Incremental(ctx, "3.2", Kinds); !errors.Is(err, ErrUnknownRelease) {
		t.Error("an old R.I release must be unknown")
	}
	old := "1797000000000"
	if _, err := s.Incremental(ctx, old, Kinds); !errors.Is(err, ErrUnknownRelease) {
		t.Error("a release older than max age must be unknown")
	}
}

func TestInternalIPsAreNotSaved(t *testing.T) {
	st := store.NewMemory()
	ctx := context.Background()
	_ = st.Put(ctx, "ipScores", "10.0.0.9", store.Bins{"list_type": "black"})
	otx := &fakeProvider{name: "otx", kinds: map[string]bool{"ip": true}}
	s := newService(st, otx)
	res := s.Query(ctx, []Item{{"ip", "10.0.0.1"}, {"ip", "10.0.0.9"}}, Options{Process: Complete})
	if res[0]["score"] != 0 || res[1]["score"] != 100 || otx.calls.Load() != 0 {
		t.Errorf("results %v, %d calls", res, otx.calls.Load())
	}
	if bins, _ := st.Get(ctx, "ipScores", "10.0.0.1"); bins != nil {
		t.Errorf("an internal ip was saved: %v", bins)
	}
}

// failingGets fails the reads of a set while fail is set
type failingGets struct {
	store.Store
	set  string
	fail atomic.Bool
}

func (f *failingGets) Get(ctx context.Context, set, key string) (store.Bins, error) {
	if set == f.set && f.fail.Load() {
		return nil, errors.New("timeout")
	}
	return f.Store.Get(ctx, set, key)
}

func TestUnreadableRecordIsNotOverwritten(t *testing.T) {
	mem := store.NewMemory()
	_ = mem.Put(context.Background(), "ipScores", "1.2.3.4", store.Bins{"list_type": "black", "score": 100})
	st := &failingGets{Store: mem, set: "ipScores"}
	st.fail.Store(true)
	otx := &fakeProvider{name: "otx", kinds: map[string]bool{"ip": true}, scores: map[string]int{"1.2.3.4": 0}}
	s := newService(st, otx)

	for _, process := range []string{Agile, Complete} {
		res := s.Query(context.Background(), []Item{{"ip", "1.2.3.4"}}, Options{Process: process})
		if res[0]["score"] != score.Unknown {
			t.Errorf("%s: without the record the score is unknown: %v", process, res[0])
		}
	}
	if otx.calls.Load() != 0 {
		t.Errorf("the providers must not be asked without the record: %d calls", otx.calls.Load())
	}
	bins, _ := mem.Get(context.Background(), "ipScores", "1.2.3.4")
	if bins["score"] != 100 || len(bins) != 2 {
		t.Errorf("the record must not change: %v", bins)
	}
	// once it can be read again, the list entry counts (nothing wrong was cached)
	st.fail.Store(false)
	res := s.Query(context.Background(), []Item{{"ip", "1.2.3.4"}}, Options{Process: Agile})
	if res[0]["score"] != 100 {
		t.Errorf("the list entry must count again: %v", res[0])
	}
}
