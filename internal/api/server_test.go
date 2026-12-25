package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/redBorder/redborder-reputation/internal/reputation"
	"github.com/redBorder/redborder-reputation/internal/score"
	"github.com/redBorder/redborder-reputation/internal/store"
)

const hashA = "4e8239480b7f4b0831cc3dd9e20c2566d09448179bac263f3f6b0be65b53eee1"

func newServer(t *testing.T, st store.Store) *httptest.Server {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := reputation.New(st, nil, score.Weights{}, reputation.Config{
		CacheTTL: time.Minute, CacheMaxEntries: 10, Concurrency: 1,
		Recheck: time.Hour, MaxAge: time.Hour, Overlap: time.Minute,
	}, log)
	srv := httptest.NewServer(New(context.Background(), svc, Limits{
		DefaultTimeout: time.Second, MaxTimeout: 2 * time.Second, MaxItems: 3,
	}, log).Handler())
	t.Cleanup(srv.Close)
	return srv
}

func call(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(data)
}

func TestQuery(t *testing.T) {
	st := store.NewMemory()
	_ = st.Put(context.Background(), "hashScores", hashA, store.Bins{"g_fb_score": 75, "fb_yara": 100})
	srv := newServer(t, st)
	u := srv.URL + Prefix + "/query"

	// the request of rb_mail_dissection
	code, body := call(t, "POST", u, `{"hash":"`+strings.ToUpper(hashA)+`","process":"agile","timeout":"60S"}`)
	var res []map[string]any
	if code != 200 || json.Unmarshal([]byte(body), &res) != nil || len(res) != 1 {
		t.Fatalf("%d %s", code, body)
	}
	if res[0]["hash"] != hashA || res[0]["score"] != 75.0 || res[0]["uploaded"] != false || len(res[0]) != 3 {
		t.Errorf("simple response: %v", res[0])
	}

	code, body = call(t, "POST", u, `{"hash":"`+hashA+`","response":"VERBOSE"}`)
	if code != 200 || !strings.Contains(body, `"fb_yara":100`) {
		t.Errorf("verbose: %d %s", code, body)
	}

	code, body = call(t, "POST", u, `{"ip":["8.8.8.8","::ffff:1.2.3.4"],"url":"http://x"}`)
	if code != 200 || !strings.Contains(body, `"ip":"1.2.3.4"`) || strings.Count(body, `"score":-1`) != 3 {
		t.Errorf("lists of keys: %d %s", code, body)
	}

	for _, c := range []struct{ body, want string }{
		{`{}`, `Param "hash", "ip", or "url" not found!`},
		{`{"hash":""}`, `Param "hash" cannot be empty`},
		{`{"hash":"xyz"}`, "Hash param malformed"},
		{`{"ip":"300.1.1.1"}`, "IP param malformed"},
		{`{"hash":"` + hashA + `","process":"simple"}`, `Param "process" must be agile or complete`},
		{`{"hash":"` + hashA + `","timeout":"soon"}`, `Param "timeout"`},
		{`{"ip":["1.1.1.1","1.1.1.2","1.1.1.3","1.1.1.4"]}`, "Too many keys"},
		{`not json`, "Body is not a JSON object"},
	} {
		code, body := call(t, "POST", u, c.body)
		if code != 400 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d %s", c.body, code, body)
		}
	}

	code, body = call(t, "POST", u, `{"hash":"`+hashA+`","http":"asynchronous"}`)
	if code != 200 || body != "Petition completed!" {
		t.Errorf("async: %d %s", code, body)
	}
}

func TestStatus(t *testing.T) {
	st := store.NewMemory()
	_ = st.Put(context.Background(), "hashScores", hashA, store.Bins{"g_fb_score": 0})
	srv := newServer(t, st)
	code, body := call(t, "POST", srv.URL+Prefix+"/status", `{"hash":"`+hashA+`"}`)
	if code != 200 || body != `{"finish":true,"hash":"`+hashA+`"}`+"\n" {
		t.Errorf("%d %q", code, body)
	}
	code, body = call(t, "POST", srv.URL+Prefix+"/status", `{"hash":"ffff"}`)
	if code != 200 || !strings.Contains(body, `"finish":false`) {
		t.Errorf("unknown file: %d %s", code, body)
	}
	if code, _ := call(t, "POST", srv.URL+Prefix+"/status", ``); code != 400 {
		t.Errorf("empty body: %d", code)
	}
}

// The calls of rb_sync_mail_cache: total/<type>, incremental and
// incremental/<release>/<type>.
func TestLists(t *testing.T) {
	st := store.NewMemory()
	_ = st.Put(context.Background(), "hashScores", hashA, store.Bins{"score": 90})
	_ = st.Put(context.Background(), "ipScores", "1.2.3.4", store.Bins{"list_type": "black"})
	srv := newServer(t, st)

	code, body := call(t, "GET", srv.URL+Prefix+"/total/hash", "")
	var l struct {
		LastRelease string           `json:"last_release"`
		Data        []map[string]any `json:"data"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &l) != nil || len(l.Data) != 1 || l.Data[0]["hash"] != hashA || l.LastRelease == "" {
		t.Fatalf("total/hash: %d %s", code, body)
	}
	code, body = call(t, "GET", srv.URL+Prefix+"/total", "")
	if code != 200 || !strings.Contains(body, `"score":-3`) {
		t.Errorf("total: %d %s", code, body)
	}
	if code, _ := call(t, "GET", srv.URL+Prefix+"/total/domain", ""); code != 404 {
		t.Errorf("total/domain: %d", code)
	}

	code, body = call(t, "GET", srv.URL+Prefix+"/incremental", "")
	if code != 200 || !strings.Contains(body, `"last_release":"`) {
		t.Errorf("incremental: %d %s", code, body)
	}
	// every record was written just now, inside the overlap
	code, body = call(t, "GET", srv.URL+Prefix+"/incremental/"+l.LastRelease+"/ip", "")
	if code != 200 || !strings.Contains(body, `"ip":"1.2.3.4"`) || strings.Contains(body, hashA) {
		t.Errorf("incremental/<release>/ip: %d %s", code, body)
	}
	code, body = call(t, "GET", srv.URL+Prefix+"/incremental/3.2/hash", "")
	if code != 404 || body != "3.2 Not found!" {
		t.Errorf("old release: %d %s", code, body)
	}
}

func TestParseTimeout(t *testing.T) {
	for in, want := range map[string]time.Duration{"60S": time.Minute, "2m": 2 * time.Minute, "500MS": 500 * time.Millisecond, "1D": 24 * time.Hour} {
		if got, ok := parseTimeout(in); !ok || got != want {
			t.Errorf("%s: %v %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "60", "S", "0S", "-1S", "1W"} {
		if _, ok := parseTimeout(in); ok {
			t.Errorf("%q must be rejected", in)
		}
	}
}
