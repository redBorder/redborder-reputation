package providers

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func server(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	return s
}

func TestOTX(t *testing.T) {
	s := server(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/indicators/IPv4/8.8.8.8/general":
			_, _ = w.Write([]byte(`{"pulse_info":{"count":3}}`))
		case "/api/v1/indicators/IPv4/1.2.3.4/general":
			_, _ = w.Write([]byte(`{"pulse_info":{"count":50}}`))
		case "/api/v1/indicators/IPv6/2001:db8::1/general":
			_, _ = w.Write([]byte(`{"pulse_info":{"count":0}}`))
		case "/api/v1/indicators/IPv4/9.9.9.9/general":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	o := &OTX{Client: s.Client(), BaseURL: s.URL, ScorePerPulse: 10}
	cases := []struct {
		ip      string
		want    int
		wantErr bool
	}{
		{"8.8.8.8", 30, false},
		{"1.2.3.4", 100, false},
		{"2001:db8::1", 0, false},
		{"10.1.2.3", 0, false},
		{"100.64.1.1", 0, false},
		{"5.5.5.5", NotFound, false},
		{"9.9.9.9", NotFound, true},
	}
	for _, c := range cases {
		got, err := o.Score(context.Background(), IP, c.ip)
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%s: %d, %v; want %d, error %v", c.ip, got, err, c.want, c.wantErr)
		}
	}
	if o.Supports(Hash) || o.Supports(URL) || !o.Supports(IP) {
		t.Error("OTX only scores ips")
	}
}

func TestVirusTotal(t *testing.T) {
	urlID := base64.RawURLEncoding.EncodeToString([]byte("http://bad.example/x"))
	s := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-apikey") != "k" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		stats := map[string]string{
			"/api/v3/files/aa":             `{"malicious":30,"suspicious":0,"undetected":60,"harmless":10}`,
			"/api/v3/urls/" + urlID:        `{"malicious":1,"suspicious":1,"undetected":0,"harmless":2}`,
			"/api/v3/ip_addresses/8.8.8.8": `{"malicious":0,"suspicious":0,"undetected":0,"harmless":0}`,
		}[r.URL.Path]
		if stats == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":` + stats + `}}}`))
	})
	v := &VirusTotal{Client: s.Client(), BaseURL: s.URL, APIKey: "k"}
	check := func(kind, value string, want int) {
		t.Helper()
		got, err := v.Score(context.Background(), kind, value)
		if err != nil || got != want {
			t.Errorf("%s %s: %d, %v; want %d", kind, value, got, err, want)
		}
	}
	check(Hash, "aa", 30)
	check(URL, "http://bad.example/x", 25)
	check(IP, "8.8.8.8", NotFound) // no engine answered
	check(IP, "192.168.1.1", 0)
	check(Hash, "bb", NotFound)
	bad := &VirusTotal{Client: s.Client(), BaseURL: s.URL, APIKey: "wrong"}
	if _, err := bad.Score(context.Background(), Hash, "aa"); err == nil {
		t.Error("a wrong key must be an error, not a score")
	}
}

func TestMetaDefender(t *testing.T) {
	s := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apikey") != "k" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.EscapedPath() {
		case "/v4/hash/aa":
			_, _ = w.Write([]byte(`{"scan_results":{"total_avs":20,"total_detected_avs":5}}`))
		case "/v4/ip/8.8.8.8":
			_, _ = w.Write([]byte(`{"lookup_results":{"detected_by":1,"sources":[{},{},{},{}]}}`))
		case "/v4/url/bad.example%2Fx":
			_, _ = w.Write([]byte(`{"lookup_results":{"detected_by":2,"sources":[{},{}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	m := &MetaDefender{Client: s.Client(), BaseURL: s.URL, APIKey: "k"}
	for _, c := range []struct {
		kind, value string
		want        int
	}{
		{Hash, "aa", 25},
		{IP, "8.8.8.8", 25},
		{URL, "https://bad.example/x", 100},
		{IP, "172.16.0.1", 0},
		{Hash, "cc", NotFound},
	} {
		got, err := m.Score(context.Background(), c.kind, c.value)
		if err != nil || got != c.want {
			t.Errorf("%s %s: %d, %v; want %d", c.kind, c.value, got, err, c.want)
		}
	}
	if m.Name() != "metascan" {
		t.Error("the bin must stay rt_metascan, as in the weights")
	}
}

func TestHTTPClientProxy(t *testing.T) {
	if _, err := NewHTTPClient("proxy.lan:3128", time.Second); err != nil {
		t.Error(err)
	}
	if _, err := NewHTTPClient("http://proxy.lan:3128", time.Second); err != nil {
		t.Error(err)
	}
	if _, err := NewHTTPClient("::bad", time.Second); err == nil {
		t.Error("a bad proxy must fail")
	}
}
