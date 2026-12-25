// Package providers asks the online reputation services for the score of a
// hash, ip or url.
package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// Kinds of key.
const (
	Hash = "hash"
	IP   = "ip"
	URL  = "url"
)

// NotFound is the score of a key the provider does not know.
const NotFound = -1

// Provider is an online reputation service.
type Provider interface {
	// Name is the bin of its score: rt_<name>, and its weight in weights.yml.
	Name() string
	// Supports tells whether it can score a kind of key.
	Supports(kind string) bool
	// Score returns 0..100, or NotFound. An error means it could not answer
	// (network, quota): the answer is not saved, and it is asked again later.
	Score(ctx context.Context, kind, value string) (int, error)
}

// NewHTTPClient returns the client of the providers, through the proxy when
// there is one ("host:port" or a URL).
func NewHTTPClient(proxy string, timeout time.Duration) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil || u.Host == "" {
			u, err = url.Parse("http://" + proxy)
		}
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("providers.proxy %q is not host:port or a URL", proxy)
		}
		transport.Proxy = http.ProxyURL(u)
	} else {
		transport.Proxy = nil
	}
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}

// errStatus is an answer that is not an error of the provider but tells that
// it could not answer now (quota, server error).
type errStatus struct{ code int }

func (e errStatus) Error() string { return fmt.Sprintf("answered %d", e.code) }

var errNotFound = errors.New("not found")

// getJSON does a GET and decodes the answer. 404 gives errNotFound.
func getJSON(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound:
		_, _ = io.Copy(io.Discard, res.Body)
		return errNotFound
	case res.StatusCode != http.StatusOK:
		_, _ = io.Copy(io.Discard, res.Body)
		return errStatus{res.StatusCode}
	}
	return json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(out)
}

// ratio is detected * 100 / total, or NotFound when there is no total.
func ratio(detected, total int) int {
	if total <= 0 {
		return NotFound
	}
	if detected < 0 {
		detected = 0
	}
	if detected > total {
		detected = total
	}
	return detected * 100 / total
}

// IsInternalIP tells whether an ip is not public (private, loopback, link
// local...). The providers do not know them: their score is 0.
func IsInternalIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() ||
		addr.Is4() && addr.As4()[0] == 100 && addr.As4()[1]&0xc0 == 64 // 100.64.0.0/10
}
