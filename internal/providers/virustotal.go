package providers

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
)

// VirusTotal is the VirusTotal API v3 (the v2 of the Java service is deprecated).
type VirusTotal struct {
	Client  *http.Client
	BaseURL string // https://www.virustotal.com
	APIKey  string
}

// Name implements Provider.
func (v *VirusTotal) Name() string { return "virustotal" }

// Supports implements Provider.
func (v *VirusTotal) Supports(string) bool { return true }

// Score implements Provider: malicious * 100 / (malicious + suspicious +
// undetected + harmless) of the last analysis.
func (v *VirusTotal) Score(ctx context.Context, kind, value string) (int, error) {
	var path string
	switch kind {
	case Hash:
		path = "/api/v3/files/" + url.PathEscape(value)
	case URL:
		path = "/api/v3/urls/" + base64.RawURLEncoding.EncodeToString([]byte(value))
	case IP:
		if IsInternalIP(value) {
			return 0, nil
		}
		path = "/api/v3/ip_addresses/" + url.PathEscape(value)
	default:
		return NotFound, nil
	}
	var body struct {
		Data struct {
			Attributes struct {
				Stats *struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Undetected int `json:"undetected"`
					Harmless   int `json:"harmless"`
				} `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	err := getJSON(ctx, v.Client, v.BaseURL+path, map[string]string{"x-apikey": v.APIKey}, &body)
	if errors.Is(err, errNotFound) {
		return NotFound, nil
	}
	if err != nil {
		return NotFound, err
	}
	s := body.Data.Attributes.Stats
	if s == nil {
		return NotFound, nil
	}
	return ratio(s.Malicious, s.Malicious+s.Suspicious+s.Undetected+s.Harmless), nil
}
