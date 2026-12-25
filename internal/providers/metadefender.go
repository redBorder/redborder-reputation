package providers

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// MetaDefender is the OPSWAT MetaDefender Cloud API v4 (formerly Metascan).
// Its bin is rt_metascan, the name the weights already use.
type MetaDefender struct {
	Client  *http.Client
	BaseURL string // https://api.metadefender.com
	APIKey  string
}

// Name implements Provider.
func (m *MetaDefender) Name() string { return "metascan" }

// Supports implements Provider.
func (m *MetaDefender) Supports(string) bool { return true }

// Score implements Provider, as the Java module did: total_detected_avs *
// 100 / total_avs for a hash, detected_by * 100 / number of sources for an
// ip or a url.
func (m *MetaDefender) Score(ctx context.Context, kind, value string) (int, error) {
	headers := map[string]string{"apikey": m.APIKey}
	switch kind {
	case Hash:
		var body struct {
			ScanResults *struct {
				TotalAVs    int `json:"total_avs"`
				DetectedAVs int `json:"total_detected_avs"`
			} `json:"scan_results"`
		}
		if err := getJSON(ctx, m.Client, m.BaseURL+"/v4/hash/"+url.PathEscape(value), headers, &body); err != nil {
			return notFoundOr(err)
		}
		if body.ScanResults == nil {
			return NotFound, nil
		}
		return ratio(body.ScanResults.DetectedAVs, body.ScanResults.TotalAVs), nil
	case IP, URL:
		if kind == IP && IsInternalIP(value) {
			return 0, nil
		}
		target := value
		if kind == URL {
			target = strings.TrimPrefix(strings.TrimPrefix(value, "http://"), "https://")
		}
		var body struct {
			Lookup *struct {
				DetectedBy int   `json:"detected_by"`
				Sources    []any `json:"sources"`
			} `json:"lookup_results"`
		}
		if err := getJSON(ctx, m.Client, m.BaseURL+"/v4/"+kind+"/"+url.PathEscape(target), headers, &body); err != nil {
			return notFoundOr(err)
		}
		if body.Lookup == nil {
			return NotFound, nil
		}
		return ratio(body.Lookup.DetectedBy, len(body.Lookup.Sources)), nil
	}
	return NotFound, nil
}

func notFoundOr(err error) (int, error) {
	if errors.Is(err, errNotFound) {
		return NotFound, nil
	}
	return NotFound, err
}
