package providers

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
)

// OTX is AlienVault OTX. It only scores ips: by the number of pulses
// (threat reports) that mention them.
type OTX struct {
	Client        *http.Client
	BaseURL       string // https://otx.alienvault.com
	APIKey        string // optional
	ScorePerPulse int
}

// Name implements Provider.
func (o *OTX) Name() string { return "otx" }

// Supports implements Provider.
func (o *OTX) Supports(kind string) bool { return kind == IP }

// Score implements Provider: min(100, pulses * ScorePerPulse).
func (o *OTX) Score(ctx context.Context, kind, value string) (int, error) {
	if IsInternalIP(value) {
		return 0, nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return NotFound, nil
	}
	family := "IPv4"
	if addr.Is6() && !addr.Is4In6() {
		family = "IPv6"
	}
	headers := map[string]string{}
	if o.APIKey != "" {
		headers["X-OTX-API-KEY"] = o.APIKey
	}
	var body struct {
		PulseInfo *struct {
			Count int `json:"count"`
		} `json:"pulse_info"`
	}
	err = getJSON(ctx, o.Client, o.BaseURL+"/api/v1/indicators/"+family+"/"+addr.Unmap().String()+"/general", headers, &body)
	if errors.Is(err, errNotFound) {
		return NotFound, nil
	}
	if err != nil {
		return NotFound, err
	}
	if body.PulseInfo == nil {
		return NotFound, nil
	}
	s := body.PulseInfo.Count * o.ScorePerPulse
	if s > 100 {
		s = 100
	}
	return s, nil
}
