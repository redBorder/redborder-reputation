package score

import (
	"os"
	"path/filepath"
	"testing"
)

var weights = Weights{
	"hash": {"rt_virustotal": 0.5, "rt_metascan": 0.5, "fb_yara": 0.1, "fb_clamscan": 0.25},
	"ip":   {"rt_otx": 0.5, "rt_metascan": 0.5},
}

func TestSection(t *testing.T) {
	cases := []struct {
		name  string
		bins  map[string]any
		kind  string
		want  int
		found bool
	}{
		{"no bins", map[string]any{}, "hash", 0, false},
		{"weighted sum", map[string]any{"rt_virustotal": 80, "rt_metascan": 40}, "hash", 60, true},
		{"unknown answers are left out", map[string]any{"rt_virustotal": -1, "rt_metascan": 40}, "hash", 20, true},
		{"only unknown", map[string]any{"rt_virustotal": -1}, "hash", 0, false},
		{"clean answer counts", map[string]any{"rt_otx": 0}, "ip", 0, true},
		{"score bins are not inputs", map[string]any{"rt_virustotal": 100, "rt_score": 50}, "hash", 50, true},
		{"other sections ignored", map[string]any{"fb_yara": 100, "rt_virustotal": 20}, "hash", 10, true},
		{"missing weight is 0.1, as vortex", map[string]any{"rt_newprovider": 100}, "hash", 10, true},
		{"rounding", map[string]any{"fb_yara": 15}, "hash", 2, true},
		{"strings and floats", map[string]any{"rt_virustotal": "70", "rt_metascan": 30.0}, "hash", 50, true},
		{"capped at 100", map[string]any{"fb_clamscan": 100, "fb_x": 100, "fb_y": 1000}, "hash", 100, true},
	}
	for _, c := range cases {
		prefix := "rt"
		if c.name == "rounding" || c.name == "capped at 100" {
			prefix = "fb"
		}
		got, ok := Section(c.bins, c.kind, prefix, weights)
		if got != c.want || ok != c.found {
			t.Errorf("%s: Section = %d, %v; want %d, %v", c.name, got, ok, c.want, c.found)
		}
	}
}

func TestGlobal(t *testing.T) {
	cases := []struct {
		name string
		bins map[string]any
		want int
	}{
		{"unknown", map[string]any{}, Unknown},
		{"black list wins", map[string]any{"list_type": "black", "g_fb_score": 0}, Malicious},
		{"white list wins", map[string]any{"list_type": "White", "g_rt_score": 90}, Clean},
		{"highest section", map[string]any{"g_fb_score": 30, "g_rt_score": 70}, 70},
		{"unknown section left out", map[string]any{"g_fb_score": 30, "g_rt_score": -1}, 30},
		{"only a score bin", map[string]any{"score": 42}, 42},
		{"sections over the score bin", map[string]any{"score": 99, "g_fb_score": 10}, 10},
		{"clean section", map[string]any{"g_rt_score": 0}, 0},
		{"threat intelligence section", map[string]any{"g_fb_score": 10, "g_ti_score": 100}, 100},
		{"white list over threat intelligence", map[string]any{"list_type": "white", "g_ti_score": 100}, Clean},
	}
	for _, c := range cases {
		if got := Global(c.bins); got != c.want {
			t.Errorf("%s: Global = %d; want %d", c.name, got, c.want)
		}
	}
}

func TestForList(t *testing.T) {
	if got := ForList(map[string]any{"list_type": "black"}); got != Black {
		t.Errorf("black: %d", got)
	}
	if got := ForList(map[string]any{"list_type": "white", "g_rt_score": 80}); got != White {
		t.Errorf("white: %d", got)
	}
	if got := ForList(map[string]any{"g_rt_score": 80}); got != 80 {
		t.Errorf("scored: %d", got)
	}
}

// The vortex weights.yml (cookbook-rb-vortex malware_weights.yml.erb) loads.
func TestLoadWeights(t *testing.T) {
	path := filepath.Join(t.TempDir(), "weights.yml")
	data := "hash:\n  g_rt_score: 1\n  rt_virustotal: 0.5\nip:\n  rt_otx: 0.5\nurl:\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := LoadWeights(path)
	if err != nil {
		t.Fatal(err)
	}
	if w.Weight("hash", "rt_virustotal") != 0.5 || w.Weight("ip", "rt_otx") != 0.5 || w.Weight("url", "rt_x") != DefaultWeight {
		t.Errorf("weights: %v", w)
	}
	empty := filepath.Join(t.TempDir(), "empty.yml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if w, err := LoadWeights(empty); err != nil || len(w) != 0 {
		t.Errorf("empty file: %v, %v", w, err)
	}
}
