// Package score computes the reputation score of a record of the
// hashScores, urlScores or ipScores sets, with the same rules as the file
// loaders of redborder-vortex (plugins/malware.py), so that every writer of
// the sets gives the same result.
//
// A record has one section per kind of analysis, each with its own bins:
//
//	fb_<loader>    file loaders (vortex)  -> g_fb_score
//	rt_<provider>  online providers       -> g_rt_score
//	sb_<sandbox>   sandboxes              -> g_sb_score
//	ti_<source>    threat intelligence    -> g_ti_score
//	               feeds of the webui (UpdateThreatIntelJob writes both)
//
// A section score is round(sum of bin * weight) over its bins with a value
// > 0; a missing weight counts as 0.1, as in vortex. The global score is 100
// for list_type black, 0 for list_type white, and otherwise the highest
// section score. A record with no section and no list keeps the score it has,
// or -1 (unknown).
package score

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Score values.
const (
	Unknown   = -1 // not analysed
	White     = -2 // list_type white, only in the lists (total, incremental)
	Black     = -3 // list_type black, only in the lists
	Malicious = 100
	Clean     = 0
)

// DefaultWeight is the weight of a bin that is not in the weights file.
const DefaultWeight = 0.1

// Sections are the bin prefixes of the sections, in their g_<prefix>_score order.
var Sections = []string{"fb", "rt", "sb", "ti"}

// Weights holds the weight of each bin, by kind (hash, ip, url).
type Weights map[string]map[string]float64

// LoadWeights reads a weights file in the format of vortex's weights.yml.
// An empty file gives no weights (every bin counts with DefaultWeight).
func LoadWeights(path string) (Weights, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	w := Weights{}
	if err := yaml.Unmarshal(data, &w); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return w, nil
}

// Weight returns the weight of a bin for a kind.
func (w Weights) Weight(kind, bin string) float64 {
	if v, ok := w[kind][bin]; ok {
		return v
	}
	return DefaultWeight
}

// SectionBin returns the name of the score bin of a section (g_rt_score).
func SectionBin(prefix string) string { return "g_" + prefix + "_score" }

// Section computes a section score from its bins. ok is false when the
// record has no bin of that section with a value >= 0.
func Section(bins map[string]any, kind, prefix string, w Weights) (score int, ok bool) {
	sum := 0.0
	for name, value := range bins {
		if !strings.HasPrefix(name, prefix+"_") || strings.Contains(name, "score") {
			continue
		}
		v, isNum := Number(value)
		if !isNum || v < 0 {
			continue
		}
		ok = true
		if v > 0 {
			sum += v * w.Weight(kind, name)
		}
	}
	return clamp(int(math.Round(sum))), ok
}

// Global computes the score of a record from its list and its section scores.
func Global(bins map[string]any) int {
	switch ListType(bins) {
	case "black":
		return Malicious
	case "white":
		return Clean
	}
	best, found := Unknown, false
	for _, prefix := range Sections {
		if v, ok := Number(bins[SectionBin(prefix)]); ok && v >= 0 {
			found = true
			if int(v) > best {
				best = int(v)
			}
		}
	}
	if found {
		return clamp(best)
	}
	if v, ok := Number(bins["score"]); ok {
		return int(v)
	}
	return Unknown
}

// ForList is the score of a record in /total and /incremental: the lists
// keep the legacy values -3 (black) and -2 (white).
func ForList(bins map[string]any) int {
	switch ListType(bins) {
	case "black":
		return Black
	case "white":
		return White
	}
	return Global(bins)
}

// ListType returns the list_type bin (black, white or "").
func ListType(bins map[string]any) string {
	s, _ := bins["list_type"].(string)
	return strings.ToLower(strings.TrimSpace(s))
}

// Number reads a numeric bin (aerospike gives int, int64 or float64; old
// writers may have stored strings).
func Number(value any) (float64, bool) {
	switch v := value.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case int32:
		return float64(v), true
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f, err == nil
	}
	return 0, false
}

func clamp(v int) int {
	if v > Malicious {
		return Malicious
	}
	return v
}
