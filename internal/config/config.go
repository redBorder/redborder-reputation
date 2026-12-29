// Package config loads the YAML configuration of redborder-reputation.
package config

import (
	"fmt"
	"os"
	"slices"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the whole configuration file (/etc/redborder-reputation/config.yml).
type Config struct {
	Listen      Addrs     `yaml:"listen"`
	LogLevel    string    `yaml:"log_level"`
	WeightsFile string    `yaml:"weights_file"`
	Aerospike   Aerospike `yaml:"aerospike"`
	Cache       Cache     `yaml:"cache"`
	Query       Query     `yaml:"query"`
	Lists       Lists     `yaml:"lists"`
	Providers   Providers `yaml:"providers"`
}

// Addrs are the addresses the api listens on: one ("0.0.0.0:7777") or a list
// (["127.0.0.1:7777", "10.0.0.1:7777"]), to listen only in some networks.
type Addrs []string

// UnmarshalYAML takes a single address or a list of them.
func (a *Addrs) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var s string
		if err := n.Decode(&s); err != nil {
			return err
		}
		*a = Addrs{s}
		return nil
	}
	var l []string
	if err := n.Decode(&l); err != nil {
		return err
	}
	*a = l
	return nil
}

// Aerospike is the connection to the cluster that keeps the scores.
type Aerospike struct {
	Hosts     []string      `yaml:"hosts"`
	Namespace string        `yaml:"namespace"`
	Timeout   time.Duration `yaml:"timeout"`
}

// Cache is the in-memory cache of score records.
type Cache struct {
	TTL        time.Duration `yaml:"ttl"`
	MaxEntries int           `yaml:"max_entries"`
}

// Query limits the /query requests.
type Query struct {
	// DefaultTimeout is used when the request has no timeout.
	DefaultTimeout time.Duration `yaml:"default_timeout"`
	// MaxTimeout caps the timeout of a request (and of an asynchronous one).
	MaxTimeout time.Duration `yaml:"max_timeout"`
	// MaxItems is the most keys (hash, ip, url) in one request.
	MaxItems int `yaml:"max_items"`
	// Recheck is how long the online providers' answer for a key is kept
	// before an agile query asks them again.
	Recheck time.Duration `yaml:"recheck"`
}

// Lists configures /total and /incremental.
type Lists struct {
	// MaxAge is the oldest release an incremental request may start from.
	// An older one gets 404, and the client does a full sync.
	MaxAge time.Duration `yaml:"max_age"`
	// Overlap is subtracted from the release, to cover the clock skew
	// between the managers and the writes in flight during the last scan.
	Overlap time.Duration `yaml:"overlap"`
}

// Providers configures the online reputation services.
type Providers struct {
	Concurrency  int           `yaml:"concurrency"`
	Timeout      time.Duration `yaml:"timeout"`
	Proxy        string        `yaml:"proxy"`
	OTX          OTX           `yaml:"otx"`
	VirusTotal   APIKey        `yaml:"virustotal"`
	MetaDefender APIKey        `yaml:"metadefender"`
}

// OTX is AlienVault OTX (ip only).
type OTX struct {
	Enabled bool   `yaml:"enabled"`
	APIKey  string `yaml:"api_key"`
	// ScorePerPulse turns the number of OTX pulses of an ip into a 0..100 score.
	ScorePerPulse int `yaml:"score_per_pulse"`
}

// APIKey is a provider that is enabled when it has a key.
type APIKey struct {
	APIKey string `yaml:"api_key"`
}

// Default returns the configuration used for every missing value.
func Default() Config {
	return Config{
		Listen:      Addrs{"0.0.0.0:7777"},
		LogLevel:    "info",
		WeightsFile: "/etc/redborder-reputation/weights.yml",
		Aerospike: Aerospike{
			Hosts:     []string{"127.0.0.1:3000"},
			Namespace: "malware",
			Timeout:   time.Second,
		},
		Cache: Cache{TTL: 2 * time.Minute, MaxEntries: 100000},
		Query: Query{
			DefaultTimeout: 30 * time.Second,
			MaxTimeout:     5 * time.Minute,
			MaxItems:       100,
			Recheck:        7 * 24 * time.Hour,
		},
		Lists: Lists{MaxAge: 24 * time.Hour, Overlap: time.Minute},
		Providers: Providers{
			Concurrency: 16,
			Timeout:     20 * time.Second,
			OTX:         OTX{Enabled: true, ScorePerPulse: 10},
		},
	}
}

// Load reads the file over the defaults and checks it.
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, cfg.Validate()
}

// Validate checks the values that would break the service.
func (c Config) Validate() error {
	switch {
	case len(c.Listen) == 0 || slices.Contains(c.Listen, ""):
		return fmt.Errorf("listen is empty")
	case len(c.Aerospike.Hosts) == 0:
		return fmt.Errorf("aerospike.hosts is empty")
	case c.Aerospike.Namespace == "":
		return fmt.Errorf("aerospike.namespace is empty")
	case c.Query.DefaultTimeout <= 0 || c.Query.MaxTimeout < c.Query.DefaultTimeout:
		return fmt.Errorf("query.default_timeout must be > 0 and <= query.max_timeout")
	case c.Query.MaxItems <= 0:
		return fmt.Errorf("query.max_items must be > 0")
	case c.Lists.MaxAge <= 0 || c.Lists.Overlap < 0:
		return fmt.Errorf("lists.max_age must be > 0 and lists.overlap >= 0")
	case c.Providers.Concurrency <= 0 || c.Providers.Timeout <= 0:
		return fmt.Errorf("providers.concurrency and providers.timeout must be > 0")
	case c.Providers.OTX.ScorePerPulse < 0:
		return fmt.Errorf("providers.otx.score_per_pulse must be >= 0")
	}
	return nil
}
