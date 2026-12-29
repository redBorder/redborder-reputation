package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func load(t *testing.T, yml string) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestListenOneAddress(t *testing.T) {
	cfg, err := load(t, "listen: 10.0.0.1:7777\n")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Listen, Addrs{"10.0.0.1:7777"}) {
		t.Fatalf("listen = %v", cfg.Listen)
	}
}

func TestListenList(t *testing.T) {
	cfg, err := load(t, "listen:\n  - 127.0.0.1:7777\n  - 10.0.0.1:7777\n")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Listen, Addrs{"127.0.0.1:7777", "10.0.0.1:7777"}) {
		t.Fatalf("listen = %v", cfg.Listen)
	}
}

func TestListenDefault(t *testing.T) {
	cfg, err := load(t, "log_level: info\n")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Listen, Addrs{"0.0.0.0:7777"}) {
		t.Fatalf("listen = %v", cfg.Listen)
	}
}

func TestListenEmpty(t *testing.T) {
	if _, err := load(t, "listen: []\n"); err == nil {
		t.Fatal("an empty list must fail")
	}
	if _, err := load(t, "listen:\n  - 127.0.0.1:7777\n  - \"\"\n"); err == nil {
		t.Fatal("an empty address must fail")
	}
}
