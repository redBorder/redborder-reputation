// redborder-reputation serves the reputation (score) of hashes, ips and urls
// to the redborder sensors, from the aerospike score sets and the online
// reputation providers. It replaces the Java rb-reputation with the same API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/redBorder/redborder-reputation/internal/api"
	"github.com/redBorder/redborder-reputation/internal/config"
	"github.com/redBorder/redborder-reputation/internal/providers"
	"github.com/redBorder/redborder-reputation/internal/reputation"
	"github.com/redBorder/redborder-reputation/internal/score"
	"github.com/redBorder/redborder-reputation/internal/store"
)

var (
	version   = "dev"
	gitCommit = "unknown"
)

func main() {
	path := flag.String("config", "/etc/redborder-reputation/config.yml", "configuration file")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("redborder-reputation %s (%s)\n", version, gitCommit)
		return
	}
	if err := run(*path); err != nil {
		fmt.Fprintln(os.Stderr, "redborder-reputation:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level(cfg.LogLevel)}))
	log.Info("starting", "version", version, "listen", strings.Join(cfg.Listen, ","), "aerospike", strings.Join(cfg.Aerospike.Hosts, ","))

	st, err := store.NewAerospike(cfg.Aerospike.Hosts, cfg.Aerospike.Namespace, cfg.Aerospike.Timeout)
	if err != nil {
		return fmt.Errorf("aerospike: %w", err)
	}
	defer st.Close()

	provs, err := buildProviders(cfg.Providers)
	if err != nil {
		return err
	}
	for _, p := range provs {
		log.Info("provider enabled", "provider", p.Name())
	}

	svc := reputation.New(st, provs, loadWeights(cfg.WeightsFile, log), reputation.Config{
		CacheTTL:        cfg.Cache.TTL,
		CacheMaxEntries: cfg.Cache.MaxEntries,
		Concurrency:     cfg.Providers.Concurrency,
		Recheck:         cfg.Query.Recheck,
		MaxAge:          cfg.Lists.MaxAge,
		Overlap:         cfg.Lists.Overlap,
	}, log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Handler: api.New(ctx, svc, api.Limits{
			DefaultTimeout: cfg.Query.DefaultTimeout,
			MaxTimeout:     cfg.Query.MaxTimeout,
			MaxItems:       cfg.Query.MaxItems,
		}, log).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      cfg.Query.MaxTimeout + 30*time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			log.Info("reloading the weights", "file", cfg.WeightsFile)
			svc.SetWeights(loadWeights(cfg.WeightsFile, log))
		}
	}()

	// One listener per address: the managers listen only in localhost and the
	// sync network, not in the management one
	listeners := make([]net.Listener, 0, len(cfg.Listen))
	for _, addr := range cfg.Listen {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			for _, o := range listeners {
				_ = o.Close()
			}
			return fmt.Errorf("listen %s: %w", addr, err)
		}
		listeners = append(listeners, l)
	}
	errc := make(chan error, len(listeners))
	for _, l := range listeners {
		go func() { errc <- srv.Serve(l) }()
	}
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("stopping")
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}
	return nil
}

func buildProviders(c config.Providers) ([]providers.Provider, error) {
	client, err := providers.NewHTTPClient(c.Proxy, c.Timeout)
	if err != nil {
		return nil, err
	}
	var out []providers.Provider
	if c.VirusTotal.APIKey != "" {
		out = append(out, &providers.VirusTotal{Client: client, BaseURL: "https://www.virustotal.com", APIKey: c.VirusTotal.APIKey})
	}
	if c.MetaDefender.APIKey != "" {
		out = append(out, &providers.MetaDefender{Client: client, BaseURL: "https://api.metadefender.com", APIKey: c.MetaDefender.APIKey})
	}
	if c.OTX.Enabled {
		out = append(out, &providers.OTX{Client: client, BaseURL: "https://otx.alienvault.com", APIKey: c.OTX.APIKey, ScorePerPulse: c.OTX.ScorePerPulse})
	}
	return out, nil
}

// loadWeights reads the weights file. Without it every bin counts with the
// default weight, as in vortex.
func loadWeights(path string, log *slog.Logger) score.Weights {
	w, err := score.LoadWeights(path)
	if err != nil {
		log.Warn("cannot read the weights, using the default weight", "file", path, "error", err)
		return score.Weights{}
	}
	return w
}

func level(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}
