// Package api is the HTTP interface of redborder-reputation. It keeps the
// paths, fields and answers of the Java rb-reputation (/reputation/v1/malware).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/redBorder/redborder-reputation/internal/providers"
	"github.com/redBorder/redborder-reputation/internal/reputation"
)

// Prefix of every path.
const Prefix = "/reputation/v1/malware"

var (
	hashPattern = regexp.MustCompile(`^[A-Fa-f0-9]{32,256}$`)
	timePattern = regexp.MustCompile(`^(\d+)(MS|S|M|H|D)$`)
)

// Limits of the queries.
type Limits struct {
	DefaultTimeout time.Duration
	MaxTimeout     time.Duration
	MaxItems       int
}

// Server serves the API.
type Server struct {
	svc    *reputation.Service
	limits Limits
	log    *slog.Logger
	// background bounds the asynchronous queries.
	background context.Context
}

// New returns the API of a service. background is cancelled on shutdown.
func New(background context.Context, svc *reputation.Service, limits Limits, log *slog.Logger) *Server {
	return &Server{svc: svc, limits: limits, log: log, background: background}
}

// Handler returns the routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+Prefix+"/total", s.total)
	mux.HandleFunc("GET "+Prefix+"/total/{type}", s.total)
	mux.HandleFunc("GET "+Prefix+"/incremental", s.lastRelease)
	mux.HandleFunc("GET "+Prefix+"/incremental/{id}", s.incremental)
	mux.HandleFunc("GET "+Prefix+"/incremental/{id}/{type}", s.incremental)
	mux.HandleFunc("POST "+Prefix+"/status", s.status)
	mux.HandleFunc("POST "+Prefix+"/query", s.query)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { text(w, http.StatusOK, "ok") })
	return s.logRequests(mux)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.Info("request", "method", r.Method, "path", r.URL.Path, "client", clientIP(r),
			"status", rec.code, "duration", time.Since(start).Round(time.Millisecond))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.code = code
	r.ResponseWriter.WriteHeader(code)
}

func clientIP(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	return r.RemoteAddr
}

// kinds returns the kinds of a {type}: all of them without it, nil when it is
// not hash, ip or url.
func kinds(r *http.Request) []string {
	t := r.PathValue("type")
	if t == "" {
		return reputation.Kinds
	}
	if _, ok := reputation.Sets[t]; ok {
		return []string{t}
	}
	return nil
}

func (s *Server) total(w http.ResponseWriter, r *http.Request) {
	ks := kinds(r)
	if ks == nil {
		text(w, http.StatusNotFound, r.URL.Path)
		return
	}
	l, err := s.svc.Total(r.Context(), ks)
	if err != nil {
		s.fail(w, "total", err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) lastRelease(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"last_release": s.svc.Release()})
}

func (s *Server) incremental(w http.ResponseWriter, r *http.Request) {
	ks := kinds(r)
	if ks == nil {
		text(w, http.StatusNotFound, r.URL.Path)
		return
	}
	id := r.PathValue("id")
	l, err := s.svc.Incremental(r.Context(), id, ks)
	if errors.Is(err, reputation.ErrUnknownRelease) {
		text(w, http.StatusNotFound, id+" Not found!")
		return
	}
	if err != nil {
		s.fail(w, "incremental", err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	hash, _ := body["hash"].(string)
	if err != nil || hash == "" {
		text(w, http.StatusBadRequest, "ERROR in arguments")
		return
	}
	finish, err := s.svc.Status(r.Context(), hash)
	if err != nil {
		s.fail(w, "status", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hash": hash, "finish": finish})
}

func (s *Server) query(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		text(w, http.StatusBadRequest, "Body is not a JSON object")
		return
	}
	items, msg := parseItems(body)
	if msg == "" && len(items) > s.limits.MaxItems {
		msg = fmt.Sprintf("Too many keys: at most %d", s.limits.MaxItems)
	}
	if msg != "" {
		text(w, http.StatusBadRequest, msg)
		return
	}
	opt := reputation.Options{Process: reputation.Agile}
	if v, ok := body["process"]; ok {
		switch p := strings.ToLower(fmt.Sprint(v)); p {
		case reputation.Agile, reputation.Complete:
			opt.Process = p
		default:
			text(w, http.StatusBadRequest, `Param "process" must be agile or complete`)
			return
		}
	}
	if v, ok := body["response"]; ok {
		switch strings.ToLower(fmt.Sprint(v)) {
		case "simple":
		case "verbose":
			opt.Verbose = true
		default:
			text(w, http.StatusBadRequest, `Param "response" must be simple or verbose`)
			return
		}
	}
	async := false
	if v, ok := body["http"]; ok {
		switch strings.ToLower(fmt.Sprint(v)) {
		case "synchronous":
		case "asynchronous":
			async = true
		default:
			text(w, http.StatusBadRequest, `Param "http" must be synchronous or asynchronous`)
			return
		}
	}
	timeout := s.limits.DefaultTimeout
	if v, ok := body["timeout"]; ok {
		d, ok := parseTimeout(fmt.Sprint(v))
		if !ok {
			text(w, http.StatusBadRequest, `Param "timeout" must be a number and a unit (MS, S, M, H or D), as 30S`)
			return
		}
		timeout = d
	}
	if timeout > s.limits.MaxTimeout {
		timeout = s.limits.MaxTimeout
	}
	if async {
		go func() {
			ctx, cancel := context.WithTimeout(s.background, s.limits.MaxTimeout)
			defer cancel()
			s.svc.Query(ctx, items, opt)
		}()
		text(w, http.StatusOK, "Petition completed!")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	writeJSON(w, http.StatusOK, s.svc.Query(ctx, items, opt))
}

// parseItems reads the hash, ip and url fields (a string or a list of them).
// The message is not empty when they are not valid.
func parseItems(body map[string]any) ([]reputation.Item, string) {
	var items []reputation.Item
	found := false
	for _, kind := range reputation.Kinds {
		v, ok := body[kind]
		if !ok {
			continue
		}
		found = true
		var values []string
		switch x := v.(type) {
		case string:
			values = []string{x}
		case []any:
			for _, e := range x {
				s, ok := e.(string)
				if !ok {
					return nil, fmt.Sprintf("Param %q must be a string or a list of strings", kind)
				}
				values = append(values, s)
			}
		default:
			return nil, fmt.Sprintf("Param %q must be a string or a list of strings", kind)
		}
		if len(values) == 0 {
			return nil, fmt.Sprintf("Param %q cannot be empty", kind)
		}
		for _, value := range values {
			value = strings.TrimSpace(value)
			if value == "" {
				return nil, fmt.Sprintf("Param %q cannot be empty", kind)
			}
			switch kind {
			case providers.Hash:
				if !hashPattern.MatchString(value) {
					return nil, "Hash param malformed. It must consist of 32 to 256 hexadecimal characters"
				}
				value = strings.ToLower(value)
			case providers.IP:
				addr, err := netip.ParseAddr(value)
				if err != nil {
					return nil, "IP param malformed. It must be an IPv4 or IPv6 address"
				}
				value = addr.Unmap().String()
			}
			items = append(items, reputation.Item{Kind: kind, Value: value})
		}
	}
	if !found {
		return nil, `Param "hash", "ip", or "url" not found!`
	}
	return items, ""
}

// parseTimeout reads the timeouts of the Java service: 60S, 2M, 1H, 1D, and
// also 500MS.
func parseTimeout(v string) (time.Duration, bool) {
	m := timePattern.FindStringSubmatch(strings.ToUpper(strings.TrimSpace(v)))
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	unit := map[string]time.Duration{"MS": time.Millisecond, "S": time.Second, "M": time.Minute, "H": time.Hour, "D": 24 * time.Hour}[m[2]]
	return time.Duration(n) * unit, true
}

func readBody(r *http.Request) (map[string]any, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if len(strings.TrimSpace(string(data))) == 0 {
		return body, nil
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, err
	}
	return body, nil
}

func (s *Server) fail(w http.ResponseWriter, what string, err error) {
	s.log.Error("request failed", "operation", what, "error", err)
	text(w, http.StatusServiceUnavailable, "Reputation data is not available")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func text(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, msg)
}
