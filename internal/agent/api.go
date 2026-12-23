// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// APIServer exposes read-only sensor state over a unix socket.
//
// The socket is created with mode 0600 so only the sensor's own user can read
// it, and only GET endpoints are registered: the API is a status surface, never
// a control plane. Nothing here can change what the kernel programs do.
type APIServer struct {
	srv   *http.Server
	ln    net.Listener
	log   zerolog.Logger
	path  string
	agent *Agent

	mu     sync.Mutex
	closed bool
}

// NewAPIServer starts a read-only API server on a unix socket.
//
// A stale socket file from a previous run is removed first; a live socket would
// mean another sensor is already listening, and that is an error rather than
// something to overwrite.
func NewAPIServer(a *Agent, path string, log zerolog.Logger) (*APIServer, error) {
	if path == "" {
		return nil, errors.New("socket path must not be empty")
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create socket directory: %w", err)
	}

	// Refuse to steal a socket that is still being served.
	if _, err := os.Stat(path); err == nil {
		conn, dialErr := net.DialTimeout("unix", path, 250*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("socket %s is already in use by a running sensor", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale socket %s: %w", path, err)
		}
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", path, err)
	}

	// Restrict the socket to the sensor's user. The default umask would leave
	// it group/world readable, which would expose process and network detail.
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("restrict socket permissions: %w", err)
	}

	s := &APIServer{
		ln:    ln,
		log:   log,
		path:  path,
		agent: a,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.handleStatus)
	mux.HandleFunc("GET /v1/capabilities", s.handleCapabilities)
	mux.HandleFunc("GET /v1/flows", s.handleFlows)
	mux.HandleFunc("GET /v1/flows/stream", s.handleFlowStream)
	mux.HandleFunc("GET /healthz", s.handleHealth)

	s.srv = &http.Server{
		// recoverPanic wraps the mux: a panic while assembling status must not
		// take down the sensor's only observability path. The sensor must never
		// crash repeatedly because a nonessential surface failed
		// (PLAN.md §23).
		Handler:           s.recoverPanic(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		// Bound request bodies even though every endpoint is GET-only.
		MaxHeaderBytes: 8 << 10,
	}

	return s, nil
}

// recoverPanic converts a handler panic into a 500 response.
//
// Without this, a single bad status query would kill the goroutine and the
// client would see a bare EOF with no diagnostic.
func (s *APIServer) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error().
					Interface("panic", rec).
					Str("path", r.URL.Path).
					Msg("panic in status API handler")
				writeJSON(w, http.StatusInternalServerError, map[string]string{
					"error": "internal error assembling status",
				})
			}
		}()

		next.ServeHTTP(w, r)
	})
}

// Serve runs the API server until ctx is cancelled.
func (s *APIServer) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutdownCtx)
	}()

	err := s.srv.Serve(s.ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *APIServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.agent.Status()
	writeJSON(w, http.StatusOK, st)
}

func (s *APIServer) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.agent.Status().Capabilities)
}

func (s *APIServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// Close shuts the server down and removes the socket file.
func (s *APIServer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.closed = true

	err := s.srv.Close()

	if rmErr := os.Remove(s.path); rmErr != nil && !os.IsNotExist(rmErr) {
		if err == nil {
			err = fmt.Errorf("remove socket %s: %w", s.path, rmErr)
		}
	}

	return err
}

// APIClient reads sensor state over the unix socket.
type APIClient struct {
	http *http.Client
	path string
}

// NewAPIClient returns a client for the sensor socket at path.
func NewAPIClient(path string) *APIClient {
	return &APIClient{
		path: path,
		http: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", path)
				},
				// One socket, no pooling: a stale pooled connection would
				// silently fail after a sensor restart.
				DisableKeepAlives: true,
			},
		},
	}
}

// ErrNoDaemon means no sensor is listening on the configured socket.
var ErrNoDaemon = errors.New("no running kubelium sensor found")

// Status fetches the sensor's status.
func (c *APIClient) Status(ctx context.Context) (*Status, error) {
	var st Status
	if err := c.get(ctx, "/v1/status", &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Capabilities fetches the sensor's capability record.
func (c *APIClient) Capabilities(ctx context.Context) (map[string]any, error) {
	var caps map[string]any
	if err := c.get(ctx, "/v1/capabilities", &caps); err != nil {
		return nil, err
	}
	return caps, nil
}

func (c *APIClient) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://kubelium"+path, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		if isNoDaemon(err) {
			return fmt.Errorf("%w at %s", ErrNoDaemon, c.path)
		}
		return fmt.Errorf("query sensor: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sensor returned HTTP %d", resp.StatusCode)
	}

	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	return nil
}

// isNoDaemon distinguishes "no sensor is running" from a real transport error,
// so the CLI can give an actionable message instead of a raw dial error.
func isNoDaemon(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	return os.IsNotExist(err)
}
