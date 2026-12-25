// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/rs/zerolog"

	"github.com/raihankhan/kubelium/internal/kubernetes"
)

// API serves identity lookups and the change stream.
//
// It is a read-only surface: every route is GET, and nothing here mutates the
// cache or the cluster. A panic in a handler returns a JSON 500 rather than
// killing the process, matching the sensor's status API.
type API struct {
	svc *Service
	log zerolog.Logger
	mux *http.ServeMux
}

// NewAPI builds the HTTP handler.
func NewAPI(svc *Service, log zerolog.Logger) *API {
	a := &API{svc: svc, log: log, mux: http.NewServeMux()}

	a.mux.HandleFunc("GET /v1/identity/pod", a.handlePod)
	a.mux.HandleFunc("GET /v1/identity/container", a.handleContainer)
	a.mux.HandleFunc("GET /v1/identity/ip", a.handleIP)
	a.mux.HandleFunc("GET /v1/identity/service", a.handleService)
	a.mux.HandleFunc("GET /v1/identity/service/pods", a.handleServicePods)
	a.mux.HandleFunc("GET /v1/identity/changes", a.handleChanges)
	a.mux.HandleFunc("GET /v1/status", a.handleStatus)
	a.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	a.mux.HandleFunc("GET /readyz", a.handleReady)

	return a
}

// Handler returns the mux wrapped in panic recovery.
func (a *API) Handler() http.Handler { return a.recoverPanic(a.mux) }

// recoverPanic keeps a nonessential surface from crashing the process.
func (a *API) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				a.log.Error().Interface("panic", rec).
					Str("path", r.URL.Path).Msg("identity api panic recovered")
				writeJSON(w, http.StatusInternalServerError,
					map[string]string{"error": "internal error"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (a *API) handlePod(w http.ResponseWriter, r *http.Request) {
	uid := r.URL.Query().Get("uid")
	if uid == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "uid is required"})
		return
	}

	id := a.svc.LookupByPodUID(uid)
	if id.PodUID == "" {
		// A miss before the initial sync means "not yet seen", not "absent".
		// Reporting 404 unconditionally would make a consumer treat a
		// not-yet-synced Pod as permanently unknown.
		status := http.StatusNotFound
		if !a.svc.Synced() {
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, map[string]any{
			"error":  "not found",
			"synced": a.svc.Synced(),
		})
		return
	}
	writeJSON(w, http.StatusOK, id)
}

func (a *API) handleContainer(w http.ResponseWriter, r *http.Request) {
	cid := r.URL.Query().Get("id")
	if cid == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id is required"})
		return
	}

	id := a.svc.LookupByContainerID(cid)
	if id.PodUID == "" {
		status := http.StatusNotFound
		if !a.svc.Synced() {
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, map[string]any{"error": "not found", "synced": a.svc.Synced()})
		return
	}
	writeJSON(w, http.StatusOK, id)
}

// handleIP resolves a Pod IP at an observation time.
//
// The time is REQUIRED. An IP is reused across Pods, so resolving without the
// observation time can attribute a flow to the wrong Pod. Accepting a missing
// time and defaulting to now would make that bug reachable from a client.
func (a *API) handleIP(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ip is required"})
		return
	}

	raw := r.URL.Query().Get("at")
	if raw == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "at is required (RFC3339 or unix nanos): an IP is reused " +
				"across Pods, so resolving without the observation time can " +
				"attribute a flow to the wrong Pod",
		})
		return
	}

	at, err := parseTime(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	id, err := a.svc.LookupByIP(ip, at)
	switch {
	case errors.Is(err, kubernetes.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error":  "no Pod had this IP at that time",
			"synced": a.svc.Synced(),
		})
	case errors.Is(err, kubernetes.ErrAmbiguous):
		// Ambiguity is a real answer, not a failure: several Pods matched and
		// guessing would fabricate an attribution (PLAN.md §3.4).
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "ambiguous: multiple Pods matched this IP at that time",
		})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusOK, id)
	}
}

func (a *API) handleService(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ip is required"})
		return
	}

	svc, err := a.svc.ServiceForIP(ip)
	switch {
	case errors.Is(err, kubernetes.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no Service has this ClusterIP"})
	case errors.Is(err, kubernetes.ErrAmbiguous):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "ambiguous ClusterIP"})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusOK, svc)
	}
}

func (a *API) handleServicePods(w http.ResponseWriter, r *http.Request) {
	ns := r.URL.Query().Get("namespace")
	name := r.URL.Query().Get("name")
	if ns == "" || name == "" {
		writeJSON(w, http.StatusBadRequest,
			map[string]string{"error": "namespace and name are required"})
		return
	}

	uids := a.svc.ServiceBackingPods(ns, name)
	if uids == nil {
		uids = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"podUIDs": uids})
}

// handleChanges streams identity changes as NDJSON.
//
// The first frame is a FULL SNAPSHOT, not a stats summary. It previously
// carried only counters, so a consumer joining after the informer's initial
// LIST received no entities at all and could not tell "the cluster is empty"
// from "I joined late" -- it would render a confident, empty topology. Every
// reconnect is such a join, so this was the normal path, not an edge case.
//
// The order is Subscribe-then-Snapshot: every change published from that
// instant is queued, and the snapshot's Sequence tells the consumer which
// queued changes it already reflects. A consumer applies only changes with a
// strictly greater sequence.
//
// A subscriber that falls behind is disconnected: the stream ends with an
// explicit resync frame, so the consumer knows to reconnect rather than
// silently missing a deletion and keeping a stale entity forever.
func (a *API) handleChanges(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError,
			map[string]string{"error": "streaming unsupported"})
		return
	}

	// Subscribe BEFORE the snapshot. The reverse order loses every change
	// published between the two calls, with nothing to detect it.
	ch, cancel, err := a.svc.Subscribe()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	defer cancel()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)

	snap := a.svc.Snapshot()
	if err := enc.Encode(map[string]any{
		"kind":       "snapshot",
		"sequence":   snap.Sequence,
		"synced":     snap.Synced,
		"pods":       snap.Pods,
		"identities": snap.Identities,
		"services":   snap.Services,
		"endpoints":  snap.Endpoints,
		"at":         snap.At,
	}); err != nil {
		return
	}
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case c, open := <-ch:
			if !open {
				// The service disconnected this subscriber for falling behind.
				// Say so explicitly, so the client resyncs.
				_ = enc.Encode(map[string]any{
					"kind":  "resync",
					"error": "subscriber fell behind; reconnect to resync",
				})
				flusher.Flush()
				return
			}
			// A change at or below the snapshot's sequence is already reflected
			// in it; re-applying it would be harmless for these idempotent
			// objects but would double-count a consumer that counts.
			if c.Sequence <= snap.Sequence {
				continue
			}
			if err := enc.Encode(c); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (a *API) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.svc.Stats())
}

// handleReady reports not-ready until the initial informer sync completes.
//
// Returning ready before sync would let a consumer treat every lookup miss as
// authoritative, which turns "not yet seen" into "does not exist".
func (a *API) handleReady(w http.ResponseWriter, _ *http.Request) {
	if !a.svc.Synced() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not synced\n"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready\n"))
}

// parseTime accepts RFC3339 or unix nanoseconds.
func parseTime(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(0, n).UTC(), nil
	}
	return time.Time{}, errors.New("at must be RFC3339 or unix nanoseconds")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
