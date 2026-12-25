// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/raihankhan/kubelium/internal/events"
	"github.com/raihankhan/kubelium/internal/exporter"
	"github.com/raihankhan/kubelium/internal/flow"
	"github.com/raihankhan/kubelium/internal/process"
)

// FlowRecord is the exported shape of an aggregated flow.
//
// This is a STABLE wire schema: consumers depend on it, so fields are only
// added, never renamed or removed (PLAN.md §27.19).
//
// The kernel socket cookie NEVER appears here. It is an in-kernel correlation
// key, only unique within a boot, and is replaced by the opaque FlowID
// (PLAN.md §6.4).
type FlowRecord struct {
	FlowID    string `json:"flowId"`
	State     string `json:"state"`
	Direction string `json:"direction,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Family    string `json:"family,omitempty"`

	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`

	FirstSeen string `json:"firstSeen"`
	LastSeen  string `json:"lastSeen"`

	ObservationCount uint64   `json:"observationCount"`
	StatesSeen       []string `json:"statesSeen,omitempty"`

	Process        events.ProcessIdentity `json:"process"`
	CgroupID       uint64                 `json:"cgroupId,omitempty"`
	NetnsInum      uint32                 `json:"netnsInum,omitempty"`
	IdentityStatus string                 `json:"identityStatus"`

	// Truncated marks a flow evicted before its lifecycle completed, so the
	// terminal record is incomplete. See exporter.Record.Truncated.
	Truncated bool `json:"truncated,omitempty"`
}

// toFlowRecord converts an internal flow to its exported form.
func toFlowRecord(f *flow.Flow) FlowRecord {
	rec := FlowRecord{
		FlowID:           f.FlowID,
		State:            string(f.State),
		Direction:        f.Direction,
		Protocol:         protocolName(f.Protocol),
		Family:           familyName(f.Family),
		FirstSeen:        f.FirstSeen.UTC().Format(time.RFC3339Nano),
		LastSeen:         f.LastSeen.UTC().Format(time.RFC3339Nano),
		ObservationCount: f.ObservationCount,
		CgroupID:         f.CgroupID,
		NetnsInum:        f.NetnsInum,
		Process:          f.Process,
		IdentityStatus:   string(f.IdentityStatus),
		Truncated:        f.Truncated,
	}

	if !f.Source.IsZero() {
		rec.Source = f.Source.String()
	}
	if !f.Dest.IsZero() {
		rec.Destination = f.Dest.String()
	}

	for _, s := range f.StatesSeen {
		rec.StatesSeen = append(rec.StatesSeen, s.String())
	}

	return rec
}

func protocolName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	default:
		return ""
	}
}

func familyName(f uint16) string {
	switch f {
	case events.AFInet:
		return "ipv4"
	case events.AFInet6:
		return "ipv6"
	default:
		return ""
	}
}

// buildFlowRecord converts an aggregated flow into an exportable record.
//
// The flow record carries the SAME enrichment as a raw observation: process
// resolution, container identity and Kubernetes attribution. This is not
// decoration. The flow record is the primary export when the raw stream is
// disabled, so a flow record without attribution would silently drop the
// container and Pod identity that is the sensor's entire purpose.
//
// Enrichment is best-effort throughout: an unavailable Kubernetes API or an
// unrecognised cgroup layout yields a PARTIAL identity, never a wrong one and
// never a dropped record (PLAN.md §3.4, §9).
func (a *Agent) buildFlowRecord(f *flow.Flow) *exporter.Record {
	if f == nil {
		return nil
	}

	rec := toFlowRecord(f)

	out := &exporter.Record{
		EventID:   rec.FlowID,
		EventType: "flow",
		Timestamp: rec.LastSeen,
		// FirstSeen is what lets a downstream window place a replayed record in
		// the right bucket. Without it, a record delivered twice after a
		// reconnect is indistinguishable from a fresh observation and the window
		// double-counts it.
		FirstSeen:          rec.FirstSeen,
		ClusterID:          a.clusterID,
		HostID:             a.hostID,
		NodeName:           a.nodeName,
		BootID:             a.bootID,
		Process:            rec.Process,
		Source:             rec.Source,
		Destination:        rec.Destination,
		Protocol:           rec.Protocol,
		Family:             rec.Family,
		Direction:          rec.Direction,
		State:              rec.State,
		IdentityStatus:     rec.IdentityStatus,
		IdentityConfidence: string(rec.IdentityStatus),
		ObservationCount:   rec.ObservationCount,
		StatesSeen:         rec.StatesSeen,
		Truncated:          rec.Truncated,
	}

	// Resolve the process identity through procfs, exactly as the raw path
	// does. The kernel fields on the flow are the starting point; procfs adds
	// the executable path and cgroup path that container resolution needs.
	ident := rec.Process
	status := events.IdentityStatus(rec.IdentityStatus)
	method := "kernel"

	if ident.StartBoottime != 0 {
		resolved, err := a.tracker.Resolve(ident.PID, ident.StartBoottime)
		switch {
		case err == nil:
			ident = *resolved
			status = events.IdentityResolved
			method = "kernel+procfs"
			if ident.ExePath == "" {
				status = events.IdentityPartial
				method = "kernel+procfs(no-exe)"
			}
			a.metrics.ProcessResolves.WithLabelValues("resolved").Inc()
		case errors.Is(err, process.ErrProcessGone):
			status = events.IdentityPartial
			method = "kernel"
			a.metrics.ProcessResolves.WithLabelValues("gone").Inc()
		case errors.Is(err, process.ErrStartTimeMismatch):
			// PID reuse: the PID now belongs to a different process, so the
			// kernel fields stand alone rather than being replaced by a lookup
			// that could describe the wrong process.
			status = events.IdentityUnresolved
			method = "pid-reuse-detected"
			a.metrics.ProcessResolves.WithLabelValues("pid_reuse").Inc()
		default:
			status = events.IdentityPartial
			method = "kernel"
			a.metrics.ProcessResolves.WithLabelValues("error").Inc()
		}
	}

	out.Process = ident
	out.IdentityStatus = string(status)
	out.ResolutionMethod = method

	a.enrichIdentity(out, ident, &status, &method)

	return out
}

// handleFlows serves the current flow table.
func (s *APIServer) handleFlows(w http.ResponseWriter, r *http.Request) {
	snapshot := s.agent.flows.Snapshot()

	records := make([]FlowRecord, 0, len(snapshot))
	for i := range snapshot {
		records = append(records, toFlowRecord(&snapshot[i]))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"flows": records,
		"count": len(records),
		"stats": s.agent.flows.Stats(),
	})
}

// handleFlowStream streams flows as they change.
//
// Each record is emitted once per state change, so a consumer sees the
// lifecycle rather than a repeated poll. The stream ends when the client
// disconnects or the sensor shuts down.
func (s *APIServer) handleFlowStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	// Track what was already sent so each flow is emitted only when it changes.
	sent := make(map[string]string)

	for {
		select {
		case <-r.Context().Done():
			return

		case <-ticker.C:
			snapshot := s.agent.flows.Snapshot()
			for i := range snapshot {
				f := &snapshot[i]
				rec := toFlowRecord(f)

				// A cheap change signature: state + observation count.
				sig := fmt.Sprintf("%s/%d/%s", rec.State, rec.ObservationCount, rec.LastSeen)
				if prev, seen := sent[rec.FlowID]; seen && prev == sig {
					continue
				}
				sent[rec.FlowID] = sig

				if err := enc.Encode(rec); err != nil {
					// A write error means the client went away.
					return
				}
			}

			// Bound the dedup map so a long stream cannot grow without limit.
			if len(sent) > 100000 {
				sent = make(map[string]string)
			}

			flusher.Flush()
		}
	}
}

// Flows returns the current flow table from a running sensor.
func (c *APIClient) Flows(ctx context.Context) ([]FlowRecord, flow.Stats, error) {
	var payload struct {
		Flows []FlowRecord `json:"flows"`
		Count int          `json:"count"`
		Stats flow.Stats   `json:"stats"`
	}

	if err := c.get(ctx, "/v1/flows", &payload); err != nil {
		return nil, flow.Stats{}, err
	}

	return payload.Flows, payload.Stats, nil
}

// StreamFlows streams flow records until ctx is cancelled.
func (c *APIClient) StreamFlows(ctx context.Context, fn func(FlowRecord) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://kubelium/v1/flows/stream", nil)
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

	dec := json.NewDecoder(resp.Body)
	for {
		var rec FlowRecord
		if err := dec.Decode(&rec); err != nil {
			if errors.Is(err, context.Canceled) {
				return nil
			}
			// EOF means the sensor closed the stream.
			if err.Error() == "EOF" {
				return nil
			}
			return fmt.Errorf("decode stream: %w", err)
		}

		if err := fn(rec); err != nil {
			return err
		}
	}
}
