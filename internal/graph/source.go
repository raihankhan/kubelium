// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Source fetches the current topology inputs from trace-ingest and identity.
//
// It is a POLLING source rather than a push stream because trace-ingest is a
// single replica with an in-memory window and no change feed. Polling keeps the
// two services independently deployable and avoids inventing a second protocol;
// the cost is that a view can be up to one interval stale, which the
// INGEST_STALE degradation makes explicit.
type Source struct {
	ingestURL   string
	identityURL string
	client      *http.Client

	mu         sync.Mutex
	lastIngest time.Time
	sensors    int
}

// NewSource builds a source.
//
// caFile is the CA that signs trace-ingest's server certificate. It is required
// when the ingest URL is https and the certificate is not from a public root:
// without it the fetch fails verification, which is correct but reads as an
// outage rather than a missing trust anchor. Empty falls back to the system
// roots, which is the right behaviour for a mesh-terminated or publicly-signed
// deployment.
func NewSource(ingestURL, identityURL, caFile string) (*Source, error) {
	client := &http.Client{Timeout: 5 * time.Second}

	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read ingest ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %s", caFile)
		}
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		}
	}

	return &Source{
		ingestURL:   strings.TrimRight(ingestURL, "/"),
		identityURL: strings.TrimRight(identityURL, "/"),
		client:      client,
	}, nil
}

// ingestNode is one node as trace-ingest reports it.
//
// Named rather than an anonymous struct repeated three times: the node shape
// appears at the top level and on both ends of every edge, and keeping three
// copies in step is how a field ends up plumbed through two of them and dropped
// by the third. That is not hypothetical -- the workload fields below were
// added here precisely because the anonymous copies made it easy to miss one.
type ingestNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	PodUID      string `json:"podUID"`
	ClusterNode string `json:"node"`

	// WorkloadKind and WorkloadName are the OWNING CONTROLLER, resolved by the
	// identity service. Without them the workload view groups by pod name and
	// is indistinguishable from the pod view.
	WorkloadKind string `json:"workloadKind"`
	WorkloadName string `json:"workloadName"`

	// Processes are the executables seen opening sockets from this node.
	Processes []Process `json:"processes"`

	// Geo is the offline MaxMind enrichment, absent when no database is mounted
	// or MaxMind has no record for the address.
	Geo *Geo `json:"geo"`

	// Labels are the Kubernetes labels on this node's pod.
	Labels map[string]string `json:"labels"`

	// Containers are the container images running on this node's pod.
	Containers []Container `json:"containers"`

	// Deleted marks a pod that no longer exists but is retained so a late event
	// still resolves.
	//
	// Absent from this struct until Node.Deleted was found to be unreachable:
	// the graph layer has always narrowed Deleted correctly for a group and the
	// UI has always dimmed it, but nothing upstream could set it, so every
	// terminated pod rendered as live.
	Deleted bool `json:"deleted"`
}

// ingestTopology is trace-ingest's /v1/topology response.
type ingestTopology struct {
	Nodes []ingestNode `json:"nodes"`

	Edges []struct {
		Key struct {
			SrcNode  string `json:"srcNode"`
			DstNode  string `json:"dstNode"`
			Protocol string `json:"protocol"`
			DstPort  string `json:"dstPort"`
		} `json:"key"`
		Stats struct {
			Connections uint64    `json:"connections"`
			NewFlows    uint64    `json:"newFlows"`
			ClosedFlows uint64    `json:"closedFlows"`
			Truncated   uint64    `json:"truncated"`
			Errors      uint64    `json:"errors"`
			Inbound     uint64    `json:"inbound"`
			Outbound    uint64    `json:"outbound"`
			Unknown     uint64    `json:"unknownDirection"`
			LastSeen    time.Time `json:"lastSeen"`
			Processes   []struct {
				PID      uint32    `json:"pid"`
				Comm     string    `json:"comm"`
				ExePath  string    `json:"exePath"`
				Image    string    `json:"image"`
				Records  uint64    `json:"records"`
				LastSeen time.Time `json:"lastSeen"`
			} `json:"processes"`
		} `json:"stats"`
		Src ingestNode `json:"src"`
		Dst ingestNode `json:"dst"`
	} `json:"edges"`
}

// ingestStatus is trace-ingest's /v1/status response.
type ingestStatus struct {
	Ingested       uint64 `json:"ingested"`
	DroppedEdges   uint64 `json:"droppedEdges"`
	DroppedRecords uint64 `json:"droppedRecords"`
	Edges          int    `json:"edges"`
}

// identityStatus is the identity service's /v1/status response.
type identityStatus struct {
	Synced bool `json:"synced"`
}

// convertEdgeProcesses maps trace-ingest's wire shape to the graph's.
//
// The anonymous struct above exists so the JSON shape is declared where it is
// read; this is the boundary where it becomes a named type.
func convertEdgeProcesses(in []struct {
	PID      uint32    `json:"pid"`
	Comm     string    `json:"comm"`
	ExePath  string    `json:"exePath"`
	Image    string    `json:"image"`
	Records  uint64    `json:"records"`
	LastSeen time.Time `json:"lastSeen"`
}) []EdgeProcess {
	if len(in) == 0 {
		return nil
	}
	out := make([]EdgeProcess, 0, len(in))
	for _, p := range in {
		out = append(out, EdgeProcess{
			PID: p.PID, Comm: p.Comm, ExePath: p.ExePath,
			Image: p.Image, Records: p.Records, LastSeen: p.LastSeen,
		})
	}
	return out
}

// Fetch builds the Input for a view.
func (s *Source) Fetch(ctx context.Context) (Input, error) {
	in := Input{Now: time.Now}

	topo, err := s.fetchTopology(ctx)
	if err != nil {
		return in, fmt.Errorf("fetch topology: %w", err)
	}

	for _, e := range topo.Edges {
		in.Edges = append(in.Edges, InputEdge{
			SrcNode:          convertNode(e.Src),
			DstNode:          convertNode(e.Dst),
			Protocol:         e.Key.Protocol,
			PortClass:        e.Key.DstPort,
			Connections:      e.Stats.Connections,
			NewFlows:         e.Stats.NewFlows,
			ClosedFlows:      e.Stats.ClosedFlows,
			Truncated:        e.Stats.Truncated,
			Errors:           e.Stats.Errors,
			Inbound:          e.Stats.Inbound,
			Outbound:         e.Stats.Outbound,
			UnknownDirection: e.Stats.Unknown,
			LastSeen:         e.Stats.LastSeen,
			Processes:        convertEdgeProcesses(e.Stats.Processes),
		})
	}

	if st, err := s.fetchIngestStatus(ctx); err == nil {
		in.DroppedEdges = st.DroppedEdges
		// trace-ingest does not report a sensor count, so a non-empty edge table
		// is the evidence that at least one sensor is reporting.
		if st.Ingested > 0 {
			in.Sensors = 1
		}
	}

	if ist, err := s.fetchIdentityStatus(ctx); err == nil {
		in.IdentitySynced = ist.Synced
	} else {
		// An unreachable identity service is NOT the same as "synced". Leaving
		// this false makes the degradation visible rather than silently
		// presenting unresolved pods as a complete picture.
		in.IdentitySynced = false
	}

	s.mu.Lock()
	if len(in.Edges) > 0 {
		s.lastIngest = time.Now()
	}
	in.LastIngest = s.lastIngest
	s.mu.Unlock()

	return in, nil
}

// convertNode maps an ingest node to a graph node.
func convertNode(n ingestNode) Node {
	return Node{
		Key:          n.Key,
		Kind:         NodeKind(n.Kind),
		Label:        n.Name,
		Namespace:    n.Namespace,
		Name:         n.Name,
		PodUID:       n.PodUID,
		ClusterNode:  n.ClusterNode,
		WorkloadKind: n.WorkloadKind,
		WorkloadName: n.WorkloadName,
		Geo:          n.Geo,
		Processes:    n.Processes,
		Labels:       n.Labels,
		Containers:   n.Containers,
		Deleted:      n.Deleted,
	}
}

func (s *Source) fetchTopology(ctx context.Context) (*ingestTopology, error) {
	var out ingestTopology
	if err := s.getJSON(ctx, s.ingestURL+"/v1/topology", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Source) fetchIngestStatus(ctx context.Context) (*ingestStatus, error) {
	var out ingestStatus
	if err := s.getJSON(ctx, s.ingestURL+"/v1/status", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Source) fetchIdentityStatus(ctx context.Context) (*identityStatus, error) {
	var out identityStatus
	if err := s.getJSON(ctx, s.identityURL+"/v1/status", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Source) getJSON(ctx context.Context, url string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(into)
}

// Series fetches per-bucket history for one edge.
func (s *Source) Series(ctx context.Context, edgeID string) ([]SeriesPoint, error) {
	// trace-ingest keys its series by EdgeKey, not by the graph's synthetic edge
	// id, so this is not yet wired. Returning an empty series is honest: the
	// graph must not fabricate history it does not have.
	_ = ctx
	_ = edgeID
	return []SeriesPoint{}, nil
}

// SeriesPoint is one point in an edge's history.
type SeriesPoint struct {
	At          time.Time `json:"at"`
	Connections uint64    `json:"connections"`
	NewFlows    uint64    `json:"newFlows"`
}
