package graphql

// This file will not be regenerated automatically.
//
// It serves as dependency injection for your app, add any dependencies you require
// here.

import (
	"context"
	"time"

	"github.com/raihankhan/kubelium/internal/graph"
)

// Resolver is the dependency root for the topology surface.
type Resolver struct {
	// Source supplies topology inputs from trace-ingest and identity.
	Source TopologySource

	// Subscribers fans live changes out to connected clients.
	Subscribers *SubscriberSet
}

// TopologySource is what the resolvers need from the rest of the pipeline.
type TopologySource interface {
	// Fetch returns the current topology inputs.
	Fetch(ctx context.Context) (TopologyInput, error)

	// Series returns per-bucket history for one edge.
	Series(ctx context.Context, edgeID string) ([]SourceSeriesPoint, error)
}

// TopologyInput is the aggregation input.
//
// The comment here used to say this package avoids importing `graph` to prevent
// a cycle with the generated code. That was wrong, and view.go has imported it
// since: `graph` does not import `graphql`, so there is no cycle. The real
// reason for the conversion is that the generated models are the schema's
// contract while the aggregation is an implementation detail, and keeping them
// separate is what lets the schema evolve without touching the aggregator.
type TopologyInput struct {
	Edges []TopologyInputEdge

	IdentitySynced bool
	Sensors        int
	DroppedEdges   uint64
	LastIngest     time.Time
	Now            func() time.Time
}

// TopologyInputEdge is one edge from trace-ingest.
type TopologyInputEdge struct {
	SrcNode TopologyNode
	DstNode TopologyNode

	Protocol  string
	PortClass string

	Connections uint64
	NewFlows    uint64
	ClosedFlows uint64
	Truncated   uint64
	Errors      uint64

	// Inbound / Outbound / UnknownDirection split Connections by which side
	// initiated. The three sum to Connections; see graph.Edge for why the
	// unknown bucket is reported rather than folded into outbound.
	Inbound          uint64
	Outbound         uint64
	UnknownDirection uint64

	LastSeen time.Time

	// Processes are the executables seen on this edge. See graph.Edge.Processes
	// for why this belongs on the edge rather than only on the source node.
	Processes []graph.EdgeProcess
}

// TopologyNode is one endpoint.
type TopologyNode struct {
	Key         string
	Kind        string
	Label       string
	Namespace   string
	Name        string
	PodUID      string
	ClusterNode string

	// WorkloadKind and WorkloadName name the controller that owns this pod,
	// resolved by the identity service.
	//
	// These are the fields the WORKLOAD view groups by. Without them the view
	// keys on the pod's own name and returns exactly the POD view, which is a
	// rollup that rolls nothing up.
	WorkloadKind string
	WorkloadName string

	// Processes are the executables seen opening sockets from this node.
	Processes []graph.Process

	// Geo is the offline MaxMind enrichment for an external peer. Nil when no
	// database is mounted or MaxMind has no record — both of which the UI must
	// render as "not enriched" rather than as an empty location.
	Geo *graph.Geo

	// Labels are the Kubernetes labels on this node's pod.
	//
	// What makes the graph filterable the way an operator already thinks:
	// "everything with app=coredns". Without them a node can only be found by
	// its generated name, and a pod name is a ReplicaSet hash nobody can type
	// from memory.
	Labels map[string]string

	// Containers are the container images running on this node's pod, which is
	// the answer to "what is actually running" — a process name does not give
	// it.
	Containers []graph.Container

	Deleted bool
}

// SourceSeriesPoint is what TopologySource returns for an edge's history.
//
// It is distinct from the generated SeriesPoint model: the generated type is the
// schema's contract (strings, ints), and this is the source's native shape.
type SourceSeriesPoint struct {
	At          time.Time
	Connections uint64
	NewFlows    uint64
}
