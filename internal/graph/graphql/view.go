// SPDX-License-Identifier: Apache-2.0

package graphql

// This file holds the schema-independent conversion between the graph package
// and the GraphQL models.
//
// It exists as its own file because gqlgen treats everything in
// `schema.resolvers.go` as generated: on a regeneration it moved every helper
// below into a `/* ... */` block, which broke the build until they were
// restored by hand. Helpers that gqlgen does not generate belong outside that
// file, or every schema change costs the same repair.

import (
	"sort"
	"time"

	"github.com/raihankhan/kubelium/internal/graph"
)

// strPtr returns a pointer to a string, for the optional reason on an event.
func strPtr(s string) *string { return &s }

// optString maps an empty string to nil.
//
// The distinction is load-bearing: an empty namespace means "not applicable to
// this node kind", and encoding it as `""` would make a client render an empty
// namespace chip on an external IP. Absent and empty are different claims.
func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// levelToLower maps the schema enum to the graph package's level.
func levelToLower(l Level) string {
	switch l {
	case LevelWorkload:
		return string(graph.LevelWorkload)
	case LevelPod:
		return string(graph.LevelPod)
	default:
		return string(graph.LevelNamespace)
	}
}

// toUpperLevel maps the graph package's level back to the schema enum.
func toUpperLevel(s string) string {
	switch s {
	case string(graph.LevelWorkload):
		return "WORKLOAD"
	case string(graph.LevelPod):
		return "POD"
	default:
		return "NAMESPACE"
	}
}

// toGraphKind maps the graph package's node kind to the schema enum.
//
// It is an explicit mapping rather than a cast because the two disagree on case:
// graph.NodeKind values are lowercase ("pod", "lan_peer") and the schema declares
// uppercase enum members ("POD", "LAN_PEER").
//
// A raw cast made the server emit `kind: "namespace"` against a schema that
// declares `NAMESPACE`. gqlgen does not validate on marshal, so nothing failed
// locally — but a spec-compliant client rejects an enum value the schema does not
// declare, and the UI was papering over it with `.toUpperCase()`. The UI now
// receives the value the schema promises, and the workaround can go.
func toGraphKind(k graph.NodeKind) NodeKind {
	switch k {
	case graph.KindNamespace:
		return NodeKindNamespace
	case graph.KindWorkload:
		return NodeKindWorkload
	case graph.KindPod:
		return NodeKindPod
	case graph.KindService:
		return NodeKindService
	case graph.KindHost:
		return NodeKindHost
	case graph.KindExternal:
		return NodeKindExternal
	case graph.KindLANPeer:
		return NodeKindLanPeer
	case graph.KindIMDS:
		return NodeKindImds
	default:
		return NodeKindUnknown
	}
}

// toGraphNode maps a graph node to the schema model.
func toGraphNode(n graph.Node) Node {
	return Node{
		Key:          n.Key,
		Kind:         toGraphKind(n.Kind),
		Label:        n.Label,
		Namespace:    optString(n.Namespace),
		Name:         optString(n.Name),
		PodUID:       optString(n.PodUID),
		ClusterNode:  optString(n.ClusterNode),
		WorkloadKind: optString(n.WorkloadKind),
		WorkloadName: optString(n.WorkloadName),
		Geo:          toGraphGeo(n.Geo),
		Processes:    toGraphProcesses(n.Processes),
		Labels:       toGraphLabels(n.Labels),
		Containers:   toGraphContainers(n.Containers),
		Deleted:      n.Deleted,
	}
}

// toGraphEdgeProcesses maps edge processes to the schema type.
//
// [EdgeProcess!]! so a client can tell "none seen" from "field missing": the
// latter would mean the server is older than the query, which is a different
// problem from a quiet edge.
func toGraphEdgeProcesses(ps []graph.EdgeProcess) []EdgeProcess {
	out := make([]EdgeProcess, 0, len(ps))
	for _, p := range ps {
		out = append(out, EdgeProcess{
			Pid:      int(p.PID),
			Comm:     optString(p.Comm),
			ExePath:  optString(p.ExePath),
			Image:    optString(p.Image),
			Records:  int(p.Records),
			LastSeen: p.LastSeen.UTC().Format(time.RFC3339Nano),
		})
	}
	return out
}

// buildTopology renders a view at a level.
func buildTopology(in TopologyInput, level Level) graph.Topology {
	edges := make([]graph.InputEdge, 0, len(in.Edges))
	for _, e := range in.Edges {
		edges = append(edges, graph.InputEdge{
			SrcNode:          toInputNode(e.SrcNode),
			DstNode:          toInputNode(e.DstNode),
			Protocol:         e.Protocol,
			PortClass:        e.PortClass,
			Connections:      e.Connections,
			NewFlows:         e.NewFlows,
			ClosedFlows:      e.ClosedFlows,
			Truncated:        e.Truncated,
			Errors:           e.Errors,
			Inbound:          e.Inbound,
			Outbound:         e.Outbound,
			UnknownDirection: e.UnknownDirection,
			LastSeen:         e.LastSeen,
			Processes:        e.Processes,
		})
	}

	return graph.Build(graph.Input{
		Edges:          edges,
		IdentitySynced: in.IdentitySynced,
		Sensors:        in.Sensors,
		DroppedEdges:   in.DroppedEdges,
		LastIngest:     in.LastIngest,
		Now:            in.Now,
	}, graph.Level(levelToLower(level)))
}

// toInputKind maps the schema enum back to the graph package's node kind.
//
// The inverse of toGraphKind, and needed for the same reason: a raw cast here
// would turn a schema `LAN_PEER` into the lowercase graph kind "lan_peer" only
// by luck, and would turn any future enum member into a kind the graph does not
// recognise — which rolls up as an unrolled node at every level.
func toInputKind(k string) graph.NodeKind {
	switch k {
	case "namespace":
		return graph.KindNamespace
	case "workload":
		return graph.KindWorkload
	case "pod":
		return graph.KindPod
	case "service":
		return graph.KindService
	case "host":
		return graph.KindHost
	case "external":
		return graph.KindExternal
	case "lan_peer":
		return graph.KindLANPeer
	case "imds":
		return graph.KindIMDS
	default:
		return graph.KindUnknown
	}
}

// toInputNode maps a source node to a graph node.
//
// Every field is carried. The workload fields in particular are what make the
// WORKLOAD view differ from POD: dropping them here, two layers below the
// rollup, would silently restore the bug where both levels returned the same
// graph.
func toInputNode(n TopologyNode) graph.Node {
	return graph.Node{
		Key:          n.Key,
		Kind:         toInputKind(n.Kind),
		Label:        n.Label,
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

// toGraphDegradation maps an internal degradation code to the schema enum.
//
// Explicit rather than a cast for the same reason as toGraphKind: the internal
// codes are lowercase ("identity_unsynced") and the schema declares uppercase
// members. A raw cast made the server emit values the schema does not declare,
// which a spec-compliant client rejects and the UI was papering over with
// `.toUpperCase()`.
//
// An unrecognised code maps to UNKNOWN_NODES rather than being dropped. A code
// added to the graph package and not to this switch would otherwise vanish
// silently, and a degradation that disappears is the one failure mode the
// Degraded field exists to prevent: a reader concluding "nothing is wrong" from a
// view that simply did not see it.
func toGraphDegradation(code string) DegradationCode {
	switch code {
	case graph.DegradedIdentityUnsynced:
		return DegradationCodeIdentityUnsynced
	case graph.DegradedNoSensors:
		return DegradationCodeNoSensors
	case graph.DegradedTruncatedFlows:
		return DegradationCodeTruncatedFlows
	case graph.DegradedEdgesDropped:
		return DegradationCodeEdgesDropped
	case graph.DegradedUnknownNodes:
		return DegradationCodeUnknownNodes
	case graph.DegradedIngestStale:
		return DegradationCodeIngestStale
	default:
		return DegradationCodeUnknownNodes
	}
}

// toGraphFindings maps internal findings to the schema model.
func toGraphFindings(fs []graph.Finding) []Finding {
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		out = append(out, Finding{
			Overlay:  string(f.Overlay),
			Severity: f.Severity,
			Nodes:    f.Nodes,
			Edges:    f.Edges,
			Detail:   f.Detail,
		})
	}
	return out
}

// toGraphQL maps a graph topology to the schema model.
func toGraphQL(t graph.Topology) *Topology {
	nodes := make([]Node, 0, len(t.Nodes))
	for _, n := range t.Nodes {
		nodes = append(nodes, toGraphNode(n))
	}

	edges := make([]Edge, 0, len(t.Edges))
	for _, e := range t.Edges {
		edges = append(edges, Edge{
			ID:               e.ID,
			Src:              e.Src,
			Dst:              e.Dst,
			Protocol:         optString(e.Protocol),
			PortClass:        optString(e.PortClass),
			Connections:      int(e.Connections),
			NewFlows:         int(e.NewFlows),
			ClosedFlows:      int(e.ClosedFlows),
			Truncated:        int(e.Truncated),
			Errors:           int(e.Errors),
			Inbound:          int(e.Inbound),
			Outbound:         int(e.Outbound),
			UnknownDirection: int(e.UnknownDirection),
			LastSeen:         e.LastSeen.UTC().Format(time.RFC3339Nano),
			Processes:        toGraphEdgeProcesses(e.Processes),
		})
	}

	degraded := make([]Degradation, 0, len(t.Degraded))
	for _, d := range t.Degraded {
		degraded = append(degraded, Degradation{
			Code:   toGraphDegradation(d.Code),
			Detail: d.Detail,
		})
	}

	return &Topology{
		Level:       Level(toUpperLevel(string(t.Level))),
		Nodes:       nodes,
		Edges:       edges,
		Unit:        t.Unit,
		GeneratedAt: t.GeneratedAt.UTC().Format(time.RFC3339Nano),
		Degraded:    degraded,
		Findings:    toGraphFindings(graph.ComputeFindings(t)),
	}
}

// BuildView renders a view for a subscriber's level.
//
// Exported because the subscription ticker builds views per subscribed
// (scope, level) pair rather than serving the request that asked for them.
func BuildView(in TopologyInput, level Level) *Topology {
	return toGraphQL(buildTopology(in, level))
}

// toGraphGeo maps the internal enrichment to the schema model.
//
// Nil in, nil out: an unenriched node must omit the field rather than carry an
// empty object, or the UI would render a country of "" for a peer MaxMind has
// simply never heard of.
func toGraphGeo(g *graph.Geo) *Geo {
	if g == nil {
		return nil
	}
	// The schema declares asn as nullable so an absent ASN is distinguishable
	// from ASN 0, which is a reserved and therefore meaningless value.
	var asn *int
	if g.ASN != 0 {
		n := int(g.ASN)
		asn = &n
	}

	return &Geo{
		Asn:         asn,
		AsOrg:       optString(g.ASOrg),
		Country:     optString(g.Country),
		CountryName: optString(g.CountryName),
		City:        optString(g.City),
		Region:      optString(g.Region),
	}
}

// toGraphProcesses maps the internal process list to the schema model.
//
// An empty list maps to an empty list rather than nil: the schema declares
// [Process!]! so a client can distinguish "none seen" from "field missing",
// and the UI renders a count for the first case.
func toGraphProcesses(ps []graph.Process) []Process {
	out := make([]Process, 0, len(ps))
	for _, p := range ps {
		out = append(out, Process{
			Pid:         int(p.PID),
			Comm:        optString(p.Comm),
			ExePath:     optString(p.ExePath),
			SystemdUnit: optString(p.SystemdUnit),
		})
	}
	return out
}

// toGraphLabels flattens a label map into the schema's list of pairs.
//
// GraphQL has no map type, so the pairs are sorted by key to keep the response
// deterministic — a consumer diffing two snapshots must not see a reshuffle that
// reflects only Go's map iteration order.
func toGraphLabels(m map[string]string) []Label {
	out := make([]Label, 0, len(m))
	for k, v := range m {
		out = append(out, Label{Key: k, Value: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// toGraphContainers maps the internal container list to the schema model.
//
// An empty list maps to an empty list rather than nil: the schema declares
// [Container!]! so a client can distinguish "not reported yet" from "field
// missing", and both are real states — a pod whose status the identity service
// has not seen yet genuinely has no container list.
func toGraphContainers(cs []graph.Container) []Container {
	out := make([]Container, 0, len(cs))
	for _, c := range cs {
		out = append(out, Container{
			Name:    optString(c.Name),
			Image:   optString(c.Image),
			ImageID: optString(c.ImageID),
			Running: c.Running,
		})
	}
	return out
}
