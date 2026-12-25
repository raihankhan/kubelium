// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// edgeWith builds an edge with explicit direction counts.
func edgeWith(id, src, dst, port string, in, out, unknown uint64) Edge {
	return Edge{
		ID: id, Src: src, Dst: dst, Protocol: "tcp", PortClass: port,
		Connections: in + out + unknown,
		Inbound:     in, Outbound: out, UnknownDirection: unknown,
	}
}

func findingsFor(t Topology, want Overlay) []Finding {
	var out []Finding
	for _, f := range ComputeFindings(t) {
		if f.Overlay == want {
			out = append(out, f)
		}
	}
	return out
}

// TestIMDSOverlayFlagsMetadataAccess is the highest-signal overlay.
func TestIMDSOverlayFlagsMetadataAccess(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:web", Kind: KindPod, Label: "web", Namespace: "prod"},
			{Key: "imds:169.254.169.254", Kind: KindIMDS, Label: "169.254.169.254"},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:web", "imds:169.254.169.254", "80", 0, 3, 0),
		},
	}

	got := findingsFor(topo, OverlayIMDS)
	require.Len(t, got, 1, "one finding per SOURCE, not per edge")
	assert.Equal(t, SeverityHigh, got[0].Severity)
	assert.Equal(t, []string{"pod:web", "imds:169.254.169.254"}, got[0].Nodes)
	assert.Contains(t, got[0].Detail, "169.254.169.254")
	assert.Contains(t, got[0].Detail, "IAM")
}

// TestIMDSOverlayGroupsRepeatedAccessBySource keeps one pod's repeated reads as
// one finding. Three identical findings would bury the signal in its own
// repetition.
func TestIMDSOverlayGroupsRepeatedAccessBySource(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:web", Kind: KindPod},
			{Key: "imds:169.254.169.254", Kind: KindIMDS},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:web", "imds:169.254.169.254", "80", 0, 1, 0),
			edgeWith("e2", "pod:web", "imds:169.254.169.254", "443", 0, 1, 0),
		},
	}

	got := findingsFor(topo, OverlayIMDS)
	require.Len(t, got, 1, "two ports to IMDS from one pod is one problem")
	assert.ElementsMatch(t, []string{"e1", "e2"}, got[0].Edges)
}

// TestFleetSweepRequiresInbound is the reason this overlay was blocked until
// direction reached the graph.
//
// An external node that only RECEIVES connections is a client of this cluster,
// not a scanner of it, and the fan-out of an outbound edge is a different
// finding. Without the direction check the two would be confused and the wrong
// one reported.
func TestFleetSweepRequiresInbound(t *testing.T) {
	nodes := []Node{
		{Key: "ext:1.2.3.4", Kind: KindExternal, Label: "1.2.3.4"},
		{Key: "pod:a", Kind: KindPod},
		{Key: "pod:b", Kind: KindPod},
		{Key: "pod:c", Kind: KindPod},
	}

	// Inbound: the external source opened connections TO three internal pods.
	inbound := Topology{Nodes: nodes, Edges: []Edge{
		edgeWith("e1", "ext:1.2.3.4", "pod:a", "443", 1, 0, 0),
		edgeWith("e2", "ext:1.2.3.4", "pod:b", "443", 1, 0, 0),
		edgeWith("e3", "ext:1.2.3.4", "pod:c", "443", 1, 0, 0),
	}}
	require.Len(t, findingsFor(inbound, OverlayFleetSweep), 1,
		"three inbound targets from one source is a sweep")

	// Outbound only: three internal pods calling the same external host. That is
	// not a sweep — it is one cluster talking to one dependency.
	outbound := Topology{Nodes: nodes, Edges: []Edge{
		edgeWith("e1", "pod:a", "ext:1.2.3.4", "443", 0, 1, 0),
		edgeWith("e2", "pod:b", "ext:1.2.3.4", "443", 0, 1, 0),
		edgeWith("e3", "pod:c", "ext:1.2.3.4", "443", 0, 1, 0),
	}}
	assert.Empty(t, findingsFor(outbound, OverlayFleetSweep),
		"outbound fan-out is not a sweep")
}

// TestFleetSweepIgnoresUnknownDirection is the honesty guard.
//
// Direction is set only by a connect or accept event, so a socket already open
// when the sensor started never gets one — measured at 354 of 550 flows on a
// live cluster. Counting those as inbound would turn an unmeasured edge into a
// sweep.
func TestFleetSweepIgnoresUnknownDirection(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "ext:1.2.3.4", Kind: KindExternal},
			{Key: "pod:a", Kind: KindPod},
			{Key: "pod:b", Kind: KindPod},
			{Key: "pod:c", Kind: KindPod},
		},
		Edges: []Edge{
			edgeWith("e1", "ext:1.2.3.4", "pod:a", "443", 0, 0, 1),
			edgeWith("e2", "ext:1.2.3.4", "pod:b", "443", 0, 0, 1),
			edgeWith("e3", "ext:1.2.3.4", "pod:c", "443", 0, 0, 1),
		},
	}

	assert.Empty(t, findingsFor(topo, OverlayFleetSweep),
		"unobserved direction must not fabricate a sweep")
}

// TestFleetSweepBelowThreshold checks the threshold is a threshold.
func TestFleetSweepBelowThreshold(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "ext:1.2.3.4", Kind: KindExternal},
			{Key: "pod:a", Kind: KindPod},
			{Key: "pod:b", Kind: KindPod},
		},
		Edges: []Edge{
			edgeWith("e1", "ext:1.2.3.4", "pod:a", "443", 5, 0, 0),
			edgeWith("e2", "ext:1.2.3.4", "pod:b", "443", 5, 0, 0),
		},
	}

	assert.Empty(t, findingsFor(topo, OverlayFleetSweep),
		"two targets with many connections is not a sweep; breadth is the signal")
}

// TestLateralMovementNeedsSensitivePort is what makes the overlay usable.
//
// East-west HTTP between namespaces is the normal shape of a microservices
// cluster, and flagging all of it would bury the signal.
func TestLateralMovementNeedsSensitivePort(t *testing.T) {
	nodes := []Node{
		{Key: "pod:web", Kind: KindPod, Namespace: "frontend"},
		{Key: "pod:db", Kind: KindPod, Namespace: "data"},
	}

	sensitive := Topology{Nodes: nodes, Edges: []Edge{
		edgeWith("e1", "pod:web", "pod:db", "5432", 0, 4, 0),
	}}
	got := findingsFor(sensitive, OverlayLateralMovement)
	require.Len(t, got, 1)
	assert.Contains(t, got[0].Detail, "5432")
	assert.Contains(t, got[0].Detail, "frontend")
	assert.Contains(t, got[0].Detail, "data")

	// Port 8080 is not a sensitive service port.
	ordinary := Topology{Nodes: nodes, Edges: []Edge{
		edgeWith("e1", "pod:web", "pod:db", "8080", 0, 4, 0),
	}}
	assert.Empty(t, findingsFor(ordinary, OverlayLateralMovement),
		"east-west HTTP between namespaces is the normal shape of a cluster")
}

// TestLateralMovementNeedsNamespaceBoundary keeps intra-namespace traffic out.
func TestLateralMovementNeedsNamespaceBoundary(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:a", Kind: KindPod, Namespace: "prod"},
			{Key: "pod:b", Kind: KindPod, Namespace: "prod"},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:a", "pod:b", "5432", 0, 4, 0),
		},
	}

	assert.Empty(t, findingsFor(topo, OverlayLateralMovement),
		"two pods in one namespace is not lateral movement")
}

// TestLateralMovementRequiresOutbound is the direction guard.
//
// An INBOUND flow to a sensitive port is something outside connecting in — a
// scanner, not a pivot. Folding it in here would report a scan as lateral
// movement.
func TestLateralMovementRequiresOutbound(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:web", Kind: KindPod, Namespace: "frontend"},
			{Key: "pod:db", Kind: KindPod, Namespace: "data"},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:web", "pod:db", "5432", 4, 0, 0),
		},
	}

	assert.Empty(t, findingsFor(topo, OverlayLateralMovement),
		"inbound to a sensitive port is not a pivot out of this cluster")
}

// TestLateralMovementSkipsUnknownNamespace stops an unattributed endpoint from
// being read as a boundary crossing.
func TestLateralMovementSkipsUnknownNamespace(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:web", Kind: KindPod, Namespace: "frontend"},
			{Key: "pod:mystery", Kind: KindPod, Namespace: ""},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:web", "pod:mystery", "5432", 0, 4, 0),
		},
	}

	assert.Empty(t, findingsFor(topo, OverlayLateralMovement),
		"an unresolved namespace is not a boundary crossing")
}

// TestSuspiciousEgressFlagsUnusualPort covers the shape exfiltration takes.
func TestSuspiciousEgressFlagsUnusualPort(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:web", Kind: KindPod, Namespace: "prod"},
			{Key: "ext:1.2.3.4", Kind: KindExternal, Label: "1.2.3.4"},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:web", "ext:1.2.3.4", "4444", 0, 2, 0),
		},
	}

	got := findingsFor(topo, OverlaySuspiciousEgress)
	require.Len(t, got, 1)
	assert.Equal(t, SeverityLow, got[0].Severity, "a shape, not a verdict")
	assert.Contains(t, got[0].Detail, "4444")
	assert.Contains(t, got[0].Detail, "not a verdict")
}

// TestSuspiciousEgressIgnoresNormalPorts keeps ordinary HTTPS out.
func TestSuspiciousEgressIgnoresNormalPorts(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:web", Kind: KindPod, Namespace: "prod"},
			{Key: "ext:1.2.3.4", Kind: KindExternal, Geo: &Geo{ASOrg: "Cloudflare"}},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:web", "ext:1.2.3.4", "443", 0, 100, 0),
		},
	}

	assert.Empty(t, findingsFor(topo, OverlaySuspiciousEgress),
		"outbound HTTPS to a known organisation is what every pod does")
}

// TestSuspiciousEgressIgnoresMissingGeoWhenUnenriched is the reason the ASOrg
// condition is gated on dst.Geo != nil.
//
// The GeoIP database is optional and often absent. Without the gate, EVERY
// external peer would have no organisation and every egress edge would fire.
func TestSuspiciousEgressIgnoresMissingGeoWhenUnenriched(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:web", Kind: KindPod, Namespace: "prod"},
			{Key: "ext:1.2.3.4", Kind: KindExternal, Geo: nil},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:web", "ext:1.2.3.4", "443", 0, 10, 0),
		},
	}

	assert.Empty(t, findingsFor(topo, OverlaySuspiciousEgress),
		"an unenriched peer is not evidence of anything")
}

// TestFindingsAreDeterministic matters because a reader comparing "before" and
// "after" a policy change is comparing two finding lists.
func TestFindingsAreDeterministic(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:web", Kind: KindPod, Namespace: "frontend"},
			{Key: "pod:db", Kind: KindPod, Namespace: "data"},
			{Key: "imds:169.254.169.254", Kind: KindIMDS},
			{Key: "ext:1.2.3.4", Kind: KindExternal},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:web", "pod:db", "5432", 0, 4, 0),
			edgeWith("e2", "pod:web", "imds:169.254.169.254", "80", 0, 1, 0),
			edgeWith("e3", "pod:db", "ext:1.2.3.4", "4444", 0, 2, 0),
		},
	}

	first := ComputeFindings(topo)
	for i := 0; i < 20; i++ {
		assert.Equal(t, first, ComputeFindings(topo),
			"findings must not reshuffle between runs")
	}
}

// TestComputeFindingsNeverReturnsNil keeps a consumer's null check honest.
func TestComputeFindingsNeverReturnsNil(t *testing.T) {
	got := ComputeFindings(Topology{})
	assert.NotNil(t, got, "an empty topology yields an empty list, not null")
	assert.Empty(t, got)
}

// TestFindingsReferenceRealNodesAndEdges stops a finding pointing at something
// the UI cannot highlight.
func TestFindingsReferenceRealNodesAndEdges(t *testing.T) {
	topo := Topology{
		Nodes: []Node{
			{Key: "pod:web", Kind: KindPod, Namespace: "frontend"},
			{Key: "pod:db", Kind: KindPod, Namespace: "data"},
			{Key: "imds:169.254.169.254", Kind: KindIMDS},
		},
		Edges: []Edge{
			edgeWith("e1", "pod:web", "pod:db", "5432", 0, 4, 0),
			edgeWith("e2", "pod:web", "imds:169.254.169.254", "80", 0, 1, 0),
		},
	}

	nodeKeys := map[string]bool{}
	for _, n := range topo.Nodes {
		nodeKeys[n.Key] = true
	}
	edgeIDs := map[string]bool{}
	for _, e := range topo.Edges {
		edgeIDs[e.ID] = true
	}

	for _, f := range ComputeFindings(topo) {
		for _, k := range f.Nodes {
			assert.True(t, nodeKeys[k], "finding %s names unknown node %q", f.Overlay, k)
		}
		for _, id := range f.Edges {
			assert.True(t, edgeIDs[id], "finding %s names unknown edge %q", f.Overlay, id)
		}
		assert.NotEmpty(t, f.Detail, "a finding must explain itself")
	}
}
