// SPDX-License-Identifier: Apache-2.0

package graphql

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scopedTopology builds a view with two namespaces and an external endpoint.
func scopedTopology() *Topology {
	return &Topology{
		Level: LevelNamespace,
		Nodes: []Node{
			{Key: "namespace:prod", Kind: NodeKindNamespace, Label: "prod", Namespace: strp("prod")},
			{Key: "namespace:staging", Kind: NodeKindNamespace, Label: "staging", Namespace: strp("staging")},
			{Key: "ext:1.1.1.1", Kind: NodeKindExternal, Label: "1.1.1.1"},
		},
		Edges: []Edge{
			{ID: "e1", Src: "namespace:prod", Dst: "ext:1.1.1.1", Connections: 5},
			{ID: "e2", Src: "namespace:staging", Dst: "ext:1.1.1.1", Connections: 7},
		},
	}
}

func strp(s string) *string { return &s }

// TestFilterNamespaceKeepsEgressTargets is the reason scoping exists for a
// security engineer: the external endpoints a namespace talks to are the thing
// being hunted, so they must survive the filter.
func TestFilterNamespaceKeepsEgressTargets(t *testing.T) {
	got := FilterNamespace(scopedTopology(), "prod")

	keys := make([]string, 0, len(got.Nodes))
	for _, n := range got.Nodes {
		keys = append(keys, n.Key)
	}

	assert.Contains(t, keys, "namespace:prod")
	assert.Contains(t, keys, "ext:1.1.1.1",
		"the external endpoint prod egresses to must remain visible")
	assert.NotContains(t, keys, "namespace:staging",
		"a namespace prod never talks to must not appear")

	require.Len(t, got.Edges, 1)
	assert.Equal(t, "e1", got.Edges[0].ID)
}

// TestFilterNamespacePreservesCounts verifies the filter is a presentation
// filter and never rewrites a number.
func TestFilterNamespacePreservesCounts(t *testing.T) {
	got := FilterNamespace(scopedTopology(), "prod")

	require.Len(t, got.Edges, 1)
	assert.Equal(t, 5, got.Edges[0].Connections,
		"a scoped edge must report the same count the cluster view reports")
}

// TestFilterNamespaceKeepsBothEndpointsOfACrossNamespaceEdge verifies an edge
// between two namespaces is shown from both sides, not truncated.
func TestFilterNamespaceKeepsBothEndpointsOfACrossNamespaceEdge(t *testing.T) {
	topo := &Topology{
		Nodes: []Node{
			{Key: "namespace:prod", Kind: NodeKindNamespace, Namespace: strp("prod")},
			{Key: "namespace:staging", Kind: NodeKindNamespace, Namespace: strp("staging")},
		},
		Edges: []Edge{
			{ID: "e1", Src: "namespace:prod", Dst: "namespace:staging"},
		},
	}

	for _, ns := range []string{"prod", "staging"} {
		got := FilterNamespace(topo, ns)
		require.Len(t, got.Edges, 1, "scope=%s", ns)
		require.Len(t, got.Nodes, 2, "scope=%s must keep both endpoints", ns)
	}
}

// TestFilterNamespaceClusterScopeIsIdentity verifies the sentinel is a no-op
// rather than a filter that happens to match nothing.
func TestFilterNamespaceClusterScopeIsIdentity(t *testing.T) {
	topo := scopedTopology()

	got := FilterNamespace(topo, ScopeCluster)
	assert.Equal(t, len(topo.Nodes), len(got.Nodes))
	assert.Equal(t, len(topo.Edges), len(got.Edges))

	// Empty scope behaves the same way rather than silently emptying the view.
	empty := FilterNamespace(topo, "")
	assert.Equal(t, len(topo.Nodes), len(empty.Nodes))
}

// TestFilterNamespaceCarriesDegradations verifies a scoped view of a degraded
// cluster is still degraded.
//
// Dropping the list here would be the one place a partial picture could be
// presented as complete.
func TestFilterNamespaceCarriesDegradations(t *testing.T) {
	topo := scopedTopology()
	topo.Degraded = []Degradation{
		{Code: DegradationCodeIngestStale, Detail: "no data for 90s"},
	}

	got := FilterNamespace(topo, "prod")

	require.Len(t, got.Degraded, 1)
	assert.Equal(t, DegradationCodeIngestStale, got.Degraded[0].Code)
}

// TestTargetsListsDistinctSubscriptionShapes is the regression test for the
// fan-out bug.
//
// The publisher emitted only "*"/namespace, so every other subscriber got a
// snapshot and then silence forever.
func TestTargetsListsDistinctSubscriptionShapes(t *testing.T) {
	s := NewSubscriberSet(8)

	_, cancelA, err := s.Subscribe("prod", LevelPod)
	require.NoError(t, err)
	defer cancelA()

	_, cancelB, err := s.Subscribe("prod", LevelPod)
	require.NoError(t, err)
	defer cancelB()

	_, cancelC, err := s.Subscribe(ScopeCluster, LevelNamespace)
	require.NoError(t, err)
	defer cancelC()

	targets := s.Targets()
	require.Len(t, targets, 2,
		"two subscribers on the same shape must produce one target")

	seen := map[Target]bool{}
	for _, tgt := range targets {
		seen[tgt] = true
	}
	assert.True(t, seen[Target{Scope: "prod", Level: LevelPod}],
		"a pod-level subscriber must be a publish target")
	assert.True(t, seen[Target{Scope: ScopeCluster, Level: LevelNamespace}])
}

// TestTargetsEmptyWhenNobodySubscribed verifies the ticker can skip the fetch.
func TestTargetsEmptyWhenNobodySubscribed(t *testing.T) {
	s := NewSubscriberSet(8)
	assert.Empty(t, s.Targets())

	_, cancel, err := s.Subscribe("prod", LevelPod)
	require.NoError(t, err)
	require.Len(t, s.Targets(), 1)

	cancel()
	assert.Empty(t, s.Targets(),
		"a cancelled subscriber must not remain a publish target")
}

// TestSnapshotIsScoped is the regression test for a snapshot that ignored the
// requested scope and returned the whole cluster.
func TestSnapshotIsScoped(t *testing.T) {
	s := NewSubscriberSet(8)
	r := &Resolver{
		Source:      staticSource{},
		Subscribers: s,
	}

	ch, err := (&subscriptionResolver{r}).TopologyEvents(t.Context(), "prod", LevelNamespace, nil)
	require.NoError(t, err)

	select {
	case ev := <-ch:
		require.Equal(t, "SNAPSHOT", ev.Kind)
		require.NotNil(t, ev.Topology)

		for _, n := range ev.Topology.Nodes {
			assert.NotEqual(t, "namespace:staging", n.Key,
				"a snapshot scoped to prod must not contain staging")
		}

		labels := make([]string, 0, len(ev.Topology.Nodes))
		for _, n := range ev.Topology.Nodes {
			labels = append(labels, n.Label)
		}
		assert.Contains(t, labels, "prod")
		assert.Contains(t, labels, "1.1.1.1",
			"the external egress target must survive scoping")
	case <-time.After(5 * time.Second):
		t.Fatal("no snapshot received")
	}
}

// staticSource is a TopologySource returning a fixed set of edges, built so the
// aggregation runs for real and the scope filter is exercised against genuine
// output rather than a hand-written view.
type staticSource struct{}

func (staticSource) Fetch(context.Context) (TopologyInput, error) {
	return TopologyInput{
		Edges: []TopologyInputEdge{
			{
				SrcNode:     TopologyNode{Key: "pod:a", Kind: "pod", Namespace: "prod", Name: "web"},
				DstNode:     TopologyNode{Key: "ext:1.1.1.1", Kind: "external", Label: "1.1.1.1"},
				Protocol:    "tcp",
				Connections: 5,
			},
			{
				SrcNode:     TopologyNode{Key: "pod:b", Kind: "pod", Namespace: "staging", Name: "api"},
				DstNode:     TopologyNode{Key: "ext:1.1.1.1", Kind: "external", Label: "1.1.1.1"},
				Protocol:    "tcp",
				Connections: 7,
			},
		},
		IdentitySynced: true,
		Sensors:        1,
		Now:            time.Now,
	}, nil
}

func (staticSource) Series(context.Context, string) ([]SourceSeriesPoint, error) {
	return nil, nil
}
