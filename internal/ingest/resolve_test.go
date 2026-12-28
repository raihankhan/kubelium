// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/raihankhan/kubelium/internal/kubernetes"
)

// resolveFixture builds a Resolver over a mirror primed by hand.
func resolveFixture(t *testing.T, prime func(r *Resolver)) *Resolver {
	t.Helper()

	r := NewResolver(ResolverOptions{
		IdentityURL: "http://identity.invalid",
		Logger:      zerolog.Nop(),
	})
	if prime != nil {
		prime(r)
	}
	return r
}

// TestPodResolvesWithoutSensorKubernetesFields is the regression test for the
// architecture gap.
//
// The sensor loses its ClusterRole, so `kubernetes.*` arrives empty. Before the
// mirror, Decode read namespace and pod name from that object and every pod
// collapsed into `unknown` -- which would have looked like a sensor bug rather
// than a missing dependency.
func TestPodResolvesWithoutSensorKubernetesFields(t *testing.T) {
	res := resolveFixture(t, func(r *Resolver) {
		r.cache.UpsertPod(kubernetes.PodInfo{
			UID: "pod-uid-1", Name: "web-0", Namespace: "prod",
			NodeName: "node-1", PodIP: "10.244.1.5",
		})
	})

	// The sensor's record carries the pod UID but NO kubernetes metadata,
	// which is exactly what the sensor emits once it has no API access.
	line := flowRecord(func(r map[string]any) {
		r["kubernetes"] = map[string]any{}
	})

	_, src, _, ok, err := Decode(line, res)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodePod, src.Kind)
	assert.Equal(t, "pod:pod-uid-1", src.Key)
	assert.Equal(t, "prod", src.Namespace,
		"namespace must come from the identity mirror when the sensor has none")
	assert.Equal(t, "web-0", src.Name)
}

// TestPodResolvesByContainerIDWhenPodUIDIsAbsent covers the second path to the
// same pod: the container ID, which the sensor always has from the cgroup path.
func TestPodResolvesByContainerIDWhenPodUIDIsAbsent(t *testing.T) {
	res := resolveFixture(t, func(r *Resolver) {
		r.cache.UpsertPod(kubernetes.PodInfo{
			UID: "pod-uid-9", Name: "api-0", Namespace: "staging",
			NodeName: "node-2",
			Containers: []kubernetes.ContainerStatus{
				{ID: "containerd://abc123"},
			},
		})
	})

	line := flowRecord(func(r map[string]any) {
		r["container"] = map[string]any{"id": "abc123"}
		r["kubernetes"] = map[string]any{}
	})

	_, src, _, ok, err := Decode(line, res)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodePod, src.Kind)
	assert.Equal(t, "staging", src.Namespace)
	assert.Equal(t, "api-0", src.Name)
}

// TestClusterIPResolvesToService covers PLAN.md §10.4: a destination ClusterIP
// becomes the named Service rather than a bare address.
func TestClusterIPResolvesToService(t *testing.T) {
	res := resolveFixture(t, func(r *Resolver) {
		r.cache.UpsertService(kubernetes.ServiceInfo{
			Name: "db", Namespace: "prod", ClusterIP: "10.96.0.10",
		})
	})

	_, _, dst, ok, err := Decode(flowRecord(nil), res)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodeService, dst.Kind)
	assert.Equal(t, "prod", dst.Namespace)
	assert.Equal(t, "db", dst.Name,
		"a ClusterIP must resolve to the Service name, not stay a bare address")
}

// TestUnknownDestinationStaysVisible verifies an unresolved address is not
// silently promoted or dropped.
//
// It used to assert NodeService, which was the bug: an address the mirror cannot
// resolve was labelled a Kubernetes Service, sending an operator looking for an
// object that does not exist. It is a LAN peer — a positive claim about the
// network — rather than a Service.
func TestUnknownDestinationStaysVisible(t *testing.T) {
	res := resolveFixture(t, nil)

	_, _, dst, ok, err := Decode(flowRecord(nil), res)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodeLANPeer, dst.Kind,
		"an unresolvable private address is a LAN peer, not a Service")
	assert.Equal(t, "10.96.0.10", dst.Name)
	assert.NotEqual(t, NodeUnknown, dst.Kind,
		"a reachable private address is not an attribution gap")
}

// TestNilResolverIsSensorOnly verifies the mirror is optional.
func TestNilResolverIsSensorOnly(t *testing.T) {
	_, src, _, ok, err := Decode(flowRecord(nil), nil)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, "prod", src.Namespace,
		"with no mirror, the sensor's own fields are used")
}

// TestSnapshotFramePrimesTheMirror drives the stream path end to end against a
// fake identity service, which is the only way to catch a wire-contract
// mismatch between the two services.
func TestSnapshotFramePrimesTheMirror(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		enc := json.NewEncoder(w)

		_ = enc.Encode(map[string]any{
			"kind":     "snapshot",
			"sequence": 1,
			"synced":   true,
			"pods": []kubernetes.PodInfo{
				{UID: "pod-uid-1", Name: "web-0", Namespace: "prod", PodIP: "10.244.1.5"},
			},
			"services": []kubernetes.ServiceInfo{
				{Name: "db", Namespace: "prod", ClusterIP: "10.96.0.10"},
			},
			"endpoints": []kubernetes.EndpointInfo{},
		})

		// The real service FLUSHES each frame and keeps the connection open.
		// Without the flush the frame sits in the response buffer until the
		// handler returns, so the client would see a stream that delivers
		// nothing until it closes -- which is not the protocol being tested.
		w.(http.Flusher).Flush()

		// Hold the connection open like the real service does: the resolver
		// marks the mirror STALE when a stream ends, correctly, so a stream
		// that closes immediately would race the assertion below.
		<-r.Context().Done()
	}))
	defer srv.Close()

	res := NewResolver(ResolverOptions{IdentityURL: srv.URL, Logger: zerolog.Nop()})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go res.Run(ctx)

	require.Eventually(t, res.Synced, 5*time.Second, 20*time.Millisecond,
		"the snapshot frame must prime the mirror")

	_, src, dst, ok, err := Decode(flowRecord(func(r map[string]any) {
		r["kubernetes"] = map[string]any{}
	}), res)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, "prod", src.Namespace)
	assert.Equal(t, "db", dst.Name)
}

// TestSnapshotCarriesStartTimeForBackdating pins the wire field the mirror's
// time-aware resolution depends on.
//
// The mirror seeds each IP binding from the pod's startTime, so a flow older
// than the mirror still resolves. That is only safe if startTime actually
// survives the JSON round trip between the two services -- and the field is
// otherwise untested, so a rename or a dropped tag would silently restore the
// bug while every unit test kept passing.
//
// Measured live before the fix: 0 destination POD nodes and 22 LAN peers, 8 of
// them current pods, because every binding began when the mirror first saw it.
func TestSnapshotCarriesStartTimeForBackdating(t *testing.T) {
	started := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind": "snapshot", "sequence": 1, "synced": true,
			"pods": []kubernetes.PodInfo{{
				UID: "pod-uid-1", Name: "web-0", Namespace: "prod",
				PodIP: "10.244.1.5", StartTime: started,
			}},
			"services":  []kubernetes.ServiceInfo{},
			"endpoints": []kubernetes.EndpointInfo{},
		})
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()

	res := NewResolver(ResolverOptions{IdentityURL: srv.URL, Logger: zerolog.Nop()})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go res.Run(ctx)

	require.Eventually(t, res.Synced, 5*time.Second, 20*time.Millisecond)

	// ResolveDest is the path a real record takes, so it is what must work --
	// asserting on the cache alone would miss a mirror that primes correctly but
	// is never consulted for an old observation.
	got := res.ResolveDest(
		NodeRef{Key: "lan_peer:10.244.1.5", Kind: NodeLANPeer},
		"10.244.1.5",
		started.Add(time.Hour),
	)

	assert.Equal(t, NodePod, got.Kind,
		"a destination that predates the mirror must resolve to a pod, not stay a LAN peer")
	assert.Equal(t, "web-0", got.Name)
	assert.Equal(t, "prod", got.Namespace)
}

// TestMirrorGoesStaleWhenStreamEnds verifies the resolver does not keep
// claiming identity is current after losing the stream.
//
// A mirror that keeps reporting synced after its source has gone would let a
// consumer present a stale graph as complete.
func TestMirrorGoesStaleWhenStreamEnds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind": "snapshot", "sequence": 1, "synced": true,
			"pods": []kubernetes.PodInfo{}, "services": []kubernetes.ServiceInfo{},
			"endpoints": []kubernetes.EndpointInfo{},
		})
		// Return immediately: the stream ENDS.
	}))
	defer srv.Close()

	res := NewResolver(ResolverOptions{IdentityURL: srv.URL, Logger: zerolog.Nop()})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go res.Run(ctx)

	require.Eventually(t, func() bool { return !res.Synced() },
		5*time.Second, 20*time.Millisecond,
		"a mirror that lost its stream must stop claiming it is current")
}

// TestChangeFrameUpdatesTheMirror verifies a live change is folded in, and that
// a frame with no object is ignored rather than treated as a delete.
func TestChangeFrameUpdatesTheMirror(t *testing.T) {
	res := resolveFixture(t, nil)

	res.applyChange("pod", false, &kubernetes.PodInfo{
		UID: "pod-uid-1", Name: "web-0", Namespace: "prod",
	}, nil, nil)

	pod, err := res.cache.ResolveByPodUID("pod-uid-1")
	require.NoError(t, err)
	assert.Equal(t, "prod", pod.Namespace)

	// A frame with no object cannot identify what to remove; acting on it would
	// make the mirror forget a live entity.
	res.applyChange("pod", true, nil, nil, nil)

	_, err = res.cache.ResolveByPodUID("pod-uid-1")
	assert.NoError(t, err,
		"an empty delete frame must be ignored, not applied as a delete")
}

// TestEveryPodResolutionPathCarriesLabelsAndContainers guards the whole set of
// paths that turn a mirror entry into a pod node.
//
// A pod can become a node three ways: by pod UID, by container ID, and by IP as
// a destination. All three read the same PodInfo, and the third was missed — a
// pod reachable only as a destination arrived with no labels and no containers
// while its siblings had both, which on a live cluster left svclb-traefik and
// the sensor itself bare.
//
// The three cases are asserted together deliberately: the bug was not in any one
// path's logic but in one path's omission, and a test per path would have passed
// on the two that were already right.
func TestEveryPodResolutionPathCarriesLabelsAndContainers(t *testing.T) {
	pod := kubernetes.PodInfo{
		UID: "pod-uid-1", Name: "web-0", Namespace: "prod",
		NodeName: "node-1", PodIP: "10.244.1.5",
		Labels: map[string]string{"app": "web", "team": "payments"},
		Containers: []kubernetes.ContainerStatus{
			{ID: "containerd://abc123", Name: "nginx", Image: "nginx:1.27", Running: true},
		},
	}

	cases := []struct {
		name string
		got  func(r *Resolver) NodeRef
	}{
		{
			name: "by pod UID",
			got: func(r *Resolver) NodeRef {
				return r.ResolveSource(
					NodeRef{Key: "pod:pod-uid-1", Kind: NodePod},
					"pod-uid-1", "")
			},
		},
		{
			name: "by container ID",
			got: func(r *Resolver) NodeRef {
				return r.ResolveSource(NodeRef{Kind: NodePod}, "", "abc123")
			},
		},
		{
			name: "by IP as destination",
			got: func(r *Resolver) NodeRef {
				return r.ResolveDest(NodeRef{Kind: NodeUnknown}, "10.244.1.5", time.Now())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := resolveFixture(t, func(r *Resolver) { r.cache.UpsertPod(pod) })
			n := tc.got(res)

			require.Equal(t, NodePod, n.Kind, "must resolve to a pod node")
			assert.Equal(t, "web", n.Labels["app"],
				"labels must survive this resolution path")
			assert.Equal(t, "payments", n.Labels["team"])
			require.Len(t, n.Containers, 1, "containers must survive this resolution path")
			assert.Equal(t, "nginx:1.27", n.Containers[0].Image)
			assert.True(t, n.Containers[0].Running)
		})
	}
}

// TestWithPodDetailCopiesRatherThanAliases keeps the cache's memory private.
//
// The cache hands out a shallow copy of PodInfo, so its Labels map and
// Containers slice still point at the cache's own memory. Aliasing them would
// let a later informer update mutate a node already handed to a consumer, and
// the graph would change underneath a reader looking at it.
func TestWithPodDetailCopiesRatherThanAliases(t *testing.T) {
	pod := kubernetes.PodInfo{
		UID: "pod-uid-1", Name: "web-0", Namespace: "prod",
		Labels:     map[string]string{"app": "web"},
		Containers: []kubernetes.ContainerStatus{{Name: "nginx", Image: "nginx:1.27"}},
	}

	n := NodeRef{Key: "pod:pod-uid-1", Kind: NodePod}
	withPodDetail(&n, &pod)

	pod.Labels["app"] = "MUTATED"
	pod.Containers[0].Image = "MUTATED"

	assert.Equal(t, "web", n.Labels["app"], "node must not alias the cache's label map")
	require.Len(t, n.Containers, 1)
	assert.Equal(t, "nginx:1.27", n.Containers[0].Image,
		"node must not alias the cache's container slice")
}

// TestEveryPodResolutionPathCarriesTheTombstone is the Deleted counterpart to the
// labels/containers path test.
//
// Node.Deleted was structurally unreachable for the same reason: NodeRef had no
// such field, so nothing could set it, and a pod my own rollout had already
// replaced reported deleted=false. The graph layer narrowed Deleted correctly
// for a group and the UI dimmed it — every consumer was right, and the value
// never arrived.
func TestEveryPodResolutionPathCarriesTheTombstone(t *testing.T) {
	pod := kubernetes.PodInfo{
		UID: "pod-uid-1", Name: "web-0", Namespace: "prod",
		NodeName: "node-1", PodIP: "10.244.1.5",
		Containers: []kubernetes.ContainerStatus{{ID: "abc123", Name: "nginx"}},
	}

	cases := []struct {
		name string
		got  func(r *Resolver) NodeRef
	}{
		{
			name: "by pod UID",
			got: func(r *Resolver) NodeRef {
				return r.ResolveSource(NodeRef{Key: "pod:pod-uid-1", Kind: NodePod}, "pod-uid-1", "")
			},
		},
		{
			name: "by container ID",
			got: func(r *Resolver) NodeRef {
				return r.ResolveSource(NodeRef{Kind: NodePod}, "", "abc123")
			},
		},
		{
			name: "by IP as destination",
			got: func(r *Resolver) NodeRef {
				return r.ResolveDest(NodeRef{Kind: NodeUnknown}, "10.244.1.5", time.Now())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := resolveFixture(t, func(r *Resolver) {
				r.cache.UpsertPod(pod)
				r.cache.DeletePod(pod.UID)
			})
			n := tc.got(res)

			require.Equal(t, NodePod, n.Kind)
			assert.True(t, n.Deleted,
				"a terminated pod must carry its tombstone through this path")
		})
	}
}

// TestTombstoneClearsWhenAPodReturns is why the flag is copied unconditionally.
//
// A pod deleted and recreated under the same UID is a real Kubernetes sequence,
// and the mirror reports it by upserting with Deleted=false. Guarding the
// assignment with `if pod.Deleted` would leave the node stuck as deleted after
// it came back.
func TestTombstoneClearsWhenAPodReturns(t *testing.T) {
	pod := kubernetes.PodInfo{
		UID: "pod-uid-1", Name: "web-0", Namespace: "prod", PodIP: "10.244.1.5",
	}

	res := resolveFixture(t, func(r *Resolver) {
		r.cache.UpsertPod(pod)
		r.cache.DeletePod(pod.UID)
	})

	gone := res.ResolveSource(NodeRef{Key: "pod:pod-uid-1", Kind: NodePod}, "pod-uid-1", "")
	require.True(t, gone.Deleted, "precondition: the pod is deleted")

	// The pod comes back under the same UID.
	res.cache.UpsertPod(pod)

	back := res.ResolveSource(NodeRef{Key: "pod:pod-uid-1", Kind: NodePod}, "pod-uid-1", "")
	assert.False(t, back.Deleted, "a recreated pod must not stay marked deleted")
}

// TestKnownNodesRefreshesTombstoneFromMirror is the half that a field-by-field
// copy could never fix.
//
// The receiver's node registry is written per record, and a deleted pod sends no
// more records — so a tombstone arriving after the last record could never reach
// the registry. Two pods replaced by my own rollout reported deleted=false
// indefinitely on a live cluster with the field plumbed correctly from cache to
// UI: the value was right, the plumbing was right, and nothing refreshed it.
//
// Reading the mirror at topology time is what makes the flag observe the world
// rather than a snapshot of it.
func TestKnownNodesRefreshesTombstoneFromMirror(t *testing.T) {
	pod := kubernetes.PodInfo{
		UID: "pod-uid-1", Name: "web-0", Namespace: "prod", PodIP: "10.244.1.5",
	}

	res := resolveFixture(t, func(r *Resolver) { r.cache.UpsertPod(pod) })
	rcv := NewReceiver(NewStore(Options{}), zerolog.Nop(), 1<<20, res, false, nil)

	// A record arrives while the pod is live, populating the registry.
	rcv.rememberNodes(
		res.ResolveSource(NodeRef{Key: "pod:pod-uid-1", Kind: NodePod}, "pod-uid-1", ""),
		NodeRef{},
	)
	require.False(t, rcv.knownNodes()[0].Deleted, "precondition: recorded while live")

	// The pod terminates. No further record arrives for it — which is exactly the
	// situation the registry cannot observe.
	res.cache.DeletePod(pod.UID)

	got := rcv.knownNodes()
	require.Len(t, got, 1)
	assert.True(t, got[0].Deleted,
		"a tombstone arriving after the last record must still reach the topology")

	// And the reverse: a pod recreated under the same UID must not stay deleted.
	res.cache.UpsertPod(pod)
	assert.False(t, rcv.knownNodes()[0].Deleted,
		"a recreated pod must clear its tombstone")
}

// TestKnownNodesLeavesUnresolvedNodesAlone guards the conservative reading.
//
// A UID the mirror has never seen is not evidence that the pod was deleted, and
// marking every unresolved node as a tombstone would dim live traffic.
func TestKnownNodesLeavesUnresolvedNodesAlone(t *testing.T) {
	res := resolveFixture(t, nil)
	rcv := NewReceiver(NewStore(Options{}), zerolog.Nop(), 1<<20, res, false, nil)

	rcv.rememberNodes(
		NodeRef{Key: "pod:never-seen", Kind: NodePod, PodUID: "never-seen"},
		NodeRef{},
	)

	got := rcv.knownNodes()
	require.Len(t, got, 1)
	assert.False(t, got[0].Deleted,
		"an unknown UID is not evidence of deletion")
}

// TestResolveSourceCarriesPodUID guards the field the tombstone refresh keys on.
//
// Decode builds a node's KEY from the sensor's podUID but does not carry the UID
// onto the node, so this path produced a node whose key named a pod while its
// PodUID was empty. That silently disabled the tombstone refresh — and would
// have broken any consumer reaching for a pod's identity.
func TestResolveSourceCarriesPodUID(t *testing.T) {
	pod := kubernetes.PodInfo{
		UID: "pod-uid-1", Name: "web-0", Namespace: "prod",
		NodeName: "node-1", PodIP: "10.244.1.5",
	}
	res := resolveFixture(t, func(r *Resolver) { r.cache.UpsertPod(pod) })

	n := res.ResolveSource(NodeRef{Key: "pod:pod-uid-1", Kind: NodePod}, "pod-uid-1", "")
	assert.Equal(t, "pod-uid-1", n.PodUID,
		"a resolved pod node must carry the UID, not just a key derived from it")
}
