// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testPod(uid, name, ns, ip string, containers ...ContainerStatus) PodInfo {
	return PodInfo{
		UID:        uid,
		Name:       name,
		Namespace:  ns,
		NodeName:   "node-1",
		PodIP:      ip,
		Containers: containers,
		StartTime:  time.Unix(1000, 0),
	}
}

// TestNodeScopedSelector pins the property that protects the API server: the
// Pod watch MUST be scoped to one node (PLAN.md §10.1).
func TestNodeScopedSelector(t *testing.T) {
	assert.Equal(t, "spec.nodeName=worker-1", NodeScopedSelector("worker-1"))
	assert.NotEmpty(t, NodeScopedSelector("x"),
		"an empty selector would watch every Pod in the cluster")
}

// TestVersionInRange covers the documented 1.31-1.38 support range.
func TestVersionInRange(t *testing.T) {
	inRange := []string{"v1.31.0", "v1.32.5", "v1.33.13", "v1.34.0", "v1.35.12", "v1.36.1", "v1.37.4", "v1.38.0"}
	for _, v := range inRange {
		assert.True(t, VersionInRange(v), "%s must be in range", v)
	}

	outOfRange := []string{"v1.30.9", "v1.29.0", "v1.39.0", "v2.0.0", "", "garbage"}
	for _, v := range outOfRange {
		assert.False(t, VersionInRange(v), "%s must be out of range", v)
	}
}

// TestContainerIDNormalisation ensures a cgroup-derived bare ID matches the Pod
// status's runtime-prefixed form. Without this the join silently fails.
func TestContainerIDNormalisation(t *testing.T) {
	const bare = "ffaa0f5c2012ae440a21ea0fd68c5f7523e4e2a3f21e80745ef38810ee4518c3"

	for _, prefixed := range []string{
		"containerd://" + bare,
		"cri-o://" + bare,
		"docker://" + bare,
		"cri-containerd://" + bare,
		bare,
	} {
		assert.Equal(t, bare, normalizeContainerID(prefixed),
			"all runtime prefixes must normalise to the bare ID")
	}

	assert.Empty(t, normalizeContainerID(""))
}

func TestResolveByContainerID(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	const cid = "ffaa0f5c2012ae440a21ea0fd68c5f7523e4e2a3f21e80745ef38810ee4518c3"
	c.UpsertPod(testPod("uid-1", "web", "prod", "10.0.0.1",
		ContainerStatus{ID: "containerd://" + cid, Name: "app", Image: "nginx:1.25"}))

	// A bare ID from a cgroup path must resolve.
	got, err := c.ResolveByContainerID(cid)
	require.NoError(t, err)
	assert.Equal(t, "uid-1", got.UID)
	assert.Equal(t, "web", got.Name)

	// A prefixed ID must resolve to the same Pod.
	got2, err := c.ResolveByContainerID("containerd://" + cid)
	require.NoError(t, err)
	assert.Equal(t, got.UID, got2.UID)

	_, err = c.ResolveByContainerID("unknown")
	require.ErrorIs(t, err, ErrNotFound)
}

// TestIPReuseDoesNotMisattribute is the central M6 safety property.
//
// A Pod IP is reused after a Pod is rescheduled. A naive IP->Pod map would
// attribute the NEW Pod's traffic to the OLD one. Resolution must be time-aware
// and must refuse to guess when candidates overlap (PLAN.md §3.4, §10.2).
func TestIPReuseDoesNotMisattribute(t *testing.T) {
	now := time.Unix(1000, 0)
	c := NewCache(CacheOptions{Now: func() time.Time { return now }})

	const ip = "10.0.0.5"

	// First Pod holds the IP.
	c.UpsertPod(testPod("uid-old", "old", "prod", ip))

	got, err := c.ResolveByIP(ip, now)
	require.NoError(t, err)
	assert.Equal(t, "uid-old", got.UID)

	// It is deleted, then a new Pod takes the same IP.
	c.DeletePod("uid-old")
	now = now.Add(time.Minute)
	c.UpsertPod(testPod("uid-new", "new", "prod", ip))

	// A current observation resolves to the NEW Pod.
	got, err = c.ResolveByIP(ip, now)
	require.NoError(t, err)
	assert.Equal(t, "uid-new", got.UID,
		"a current observation must attribute to the new Pod, not the old one")

	// A HISTORICAL observation, before the new Pod existed, still resolves to
	// the old Pod: a flow observed just after a Pod died must attribute to the
	// Pod that actually owned the address.
	got, err = c.ResolveByIP(ip, time.Unix(1000, 30))
	require.NoError(t, err)
	assert.Equal(t, "uid-old", got.UID,
		"a historical observation must attribute to the Pod that held the IP then")
}

// TestAmbiguousIPIsNotGuessed ensures overlapping live candidates are refused
// rather than resolved by picking one.
func TestAmbiguousIPIsNotGuessed(t *testing.T) {
	now := time.Unix(1000, 0)
	c := NewCache(CacheOptions{Now: func() time.Time { return now }})

	const ip = "10.0.0.5"
	c.UpsertPod(testPod("uid-a", "a", "prod", ip))
	c.UpsertPod(testPod("uid-b", "b", "prod", ip))

	_, err := c.ResolveByIP(ip, now)
	require.ErrorIs(t, err, ErrAmbiguous,
		"two live Pods claiming one IP must be ambiguous, never guessed")
	assert.Equal(t, uint64(1), c.Stats().IPAmbiguous)
}

func TestResolveByIPNotFound(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	_, err := c.ResolveByIP("10.9.9.9", time.Unix(1000, 0))
	require.ErrorIs(t, err, ErrNotFound)
}

func TestResolveByPodUIDAndName(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})
	c.UpsertPod(testPod("uid-1", "web", "prod", "10.0.0.1"))

	got, err := c.ResolveByPodUID("uid-1")
	require.NoError(t, err)
	assert.Equal(t, "web", got.Name)

	got, err = c.ResolveByName("prod", "web")
	require.NoError(t, err)
	assert.Equal(t, "uid-1", got.UID)

	_, err = c.ResolveByPodUID("nope")
	require.ErrorIs(t, err, ErrNotFound)
}

// TestOwnerChainDeployment covers Pod -> ReplicaSet -> Deployment.
func TestOwnerChainDeployment(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	pod := testPod("uid-1", "web-abc123", "prod", "10.0.0.1")
	pod.Owners = []OwnerRef{{Kind: "ReplicaSet", Name: "web-7d9f", UID: "rs-1", Controller: true}}
	c.UpsertPod(pod)

	c.UpsertWorkload(WorkloadInfo{
		Kind: "ReplicaSet", Name: "web-7d9f", Namespace: "prod", UID: "rs-1",
		Owners: []OwnerRef{{Kind: "Deployment", Name: "web", UID: "dep-1", Controller: true}},
	})

	kind, name := c.ResolveOwnerChain(&pod)
	assert.Equal(t, "Deployment", kind)
	assert.Equal(t, "web", name)
}

// TestOwnerChainStatefulSetDaemonSetJob covers the other controller shapes.
func TestOwnerChainStatefulSetDaemonSetJob(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	tests := []struct {
		name     string
		podOwner OwnerRef
		wantKind string
		wantName string
	}{
		{"statefulset", OwnerRef{Kind: "StatefulSet", Name: "db", Controller: true}, "StatefulSet", "db"},
		{"daemonset", OwnerRef{Kind: "DaemonSet", Name: "agent", Controller: true}, "DaemonSet", "agent"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pod := testPod("uid-"+tc.name, tc.podOwner.Name+"-0", "prod", "10.0.0.1")
			pod.Owners = []OwnerRef{tc.podOwner}
			c.UpsertPod(pod)

			kind, name := c.ResolveOwnerChain(&pod)
			assert.Equal(t, tc.wantKind, kind)
			assert.Equal(t, tc.wantName, name)
		})
	}

	// Job -> CronJob
	jobPod := testPod("uid-job", "backup-1", "prod", "10.0.0.2")
	jobPod.Owners = []OwnerRef{{Kind: "Job", Name: "backup-1", Controller: true}}
	c.UpsertPod(jobPod)
	c.UpsertWorkload(WorkloadInfo{
		Kind: "Job", Name: "backup-1", Namespace: "prod",
		Owners: []OwnerRef{{Kind: "CronJob", Name: "backup", Controller: true}},
	})

	kind, name := c.ResolveOwnerChain(&jobPod)
	assert.Equal(t, "CronJob", kind)
	assert.Equal(t, "backup", name)
}

// TestBarePodHasNoController verifies a Pod with no controller owner is
// reported as itself, not fabricated into a workload (PLAN.md §10.3).
func TestBarePodHasNoController(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	pod := testPod("uid-1", "standalone", "prod", "10.0.0.1")
	c.UpsertPod(pod)

	kind, name := c.ResolveOwnerChain(&pod)
	assert.Equal(t, "Pod", kind)
	assert.Equal(t, "standalone", name)
}

// TestUnresolvedOwnerIsPartial ensures a missing controller object yields the
// chain as far as it is known, never a wrong answer.
func TestUnresolvedOwnerIsPartial(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	pod := testPod("uid-1", "web-abc", "prod", "10.0.0.1")
	pod.Owners = []OwnerRef{{Kind: "ReplicaSet", Name: "web-7d9f", Controller: true}}
	c.UpsertPod(pod)

	// The ReplicaSet is NOT cached.
	kind, name := c.ResolveOwnerChain(&pod)
	assert.Equal(t, "ReplicaSet", kind,
		"the chain must be reported as far as it is known")
	assert.Equal(t, "web-7d9f", name)
}

// TestOwnerChainCycleTerminates ensures a malformed owner cycle cannot hang.
func TestOwnerChainCycleTerminates(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	pod := testPod("uid-1", "web", "prod", "10.0.0.1")
	pod.Owners = []OwnerRef{{Kind: "ReplicaSet", Name: "a", Controller: true}}
	c.UpsertPod(pod)

	// a -> b -> a
	c.UpsertWorkload(WorkloadInfo{
		Kind: "ReplicaSet", Name: "a", Namespace: "prod",
		Owners: []OwnerRef{{Kind: "ReplicaSet", Name: "b", Controller: true}},
	})
	c.UpsertWorkload(WorkloadInfo{
		Kind: "ReplicaSet", Name: "b", Namespace: "prod",
		Owners: []OwnerRef{{Kind: "ReplicaSet", Name: "a", Controller: true}},
	})

	done := make(chan struct{})
	go func() {
		c.ResolveOwnerChain(&pod)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("owner chain resolution must terminate on a cycle")
	}
}

// TestServiceResolution covers ClusterIP -> Service.
func TestServiceResolution(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	c.UpsertService(ServiceInfo{
		Name: "web", Namespace: "prod", UID: "svc-1",
		ClusterIP: "10.96.0.10", ClusterIPs: []string{"10.96.0.10"},
	})

	got, err := c.ResolveServiceByIP("10.96.0.10")
	require.NoError(t, err)
	assert.Equal(t, "web", got.Name)
	assert.Equal(t, "prod", got.Namespace)

	_, err = c.ResolveServiceByIP("10.96.0.99")
	require.ErrorIs(t, err, ErrNotFound)
}

// TestHeadlessServiceNotIndexedByIP ensures a headless Service (ClusterIP None)
// is never attributed by IP.
func TestHeadlessServiceNotIndexedByIP(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	c.UpsertService(ServiceInfo{Name: "headless", Namespace: "prod", ClusterIP: "None"})

	_, err := c.ResolveServiceByIP("None")
	require.ErrorIs(t, err, ErrNotFound,
		"a headless Service must not be resolvable by IP")
}

// TestDeletePodRetainsHistory ensures a deleted Pod's record survives, so a
// late event can still resolve (PLAN.md §10.2).
func TestDeletePodRetainsHistory(t *testing.T) {
	now := time.Unix(1000, 0)
	c := NewCache(CacheOptions{Now: func() time.Time { return now }})

	c.UpsertPod(testPod("uid-1", "web", "prod", "10.0.0.1"))
	c.DeletePod("uid-1")

	got, err := c.ResolveByPodUID("uid-1")
	require.NoError(t, err, "a deleted Pod must remain resolvable for late events")
	assert.True(t, got.Deleted)

	// A historical IP lookup must still work.
	got, err = c.ResolveByIP("10.0.0.1", now.Add(time.Second))
	require.NoError(t, err)
	assert.Equal(t, "uid-1", got.UID)
}

// TestToKubernetesIdentityCopiesLabels ensures callers cannot mutate the cache.
func TestToKubernetesIdentityCopiesLabels(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	pod := testPod("uid-1", "web", "prod", "10.0.0.1")
	pod.Labels = map[string]string{"app": "web"}
	c.UpsertPod(pod)

	id := c.ToKubernetesIdentity(&pod)
	require.Equal(t, "web", id.Labels["app"])

	id.Labels["app"] = "mutated"

	fresh := c.ToKubernetesIdentity(&pod)
	assert.Equal(t, "web", fresh.Labels["app"],
		"mutating the returned identity must not affect the cache")
}

// TestLabelsNeverBecomeMetricLabels documents the cardinality rule: labels are
// exported as data, never as Prometheus labels (PLAN.md §19).
func TestLabelsNeverBecomeMetricLabels(t *testing.T) {
	// This is a documentation test: the cache stores labels for enrichment, and
	// the metrics layer must never use them as label values. The assertion is
	// that the stats surface exposes only bounded counters.
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})
	c.UpsertPod(testPod("uid-1", "web", "prod", "10.0.0.1"))

	st := c.Stats()
	assert.Equal(t, 1, st.Pods)
	assert.Equal(t, 0, st.Services)
}

// TestConcurrentAccess exercises the cache under -race.
func TestConcurrentAccess(t *testing.T) {
	c := NewCache(CacheOptions{Now: func() time.Time { return time.Unix(1000, 0) }})

	done := make(chan struct{})

	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			c.UpsertPod(testPod(
				"uid-"+string(rune('a'+i%26)),
				"web", "prod", "10.0.0."+string(rune('1'+i%9)),
			))
		}
	}()

	for i := 0; i < 200; i++ {
		_, _ = c.ResolveByIP("10.0.0.1", time.Unix(1000, 0))
		_, _ = c.ResolveByPodUID("uid-a")
		_ = c.Stats()
		c.ResolveOwnerChain(&PodInfo{UID: "uid-a"})
	}

	<-done
}

// TestErrorsAreDistinct ensures callers can distinguish not-found from
// ambiguous, which is what lets the sensor report partial rather than wrong.
func TestErrorsAreDistinct(t *testing.T) {
	require.False(t, errors.Is(ErrNotFound, ErrAmbiguous))
	require.False(t, errors.Is(ErrAmbiguous, ErrNotFound))
}
