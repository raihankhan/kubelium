// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func podNode(ns, name, uid string) Node {
	return Node{
		Key: "pod:" + uid, Kind: KindPod,
		Namespace: ns, Name: name, PodUID: uid,
		Label: name, ClusterNode: "node-1",
	}
}

// ownedPodNode is a pod that knows its owning controller, which is what the
// identity service resolves and what the workload view groups by.
func ownedPodNode(ns, kind, workload, name, uid string) Node {
	n := podNode(ns, name, uid)
	n.WorkloadKind = kind
	n.WorkloadName = workload
	return n
}

func extNode(host string) Node {
	return Node{Key: "external:" + host, Kind: KindExternal, Label: host}
}

func edge(src, dst Node) InputEdge {
	return InputEdge{
		SrcNode: src, DstNode: dst,
		Protocol: "tcp", PortClass: "system",
		Connections: 1, NewFlows: 1, LastSeen: time.Unix(1000, 0),
	}
}

func healthyInput(edges ...InputEdge) Input {
	return Input{
		Edges:          edges,
		IdentitySynced: true,
		Sensors:        3,
		LastIngest:     time.Unix(1000, 0),
		Now:            func() time.Time { return time.Unix(1000, 0) },
	}
}

// TestNamespaceRollupSumsWorkloads is the aggregation invariant.
//
// A namespace view must equal the sum of the workload views it contains. A
// mismatch means one level is lying, and a security engineer cannot trust
// either.
func TestNamespaceRollupSumsWorkloads(t *testing.T) {
	a := podNode("prod", "web", "uid-web")
	b := podNode("prod", "api", "uid-api")
	c := podNode("prod", "db", "uid-db")

	in := healthyInput(
		edge(a, b), edge(b, c), edge(a, c),
	)

	nsView := Build(in, LevelNamespace)
	wlView := Build(in, LevelWorkload)
	podView := Build(in, LevelPod)

	var nsTotal, wlTotal, podTotal uint64
	for _, e := range nsView.Edges {
		nsTotal += e.Connections
	}
	for _, e := range wlView.Edges {
		wlTotal += e.Connections
	}
	for _, e := range podView.Edges {
		podTotal += e.Connections
	}

	assert.Equal(t, uint64(3), podTotal, "three pod-level edges")
	assert.Equal(t, podTotal, wlTotal,
		"the workload view must not lose or invent connections")
	assert.Equal(t, podTotal, nsTotal,
		"the namespace view must equal the sum of its workloads")
}

// TestExternalStaysItsOwnNodeClass verifies external IPs never roll into a
// namespace, at any level.
func TestExternalStaysItsOwnNodeClass(t *testing.T) {
	web := podNode("prod", "web", "uid-web")
	ext := extNode("api.stripe.com")

	for _, level := range []Level{LevelNamespace, LevelWorkload, LevelPod} {
		top := Build(healthyInput(edge(web, ext)), level)

		var found bool
		for _, n := range top.Nodes {
			if n.Key == ext.Key {
				found = true
				assert.Equal(t, KindExternal, n.Kind,
					"an external endpoint must stay external at level %s", level)
				assert.Empty(t, n.Namespace,
					"an external endpoint has no namespace at level %s", level)
			}
		}
		assert.True(t, found, "the external node must exist at level %s", level)
	}
}

// TestIntraNamespaceTrafficIsNotHidden verifies a self-edge survives rollup.
//
// Two pods in one namespace do talk to each other; a namespace-level view that
// dropped self-edges would hide exactly the lateral movement a security engineer
// is looking for.
func TestIntraNamespaceTrafficIsNotHidden(t *testing.T) {
	a := podNode("prod", "web", "uid-web")
	b := podNode("prod", "api", "uid-api")

	top := Build(healthyInput(edge(a, b)), LevelNamespace)

	require.Len(t, top.Edges, 1, "intra-namespace traffic must be retained")
	assert.Equal(t, top.Edges[0].Src, top.Edges[0].Dst,
		"it becomes a self-edge on the namespace, which is correct")
	assert.Equal(t, uint64(1), top.Edges[0].Connections)
}

func TestUnknownNodeIsVisibleAndDegraded(t *testing.T) {
	unknown := Node{Key: "unknown:unattributed", Kind: KindUnknown, Label: "unattributed"}
	web := podNode("prod", "web", "uid-web")

	top := Build(healthyInput(edge(web, unknown)), LevelNamespace)

	var sawUnknown bool
	for _, n := range top.Nodes {
		if n.Kind == KindUnknown {
			sawUnknown = true
		}
	}
	assert.True(t, sawUnknown,
		"an unattributable endpoint must be a visible node, never dropped")

	assertHasDegradation(t, top, DegradedUnknownNodes,
		"an unknown node must surface as a degradation, so nobody concludes "+
			"'no egress exists' from a graph that could not attribute it")
}

func assertHasDegradation(t *testing.T, top Topology, code, why string) {
	t.Helper()
	for _, d := range top.Degraded {
		if d.Code == code {
			return
		}
	}
	t.Fatalf("expected degradation %q: %s\ngot: %+v", code, why, top.Degraded)
}

func TestUnsyncedIdentityIsDegraded(t *testing.T) {
	in := healthyInput(edge(podNode("prod", "web", "u"), extNode("1.2.3.4")))
	in.IdentitySynced = false

	top := Build(in, LevelNamespace)
	assertHasDegradation(t, top, DegradedIdentityUnsynced,
		"a podUID that resolves to nothing before sync means 'not yet seen'")
}

func TestNoSensorsIsDegraded(t *testing.T) {
	in := healthyInput()
	in.Sensors = 0

	top := Build(in, LevelNamespace)
	assertHasDegradation(t, top, DegradedNoSensors,
		"an empty graph with no sensors means nothing is observing, not that the "+
			"cluster is idle")
}

func TestStaleIngestIsDegraded(t *testing.T) {
	in := healthyInput(edge(podNode("prod", "web", "u"), extNode("1.2.3.4")))
	in.LastIngest = time.Unix(900, 0) // 100s before Now

	top := Build(in, LevelNamespace)
	assertHasDegradation(t, top, DegradedIngestStale,
		"a lagging window looks current unless staleness is stated")
}

func TestTruncatedFlowsAreDegraded(t *testing.T) {
	e := edge(podNode("prod", "web", "u"), extNode("1.2.3.4"))
	e.Truncated = 3

	top := Build(healthyInput(e), LevelNamespace)
	assertHasDegradation(t, top, DegradedTruncatedFlows,
		"a truncated flow has an incomplete lifecycle and must be flagged")
}

func TestDroppedEdgesAreDegraded(t *testing.T) {
	in := healthyInput(edge(podNode("prod", "web", "u"), extNode("1.2.3.4")))
	in.DroppedEdges = 42

	top := Build(in, LevelNamespace)
	assertHasDegradation(t, top, DegradedEdgesDropped, "a partial view must say so")
}

// TestHealthyViewHasEmptyNotNilDegraded verifies "complete" is unambiguous.
func TestHealthyViewHasEmptyNotNilDegraded(t *testing.T) {
	top := Build(healthyInput(edge(podNode("prod", "web", "u"), extNode("1.2.3.4"))),
		LevelNamespace)

	require.NotNil(t, top.Degraded, "null would be ambiguous; [] means complete")
	assert.Empty(t, top.Degraded)
}

func TestUnitIsConnections(t *testing.T) {
	top := Build(healthyInput(), LevelNamespace)
	assert.Equal(t, "connections", top.Unit,
		"the sensor emits no byte counts, so the unit must never imply volume")
}

// TestOutputIsDeterministic verifies two builds of the same input agree.
//
// A consumer diffing snapshots must not see a reshuffle that reflects only map
// iteration order.
func TestOutputIsDeterministic(t *testing.T) {
	in := healthyInput(
		edge(podNode("prod", "web", "u1"), extNode("a.com")),
		edge(podNode("prod", "api", "u2"), extNode("b.com")),
		edge(podNode("staging", "x", "u3"), extNode("c.com")),
	)

	first := Build(in, LevelNamespace)
	for i := 0; i < 20; i++ {
		next := Build(in, LevelNamespace)
		require.Equal(t, first.Nodes, next.Nodes, "node order must be stable")
		require.Equal(t, first.Edges, next.Edges, "edge order must be stable")
	}
}

// TestConnectionsAreNotSummedObservations guards against the observationCount
// trap: the graph adds connection counts, never kernel observation counts.
func TestConnectionsAreNotSummedObservations(t *testing.T) {
	src := podNode("prod", "web", "u1")
	dst := podNode("prod", "api", "u2")

	// Two input edges between the same pair must sum their CONNECTION counts.
	in := healthyInput(edge(src, dst), edge(src, dst))
	in.Edges[1].Connections = 4

	top := Build(in, LevelNamespace)
	require.Len(t, top.Edges, 1)
	assert.Equal(t, uint64(5), top.Edges[0].Connections,
		"counts must add, and they are connections, not kernel observations")
}

func TestPodWithoutWorkloadStaysAtPodLevel(t *testing.T) {
	// A Pod with no resolved workload name cannot be rolled up honestly.
	orphan := Node{Key: "pod:uid-x", Kind: KindPod, PodUID: "uid-x", Namespace: "prod"}
	ext := extNode("1.2.3.4")

	top := Build(healthyInput(edge(orphan, ext)), LevelWorkload)

	var found bool
	for _, n := range top.Nodes {
		if n.Key == orphan.Key {
			found = true
			assert.Equal(t, KindPod, n.Kind,
				"an unresolvable workload must not be invented")
		}
	}
	assert.True(t, found, "the pod must still appear rather than vanish")
}

// TestWorkloadRollupGroupsByController is the regression this fix exists for.
//
// The rollup used to key on the pod's own name, which made the workload view a
// byte-for-byte copy of the pod view. On a live cluster both levels returned 45
// nodes, each labelled with a ReplicaSet hash suffix, so an operator switching
// to workload level saw nothing change and would reasonably conclude the view
// was broken.
func TestWorkloadRollupGroupsByController(t *testing.T) {
	ext := extNode("1.2.3.4")

	// Three replicas of one Deployment.
	a := ownedPodNode("prod", "Deployment", "web", "web-7b9c8d4f5-aaaaa", "uid-a")
	b := ownedPodNode("prod", "Deployment", "web", "web-7b9c8d4f5-bbbbb", "uid-b")
	c := ownedPodNode("prod", "Deployment", "web", "web-7b9c8d4f5-ccccc", "uid-c")

	// A StatefulSet in the same namespace with a DIFFERENT name.
	d := ownedPodNode("prod", "StatefulSet", "db", "db-0", "uid-d")

	pod := Build(healthyInput(
		edge(a, ext), edge(b, ext), edge(c, ext), edge(d, ext),
	), LevelPod)
	wl := Build(healthyInput(
		edge(a, ext), edge(b, ext), edge(c, ext), edge(d, ext),
	), LevelWorkload)

	require.Len(t, wl.Nodes, 3,
		"three replicas collapse to one workload node; the StatefulSet stays separate; plus the external")
	assert.Less(t, len(wl.Nodes), len(pod.Nodes),
		"the workload view MUST differ from the pod view, or it is not a rollup")

	var web, db *Node
	for i := range wl.Nodes {
		n := &wl.Nodes[i]
		switch n.WorkloadName {
		case "web":
			web = n
		case "db":
			db = n
		}
	}

	require.NotNil(t, web, "the Deployment must survive as one node")
	assert.Equal(t, KindWorkload, web.Kind)
	assert.Equal(t, "Deployment/web", web.Label,
		"the label must name the controller kind, not a replica hash")
	assert.Equal(t, "prod", web.Namespace)
	assert.Empty(t, web.PodUID,
		"a rolled-up node must not claim one member's pod UID as its own")

	require.NotNil(t, db, "a StatefulSet with a different name must stay its own node")
	assert.Equal(t, "StatefulSet/db", db.Label)
}

// TestWorkloadRollupSeparatesKindsWithTheSameName guards the key.
//
// A namespace can hold a Deployment and a StatefulSet that share a name. Keying
// on namespace+name alone would merge them and attribute one controller's
// traffic to the other.
func TestWorkloadRollupSeparatesKindsWithTheSameName(t *testing.T) {
	ext := extNode("1.2.3.4")
	dep := ownedPodNode("prod", "Deployment", "api", "api-abc123-x", "uid-dep")
	sts := ownedPodNode("prod", "StatefulSet", "api", "api-0", "uid-sts")

	top := Build(healthyInput(edge(dep, ext), edge(sts, ext)), LevelWorkload)

	var labels []string
	for _, n := range top.Nodes {
		if n.Kind == KindWorkload {
			labels = append(labels, n.Label)
		}
	}
	require.ElementsMatch(t, []string{"Deployment/api", "StatefulSet/api"}, labels,
		"same name, different kind must not merge")
}

// TestWorkloadRollupSumsConnections pins the aggregation across replicas.
func TestWorkloadRollupSumsConnections(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := ownedPodNode("prod", "Deployment", "web", "web-a", "uid-a")
	b := ownedPodNode("prod", "Deployment", "web", "web-b", "uid-b")

	ea, eb := edge(a, ext), edge(b, ext)
	ea.Connections, eb.Connections = 3, 4

	top := Build(healthyInput(ea, eb), LevelWorkload)

	require.Len(t, top.Edges, 1,
		"two replicas reaching the same external host collapse to one edge")
	assert.Equal(t, uint64(7), top.Edges[0].Connections,
		"counts must add")
}

// TestWorkloadNodeKeepsControllerIdentity guards the group property.
//
// The workload identity survives rollup because every member shares it. Name
// and PodUID are excluded precisely because they differ per member.
func TestWorkloadNodeKeepsControllerIdentity(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := ownedPodNode("prod", "Deployment", "web", "web-a", "uid-a")

	top := Build(healthyInput(edge(a, ext)), LevelWorkload)

	for _, n := range top.Nodes {
		if n.Kind != KindWorkload {
			continue
		}
		assert.Equal(t, "Deployment", n.WorkloadKind)
		assert.Equal(t, "web", n.WorkloadName)
		return
	}
	t.Fatal("no workload node produced")
}

func TestInvalidLevelDefaultsToNamespace(t *testing.T) {
	top := Build(healthyInput(), Level("nonsense"))
	assert.Equal(t, LevelNamespace, top.Level)
}

func TestEmptyTopologyIsWellFormed(t *testing.T) {
	top := Build(healthyInput(), LevelNamespace)

	assert.NotNil(t, top.Nodes, "empty must encode as [] not null")
	assert.NotNil(t, top.Edges)
	assert.Empty(t, top.Nodes)
	assert.Empty(t, top.Edges)
}

func TestLevelValid(t *testing.T) {
	assert.True(t, LevelNamespace.Valid())
	assert.True(t, LevelWorkload.Valid())
	assert.True(t, LevelPod.Valid())
	assert.False(t, Level("nope").Valid())
	assert.False(t, Level("").Valid())
}

// TestPodNodeCarriesItsController guards the POD level specifically.
//
// The workload fields were originally copied only inside the rollup branch, so
// at POD level -- where the node IS a pod -- they were silently dropped. A pod
// name carries a ReplicaSet hash, so this is the level where "which Deployment
// is this?" has to be answerable.
func TestPodNodeCarriesItsController(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := ownedPodNode("prod", "Deployment", "web", "web-7b9c8d4f5-aaaaa", "uid-a")

	top := Build(healthyInput(edge(a, ext)), LevelPod)

	for _, n := range top.Nodes {
		if n.Key != a.Key {
			continue
		}
		assert.Equal(t, "Deployment", n.WorkloadKind)
		assert.Equal(t, "web", n.WorkloadName)
		assert.Equal(t, "web-7b9c8d4f5-aaaaa", n.Name, "pod level keeps the pod's own name")
		return
	}
	t.Fatal("pod node missing at pod level")
}

// TestNamespaceRollupDropsControllerIdentity is the other half.
//
// A namespace node has no single controller, so claiming one would be a
// property of one member presented as a property of the group.
func TestNamespaceRollupDropsControllerIdentity(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := ownedPodNode("prod", "Deployment", "web", "web-a", "uid-a")
	b := ownedPodNode("prod", "StatefulSet", "db", "db-0", "uid-b")

	top := Build(healthyInput(edge(a, ext), edge(b, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		assert.Empty(t, n.WorkloadName,
			"a namespace node must not claim one member's controller")
		assert.Empty(t, n.WorkloadKind)
		return
	}
	t.Fatal("no namespace node produced")
}

// TestGeoSurvivesAggregation is the regression for the field dying in Build.
//
// Geo was present on the input node, resolved by ingest, and carried through the
// source — then dropped in the node registry, exactly as the workload fields
// were before them. Verified against a live cluster: trace-ingest returned geo
// for 4 external nodes while the graph returned it for none.
func TestGeoSurvivesAggregation(t *testing.T) {
	ext := extNode("81.2.69.142")
	ext.Geo = &Geo{
		Country:     "GB",
		CountryName: "United Kingdom",
		City:        "London",
		Region:      "England",
	}
	pod := podNode("prod", "web-abc", "uid-a")

	for _, level := range []Level{LevelNamespace, LevelWorkload, LevelPod} {
		top := Build(healthyInput(edge(pod, ext)), level)

		var found *Node
		for i := range top.Nodes {
			if top.Nodes[i].Key == ext.Key {
				found = &top.Nodes[i]
			}
		}
		require.NotNil(t, found, "external node missing at %s", level)
		require.NotNil(t, found.Geo, "geo dropped at %s", level)
		assert.Equal(t, "GB", found.Geo.Country)
		assert.Equal(t, "London", found.Geo.City)
	}
}

// TestGeoAbsentStaysAbsent is the honesty half.
//
// An unenriched node must omit the field rather than carry an empty object, or
// the UI would render "country: " for a peer MaxMind has never heard of.
func TestGeoAbsentStaysAbsent(t *testing.T) {
	ext := extNode("1.1.1.1")
	pod := podNode("prod", "web-abc", "uid-a")

	top := Build(healthyInput(edge(pod, ext)), LevelPod)

	for _, n := range top.Nodes {
		if n.Key == ext.Key {
			assert.Nil(t, n.Geo, "an unenriched node must not gain an empty geo")
			return
		}
	}
	t.Fatal("external node missing")
}

// procNode is a pod carrying one resolved executable.
func procNode(ns, name, uid string, pid uint32, comm, exe string) Node {
	n := podNode(ns, name, uid)
	n.Processes = []Process{{PID: pid, Comm: comm, ExePath: exe}}
	return n
}

func commsOf(ps []Process) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Comm)
	}
	return out
}

// TestRolledUpNodeUnionsProcessesAcrossMembers is the aggregation invariant for
// processes.
//
// A rolled-up node has many pods behind it, so its process list must be the
// union over them. Taking the first member's list instead presents one pod's
// binary as the group's: verified on a live cluster, kube-system came back
// labelled "coredns" while the source comment claimed a union.
func TestRolledUpNodeUnionsProcessesAcrossMembers(t *testing.T) {
	ext := extNode("1.2.3.4")

	// Namespace level: three unrelated pods roll into one namespace node.
	a := procNode("prod", "web-a", "uid-a", 10, "nginx", "/usr/sbin/nginx")
	b := procNode("prod", "api-b", "uid-b", 20, "python3", "/usr/bin/python3")
	c := procNode("prod", "db-c", "uid-c", 30, "postgres", "/usr/lib/postgresql/bin/postgres")

	top := Build(healthyInput(edge(a, ext), edge(b, ext), edge(c, ext)), LevelNamespace)

	var ns *Node
	for i := range top.Nodes {
		if top.Nodes[i].Kind == KindNamespace {
			ns = &top.Nodes[i]
		}
	}
	require.NotNil(t, ns, "namespace node missing")
	assert.ElementsMatch(t,
		[]string{"nginx", "python3", "postgres"},
		commsOf(ns.Processes),
		"a namespace must carry every member's executable")

	// Workload level: the same union, over the replicas of one controller.
	// A pod whose owner chain is unknown stays at pod level by design, so
	// these have to be owned pods for the rollup to happen at all.
	r1 := ownedPodNode("prod", "Deployment", "web", "web-a", "uid-1")
	r1.Processes = []Process{{PID: 10, Comm: "nginx", ExePath: "/usr/sbin/nginx"}}
	r2 := ownedPodNode("prod", "Deployment", "web", "web-b", "uid-2")
	r2.Processes = []Process{{PID: 11, Comm: "sidecar", ExePath: "/usr/bin/sidecar"}}

	wl := Build(healthyInput(edge(r1, ext), edge(r2, ext)), LevelWorkload)

	var group *Node
	for i := range wl.Nodes {
		if wl.Nodes[i].Kind == KindWorkload {
			group = &wl.Nodes[i]
		}
	}
	require.NotNil(t, group, "workload node missing")
	assert.ElementsMatch(t,
		[]string{"nginx", "sidecar"},
		commsOf(group.Processes),
		"a workload must carry every replica's executable")
}

// TestRolledUpNodeDedupsIdenticalProcesses guards the union against inflating.
//
// Every replica of a Deployment runs the same binary at a DIFFERENT pid, so a
// plain append across members makes a 16-replica namespace report 16 entries
// for one executable and the UI's "+N" counts replicas rather than binaries.
// Verified on a live cluster: the temporal namespace returned sixteen identical
// `pg_isready` entries.
//
// The pids here are deliberately distinct. An earlier version of this test gave
// every replica pid 1, which made a pid-keyed dedup look correct while the live
// cluster disproved it.
func TestRolledUpNodeDedupsIdenticalProcesses(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := procNode("prod", "web-a", "uid-a", 1, "nginx", "/usr/sbin/nginx")
	b := procNode("prod", "web-b", "uid-b", 417, "nginx", "/usr/sbin/nginx")
	c := procNode("prod", "web-c", "uid-c", 90210, "nginx", "/usr/sbin/nginx")

	top := Build(healthyInput(edge(a, ext), edge(b, ext), edge(c, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		assert.Len(t, n.Processes, 1, "three replicas of one binary are one entry")
		assert.Equal(t, "nginx", n.Processes[0].Comm)
		return
	}
	t.Fatal("namespace node missing")
}

// TestRolledUpNodeDropsMemberPids keeps a member's property off the group.
//
// A pid belongs to one process in one pod's PID namespace. Carrying one onto a
// namespace node invites an operator to go looking for a pid the node does not
// identify. Zero means "not applicable at this level"; the pod view is where a
// pid is a real answer.
func TestRolledUpNodeDropsMemberPids(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := procNode("prod", "web-a", "uid-a", 417, "nginx", "/usr/sbin/nginx")

	top := Build(healthyInput(edge(a, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		require.Len(t, n.Processes, 1)
		assert.Zero(t, n.Processes[0].PID, "a group must not carry a member's pid")
		return
	}
	t.Fatal("namespace node missing")
}

// TestRolledUpNodeKeepsDistinctExecutables is the other half of the dedup: two
// DIFFERENT binaries that happen to share a pid are two facts, not one.
func TestRolledUpNodeKeepsDistinctExecutables(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := procNode("prod", "web-a", "uid-a", 1, "nginx", "/usr/sbin/nginx")
	b := procNode("prod", "web-b", "uid-b", 1, "envoy", "/usr/bin/envoy")

	top := Build(healthyInput(edge(a, ext), edge(b, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		assert.ElementsMatch(t, []string{"nginx", "envoy"}, commsOf(n.Processes),
			"distinct executables must survive a shared pid")
		return
	}
	t.Fatal("namespace node missing")
}

// TestRolledUpNodeProcessListIsBounded keeps the union from scaling with the
// cluster.
//
// A namespace is every pod in it, so an unbounded union grows with cluster size
// on every Build, and the UI tooltip draws one line per entry.
func TestRolledUpNodeProcessListIsBounded(t *testing.T) {
	ext := extNode("1.2.3.4")

	edges := make([]InputEdge, 0, maxGroupProcesses*2)
	for i := 0; i < maxGroupProcesses*2; i++ {
		p := procNode("prod",
			"pod-"+string(rune('a'+i%26))+string(rune('a'+i/26)),
			"uid-"+string(rune('a'+i%26))+string(rune('a'+i/26)),
			uint32(i+1), "bin"+string(rune('a'+i%26))+string(rune('a'+i/26)), "/bin/x")
		edges = append(edges, edge(p, ext))
	}

	top := Build(healthyInput(edges...), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		assert.LessOrEqual(t, len(n.Processes), maxGroupProcesses,
			"a namespace's process union must be bounded")
		return
	}
	t.Fatal("namespace node missing")
}

// TestPodNodeKeepsItsOwnProcesses is the unrolled half.
//
// At pod level the node IS the pod, so its list is a property of that key and
// must survive untouched -- including entries that would dedup away if it were
// treated as a group.
func TestPodNodeKeepsItsOwnProcesses(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := podNode("prod", "web-a", "uid-a")
	a.Processes = []Process{
		{PID: 1, Comm: "nginx", ExePath: "/usr/sbin/nginx"},
		{PID: 1, Comm: "nginx", ExePath: "/usr/sbin/nginx"},
	}

	top := Build(healthyInput(edge(a, ext)), LevelPod)

	for _, n := range top.Nodes {
		if n.Key != a.Key {
			continue
		}
		assert.Len(t, n.Processes, 2, "pod level must not dedup a pod's own list")
		return
	}
	t.Fatal("pod node missing")
}

// TestRolledUpNodeDeletedOnlyWhenEveryMemberIs is the tombstone rule.
//
// One deleted pod inside a live namespace must not mark the namespace deleted:
// a live graph would dim a namespace that is still serving traffic.
func TestRolledUpNodeDeletedOnlyWhenEveryMemberIs(t *testing.T) {
	ext := extNode("1.2.3.4")
	live := podNode("prod", "web-a", "uid-a")
	gone := podNode("prod", "web-b", "uid-b")
	gone.Deleted = true

	top := Build(healthyInput(edge(live, ext), edge(gone, ext)), LevelNamespace)
	for _, n := range top.Nodes {
		if n.Kind == KindNamespace {
			assert.False(t, n.Deleted, "one deleted member must not delete the group")
			return
		}
	}
	t.Fatal("namespace node missing")

	allGone := Build(healthyInput(edge(gone, ext)), LevelNamespace)
	for _, n := range allGone.Nodes {
		if n.Kind == KindNamespace {
			assert.True(t, n.Deleted, "a group whose every member is deleted is deleted")
			return
		}
	}
	t.Fatal("namespace node missing")
}

// labelledPod is a pod with labels and one container.
func labelledPod(ns, name, uid string, labels map[string]string, image string) Node {
	n := podNode(ns, name, uid)
	n.Labels = labels
	n.Containers = []Container{{Name: "app", Image: image, Running: true}}
	return n
}

// TestRolledUpNodeIntersectsLabels is the filter-correctness invariant.
//
// A union would let a filter on `app=coredns` match a namespace that also holds
// `app=metrics-server`, so the filter would silently return pods that do not
// carry the label — a false positive in the one place a reader is filtering for
// something specific. An intersection only ever reports a label true of EVERY
// member.
func TestRolledUpNodeIntersectsLabels(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := labelledPod("prod", "web-a", "uid-a",
		map[string]string{"app": "web", "team": "payments"}, "web:1")
	b := labelledPod("prod", "api-b", "uid-b",
		map[string]string{"app": "api", "team": "payments"}, "api:1")

	top := Build(healthyInput(edge(a, ext), edge(b, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		assert.Equal(t, map[string]string{"team": "payments"}, n.Labels,
			"a namespace must report only labels true of every member")
		return
	}
	t.Fatal("namespace node missing")
}

// TestRolledUpNodeDropsConflictingLabelValues is the value half.
//
// Two pods both labelled `app` with DIFFERENT values have no common `app`.
// Keeping either would be a claim about the group that no member supports.
func TestRolledUpNodeDropsConflictingLabelValues(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := labelledPod("prod", "web-a", "uid-a", map[string]string{"app": "web"}, "web:1")
	b := labelledPod("prod", "web-b", "uid-b", map[string]string{"app": "api"}, "web:1")

	top := Build(healthyInput(edge(a, ext), edge(b, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		assert.NotContains(t, n.Labels, "app",
			"a key with conflicting values has no common value")
		return
	}
	t.Fatal("namespace node missing")
}

// TestRolledUpNodeClearsLabelsWhenAMemberHasNone is the strict reading.
//
// An empty map counts as a real "no labels" rather than as missing data.
// Skipping it would be the lenient reading, and it produces exactly the false
// positive the intersection exists to prevent: one unlabelled pod would leave
// the namespace claiming `app=coredns` for all of it.
//
// The cost is that a group containing an unresolved pod reports no labels,
// which is visible and honest, and one drill-down away from the truth at pod
// level where labels are actually informative.
func TestRolledUpNodeClearsLabelsWhenAMemberHasNone(t *testing.T) {
	ext := extNode("1.2.3.4")
	labelled := labelledPod("prod", "web-a", "uid-a", map[string]string{"app": "web"}, "web:1")
	bare := podNode("prod", "web-b", "uid-b")

	top := Build(healthyInput(edge(labelled, ext), edge(bare, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		assert.Empty(t, n.Labels,
			"one member with no labels must clear the group's labels")
		return
	}
	t.Fatal("namespace node missing")
}

// TestRolledUpNodeUnionsContainers is the deliberate asymmetry with labels.
//
// A namespace running six images genuinely runs six images, and an image in the
// list really is in the group, so a union cannot produce a false positive the
// way a label union can.
func TestRolledUpNodeUnionsContainers(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := labelledPod("prod", "web-a", "uid-a", nil, "web:1")
	b := labelledPod("prod", "api-b", "uid-b", nil, "api:1")

	top := Build(healthyInput(edge(a, ext), edge(b, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		images := make([]string, 0, len(n.Containers))
		for _, c := range n.Containers {
			images = append(images, c.Image)
		}
		assert.ElementsMatch(t, []string{"web:1", "api:1"}, images,
			"a namespace must report every image it runs")
		return
	}
	t.Fatal("namespace node missing")
}

// TestRolledUpNodeDedupsContainersByImage keeps replicas from inflating the list.
func TestRolledUpNodeDedupsContainersByImage(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := labelledPod("prod", "web-a", "uid-a", nil, "web:1")
	b := labelledPod("prod", "web-b", "uid-b", nil, "web:1")
	c := labelledPod("prod", "web-c", "uid-c", nil, "web:1")

	top := Build(healthyInput(edge(a, ext), edge(b, ext), edge(c, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		assert.Len(t, n.Containers, 1, "three replicas of one image are one entry")
		return
	}
	t.Fatal("namespace node missing")
}

// TestRolledUpNodeKeepsDistinctImagesWithTheSameContainerName is why the dedup
// keys on image and not on name.
//
// Two different workloads can both name their container "app". Keying on the
// name would merge them and report an image that is not what that name runs.
func TestRolledUpNodeKeepsDistinctImagesWithTheSameContainerName(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := labelledPod("prod", "web-a", "uid-a", nil, "web:1")
	b := labelledPod("prod", "api-b", "uid-b", nil, "api:1")
	// Both carry Container.Name == "app" via labelledPod.

	top := Build(healthyInput(edge(a, ext), edge(b, ext)), LevelNamespace)

	for _, n := range top.Nodes {
		if n.Kind != KindNamespace {
			continue
		}
		assert.Len(t, n.Containers, 2,
			"distinct images sharing a container name are distinct entries")
		return
	}
	t.Fatal("namespace node missing")
}

// TestPodNodeKeepsItsOwnLabelsAndContainers is the unrolled half.
func TestPodNodeKeepsItsOwnLabelsAndContainers(t *testing.T) {
	ext := extNode("1.2.3.4")
	a := labelledPod("prod", "web-a", "uid-a",
		map[string]string{"app": "web", "pod-template-hash": "7b9c8d4f5"}, "web:1")

	top := Build(healthyInput(edge(a, ext)), LevelPod)

	for _, n := range top.Nodes {
		if n.Key != a.Key {
			continue
		}
		assert.Equal(t, "web", n.Labels["app"])
		assert.Equal(t, "7b9c8d4f5", n.Labels["pod-template-hash"],
			"pod level must not intersect away a pod's own labels")
		assert.Len(t, n.Containers, 1)
		return
	}
	t.Fatal("pod node missing")
}
