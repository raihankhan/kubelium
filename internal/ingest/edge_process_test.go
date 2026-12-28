// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"fmt"
	"testing"
	"time"
)

func edgeProcObs(comm string, pid uint32, image, flowID string, at time.Time) Observation {
	return Observation{
		Key: EdgeKey{
			SrcNode:  "pod:web",
			DstNode:  "ext:203.0.113.5",
			Protocol: "tcp",
			DstPort:  PortClass("443"),
		},
		FlowID: flowID,
		At:     at,
		State:  "established",
		Process: ProcessRef{
			PID:     pid,
			Comm:    comm,
			ExePath: "/usr/bin/" + comm,
		},
		Image: image,
	}
}

// TestEdgeNamesTheProcessThatOpenedIt is the whole point: an edge to an external
// address must say which binary opened it, because that is what distinguishes an
// attacker from the legitimate client.
func TestEdgeNamesTheProcessThatOpenedIt(t *testing.T) {
	s := NewStore(Options{})
	now := time.Now()

	s.Ingest(edgeProcObs("curl", 1234, "alpine/curl:8", "f1", now))

	snap := s.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("got %d edges, want 1", len(snap))
	}
	procs := snap[0].Stats.Processes
	if len(procs) != 1 {
		t.Fatalf("got %d processes, want 1", len(procs))
	}
	if procs[0].Comm != "curl" {
		t.Errorf("comm = %q, want curl", procs[0].Comm)
	}
	if procs[0].Image != "alpine/curl:8" {
		t.Errorf("image = %q, want alpine/curl:8", procs[0].Image)
	}
}

// TestDistinctExecutablesCoexist covers the case a node-level list cannot: two
// binaries on one edge to the same address.
func TestDistinctExecutablesCoexist(t *testing.T) {
	s := NewStore(Options{})
	now := time.Now()

	s.Ingest(edgeProcObs("curl", 1, "alpine/curl:8", "f1", now))
	s.Ingest(edgeProcObs("python3", 2, "app:1.2", "f2", now))

	procs := s.Snapshot()[0].Stats.Processes
	if len(procs) != 2 {
		t.Fatalf("got %d processes, want 2 (curl and python3)", len(procs))
	}
	seen := map[string]bool{}
	for _, p := range procs {
		seen[p.Comm] = true
	}
	if !seen["curl"] || !seen["python3"] {
		t.Errorf("missing an executable: %v", seen)
	}
}

// TestSameExecutableDeduplicatesOnCommNotPID guards the pg_isready failure: pids
// churn, so keying on pid filled a rolled-up node with 16 copies of one binary.
func TestSameExecutableDeduplicatesOnCommNotPID(t *testing.T) {
	s := NewStore(Options{})
	now := time.Now()

	for i := uint32(1); i <= 10; i++ {
		s.Ingest(edgeProcObs("pg_isready", i, "postgres:16", fmt.Sprintf("f%d", i), now))
	}

	procs := s.Snapshot()[0].Stats.Processes
	if len(procs) != 1 {
		t.Fatalf("got %d entries for one executable, want 1; keying on pid would "+
			"produce %d", len(procs), 10)
	}
	if procs[0].PID != 10 {
		t.Errorf("pid = %d, want the newest (10)", procs[0].PID)
	}
	if procs[0].Records != 10 {
		t.Errorf("records = %d, want 10", procs[0].Records)
	}
}

// TestProcessListIsBounded keeps memory per edge predictable.
func TestProcessListIsBounded(t *testing.T) {
	s := NewStore(Options{})
	now := time.Now()

	for i := 0; i < maxEdgeProcesses+20; i++ {
		s.Ingest(edgeProcObs(fmt.Sprintf("proc%d", i), uint32(i), "img", fmt.Sprintf("f%d", i), now))
	}

	procs := s.Snapshot()[0].Stats.Processes
	if len(procs) > maxEdgeProcesses {
		t.Errorf("list grew to %d, want at most %d", len(procs), maxEdgeProcesses)
	}
}

// TestEmptyProcessIsNotRecorded: a state event with no pid must not add an empty
// entry that outranks real ones in the bounded list.
func TestEmptyProcessIsNotRecorded(t *testing.T) {
	s := NewStore(Options{})
	now := time.Now()

	obs := edgeProcObs("", 0, "", "f1", now)
	obs.Process = ProcessRef{}
	s.Ingest(obs)

	procs := s.Snapshot()[0].Stats.Processes
	if len(procs) != 0 {
		t.Errorf("got %d processes from a record with no comm, want 0", len(procs))
	}
}

// TestSnapshotDoesNotAliasBucketProcesses is the aliasing hazard: `cp := *st`
// shares the backing array, so the returned view would be a window onto live
// bucket state and a caller mutating it would corrupt the store.
//
// Verified by mutation rather than by inspection: with the defensive copy
// removed this test fails, which is the only way to know the guard is load-
// bearing rather than decorative.
func TestSnapshotDoesNotAliasBucketProcesses(t *testing.T) {
	s := NewStore(Options{})
	now := time.Now()

	s.Ingest(edgeProcObs("curl", 1, "img", "f1", now))

	snap := s.Snapshot()
	if len(snap) != 1 || len(snap[0].Stats.Processes) != 1 {
		t.Fatalf("setup: got %d edges / %d processes, want 1/1",
			len(snap), len(snap[0].Stats.Processes))
	}

	// Mutate what the caller was handed, the way a consumer adjusting a field
	// would. A correct implementation leaves the store untouched.
	snap[0].Stats.Processes[0].Comm = "MUTATED"
	snap[0].Stats.Processes[0].Records = 99999

	fresh := s.Snapshot()
	got := fresh[0].Stats.Processes[0]
	if got.Comm != "curl" {
		t.Errorf("store saw the caller's mutation: comm = %q, want curl; the "+
			"snapshot aliases a live bucket", got.Comm)
	}
	if got.Records != 1 {
		t.Errorf("store saw the caller's mutation: records = %d, want 1", got.Records)
	}
}

// TestSnapshotUnionsProcessesAcrossBuckets: buckets are disjoint time slices, so
// the same executable in two of them opened flows in both.
func TestSnapshotUnionsProcessesAcrossBuckets(t *testing.T) {
	s := NewStore(Options{})
	base := time.Now()

	s.Ingest(edgeProcObs("curl", 1, "img", "f1", base))
	s.Ingest(edgeProcObs("curl", 2, "img", "f2", base.Add(2*DefaultBucket)))

	procs := s.Snapshot()[0].Stats.Processes
	if len(procs) != 1 {
		t.Fatalf("got %d entries for one executable across two buckets, want 1", len(procs))
	}
	if procs[0].Records != 2 {
		t.Errorf("records = %d, want 2; a max would under-count whichever "+
			"slice was smaller", procs[0].Records)
	}
}

// TestNodeProcessListUnchanged guards the existing behaviour: adding edge
// processes must not disturb the node-level list.
func TestNodeProcessListUnchanged(t *testing.T) {
	line := flowRecord(func(m map[string]any) {
		m["process"] = map[string]any{"pid": 42, "comm": "curl", "exePath": "/usr/bin/curl"}
		m["destination"] = "203.0.113.5:443"
	})

	_, src, _, ok, err := Decode(line, nil)
	if err != nil || !ok {
		t.Fatalf("decode ok=%v err=%v", ok, err)
	}
	if len(src.Processes) != 1 || src.Processes[0].Comm != "curl" {
		t.Errorf("node process list changed: %+v", src.Processes)
	}
}

// TestDecodeCarriesProcessOnObservation is what makes the edge answer possible.
func TestDecodeCarriesProcessOnObservation(t *testing.T) {
	line := flowRecord(func(m map[string]any) {
		m["process"] = map[string]any{"pid": 42, "comm": "curl", "exePath": "/usr/bin/curl"}
		m["destination"] = "203.0.113.5:443"
	})

	obs, _, _, ok, err := Decode(line, nil)
	if err != nil || !ok {
		t.Fatalf("decode ok=%v err=%v", ok, err)
	}
	if obs.Process.Comm != "curl" {
		t.Errorf("observation process = %q, want curl", obs.Process.Comm)
	}
	if obs.Process.PID != 42 {
		t.Errorf("observation pid = %d, want 42", obs.Process.PID)
	}
}

// TestProcessGetsItsOwnContainerImage is the reason ContainerRef carries an ID.
//
// A pod with a sidecar is where taking the first container is wrong in the way
// that matters: the debug sidecar opening an outbound connection would be
// attributed to the application image.
func TestProcessGetsItsOwnContainerImage(t *testing.T) {
	node := NodeRef{
		Key:  "pod:web",
		Kind: NodePod,
		Containers: []ContainerRef{
			{ID: "aaaa", Name: "app", Image: "example/app:1.0"},
			{ID: "bbbb", Name: "debug", Image: "nicolaka/netshoot:latest"},
		},
	}

	if got := imageForContainer("bbbb", node); got != "nicolaka/netshoot:latest" {
		t.Errorf("image = %q, want the sidecar's image; the first container is %q",
			got, node.Containers[0].Image)
	}
	if got := imageForContainer("aaaa", node); got != "example/app:1.0" {
		t.Errorf("image = %q, want the app image", got)
	}
}

// TestContainerIDPrefixesAreNormalised: the sensor derives an ID from a cgroup
// path while the mirror reports the Pod status form, so both must reduce to the
// same bare hex.
func TestContainerIDPrefixesAreNormalised(t *testing.T) {
	const hex = "f98a942307b87113869d9e988798abc6d0b02fb67a2786921e3abe61ce8a622a"
	for _, form := range []string{
		hex,
		"containerd://" + hex,
		"cri-containerd-" + hex + ".scope",
		"docker://" + hex,
	} {
		if got := normalizeContainerID(form); got != hex {
			t.Errorf("normalizeContainerID(%q) = %q, want %q", form, got, hex)
		}
	}
}

// TestImageFallsBackWhenContainerUnmatched keeps a partially-resolved record
// useful rather than blank, and never invents an image that is not on the node.
func TestImageFallsBackWhenContainerUnmatched(t *testing.T) {
	node := NodeRef{
		Containers: []ContainerRef{{ID: "aaaa", Name: "app", Image: "example/app:1.0"}},
	}

	if got := imageForContainer("cccc", node); got != "example/app:1.0" {
		t.Errorf("unmatched ID = %q, want the fallback to the pod's first image", got)
	}
	if got := imageForContainer("", node); got != "" {
		t.Errorf("empty ID = %q, want \"\"; there is no container to attribute", got)
	}
	if got := imageForContainer("aaaa", NodeRef{}); got != "" {
		t.Errorf("no containers = %q, want \"\"", got)
	}
}

// TestHostProcessHasNoImage: a host process runs in no container, so claiming an
// image for it would be a fabrication.
func TestHostProcessHasNoImage(t *testing.T) {
	if got := imageForContainer("anything", NodeRef{Key: "host:x", Kind: NodeHost}); got != "" {
		t.Errorf("host process image = %q, want \"\"", got)
	}
}

// TestSetEphemeralFromOverridesTheDefault covers the config knob that replaces
// the runtime read: the node's real range cannot be read without CAP_SYS_ADMIN,
// so an operator sets it instead.
func TestSetEphemeralFromOverridesTheDefault(t *testing.T) {
	t.Cleanup(func() { SetEphemeralFrom(0) })

	if EphemeralFrom() != defaultEphemeralFrom {
		t.Fatalf("start = %d, want the default %d", EphemeralFrom(), defaultEphemeralFrom)
	}

	SetEphemeralFrom(10000)
	if EphemeralFrom() != 10000 {
		t.Fatalf("after set = %d, want 10000", EphemeralFrom())
	}
	// The behaviour that matters: a client port between the node's range start
	// and the old hardcoded threshold now collapses instead of becoming an edge.
	if got := ClassifyPort(21462); got != PortEphemeral {
		t.Errorf("21462 = %q, want %q once the node's range is configured", got, PortEphemeral)
	}
	// A port below the range start still names a service.
	if got := ClassifyPort(5432); got != PortClass("5432") {
		t.Errorf("5432 = %q, want it kept as a named port", got)
	}

	// Non-positive restores the default rather than collapsing everything.
	for _, bad := range []int{0, -1} {
		SetEphemeralFrom(bad)
		if EphemeralFrom() != defaultEphemeralFrom {
			t.Errorf("SetEphemeralFrom(%d) = %d, want the default restored", bad, EphemeralFrom())
		}
	}
}
