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
	if procs[0].Flows != 10 {
		t.Errorf("flows = %d, want 10", procs[0].Flows)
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
	snap[0].Stats.Processes[0].Flows = 99999

	fresh := s.Snapshot()
	got := fresh[0].Stats.Processes[0]
	if got.Comm != "curl" {
		t.Errorf("store saw the caller's mutation: comm = %q, want curl; the "+
			"snapshot aliases a live bucket", got.Comm)
	}
	if got.Flows != 1 {
		t.Errorf("store saw the caller's mutation: flows = %d, want 1", got.Flows)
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
	if procs[0].Flows != 2 {
		t.Errorf("flows = %d, want 2; a max would under-count whichever slice "+
			"was smaller", procs[0].Flows)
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
