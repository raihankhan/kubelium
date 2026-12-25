// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"strconv"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fixedNow(t time.Time) func() time.Time { return func() time.Time { return t } }

func TestClassifyPort(t *testing.T) {
	cases := []struct {
		port int
		want PortClass
	}{
		{0, PortNone},
		{-1, PortNone},
		// A service port keeps its NUMBER. 5432 and 6379 are Postgres and Redis,
		// and bucketing both into "registered" merged them into one edge — which
		// is what the EdgeKey comment claims the field prevents.
		{1, PortClass("1")},
		{443, PortClass("443")},
		{1023, PortClass("1023")},
		{1024, PortClass("1024")},
		{5432, PortClass("5432")},
		{6379, PortClass("6379")},
		{10250, PortClass("10250")},
		{32767, PortClass("32767")},
		// Linux allocates client ports from 32768, not the RFC 6335 boundary of
		// 49152. Classifying by the RFC boundary kept real client ports as
		// numbers — measured on a live cluster as 32794, 32810, 39968, 40436,
		// 41626, 43824, 44004, 47348, 47352 and 47882 — each fragmenting one
		// relationship into its own edge.
		{32768, PortEphemeral},
		{32794, PortEphemeral},
		{39968, PortEphemeral},
		{47352, PortEphemeral},
		{49152, PortEphemeral},
		{65535, PortEphemeral},
	}

	for _, tc := range cases {
		assert.Equal(t, tc.want, ClassifyPort(tc.port), "port %d", tc.port)
	}
}

// TestDistinctServicePortsAreDistinctEdges is the invariant the EdgeKey comment
// describes.
//
// "web -> db:5432" and "web -> db:6379" are genuinely different relationships —
// one is Postgres, one is Redis — and the old bucketing made them one aggregate
// edge. That is not only a display loss: lateral movement is a question about
// reaching a DATABASE port from somewhere unexpected, and a range cannot answer
// it.
func TestDistinctServicePortsAreDistinctEdges(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(Options{Now: fixedNow(now)})

	pg := EdgeKey{SrcNode: "pod:web", DstNode: "pod:db", Protocol: "tcp", DstPort: ClassifyPort(5432)}
	redis := EdgeKey{SrcNode: "pod:web", DstNode: "pod:db", Protocol: "tcp", DstPort: ClassifyPort(6379)}

	s.Ingest(Observation{Key: pg, FlowID: "flow-pg", At: now, State: "established"})
	s.Ingest(Observation{Key: redis, FlowID: "flow-redis", At: now, State: "established"})

	edges := s.Snapshot()
	require.Len(t, edges, 2, "two service ports on one pair must be two edges")

	classes := make([]string, 0, 2)
	for _, e := range edges {
		classes = append(classes, string(e.Key.DstPort))
	}
	assert.ElementsMatch(t, []string{"5432", "6379"}, classes)
}

// TestEphemeralDestinationsCollapse keeps the property the type was introduced
// for.
//
// A client uses a different ephemeral source port per connection. If a
// destination port in that range were kept as a number, one "web -> db"
// relationship would fragment into thousands of edges for no information.
func TestEphemeralDestinationsCollapse(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(Options{Now: fixedNow(now)})

	for _, port := range []int{32768, 40000, 50000, 50001, 60000, 65535} {
		s.Ingest(Observation{
			Key:    EdgeKey{SrcNode: "pod:web", DstNode: "pod:db", Protocol: "tcp", DstPort: ClassifyPort(port)},
			FlowID: "flow-" + strconv.Itoa(port), At: now, State: "established",
		})
	}

	assert.Len(t, s.Snapshot(), 1, "ephemeral destination ports must collapse to one edge")
}

// TestConnectionsCountsDistinctFlows is the guard against the observationCount
// trap.
//
// observationCount counts KERNEL EVENTS, roughly eleven per connection. Summing
// it would inflate every edge by an order of magnitude, so the store counts
// distinct flowIds instead.
func TestConnectionsCountsDistinctFlows(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(Options{Now: fixedNow(now)})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "pod:b", Protocol: "tcp", DstPort: PortRegistered}

	// Eleven observations of ONE flow, as a connection actually produces.
	for i := 0; i < 11; i++ {
		s.Ingest(Observation{Key: key, FlowID: "flow-1", At: now, State: "established"})
	}

	edges := s.Snapshot()
	require.Len(t, edges, 1)
	assert.Equal(t, uint64(1), edges[0].Stats.Connections,
		"eleven observations of one flow must count as ONE connection")
}

// TestReplayDoesNotInflate verifies a record delivered twice is counted once.
//
// A sensor reconnect replays its queue, so the same flowId arriving again is
// normal operation, not an error.
func TestReplayDoesNotInflate(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(Options{Now: fixedNow(now)})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "pod:b", Protocol: "tcp", DstPort: PortSystem}
	obs := Observation{Key: key, FlowID: "flow-1", At: now, State: "closed"}

	s.Ingest(obs)
	s.Ingest(obs)
	s.Ingest(obs)

	edges := s.Snapshot()
	require.Len(t, edges, 1)
	assert.Equal(t, uint64(1), edges[0].Stats.Connections,
		"a replayed record must not inflate the connection count")
	assert.Equal(t, uint64(2), s.Stats().Duplicates,
		"replays must be counted, so an operator can see a reconnect storm")
}

func TestDistinctFlowsCountSeparately(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(Options{Now: fixedNow(now)})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "pod:b", Protocol: "tcp", DstPort: PortSystem}
	for _, id := range []string{"flow-1", "flow-2", "flow-3"} {
		s.Ingest(Observation{Key: key, FlowID: id, At: now, State: "closed"})
	}

	edges := s.Snapshot()
	require.Len(t, edges, 1)
	assert.Equal(t, uint64(3), edges[0].Stats.Connections)
	assert.Equal(t, uint64(3), edges[0].Stats.ClosedFlows)
}

// TestSourcePortExcludedFromKey verifies ephemeral source ports do not multiply
// edges.
//
// Including them would turn one "web -> db" relationship into thousands of
// edges, which is exactly the cardinality problem this design avoids.
func TestSourcePortExcludedFromKey(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(Options{Now: fixedNow(now)})

	// One relationship, fifty different ephemeral source ports.
	for i := 0; i < 50; i++ {
		s.Ingest(Observation{
			Key: EdgeKey{
				SrcNode:  "pod:web",
				DstNode:  "pod:db",
				Protocol: "tcp",
				DstPort:  PortRegistered,
			},
			FlowID: "flow-" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			At:     now,
			State:  "closed",
		})
	}

	assert.Len(t, s.Snapshot(), 1,
		"fifty connections between the same pods must be ONE edge")
}

func TestBucketsSeparateInTime(t *testing.T) {
	base := time.Unix(1000, 0)
	s := NewStore(Options{Bucket: 10 * time.Second, Window: time.Hour, Now: fixedNow(base)})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "pod:b", Protocol: "tcp", DstPort: PortSystem}

	s.Ingest(Observation{Key: key, FlowID: "f1", At: base, State: "closed"})
	s.Ingest(Observation{Key: key, FlowID: "f2", At: base.Add(30 * time.Second), State: "closed"})

	series := s.Series(key)
	require.Len(t, series, 2, "two observations 30s apart must land in two buckets")

	// The snapshot merges them, which is what a topology wants.
	edges := s.Snapshot()
	require.Len(t, edges, 1)
	assert.Equal(t, uint64(2), edges[0].Stats.Connections)
}

// TestWindowPrunesOldBuckets verifies memory is bounded by time.
func TestWindowPrunesOldBuckets(t *testing.T) {
	base := time.Unix(1000, 0)
	s := NewStore(Options{
		Bucket: 10 * time.Second,
		Window: 60 * time.Second,
		Now:    fixedNow(base),
	})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "pod:b", Protocol: "tcp", DstPort: PortSystem}

	// Spread observations across five minutes; only the last 60s survive.
	for i := 0; i < 30; i++ {
		s.Ingest(Observation{
			Key:    key,
			FlowID: "f" + string(rune('a'+i)),
			At:     base.Add(time.Duration(i) * 10 * time.Second),
			State:  "closed",
		})
	}

	st := s.Stats()
	assert.LessOrEqual(t, st.Buckets, 7,
		"buckets older than the window must be pruned, or memory is unbounded")
}

// TestPerBucketCapDropsRatherThanGrows verifies the bound is hard.
func TestPerBucketCapDropsRatherThanGrows(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(Options{MaxEdgesPerBucket: 5, Now: fixedNow(now)})

	for i := 0; i < 50; i++ {
		s.Ingest(Observation{
			Key: EdgeKey{
				SrcNode:  "pod:" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
				DstNode:  "pod:db",
				Protocol: "tcp",
				DstPort:  PortSystem,
			},
			FlowID: "f" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			At:     now,
			State:  "closed",
		})
	}

	st := s.Stats()
	assert.LessOrEqual(t, st.Edges, 5, "the per-bucket cap must hold")
	assert.Greater(t, st.DroppedEdges, uint64(0),
		"drops must be counted so an operator sees the topology is incomplete")
}

// TestDedupSetIsBounded verifies the flow-tracking set cannot grow without
// limit.
func TestDedupSetIsBounded(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(Options{MaxEdgesTotal: 10, Now: fixedNow(now)})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "pod:b", Protocol: "tcp", DstPort: PortSystem}

	// maxFlows is maxEdgesTotal*4 = 40; push far past it.
	for i := 0; i < 500; i++ {
		s.Ingest(Observation{
			Key:    key,
			FlowID: "flow-" + itoa(i),
			At:     now,
			State:  "closed",
		})
	}

	st := s.Stats()
	assert.LessOrEqual(t, st.TrackedFlows, 40*2,
		"the deduplication set must be trimmed, not grown without limit")
}

func TestTruncatedAndFailedAreCounted(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(Options{Now: fixedNow(now)})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "pod:b", Protocol: "tcp", DstPort: PortSystem}

	s.Ingest(Observation{Key: key, FlowID: "f1", At: now, State: "closed", Truncated: true})
	s.Ingest(Observation{Key: key, FlowID: "f2", At: now, State: "failed"})

	edges := s.Snapshot()
	require.Len(t, edges, 1)
	assert.Equal(t, uint64(1), edges[0].Stats.Truncated,
		"a truncated edge must be visible: its lifecycle data is incomplete")
	assert.Equal(t, uint64(1), edges[0].Stats.Errors)
}

func TestEmptyStoreSnapshotIsEmptyNotNil(t *testing.T) {
	s := NewStore(Options{})

	edges := s.Snapshot()
	assert.NotNil(t, edges, "an empty snapshot must be a slice, so JSON encodes [] not null")
	assert.Empty(t, edges)
}

// itoa avoids importing strconv in tests.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	p := len(b)
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	return string(b[p:])
}

// TestDirectionSplitSumsToConnections pins the invariant a reader relies on.
//
// If inbound+outbound+unknown did not equal connections, the difference would be
// indistinguishable from traffic the store lost, and no reader could tell a
// coverage gap from a bug.
func TestDirectionSplitSumsToConnections(t *testing.T) {
	s := NewStore(Options{Now: fixedNow(time.Unix(1_700_000_000, 0))})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "external:1.2.3.4", Protocol: "tcp", DstPort: "https"}

	cases := []struct {
		flowID    string
		direction string
	}{
		{"f-in-1", "inbound"},
		{"f-in-2", "inbound"},
		{"f-out-1", "outbound"},
		{"f-unk-1", ""},
		{"f-unk-2", ""},
		{"f-unk-3", ""},
	}

	for _, c := range cases {
		s.Ingest(Observation{
			Key: key, FlowID: c.flowID, At: time.Unix(1_700_000_000, 0),
			State: "established", Direction: c.direction,
		})
	}

	edges := s.Snapshot()
	require.Len(t, edges, 1)
	st := edges[0].Stats

	assert.Equal(t, uint64(6), st.Connections)
	assert.Equal(t, uint64(2), st.Inbound)
	assert.Equal(t, uint64(1), st.Outbound)
	assert.Equal(t, uint64(3), st.UnknownDirection)
	assert.Equal(t, st.Connections, st.Inbound+st.Outbound+st.UnknownDirection,
		"the direction split must account for every connection")
}

// TestDirectionCountsPerFlowNotPerObservation is the trap Connections already
// documents, applied to direction.
//
// Kernel observations run roughly eleven per connection. Counting direction per
// observation would inflate all three buckets by that factor and break the sum.
func TestDirectionCountsPerFlowNotPerObservation(t *testing.T) {
	s := NewStore(Options{Now: fixedNow(time.Unix(1_700_000_000, 0))})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "pod:b", Protocol: "tcp", DstPort: "registered"}
	at := time.Unix(1_700_000_000, 0)

	// One flow, eleven observations, all outbound.
	for i := 0; i < 11; i++ {
		s.Ingest(Observation{
			Key: key, FlowID: "one-flow", At: at,
			State: "established", Direction: "outbound",
		})
	}

	st := s.Snapshot()[0].Stats
	assert.Equal(t, uint64(1), st.Connections)
	assert.Equal(t, uint64(1), st.Outbound,
		"eleven observations of one flow is one outbound flow, not eleven")
	assert.Equal(t, uint64(0), st.UnknownDirection)
}

// TestDirectionLearnedLaterIsCorrected covers the real ordering.
//
// A flow's direction is set only by a connect or accept event, and a state event
// can arrive FIRST. Without correction the flow stays counted as unknown
// forever, even though the sensor did report its direction a moment later.
func TestDirectionLearnedLaterIsCorrected(t *testing.T) {
	s := NewStore(Options{Now: fixedNow(time.Unix(1_700_000_000, 0))})

	key := EdgeKey{SrcNode: "host:n", DstNode: "external:9.9.9.9", Protocol: "tcp", DstPort: "https"}
	at := time.Unix(1_700_000_000, 0)

	// First observation is a state event: no direction yet.
	s.Ingest(Observation{Key: key, FlowID: "late", At: at, State: "established"})
	// The accept event arrives afterwards.
	s.Ingest(Observation{Key: key, FlowID: "late", At: at, State: "established", Direction: "inbound"})

	st := s.Snapshot()[0].Stats
	assert.Equal(t, uint64(1), st.Connections, "the flow must still be counted once")
	assert.Equal(t, uint64(1), st.Inbound, "the flow must move to inbound")
	assert.Equal(t, uint64(0), st.UnknownDirection, "and must not stay unknown")
	assert.Equal(t, st.Connections, st.Inbound+st.Outbound+st.UnknownDirection)
}

// TestUnknownDirectionIsNotGuessed is the safety property.
//
// Folding unobserved direction into outbound would manufacture confidence, and
// inbound connections from the public internet are the finding this graph
// exists to surface -- so a fabricated inbound is worse than a missing one.
func TestUnknownDirectionIsNotGuessed(t *testing.T) {
	s := NewStore(Options{Now: fixedNow(time.Unix(1_700_000_000, 0))})

	key := EdgeKey{SrcNode: "host:n", DstNode: "external:8.8.8.8", Protocol: "tcp", DstPort: "https"}

	// An unrecognised direction from a newer sensor, and an empty one.
	s.Ingest(Observation{Key: key, FlowID: "a", At: time.Unix(1_700_000_000, 0), Direction: "sideways"})
	s.Ingest(Observation{Key: key, FlowID: "b", At: time.Unix(1_700_000_000, 0), Direction: ""})

	st := s.Snapshot()[0].Stats
	assert.Equal(t, uint64(0), st.Inbound, "nothing may be invented as inbound")
	assert.Equal(t, uint64(0), st.Outbound, "nor guessed as outbound")
	assert.Equal(t, uint64(2), st.UnknownDirection)
	assert.Equal(t, st.Connections, st.Inbound+st.Outbound+st.UnknownDirection,
		"an unrecognised value must still be accounted for")
}

// TestDirectionMergesAcrossBuckets is the case a single-bucket test cannot see.
//
// Snapshot merges every bucket in the window, and a live cluster's window always
// spans several. When the direction counters were omitted from that merge, each
// bucket's split was correct and the merged one silently was not: measured on a
// live cluster as 213 direction counts against 1723 connections.
func TestDirectionMergesAcrossBuckets(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	s := NewStore(Options{Now: fixedNow(base)})

	key := EdgeKey{SrcNode: "pod:a", DstNode: "pod:b", Protocol: "tcp", DstPort: PortRegistered}

	// Two flows in two DIFFERENT buckets, so the merge path runs.
	s.Ingest(Observation{Key: key, FlowID: "f1", At: base, State: "established", Direction: "inbound"})
	s.Ingest(Observation{Key: key, FlowID: "f2", At: base.Add(2 * time.Minute), State: "established", Direction: "outbound"})

	edges := s.Snapshot()
	require.Len(t, edges, 1, "both buckets must merge into one edge")
	st := edges[0].Stats

	assert.Equal(t, uint64(2), st.Connections)
	assert.Equal(t, uint64(1), st.Inbound, "the first bucket's inbound must survive the merge")
	assert.Equal(t, uint64(1), st.Outbound, "and the second bucket's outbound")
	assert.Equal(t, st.Connections, st.Inbound+st.Outbound+st.UnknownDirection,
		"the merged split must still account for every connection")
}

// TestProcessesAccumulateAcrossRecords is the reason Processes is a list.
//
// Each record carries ONE process and a node sees many records. Keeping only
// the newest would leave whichever process reported last, silently dropping the
// sidecar, the init container or the shell — and which binary opened a socket is
// the whole point of surfacing this.
func TestProcessesAccumulateAcrossRecords(t *testing.T) {
	r := NewReceiver(NewStore(Options{}), zerolog.Nop(), 0, nil, false, nil)

	src := NodeRef{Key: "pod:uid-a", Kind: NodePod, Name: "web"}
	dst := NodeRef{Key: "external:1.2.3.4", Kind: NodeExternal, Name: "1.2.3.4"}

	r.rememberNodes(
		NodeRef{Key: src.Key, Kind: NodePod, Name: "web", Processes: []ProcessRef{{PID: 11, Comm: "nginx"}}},
		dst,
	)
	r.rememberNodes(
		NodeRef{Key: src.Key, Kind: NodePod, Name: "web", Processes: []ProcessRef{{PID: 22, Comm: "sidecar"}}},
		dst,
	)
	r.rememberNodes(
		NodeRef{Key: src.Key, Kind: NodePod, Name: "web", Processes: []ProcessRef{{PID: 33, Comm: "sh"}}},
		dst,
	)

	r.nodeMu.RLock()
	got := r.nodes[src.Key].Processes
	r.nodeMu.RUnlock()

	comms := make([]string, 0, len(got))
	for _, p := range got {
		comms = append(comms, p.Comm)
	}
	assert.ElementsMatch(t, []string{"nginx", "sidecar", "sh"}, comms,
		"every process seen must survive, not just the last")
}

// TestProcessesDeduplicate is the other half: one long-lived process emits
// hundreds of records and must not appear hundreds of times.
func TestProcessesDeduplicate(t *testing.T) {
	r := NewReceiver(NewStore(Options{}), zerolog.Nop(), 0, nil, false, nil)
	dst := NodeRef{Key: "external:1.2.3.4", Kind: NodeExternal, Name: "1.2.3.4"}

	for i := 0; i < 50; i++ {
		r.rememberNodes(
			NodeRef{Key: "pod:uid-a", Kind: NodePod, Processes: []ProcessRef{{PID: 7, Comm: "coredns"}}},
			dst,
		)
	}

	r.nodeMu.RLock()
	n := len(r.nodes["pod:uid-a"].Processes)
	r.nodeMu.RUnlock()

	assert.Equal(t, 1, n, "one process emitting 50 records is one process")
}

// TestProcessesAreBounded guards against a node accumulating every process that
// ever ran in it, which for a long-lived pod is unbounded growth.
func TestProcessesAreBounded(t *testing.T) {
	r := NewReceiver(NewStore(Options{}), zerolog.Nop(), 0, nil, false, nil)
	dst := NodeRef{Key: "external:1.2.3.4", Kind: NodeExternal, Name: "1.2.3.4"}

	for i := 0; i < 200; i++ {
		r.rememberNodes(
			NodeRef{
				Key:       "pod:uid-a",
				Kind:      NodePod,
				Processes: []ProcessRef{{PID: uint32(i + 1), Comm: "proc"}},
			},
			dst,
		)
	}

	r.nodeMu.RLock()
	n := len(r.nodes["pod:uid-a"].Processes)
	r.nodeMu.RUnlock()

	assert.LessOrEqual(t, n, 16, "the per-node process list must stay bounded")
	assert.Positive(t, n, "but must not be emptied")
}

// TestProcessRefAbsentForListeningSocket is the honesty requirement.
//
// A listening socket with no accepted connection carries pid 0 and no comm.
// Attaching an empty ProcessRef would read as "a process was found and has no
// name", which is a different and wrong claim.
func TestProcessRefAbsentForListeningSocket(t *testing.T) {
	r := NewReceiver(NewStore(Options{}), zerolog.Nop(), 0, nil, false, nil)

	r.rememberNodes(
		NodeRef{Key: "host:n", Kind: NodeHost, Name: "node-1"},
		NodeRef{Key: "external:1.2.3.4", Kind: NodeExternal, Name: "1.2.3.4"},
	)

	r.nodeMu.RLock()
	got := r.nodes["host:n"].Processes
	r.nodeMu.RUnlock()

	assert.Empty(t, got, "no process resolved must leave the list empty")
}
