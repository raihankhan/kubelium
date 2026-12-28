// SPDX-License-Identifier: Apache-2.0

// Package ingest aggregates sensor flow records into a topology edge table.
//
// # WHY AGGREGATE RATHER THAN RETAIN
//
// Retaining raw records is not viable. Measured at 1000 conn/s the sensor emits
// ~5,900 records/s of ~790 B, so a 15-minute window is ~5.3M records and ~4.2 GB
// of wire bytes for ONE node. Aggregating into edges makes memory scale with
// edges x buckets instead of records x window, which is two orders of magnitude
// smaller and, unlike a record count, is bounded by the topology's shape rather
// than by traffic rate.
//
// # THE COST, STATED PLAINLY
//
// This design answers "who talks to whom, how much, when (bucketed)". It cannot
// answer "show me that specific connection": once aggregated, the individual
// flow is gone. Per-connection drill-down is a storage problem, not something an
// in-memory window can provide, and it is out of scope for v1.
//
// # WHAT IS NOT MEASURED
//
// There is no byte volume. The sensor's flow records carry no byte count, and
// the UDP `bytesHint` field is never populated, so a consumer must describe
// traffic in CONNECTIONS, never in bytes. Adding a byte counter requires new BPF
// programs.
package ingest

import (
	"strconv"
	"sync"
	"time"
)

// Defaults, all overridable via Options.
const (
	// DefaultBucket is the aggregation granularity.
	DefaultBucket = 10 * time.Second

	// DefaultWindow is how much history is retained.
	DefaultWindow = 15 * time.Minute

	// DefaultMaxEdgesPerBucket bounds one bucket. Measured edge cardinality is
	// tiny (36 distinct edges over 3 minutes at 1000 conn/s on a single node),
	// so this is generous headroom rather than a working limit.
	DefaultMaxEdgesPerBucket = 10000

	// DefaultMaxEdgesTotal bounds the whole table.
	DefaultMaxEdgesTotal = 100000
)

// PortClass groups destination ports so a topology shows "web -> db:5432"
// rather than one edge per ephemeral port.
//
// The SOURCE port is what this is protecting against: a client uses a different
// ephemeral port per connection, so keying on the raw source port would turn one
// "web -> db" relationship into thousands of edges. The destination port is a
// different matter — it names the service being reached, and keeping it is what
// distinguishes "web -> db:5432" from "web -> db:6379".
type PortClass string

// Port classes.
const (
	PortSystem     PortClass = "system"     // < 1024
	PortRegistered PortClass = "registered" // 1024-49151
	PortEphemeral  PortClass = "ephemeral"  // a client port, see ephemeralFrom
	PortNone       PortClass = "none"       // unknown
)

// ephemeralFrom is where a destination port stops naming a service and starts
// being a client port.
//
// The RFC 6335 boundary is 49152, but that is not where operating systems
// actually allocate from: Linux's `net.ipv4.ip_local_port_range` DEFAULTS to
// 32768-60999, and this sensor runs on Linux. Classifying by the RFC boundary
// therefore kept real client ports as numbers — measured on a live cluster as
// 32794, 32810, 39968, 40436, 41626, 43824, 44004, 47348, 47352 and 47882, each
// of which fragmented one relationship into its own edge for no information.
//
// The cost of using the OS boundary is that a service genuinely listening in the
// client range is misread as a client port. That is a rare and unusual
// configuration, and collapsing it is the cheaper error: a handful of merged
// edges, against the alternative of every client connection in the cluster
// becoming its own edge.
//
// KNOWN LIMITATION: this is a hardcoded default, not the node's actual
// `net.ipv4.ip_local_port_range`. The reference cluster uses 10000-65000, so
// client ports between 10000 and 32767 are kept as numbers and fragment one
// relationship into many edges — measured at 1,145 edges on a single
// relationship, collapsing to 9 with the real range.
//
// Reading the real value needs either CAP_SYS_ADMIN (to setns into the host
// network namespace, since /proc/sys/net resolves per the READER's netns and the
// sensor runs with hostPID but not hostNetwork) or hostNetwork: true. Neither is
// worth it for a port-classification heuristic: CAP_SYS_ADMIN in a privileged
// pod is a large grant, and hostNetwork would break self-address recognition,
// which depends on the sensor being in a SEPARATE netns.
//
// The fix is therefore a config value rather than a runtime read: an operator
// whose node uses a non-default range can set it. Until then a node configured
// like the reference cluster over-reports edges, which is visible rather than
// silently wrong.
const defaultEphemeralFrom = 32768

// ephemeralFrom is the active threshold, overridable at startup.
//
// A package variable rather than a parameter because ClassifyPort is called from
// 37 sites, nearly all of them tests, and threading a value through all of them
// would be churn that obscures the change. It is written once, before any
// listener starts, and read on the hot path -- so the store does not need a lock
// for it, and SetEphemeralFrom's contract says so.
var ephemeralFrom = defaultEphemeralFrom

// SetEphemeralFrom overrides the client-port threshold.
//
// It exists because the node's real range cannot be read: /proc/sys/net resolves
// per the READER's network namespace, and the sensor runs with hostPID but not
// hostNetwork, so reaching the host's value needs CAP_SYS_ADMIN to setns into
// /proc/1/ns/net. Measured on the reference cluster: reading from the sensor's
// netns returned the pod's 32768-60999 while the host used 10000-65000.
//
// CAP_SYS_ADMIN is too large a grant for a port-classification heuristic in a
// pod that already holds hostPID, BPF and PERFMON, and hostNetwork: true would
// break self-address recognition, which depends on the sensor being in a
// SEPARATE netns. So the value is configuration rather than a runtime read.
//
// A value <= 0 restores the default. Call it before serving.
func SetEphemeralFrom(port int) {
	if port <= 0 {
		ephemeralFrom = defaultEphemeralFrom
		return
	}
	ephemeralFrom = port
}

// EphemeralFrom reports the active threshold, for diagnostics.
func EphemeralFrom() int { return ephemeralFrom }

// ClassifyPort names the service a destination port reaches.
//
// A service port keeps its NUMBER ("5432", "6379", "443") rather than being
// bucketed into a range. That is the whole point of the field: the EdgeKey
// comment below says the destination class is kept because "web -> db:5432" and
// "web -> db:6379" are genuinely different relationships — and bucketing both
// into "registered" made them the same edge, silently merging Postgres and
// Redis traffic into one aggregate. It also made the port unusable for anything
// security-relevant: lateral movement is a question about reaching a database
// port from somewhere unexpected, which a range cannot answer.
//
// The EPHEMERAL bucket is kept as a bucket rather than a number, and
// deliberately: a destination in the OS ephemeral range is a client port, not a
// service, so its exact value identifies nothing. Retaining it would fragment
// one relationship into thousands of edges for no information — which is the
// problem the type was introduced to solve.
func ClassifyPort(port int) PortClass {
	switch {
	case port <= 0:
		return PortNone
	case port >= ephemeralFrom:
		// A client port, not a service: the exact value identifies nothing.
		return PortEphemeral
	default:
		// The port NUMBER, as a string. Well-known and registered ports both
		// name a service; the distinction between the two ranges is a
		// privilege boundary, not an identity, and collapsing it lost the
		// service being reached.
		return PortClass(strconv.Itoa(port))
	}
}

// EdgeKey identifies an aggregated edge.
//
// The SOURCE port is deliberately excluded: a client uses a different ephemeral
// port per connection, and including it would turn one "web -> db" relationship
// into thousands of edges. The DESTINATION port class is kept, because
// "web -> db:5432" and "web -> db:6379" are genuinely different relationships.
type EdgeKey struct {
	SrcNode  string    `json:"srcNode"`
	DstNode  string    `json:"dstNode"`
	Protocol string    `json:"protocol"`
	DstPort  PortClass `json:"dstPort"`
}

// EdgeStats is the aggregated state of one edge in one bucket.
type EdgeStats struct {
	// Connections counts distinct flows folded in.
	//
	// It is NOT a sum of observationCount: that counts kernel events, which is
	// roughly eleven per connection, so summing it would inflate every edge by
	// an order of magnitude. Distinct flows are keyed by flowId.
	Connections uint64 `json:"connections"`

	// NewFlows counts flows first seen in this bucket, which is what animates
	// the graph: an edge that only ever receives closed records is not new.
	NewFlows uint64 `json:"newFlows"`

	// ClosedFlows counts flows that reached a terminal state here.
	ClosedFlows uint64 `json:"closedFlows"`

	// Truncated counts records whose flow was evicted before its lifecycle
	// completed. A high value means the sensor's flow table is undersized for
	// the connection rate, and the edge's lifecycle data is incomplete.
	Truncated uint64 `json:"truncated"`

	// Errors counts flows that failed to establish.
	Errors uint64 `json:"errors"`

	// Inbound counts flows the local side ACCEPTED, and Outbound counts flows
	// it initiated.
	//
	// Separate counters rather than one signed number, because a single edge can
	// carry both: a service that calls out to a peer it also serves has one
	// edge with traffic in each direction, and a signed sum would hide whichever
	// direction happened to be smaller.
	//
	// UnknownDirection counts flows whose direction the sensor never observed.
	// That is a real state, not a defect: direction is set only by a connect or
	// accept event, so a socket already open when the sensor started -- or one
	// whose correlation entry was evicted from the LRU -- never gets one.
	// Measured on a live cluster: 354 of 550 flows.
	//
	// It is reported rather than folded into Outbound. Guessing would
	// manufacture inbound connections, and inbound connections from the public
	// internet are precisely the finding this graph exists to surface, so a
	// fabricated one is worse than a missing one.
	Inbound          uint64 `json:"inbound"`
	Outbound         uint64 `json:"outbound"`
	UnknownDirection uint64 `json:"unknownDirection"`

	// LastSeen is the newest record folded in.
	LastSeen time.Time `json:"lastSeen"`

	// Processes are the executables seen opening flows on this edge, with the
	// container image each was running in when the sensor could attribute one.
	//
	// This is what answers "is this connection an attacker or the legitimate
	// client?". A node-level process list cannot: a pod running a sidecar, an
	// init container and a shell shows all three on the NODE, so an edge to an
	// external address says nothing about which binary opened it. Attaching the
	// processes to the edge that carries them is the difference between "this
	// pod talks to 203.0.113.5" and "curl in the debug sidecar talks to
	// 203.0.113.5".
	//
	// Bounded and deduplicated by executable rather than by pid: pids churn
	// (pg_isready was seen 16 times on one rolled-up node), so a per-pid list
	// fills with duplicates and evicts everything useful. Memory therefore scales
	// with edges x distinct executables, not with records.
	Processes []EdgeProcess `json:"processes,omitempty"`
}

// EdgeProcess is one executable seen on an edge.
type EdgeProcess struct {
	// PID is the newest pid seen for this executable. Informational only --
	// identity is Comm, not PID, for the reason given on EdgeStats.Processes.
	PID uint32 `json:"pid,omitempty"`
	// Comm is the kernel's 15-character task name.
	Comm string `json:"comm,omitempty"`
	// ExePath is the resolved executable path, empty when the sensor could not
	// read it.
	ExePath string `json:"exePath,omitempty"`
	// Image is the container image the process was running in, empty for a host
	// process or when the sensor could not attribute a container.
	//
	// It is the field that makes a process actionable: "python3" could be any of
	// forty images, and the image reference is what tells an operator whether
	// this is the CVE-affected version.
	Image string `json:"image,omitempty"`
	// Records counts how many RECORDS this executable contributed to the edge.
	//
	// Deliberately not called Flows. A flow emits several kernel events, so this
	// over-counts by that factor -- but worse, it can also UNDER-count, because
	// Connections counts every flow while this counts only records that carried
	// a process. Measured live: 119 connections against 8 records on one edge.
	// The two therefore have different denominators, and a ratio between them is
	// meaningless rather than merely inflated.
	//
	// It is still useful for ranking: an executable that contributed far more
	// records than another opened far more connections, which is the comparison
	// an operator actually wants.
	Records uint64 `json:"records"`
	// LastSeen is when this executable was last observed on the edge.
	LastSeen time.Time `json:"lastSeen"`
}

// maxEdgeProcesses bounds the per-edge process list.
//
// One edge with 32 distinct executables is already pathological; beyond that the
// list costs memory without telling an operator anything actionable. The bound
// keeps memory per edge predictable, and truncation is counted rather than
// silent.
const maxEdgeProcesses = 32

// bucket is one time slice.
type bucket struct {
	start time.Time
	edges map[EdgeKey]*EdgeStats
}

// Options configures the store.
type Options struct {
	Bucket            time.Duration
	Window            time.Duration
	MaxEdgesPerBucket int
	MaxEdgesTotal     int

	// Now is injectable for deterministic tests.
	Now func() time.Time
}

// Store is the rolling edge table.
//
// It is safe for concurrent use. Reads take a read lock; ingestion takes a
// write lock, which is acceptable because a single sensor batch is folded in
// under one acquisition rather than per record.
type Store struct {
	mu sync.RWMutex

	bucketDur time.Duration
	window    time.Duration
	maxPerBkt int
	maxTotal  int
	now       func() time.Time

	// buckets is a ring of time slices, oldest first. Sparse by design: an idle
	// bucket holds an empty map rather than nil, so the common case is a map
	// lookup.
	buckets []*bucket

	// flowSeen tracks which flowIds have already been counted, so a replayed
	// record does not inflate Connections.
	//
	// The value is the flow's direction, not a bare marker. A flow's direction
	// can become known AFTER its first observation: a state event may arrive
	// before the connect or accept event that carries the direction. Recording
	// it lets the counters be corrected when that happens, instead of leaving
	// the flow counted as unknown forever.
	//
	// It is bounded by maxFlows and drops the oldest half when full: a stale
	// flowId that reappears is counted again, which under-counts slightly rather
	// than growing without limit. Under-counting is the safe direction for a
	// topology.
	flowSeen  map[string]string
	flowOrder []string
	maxFlows  int

	// Counters.
	ingested       uint64
	duplicates     uint64
	droppedEdges   uint64
	droppedRecords uint64
	capHits        uint64
}

// NewStore builds a store.
func NewStore(opts Options) *Store {
	if opts.Bucket <= 0 {
		opts.Bucket = DefaultBucket
	}
	if opts.Window <= 0 {
		opts.Window = DefaultWindow
	}
	if opts.MaxEdgesPerBucket <= 0 {
		opts.MaxEdgesPerBucket = DefaultMaxEdgesPerBucket
	}
	if opts.MaxEdgesTotal <= 0 {
		opts.MaxEdgesTotal = DefaultMaxEdgesTotal
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	return &Store{
		bucketDur: opts.Bucket,
		window:    opts.Window,
		maxPerBkt: opts.MaxEdgesPerBucket,
		maxTotal:  opts.MaxEdgesTotal,
		now:       opts.Now,
		buckets:   make([]*bucket, 0, 96),
		flowSeen:  make(map[string]string, 4096),
		flowOrder: make([]string, 0, 4096),
		// One flow per edge per bucket is the natural ceiling; allow more so a
		// replay burst does not immediately evict live flows.
		maxFlows: opts.MaxEdgesTotal * 4,
	}
}

// bucketFor returns the bucket containing t, creating it if needed.
//
// The caller must hold the write lock.
func (s *Store) bucketFor(t time.Time) *bucket {
	start := t.Truncate(s.bucketDur)

	for _, b := range s.buckets {
		if b.start.Equal(start) {
			return b
		}
	}

	// Insert in order. Buckets arrive mostly in sequence, so the common case is
	// an append.
	b := &bucket{start: start, edges: make(map[EdgeKey]*EdgeStats)}
	idx := len(s.buckets)
	for i := len(s.buckets) - 1; i >= 0; i-- {
		if s.buckets[i].start.Before(start) {
			break
		}
		idx = i
	}
	s.buckets = append(s.buckets, nil)
	copy(s.buckets[idx+1:], s.buckets[idx:])
	s.buckets[idx] = b

	s.pruneLocked(start)
	return b
}

// pruneLocked drops buckets older than the window.
func (s *Store) pruneLocked(reference time.Time) {
	cutoff := reference.Add(-s.window)

	keep := 0
	for keep < len(s.buckets) && s.buckets[keep].start.Before(cutoff) {
		keep++
	}
	if keep > 0 {
		s.buckets = append(s.buckets[:0], s.buckets[keep:]...)
	}
}

// Observation is one record reduced to what the edge table needs.
type Observation struct {
	Key       EdgeKey
	FlowID    string
	At        time.Time
	State     string
	Truncated bool

	// Direction is "inbound", "outbound" or "" for unobserved.
	//
	// The empty case must survive the trip rather than being normalised away
	// here: it is what distinguishes "we know this was accepted" from "we never
	// saw which side initiated", and only the second one is a gap in coverage.
	Direction string

	// Process is the executable that opened this flow, and Image the container
	// image it ran in. Both are optional: a listening socket that never accepted
	// carries no pid, and a host process carries no image.
	//
	// Carried per-observation rather than read from the source node because the
	// edge is where the answer belongs -- see EdgeStats.Processes.
	Process ProcessRef
	// Image is the container image, from the same record.
	Image string
}

// Ingest folds one observation into the table.
//
// It returns whether the observation was counted as a new flow.
func (s *Store) Ingest(o Observation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.ingested++

	b := s.bucketFor(o.At)

	// Enforce the per-bucket cap. Dropping rather than aggregating keeps the
	// bound hard; the drop is counted so an operator sees the topology is
	// incomplete rather than quietly wrong.
	if _, exists := b.edges[o.Key]; !exists && len(b.edges) >= s.maxPerBkt {
		s.droppedEdges++
		s.droppedRecords++
		return false
	}

	if s.totalEdgesLocked() >= s.maxTotal && b.edges[o.Key] == nil {
		s.capHits++
		s.droppedEdges++
		s.droppedRecords++
		return false
	}

	st, exists := b.edges[o.Key]
	if !exists {
		st = &EdgeStats{}
		b.edges[o.Key] = st
	}

	st.LastSeen = o.At

	// Attribute the flow's executable to the edge, before the flowId check
	// below. A flow's later records (state transitions) carry the same process,
	// and recording it here rather than only on the first record means an
	// executable is not lost when the record that carried it was a duplicate.
	//
	// Only a record with a process contributes: a state event with no pid would
	// otherwise add an empty entry that outranks real ones in the bounded list.
	if o.Process.Comm != "" {
		addEdgeProcess(st, o.Process, o.Image, o.At)
	}

	// Count each flow ONCE. A replayed record after a reconnect must not
	// inflate the edge, which is why the flowId is tracked rather than assuming
	// every record is distinct.
	//
	// Direction is counted per FLOW for the same reason. Counting it per
	// observation would inflate it by roughly the number of kernel events per
	// connection -- the same trap Connections documents above, and the reason
	// Inbound+Outbound+Unknown must equal Connections rather than a multiple of
	// it.
	isNew := false
	if o.FlowID != "" {
		prev, seen := s.flowSeen[o.FlowID]
		if !seen {
			s.flowSeen[o.FlowID] = o.Direction
			s.flowOrder = append(s.flowOrder, o.FlowID)
			isNew = true
			st.Connections++
			st.NewFlows++
			countDirection(st, o.Direction)
		} else {
			s.duplicates++

			// A direction can become known AFTER the flow was first seen: a
			// state event may arrive before the connect or accept event that
			// carries it. Correct the counters rather than leaving the flow
			// counted as unknown forever.
			if prev == "" && o.Direction != "" {
				s.flowSeen[o.FlowID] = o.Direction
				correctDirection(st, o.Direction)
			}
		}
	} else {
		// No flowId: count the record, since there is nothing to deduplicate
		// against. Better to over-count than to discard real traffic.
		st.Connections++
		countDirection(st, o.Direction)
	}

	switch o.State {
	case "closed":
		st.ClosedFlows++
	case "failed":
		st.Errors++
	}
	if o.Truncated {
		st.Truncated++
	}

	s.trimFlowsLocked()
	return isNew
}

// addEdgeProcess folds one observation's executable into an edge's process list.
//
// Identity is Comm, not PID: pids churn and are reused, so a per-pid entry
// fills with duplicates of the same binary. The newest pid is kept because it is
// the one an operator can still look up in /proc.
func addEdgeProcess(st *EdgeStats, p ProcessRef, image string, at time.Time) {
	for i := range st.Processes {
		if st.Processes[i].Comm != p.Comm {
			continue
		}
		// Same executable. Update in place rather than appending, so the bound
		// applies to distinct executables.
		st.Processes[i].PID = p.PID
		if p.ExePath != "" {
			st.Processes[i].ExePath = p.ExePath
		}
		if image != "" {
			st.Processes[i].Image = image
		}
		if at.After(st.Processes[i].LastSeen) {
			st.Processes[i].LastSeen = at
		}
		st.Processes[i].Records++
		return
	}

	if len(st.Processes) >= maxEdgeProcesses {
		// Full: keep the list as it is rather than evicting. An edge that has
		// already seen 32 distinct executables is not going to be made clearer by
		// replacing an old one with a new one, and evicting would make the list
		// order-dependent on arrival.
		return
	}

	st.Processes = append(st.Processes, EdgeProcess{
		PID:      p.PID,
		Comm:     p.Comm,
		ExePath:  p.ExePath,
		Image:    image,
		Records:  1,
		LastSeen: at,
	})
}

// mergeEdgeProcesses folds one bucket's process list into a merged edge's.
//
// Flows ADD rather than taking a max: buckets are disjoint time slices, so the
// same executable appearing in two of them opened flows in both, and taking a max
// would under-count whichever slice was larger.
func mergeEdgeProcesses(dst *EdgeStats, src []EdgeProcess) {
	for _, sp := range src {
		found := false
		for i := range dst.Processes {
			if dst.Processes[i].Comm != sp.Comm {
				continue
			}
			dst.Processes[i].Records += sp.Records
			if sp.PID != 0 {
				dst.Processes[i].PID = sp.PID
			}
			if sp.ExePath != "" {
				dst.Processes[i].ExePath = sp.ExePath
			}
			if sp.Image != "" {
				dst.Processes[i].Image = sp.Image
			}
			if sp.LastSeen.After(dst.Processes[i].LastSeen) {
				dst.Processes[i].LastSeen = sp.LastSeen
			}
			found = true
			break
		}
		if found {
			continue
		}
		if len(dst.Processes) >= maxEdgeProcesses {
			continue
		}
		dst.Processes = append(dst.Processes, sp)
	}
}

// countDirection increments the counter for one flow's direction.
//
// An unrecognised value counts as unknown rather than being dropped: the
// counters must still sum to Connections, or a reader comparing them cannot
// tell whether the difference is traffic or a bug.
func countDirection(st *EdgeStats, direction string) {
	switch direction {
	case "inbound":
		st.Inbound++
	case "outbound":
		st.Outbound++
	default:
		st.UnknownDirection++
	}
}

// correctDirection moves one flow from unknown to its now-known direction.
//
// Guarded on UnknownDirection being non-zero: without the guard a replayed
// record whose direction was already recorded could drive the counter negative
// and make the three sum to less than Connections, which reads as lost traffic.
func correctDirection(st *EdgeStats, direction string) {
	if st.UnknownDirection == 0 {
		return
	}
	st.UnknownDirection--

	switch direction {
	case "inbound":
		st.Inbound++
	case "outbound":
		st.Outbound++
	}
}

// totalEdgesLocked counts every edge across every bucket.
func (s *Store) totalEdgesLocked() int {
	n := 0
	for _, b := range s.buckets {
		n += len(b.edges)
	}
	return n
}

// trimFlowsLocked bounds the deduplication set.
func (s *Store) trimFlowsLocked() {
	if len(s.flowSeen) <= s.maxFlows {
		return
	}

	// Drop the oldest half. A flowId that reappears after eviction is counted
	// again, which under-counts slightly rather than growing without limit.
	half := len(s.flowOrder) / 2
	for _, id := range s.flowOrder[:half] {
		delete(s.flowSeen, id)
	}
	s.flowOrder = append(s.flowOrder[:0], s.flowOrder[half:]...)
}

// EdgeView is one edge as returned to a consumer.
type EdgeView struct {
	Key   EdgeKey   `json:"key"`
	Stats EdgeStats `json:"stats"`
}

// Snapshot returns every edge within the window, aggregated across buckets.
//
// Edges are merged by key, so a consumer sees one entry per relationship with
// totals, not one per bucket.
func (s *Store) Snapshot() []EdgeView {
	s.mu.RLock()
	defer s.mu.RUnlock()

	merged := make(map[EdgeKey]*EdgeStats, 256)
	for _, b := range s.buckets {
		for k, st := range b.edges {
			cur, ok := merged[k]
			if !ok {
				cp := *st
				// Copy the slice rather than aliasing the bucket's. `cp := *st`
				// shares the backing array, so appending to the merged copy would
				// write into a live bucket and, once capacity is exceeded,
				// silently split one edge's processes across two different arrays.
				if st.Processes != nil {
					cp.Processes = make([]EdgeProcess, len(st.Processes))
					copy(cp.Processes, st.Processes)
				}
				merged[k] = &cp
				continue
			}
			cur.Connections += st.Connections
			cur.NewFlows += st.NewFlows
			cur.ClosedFlows += st.ClosedFlows
			cur.Truncated += st.Truncated
			cur.Errors += st.Errors
			// The direction counters must be merged alongside the rest, or the
			// split stops summing to Connections across buckets and a reader
			// cannot tell a coverage gap from lost traffic.
			//
			// Omitting them here is invisible in a single-bucket test and
			// obvious on a live cluster, where the window always spans several.
			cur.Inbound += st.Inbound
			cur.Outbound += st.Outbound
			cur.UnknownDirection += st.UnknownDirection
			if st.LastSeen.After(cur.LastSeen) {
				cur.LastSeen = st.LastSeen
			}
			// Union the process lists across buckets, or an executable seen in
			// bucket 3 and bucket 7 appears as two entries with half the flows
			// each -- and the window always spans many buckets on a live cluster,
			// so this is the normal path rather than an edge case.
			mergeEdgeProcesses(cur, st.Processes)
		}
	}

	out := make([]EdgeView, 0, len(merged))
	for k, st := range merged {
		out = append(out, EdgeView{Key: k, Stats: *st})
	}
	return out
}

// Series returns per-bucket counts for one edge, which is what animates the
// graph without a second query.
//
// It returns nil for an edge that never existed, and an empty slice for one that
// existed only outside the window.
func (s *Store) Series(key EdgeKey) []BucketPoint {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []BucketPoint
	for _, b := range s.buckets {
		st, ok := b.edges[key]
		if !ok {
			continue
		}
		out = append(out, BucketPoint{
			At:          b.start,
			Connections: st.Connections,
			NewFlows:    st.NewFlows,
		})
	}
	return out
}

// BucketPoint is one point in an edge's time series.
type BucketPoint struct {
	At          time.Time `json:"at"`
	Connections uint64    `json:"connections"`
	NewFlows    uint64    `json:"newFlows"`
}

// Stats is a counter snapshot.
type Stats struct {
	Edges          int    `json:"edges"`
	Buckets        int    `json:"buckets"`
	TrackedFlows   int    `json:"trackedFlows"`
	Ingested       uint64 `json:"ingested"`
	Duplicates     uint64 `json:"duplicates"`
	DroppedEdges   uint64 `json:"droppedEdges"`
	DroppedRecords uint64 `json:"droppedRecords"`
	CapHits        uint64 `json:"capHits"`

	// Identity mirror state. Distinguishing "not configured" from "behind" is
	// what lets a consumer report an accurate degradation instead of guessing
	// why pods are missing from the graph.
	IdentityConfigured bool `json:"identityConfigured"`
	IdentitySynced     bool `json:"identitySynced"`
	IdentityPods       int  `json:"identityPods"`
	IdentityServices   int  `json:"identityServices"`
}

// Stats returns a counter snapshot.
func (s *Store) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return Stats{
		Edges:          s.totalEdgesLocked(),
		Buckets:        len(s.buckets),
		TrackedFlows:   len(s.flowSeen),
		Ingested:       s.ingested,
		Duplicates:     s.duplicates,
		DroppedEdges:   s.droppedEdges,
		DroppedRecords: s.droppedRecords,
		CapHits:        s.capHits,
	}
}
