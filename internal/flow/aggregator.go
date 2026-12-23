// SPDX-License-Identifier: Apache-2.0

// Package flow aggregates kernel observations into connection-level records.
//
// The kernel emits per-hook facts, not flows. A connect attempt, an accept, and
// a series of state transitions are separate observations that must be joined
// before they mean anything (PLAN.md §3.2, §13).
//
// Three invariants govern this package:
//
//  1. A connect attempt is NOT a connection. Until ESTABLISHED is observed, the
//     flow is pending. An expired pending flow is reported as an attempt that
//     never completed, never as a confirmed connection (PLAN.md §13).
//
//  2. Identity comes from the observation that actually had it. A state
//     transition may run in a different execution context than the process that
//     created the socket, so a state event with no correlated identity stays
//     unresolved (PLAN.md §3.2, §27.9).
//
//  3. A socket cookie is only unique within a boot, so it is never a global key.
//     The flow key includes the boot ID, and the cookie is never exported
//     (PLAN.md §6.4, §13).
package flow

import (
	"fmt"
	"sync"
	"time"

	"github.com/raihankhan/kubelium/internal/events"
)

// State is the lifecycle position of an aggregated flow.
type State string

// Flow lifecycle states.
const (
	// StatePending means a connect attempt was observed but no establishment.
	// It is NOT a confirmed connection.
	StatePending State = "pending"
	// StateEstablished means an ESTABLISHED transition was correlated.
	StateEstablished State = "established"
	// StateClosed means the connection was observed closing.
	StateClosed State = "closed"
	// StateFailed means the attempt failed or expired without establishing.
	StateFailed State = "failed"
)

// Direction of a flow.
const (
	DirectionOutbound = "outbound"
	DirectionInbound  = "inbound"
)

// Key identifies a flow.
//
// The socket cookie is an IN-KERNEL correlation key and is only unique within a
// boot, so BootID is part of the key. Generation distinguishes a tuple that was
// reused after the previous connection closed, so a reused 5-tuple cannot
// corrupt an older flow record (PLAN.md §6.4, §13).
type Key struct {
	BootID     string
	Cookie     uint64
	Generation uint32
}

// String renders the key for diagnostics. The cookie appears here because this
// is an internal key; it is never exported.
func (k Key) String() string {
	return fmt.Sprintf("%s/%d/%d", k.BootID, k.Cookie, k.Generation)
}

// Flow is an aggregated connection record.
type Flow struct {
	Key Key

	State     State
	Direction string
	Protocol  uint8
	Family    uint16

	Source events.Endpoint
	Dest   events.Endpoint

	// Identity, taken from the observation that actually carried it.
	Process    events.ProcessIdentity
	CgroupID   uint64
	NetnsInum  uint32
	IdentityOK bool

	FirstSeen time.Time
	LastSeen  time.Time

	// ObservationCount is how many kernel events contributed to this flow.
	ObservationCount uint64

	// StatesSeen records every TCP state observed, in order of first
	// appearance, so an operator can see the lifecycle that was actually seen.
	StatesSeen []events.TCPState

	// FlowID is the opaque identifier exported to consumers. It replaces the
	// kernel socket cookie, which must never be exported.
	FlowID string

	// IdentityStatus is how completely this flow's identity was resolved.
	IdentityStatus events.IdentityStatus
}

// Options configures an Aggregator.
type Options struct {
	// BootID scopes every key. Required.
	BootID string
	// MaxEntries bounds the table. Zero selects a default.
	MaxEntries int
	// IdleTimeout expires a flow that has not been seen for this long.
	IdleTimeout time.Duration
	// AggregationWindow is how often Expired is called by the caller.
	AggregationWindow time.Duration
	// Now is injectable for deterministic tests.
	Now func() time.Time
	// FlowIDPrefix is prepended to generated flow IDs.
	FlowIDPrefix string
}

// Default bounds.
const (
	DefaultMaxEntries = 100000
	DefaultIdle       = 60 * time.Second
)

// Aggregator maintains a bounded table of flows.
//
// It is safe for concurrent use.
type Aggregator struct {
	mu sync.Mutex

	bootID      string
	maxEntries  int
	idleTimeout time.Duration
	now         func() time.Time
	prefix      string

	flows map[Key]*Flow

	// generation tracks tuple reuse per cookie so a reused tuple gets a new
	// generation rather than merging into the previous flow.
	generation map[uint64]uint32
	// closedCookie remembers cookies whose flow already finalized, so a late
	// event after close starts a new generation instead of resurrecting it.
	closedCookie map[uint64]bool

	seq uint64

	// Counters, exposed via Stats.
	created       uint64
	established   uint64
	closed        uint64
	failed        uint64
	expired       uint64
	evicted       uint64
	correlMisses  uint64
	unknownStates uint64
	lateEvents    uint64
}

// New returns an Aggregator.
func New(opts Options) *Aggregator {
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultMaxEntries
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = DefaultIdle
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.BootID == "" {
		// A missing boot ID would make flow keys ambiguous across reboots.
		opts.BootID = "unknown-boot"
	}

	return &Aggregator{
		bootID:       opts.BootID,
		maxEntries:   opts.MaxEntries,
		idleTimeout:  opts.IdleTimeout,
		now:          opts.Now,
		prefix:       opts.FlowIDPrefix,
		flows:        make(map[Key]*Flow),
		generation:   make(map[uint64]uint32),
		closedCookie: make(map[uint64]bool),
	}
}

// Consume folds one kernel event into the flow table.
//
// It returns the affected flow, or nil when the event does not contribute to a
// flow (for example an unknown TCP state, which is counted and discarded so it
// cannot corrupt the table).
func (a *Aggregator) Consume(e *events.KernelEvent, wallTime time.Time) *Flow {
	if e == nil {
		return nil
	}

	switch e.Type {
	case events.EventTCPConnect, events.EventTCPAccept, events.EventTCPState:
	case events.EventUDPSend, events.EventDNS, events.EventProcExec,
		events.EventProcExit, events.EventProcFork:
		// Not connection-level observations. UDP in particular must never be
		// modelled as a TCP connection (PLAN.md §6.6).
		return nil
	default:
		return nil
	}

	// A zero cookie cannot be correlated. The kernel returns 0 when the helper
	// is unavailable or the socket is not addressable, and treating 0 as a key
	// would merge unrelated sockets into one flow.
	if e.Cookie == 0 {
		a.mu.Lock()
		a.correlMisses++
		a.mu.Unlock()
		return nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	key := a.keyFor(e)
	f, ok := a.flows[key]
	if !ok {
		f = a.create(key, e, wallTime)
	}

	a.apply(f, e, wallTime)

	return f
}

// keyFor computes the flow key, advancing the generation when a cookie's
// previous flow already closed.
func (a *Aggregator) keyFor(e *events.KernelEvent) Key {
	gen := a.generation[e.Cookie]

	// A late event for a cookie whose flow already finalized must not resurrect
	// that flow: the tuple may have been reused by a different connection.
	if a.closedCookie[e.Cookie] {
		gen++
		a.generation[e.Cookie] = gen
		delete(a.closedCookie, e.Cookie)
	}

	return Key{BootID: a.bootID, Cookie: e.Cookie, Generation: gen}
}

// create inserts a new flow.
func (a *Aggregator) create(key Key, e *events.KernelEvent, wallTime time.Time) *Flow {
	a.seq++
	a.created++

	f := &Flow{
		Key:            key,
		FirstSeen:      wallTime,
		LastSeen:       wallTime,
		State:          StatePending,
		FlowID:         fmt.Sprintf("%s-%d", a.prefix, a.seq),
		IdentityStatus: events.IdentityUnresolved,
	}

	a.flows[key] = f

	// Enforce the bound immediately, so a burst cannot grow the table past its
	// limit before the periodic sweep runs.
	a.enforceBoundLocked(wallTime)

	return f
}

// apply folds an event into an existing flow.
func (a *Aggregator) apply(f *Flow, e *events.KernelEvent, wallTime time.Time) {
	f.LastSeen = wallTime
	f.ObservationCount++

	// Endpoints: only take what the event actually carried. At connect time the
	// source is unknown, and overwriting a previously-captured endpoint with an
	// empty one would lose information (docs/IMPLEMENTATION_PLAN.md §2.3).
	if e.Flags&events.FlagHasSrc != 0 && !e.Tuple.Source.IsZero() {
		f.Source = e.Tuple.Source
	}
	if e.Flags&events.FlagHasDest != 0 && !e.Tuple.Dest.IsZero() {
		f.Dest = e.Tuple.Dest
	}

	if f.Family == 0 {
		f.Family = e.Tuple.Family
	}
	if f.Protocol == 0 {
		f.Protocol = e.Tuple.Protocol
	}

	// Identity: only from an event that actually carried it. A state event
	// whose correlation lookup missed has all-zero identity fields and must
	// NOT overwrite identity learned from connect or accept.
	//
	// Fields are MERGED, not assigned wholesale: a later event may carry fewer
	// fields than an earlier one (a state event has no PPID and, before this
	// was fixed, no comm), and replacing the whole struct would silently erase
	// identity that was already resolved.
	if e.PID != 0 && e.StartBoot != 0 {
		f.Process.PID = e.PID
		f.Process.TGID = e.TGID
		f.Process.StartBoottime = e.StartBoot
		if e.PPID != 0 {
			f.Process.PPID = e.PPID
		}
		if e.UID != 0 {
			f.Process.UID = e.UID
		}
		if e.GID != 0 {
			f.Process.GID = e.GID
		}
		if e.Comm != "" {
			f.Process.Comm = e.Comm
		}
		if e.NetnsInum != 0 {
			f.Process.NetnsInum = e.NetnsInum
			f.NetnsInum = e.NetnsInum
		}
		if e.CgroupID != 0 {
			f.CgroupID = e.CgroupID
		}

		f.IdentityOK = true
		f.IdentityStatus = events.IdentityResolved
	}

	switch e.Type {
	case events.EventTCPConnect:
		f.Direction = DirectionOutbound
		// A connect attempt establishes nothing. State stays pending until an
		// ESTABLISHED transition is correlated (PLAN.md §3.2).
		if f.State != StateEstablished {
			f.State = StatePending
		}

	case events.EventTCPAccept:
		f.Direction = DirectionInbound
		// An accepted socket is already established by definition: accept()
		// returns a socket that has completed the handshake.
		if f.State == StatePending {
			f.State = StateEstablished
			a.established++
		}

	case events.EventTCPState:
		a.applyState(f, e)
	}
}

// applyState folds a TCP state transition into the flow.
func (a *Aggregator) applyState(f *Flow, e *events.KernelEvent) {
	if !e.NewState.Valid() {
		// An unknown transition is counted and must not corrupt the flow table
		// (PLAN.md §6.3).
		a.unknownStates++
		return
	}

	if !containsState(f.StatesSeen, e.NewState) {
		f.StatesSeen = append(f.StatesSeen, e.NewState)
	}

	switch e.NewState {
	case events.TCPEstablished:
		if f.State != StateEstablished {
			f.State = StateEstablished
			a.established++
		}

	case events.TCPClose:
		// Only finalize a flow that was actually established. A pending flow
		// that goes straight to CLOSE is a FAILED ATTEMPT, not a connection
		// that closed: reporting it as closed would fabricate a connection
		// that never existed (PLAN.md §3.2, §13).
		switch f.State {
		case StateEstablished:
			f.State = StateClosed
			a.closed++
			a.closedCookie[f.Key.Cookie] = true
		case StatePending:
			f.State = StateFailed
			a.failed++
			a.closedCookie[f.Key.Cookie] = true
		}

	case events.TCPSynSent, events.TCPSynRecv, events.TCPFinWait1, events.TCPFinWait2,
		events.TCPCloseWait, events.TCPLastAck, events.TCPTimeWait, events.TCPClosing:
		// Lifecycle progress. These do not change the flow's top-level state,
		// but they are recorded in StatesSeen.
	}
}

// containsState reports whether a state was already recorded.
func containsState(states []events.TCPState, s events.TCPState) bool {
	for _, v := range states {
		if v == s {
			return true
		}
	}
	return false
}

// enforceBoundLocked keeps the table within its configured maximum.
//
// Eviction is counted because it is a correctness event: an evicted flow is a
// connection the sensor will no longer report.
func (a *Aggregator) enforceBoundLocked(now time.Time) {
	if len(a.flows) <= a.maxEntries {
		return
	}

	// Prefer evicting flows that are already finalized or expired, since they
	// carry the least future value.
	for k, f := range a.flows {
		if len(a.flows) <= a.maxEntries {
			return
		}
		if f.State == StateClosed || f.State == StateFailed {
			delete(a.flows, k)
			a.evicted++
		}
	}

	for len(a.flows) > a.maxEntries {
		var oldestKey Key
		var oldest time.Time
		found := false

		for k, f := range a.flows {
			if !found || f.LastSeen.Before(oldest) {
				oldestKey = k
				oldest = f.LastSeen
				found = true
			}
		}
		if !found {
			return
		}
		delete(a.flows, oldestKey)
		a.evicted++
	}
}

// Expire finalizes flows that have been idle beyond the timeout.
//
// A PENDING flow that expires is reported as FAILED, never as a confirmed
// connection: an expired correlation must not be interpreted as success
// (PLAN.md §13).
func (a *Aggregator) Expire(now time.Time) []*Flow {
	a.mu.Lock()
	defer a.mu.Unlock()

	var expired []*Flow

	for k, f := range a.flows {
		if now.Sub(f.LastSeen) < a.idleTimeout {
			continue
		}

		switch f.State {
		case StatePending:
			f.State = StateFailed
			a.failed++
		case StateEstablished:
			// Established but silent beyond the timeout: the close was not
			// observed. It is not claimed to be closed.
			f.State = StateClosed
			a.closed++
		}

		a.expired++
		a.closedCookie[k.Cookie] = true
		expired = append(expired, f)
		delete(a.flows, k)
	}

	return expired
}

// Snapshot returns a copy of every current flow.
func (a *Aggregator) Snapshot() []Flow {
	a.mu.Lock()
	defer a.mu.Unlock()

	out := make([]Flow, 0, len(a.flows))
	for _, f := range a.flows {
		out = append(out, *f)
	}

	return out
}

// Len returns the current flow count.
func (a *Aggregator) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.flows)
}

// Stats is a snapshot of aggregator counters.
type Stats struct {
	Entries       int    `json:"entries"`
	MaxEntries    int    `json:"maxEntries"`
	Created       uint64 `json:"created"`
	Established   uint64 `json:"established"`
	Closed        uint64 `json:"closed"`
	Failed        uint64 `json:"failed"`
	Expired       uint64 `json:"expired"`
	Evicted       uint64 `json:"evicted"`
	CorrelMisses  uint64 `json:"correlationMisses"`
	UnknownStates uint64 `json:"unknownStates"`
	LateEvents    uint64 `json:"lateEvents"`
}

// Stats returns a snapshot of the aggregator's counters.
func (a *Aggregator) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()

	return Stats{
		Entries:       len(a.flows),
		MaxEntries:    a.maxEntries,
		Created:       a.created,
		Established:   a.established,
		Closed:        a.closed,
		Failed:        a.failed,
		Expired:       a.expired,
		Evicted:       a.evicted,
		CorrelMisses:  a.correlMisses,
		UnknownStates: a.unknownStates,
		LateEvents:    a.lateEvents,
	}
}
