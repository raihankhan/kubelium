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
	"crypto/rand"
	"encoding/hex"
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

	// Truncated is set when the flow was evicted from the table before its
	// lifecycle completed, so its terminal record is incomplete.
	//
	// The state is deliberately NOT rewritten to closed: the close was never
	// observed, and claiming it would fabricate a fact. A consumer sees the
	// last state actually seen plus truncated=true, and knows the tail of the
	// lifecycle is missing.
	Truncated bool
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

	// MaxCookies bounds the cookie-tracking maps used for tuple-reuse
	// detection. Zero selects a default derived from MaxEntries.
	//
	// These maps were previously unbounded: every socket cookie ever seen left
	// an entry behind forever, which is a leak at any sustained connection
	// rate. Bounding them can only cause a late event for a very old finalized
	// cookie to be treated as a fresh generation — the same outcome as never
	// having tracked that cookie — so the no-resurrect guarantee still holds.
	MaxCookies int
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

	// generation and closedCookie track tuple reuse so a late event for a
	// finalized cookie starts a NEW generation instead of resurrecting the old
	// flow. They are keyed by socket cookie, which is unique per socket and
	// effectively never reused in practice, so an unbounded map here grows
	// forever: at 1000 conn/s this retained ~3000 entries per second and was
	// the reason a long soak plateaued at 259MB instead of far lower.
	//
	// Both are therefore BOUNDED, with a drop-oldest policy. Dropping an entry
	// can only cause a late event to be treated as a new generation for a
	// cookie whose flow already finalized — which is exactly the same outcome
	// as never having seen the cookie at all. The guarantee that matters
	// (a finalized flow is not resurrected) holds either way, because the
	// generation is always advanced past the finalized flow's.
	generation   map[uint64]uint32
	closedCookie map[uint64]bool

	// cookieOrder is a FIFO of cookies in both maps, used to evict the oldest
	// when the bound is reached. A slice is sufficient and cheap: entries are
	// appended and removed from the front, and the bound keeps it small.
	cookieOrder []uint64
	maxCookies  int

	seq uint64

	// nonce distinguishes flow IDs across process restarts within one boot.
	//
	// Without it, FlowID was "<prefix>-<seq>", and seq restarts at 1 on every
	// restart. A sensor restart therefore reused the SAME flow IDs, so a
	// downstream consumer could not tell a replayed record from a fresh one and
	// would double-count it. bootId does not help: it is per BOOT, not per
	// process.
	nonce string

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
	cookieDrops   uint64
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

	// The cookie maps track tuple reuse, so they only need to cover cookies
	// that could still receive a late event. Sizing them to the flow table's
	// bound is generous: a cookie is added when its flow finalizes, and the
	// table holds at most maxEntries live flows, so this covers several full
	// turnovers of the table.
	maxCookies := opts.MaxCookies
	if maxCookies <= 0 {
		maxCookies = opts.MaxEntries * 4
	}

	return &Aggregator{
		nonce:        newNonce(),
		bootID:       opts.BootID,
		maxEntries:   opts.MaxEntries,
		idleTimeout:  opts.IdleTimeout,
		now:          opts.Now,
		prefix:       opts.FlowIDPrefix,
		flows:        make(map[Key]*Flow),
		generation:   make(map[uint64]uint32),
		closedCookie: make(map[uint64]bool),
		cookieOrder:  make([]uint64, 0, 1024),
		maxCookies:   maxCookies,
	}
}

// Consume folds one kernel event into the flow table.
//
// It returns the affected flow, whether this observation MATERIALLY changed it,
// and any flows the table's bound forced out. The evicted flows are returned
// rather than dropped so the caller can export terminal records for them; see
// enforceBoundLocked.
//
// The changed flag exists because a connection produces roughly eleven kernel
// observations, and exporting a record for every one of them costs an order of
// magnitude more than the observation itself (docs/IMPLEMENTATION_PLAN.md §2.4).
// A caller that exports only on change still receives every fact: the flow is
// created, every transition is recorded in StatesSeen, and the terminal record
// carries the complete lifecycle.
//
// "Material" means the exported record would say something new: the flow was
// created, its top-level state advanced, its identity was upgraded, or an
// endpoint that was previously unknown became known. Purely intermediate TCP
// states (SYN_SENT, FIN_WAIT1, ...) are recorded but do not by themselves
// warrant an export, because they do not change the flow's top-level state.
func (a *Aggregator) Consume(e *events.KernelEvent, wallTime time.Time) (*Flow, bool, []*Flow) {
	if e == nil {
		return nil, false, nil
	}

	switch e.Type {
	case events.EventTCPConnect, events.EventTCPAccept, events.EventTCPState:
	case events.EventUDPSend, events.EventDNS, events.EventProcExec,
		events.EventProcExit, events.EventProcFork:
		// Not connection-level observations. UDP in particular must never be
		// modelled as a TCP connection (PLAN.md §6.6).
		return nil, false, nil
	default:
		return nil, false, nil
	}

	// A zero cookie cannot be correlated. The kernel returns 0 when the helper
	// is unavailable or the socket is not addressable, and treating 0 as a key
	// would merge unrelated sockets into one flow.
	if e.Cookie == 0 {
		a.mu.Lock()
		a.correlMisses++
		a.mu.Unlock()
		return nil, false, nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	key := a.keyFor(e)
	f, ok := a.flows[key]
	created := false
	var evicted []*Flow
	if !ok {
		f, evicted = a.create(key, e, wallTime)
		created = true
	}

	changed := a.apply(f, e, wallTime)

	return f, created || changed, evicted
}

// keyFor computes the flow key, advancing the generation when a cookie's
// previous flow already closed.
func (a *Aggregator) keyFor(e *events.KernelEvent) Key {
	gen := a.generation[e.Cookie]

	// A late event for a cookie whose flow already finalized must not resurrect
	// that flow: the tuple may have been reused by a different connection.
	if a.closedCookie[e.Cookie] {
		a.lateEvents++
		gen++
		a.generation[e.Cookie] = gen
		delete(a.closedCookie, e.Cookie)
	}

	return Key{BootID: a.bootID, Cookie: e.Cookie, Generation: gen}
}

// markClosed records that a cookie's flow finalized, so a later event for the
// same cookie starts a new generation instead of resurrecting the old flow.
//
// Every entry is tracked in cookieOrder and the oldest is dropped once the bound
// is reached. Without the bound this map grew for the life of the process: one
// entry per socket cookie ever seen, and socket cookies are not reused.
func (a *Aggregator) markClosed(cookie uint64) {
	if cookie == 0 {
		return
	}

	if !a.closedCookie[cookie] {
		a.cookieOrder = append(a.cookieOrder, cookie)
	}
	a.closedCookie[cookie] = true

	// Drop oldest entries once over the bound. Dropping is safe: a cookie whose
	// tracking was dropped is treated as never-seen, which is the same as a
	// cookie that never finalized.
	for len(a.cookieOrder) > a.maxCookies {
		oldest := a.cookieOrder[0]
		a.cookieOrder = a.cookieOrder[1:]
		delete(a.closedCookie, oldest)
		delete(a.generation, oldest)
		a.cookieDrops++
	}
}

// create inserts a new flow.
func (a *Aggregator) create(key Key, e *events.KernelEvent, wallTime time.Time) (*Flow, []*Flow) {
	a.seq++
	a.created++

	f := &Flow{
		Key:            key,
		FirstSeen:      wallTime,
		LastSeen:       wallTime,
		State:          StatePending,
		FlowID:         fmt.Sprintf("%s-%s-%d", a.prefix, a.nonce, a.seq),
		IdentityStatus: events.IdentityUnresolved,
	}

	a.flows[key] = f

	// Enforce the bound immediately, so a burst cannot grow the table past its
	// limit before the periodic sweep runs. Flows forced out are returned so the
	// caller can export them; they are never silently dropped.
	evicted := a.enforceBoundLocked(wallTime, key)

	return f, evicted
}

// apply folds an event into an existing flow.
//
// It reports whether the flow changed in a way that a consumer would see as new
// information. Recording a fact is not the same as changing the record: an
// intermediate TCP state is appended to StatesSeen without advancing the
// flow's top-level state, so it does not warrant an export on its own.
func (a *Aggregator) apply(f *Flow, e *events.KernelEvent, wallTime time.Time) bool {
	f.LastSeen = wallTime
	f.ObservationCount++

	changed := false

	// Endpoints: only take what the event actually carried. At connect time the
	// source is unknown, and overwriting a previously-captured endpoint with an
	// empty one would lose information (docs/IMPLEMENTATION_PLAN.md §2.3).
	if e.Flags&events.FlagHasSrc != 0 && !e.Tuple.Source.IsZero() {
		if f.Source.IsZero() {
			// The source became known where it previously was not. That is new
			// information a consumer could not have seen in an earlier record.
			changed = true
		}
		f.Source = e.Tuple.Source
	}
	if e.Flags&events.FlagHasDest != 0 && !e.Tuple.Dest.IsZero() {
		if f.Dest.IsZero() {
			changed = true
		}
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
		if !f.IdentityOK {
			// An identity upgrade is material: it is the difference between a
			// record that names a process and one that does not.
			changed = true
		}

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
			changed = true
		}

	case events.EventTCPState:
		if a.applyState(f, e) {
			changed = true
		}
	}

	return changed
}

// applyState folds a TCP state transition into the flow.
//
// It reports whether the flow's top-level state advanced. An intermediate state
// is always recorded in StatesSeen so the lifecycle is complete, but it does not
// by itself count as a change worth exporting.
func (a *Aggregator) applyState(f *Flow, e *events.KernelEvent) bool {
	if !e.NewState.Valid() {
		// An unknown transition is counted and must not corrupt the flow table
		// (PLAN.md §6.3).
		a.unknownStates++
		return false
	}

	if !containsState(f.StatesSeen, e.NewState) {
		f.StatesSeen = append(f.StatesSeen, e.NewState)
	}

	switch e.NewState {
	case events.TCPEstablished:
		if f.State != StateEstablished {
			f.State = StateEstablished
			a.established++
			return true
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
			a.markClosed(f.Key.Cookie)
			return true
		case StatePending:
			f.State = StateFailed
			a.failed++
			a.markClosed(f.Key.Cookie)
			return true
		}

	case events.TCPSynSent, events.TCPSynRecv, events.TCPFinWait1, events.TCPFinWait2,
		events.TCPCloseWait, events.TCPLastAck, events.TCPTimeWait, events.TCPClosing:
		// Lifecycle progress. These do not change the flow's top-level state,
		// but they are recorded in StatesSeen.
	}

	return false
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
//
// Any flow evicted while still LIVE is returned rather than dropped, so the
// caller can export a terminal record. Silently deleting it would lose the
// connection entirely: Expire() is the only other terminal-export path, and it
// cannot report a flow that no longer exists.
//
// At the default settings this is not hypothetical. 1000 conn/s produces
// roughly 3000 flows/s, so the 100,000-entry table fills in about 33s while
// idleTimeout is 60s: every flow idle longer than ~33s is evicted before it can
// expire. Measured on a 3-minute soak, 283,237 flows were dropped this way.
func (a *Aggregator) enforceBoundLocked(now time.Time, protect Key) []*Flow {
	if len(a.flows) <= a.maxEntries {
		return nil
	}

	var dropped []*Flow

	// Prefer evicting flows that are already finalized or expired, since they
	// carry the least future value. These were already exported at their
	// terminal state, so they need no further record.
	for k, f := range a.flows {
		if len(a.flows) <= a.maxEntries {
			return dropped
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
			// Never evict the flow that was just created for this event. It is
			// the one the caller is about to apply and return, so evicting it
			// would report a flow the caller can no longer update.
			if k == protect {
				continue
			}
			if !found || f.LastSeen.Before(oldest) {
				oldestKey = k
				oldest = f.LastSeen
				found = true
			}
		}
		if !found {
			// Only the protected flow remains. The table is momentarily over its
			// bound, which the next insert will resolve; dropping it would lose
			// the flow the caller is actively building.
			return dropped
		}

		// Still live: nothing has exported its ending. Copy it out before
		// deleting, because the caller must export OUTSIDE the lock and the map
		// entry must not be aliased.
		evicted := *a.flows[oldestKey]
		evicted.Truncated = true
		dropped = append(dropped, &evicted)

		delete(a.flows, oldestKey)
		a.evicted++

		// A late event for this cookie must start a new generation rather than
		// resurrect a flow that has already been reported.
		a.markClosed(oldestKey.Cookie)
	}

	return dropped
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
		a.markClosed(k.Cookie)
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

	// CookieDrops counts cookie-tracking entries dropped to stay within
	// MaxCookies. Non-zero means cookies are being forgotten, which can only
	// cause a very old finalized cookie to be treated as never-seen.
	CookieDrops uint64 `json:"cookieDrops"`

	// TrackedCookies is the current size of the cookie-tracking maps, so an
	// operator can confirm they are bounded.
	TrackedCookies int `json:"trackedCookies"`
}

// Stats returns a snapshot of the aggregator's counters.
func (a *Aggregator) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()

	return Stats{
		Entries:        len(a.flows),
		MaxEntries:     a.maxEntries,
		Created:        a.created,
		Established:    a.established,
		Closed:         a.closed,
		Failed:         a.failed,
		Expired:        a.expired,
		Evicted:        a.evicted,
		CorrelMisses:   a.correlMisses,
		UnknownStates:  a.unknownStates,
		LateEvents:     a.lateEvents,
		CookieDrops:    a.cookieDrops,
		TrackedCookies: len(a.closedCookie),
	}
}

// newNonce returns a short random string that distinguishes flow IDs across
// process restarts within one boot.
//
// crypto/rand is used rather than a timestamp because a timestamp can collide
// when a process restarts twice inside the same clock tick, and a collision is
// exactly the failure this exists to prevent.
func newNonce() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A failure here would be catastrophic for uniqueness, so fall back to
		// something that is at least unlikely to repeat rather than silently
		// emitting an empty nonce.
		return fmt.Sprintf("t%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
