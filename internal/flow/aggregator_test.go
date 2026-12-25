// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/raihankhan/kubelium/internal/events"
)

// fixedClock returns a deterministic clock.
func fixedClock(start time.Time) func() time.Time {
	t := start
	return func() time.Time { return t }
}

func newTestAggregator(t *testing.T, opts Options) *Aggregator {
	t.Helper()
	if opts.BootID == "" {
		opts.BootID = "boot-test"
	}
	if opts.Now == nil {
		opts.Now = fixedClock(time.Unix(1000, 0))
	}
	return New(opts)
}

// connectEvent builds a connect attempt.
func connectEvent(cookie uint64, pid uint32, destIP string, destPort uint16) *events.KernelEvent {
	return &events.KernelEvent{
		Type:      events.EventTCPConnect,
		Cookie:    cookie,
		PID:       pid,
		TGID:      pid,
		StartBoot: 12345,
		Comm:      "curl",
		CgroupID:  999,
		Flags:     events.FlagHasDest,
		Tuple: events.NetworkTuple{
			Family:   events.AFInet,
			Protocol: 6,
			Dest: events.Endpoint{
				IP:   net.ParseIP(destIP),
				Port: destPort,
			},
		},
	}
}

// stateEvent builds a TCP state transition.
func stateEvent(cookie uint64, old, next events.TCPState, pid uint32) *events.KernelEvent {
	e := &events.KernelEvent{
		Type:     events.EventTCPState,
		Cookie:   cookie,
		OldState: old,
		NewState: next,
		Flags:    events.FlagHasDest,
		Tuple: events.NetworkTuple{
			Family:   events.AFInet,
			Protocol: 6,
			Dest: events.Endpoint{
				IP:   net.ParseIP("10.0.0.1"),
				Port: 443,
			},
		},
	}

	// A pid of 0 models an uncorrelated state event: the correlation lookup
	// missed, so no identity is available.
	if pid != 0 {
		e.PID = pid
		e.TGID = pid
		e.StartBoot = 12345
		e.Comm = "curl"
	}

	return e
}

// TestConnectIsNotAConnection is the core invariant: a connect attempt is not
// proof of a connection (PLAN.md §3.2).
func TestConnectIsNotAConnection(t *testing.T) {
	a := newTestAggregator(t, Options{})

	f, _, _ := a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	require.NotNil(t, f)

	assert.Equal(t, StatePending, f.State,
		"a connect attempt must stay PENDING until ESTABLISHED is correlated")
	assert.Equal(t, DirectionOutbound, f.Direction)
	assert.Equal(t, "10.0.0.1:443", f.Dest.String())
	assert.True(t, f.Source.IsZero(),
		"source port is unknown at connect time (verified §2.3)")
	assert.Equal(t, events.IdentityResolved, f.IdentityStatus)
}

// TestEstablishmentPromotesFlow verifies ESTABLISHED promotes a pending flow.
func TestEstablishmentPromotesFlow(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	f, _, _ := a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))

	require.NotNil(t, f)
	assert.Equal(t, StateEstablished, f.State)
	assert.Equal(t, uint64(2), f.ObservationCount)
	assert.Contains(t, f.StatesSeen, events.TCPEstablished)
}

// TestPendingToCloseIsFailedNotClosed is the anti-fabrication guard.
//
// A pending flow that goes straight to CLOSE never established. Reporting it
// as "closed" would fabricate a connection that never existed.
func TestPendingToCloseIsFailedNotClosed(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	f, _, _ := a.Consume(stateEvent(1, events.TCPSynSent, events.TCPClose, 100), time.Unix(1001, 0))

	require.NotNil(t, f)
	assert.Equal(t, StateFailed, f.State,
		"a pending flow that closes without establishing is FAILED, not CLOSED")
	assert.Equal(t, uint64(1), a.Stats().Failed)
	assert.Equal(t, uint64(0), a.Stats().Closed)
}

// TestEstablishedThenClose verifies a real connection finalizes as closed.
func TestEstablishedThenClose(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))
	f, _, _ := a.Consume(stateEvent(1, events.TCPEstablished, events.TCPClose, 100), time.Unix(1002, 0))

	require.NotNil(t, f)
	assert.Equal(t, StateClosed, f.State)
	assert.Equal(t, uint64(1), a.Stats().Closed)
}

// TestUncorrelatedStateDoesNotFabricateIdentity is the safety invariant
// (PLAN.md §3.2, §27.9).
//
// A state transition may run in a different execution context than the process
// that created the socket. When the correlation lookup missed, the event carries
// no identity, and that must never be filled in from the current task.
func TestUncorrelatedStateDoesNotFabricateIdentity(t *testing.T) {
	a := newTestAggregator(t, Options{})

	// No prior connect, so the kernel had no correlation entry.
	f, _, _ := a.Consume(stateEvent(77, events.TCPListen, events.TCPSynRecv, 0), time.Unix(1000, 0))

	require.NotNil(t, f)
	assert.False(t, f.IdentityOK)
	assert.Equal(t, events.IdentityUnresolved, f.IdentityStatus,
		"an uncorrelated state event must be UNRESOLVED")
	assert.Equal(t, uint32(0), f.Process.PID,
		"no PID may be invented for an uncorrelated event")
}

// TestStateDoesNotOverwriteKnownIdentity ensures an uncorrelated state event
// cannot erase identity learned from connect.
func TestStateDoesNotOverwriteKnownIdentity(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	// A state event with no identity for the SAME cookie.
	f, _, _ := a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 0), time.Unix(1001, 0))

	require.NotNil(t, f)
	assert.True(t, f.IdentityOK, "identity from connect must survive")
	assert.Equal(t, uint32(100), f.Process.PID)
	assert.Equal(t, events.IdentityResolved, f.IdentityStatus)
}

// TestSourcePortPreservedFromEstablished verifies the source endpoint captured
// at ESTABLISHED is not erased by a later CLOSE where skc_num is 0 (§2.3).
func TestSourcePortPreservedFromEstablished(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	// ESTABLISHED carries the source port.
	est := stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100)
	est.Flags = events.FlagHasDest | events.FlagHasSrc
	est.Tuple.Source = events.Endpoint{IP: net.ParseIP("10.0.0.2"), Port: 42000}
	a.Consume(est, time.Unix(1001, 0))

	// CLOSE: the kernel reports no source port (skc_num is 0 at CLOSE).
	clos := stateEvent(1, events.TCPEstablished, events.TCPClose, 100)
	clos.Flags = events.FlagHasDest // no FlagHasSrc
	clos.Tuple.Source = events.Endpoint{}

	f, _, _ := a.Consume(clos, time.Unix(1002, 0))

	require.NotNil(t, f)
	assert.Equal(t, "10.0.0.2:42000", f.Source.String(),
		"the source port captured at ESTABLISHED must survive a CLOSE that lacks it")
}

// TestZeroCookieIsNotCorrelated ensures a zero cookie is never used as a key.
//
// Treating 0 as a key would merge every uncorrelatable socket into one flow.
func TestZeroCookieIsNotCorrelated(t *testing.T) {
	a := newTestAggregator(t, Options{})

	f, _, _ := a.Consume(connectEvent(0, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	assert.Nil(t, f, "a zero cookie must not create a flow")
	assert.Equal(t, uint64(1), a.Stats().CorrelMisses)
	assert.Equal(t, 0, a.Len())
}

// TestUnknownStateDoesNotCorruptTable ensures an unrecognised transition is
// counted and discarded (PLAN.md §6.3).
func TestUnknownStateDoesNotCorruptTable(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	e := stateEvent(1, events.TCPSynSent, events.TCPState(99), 100)
	f, _, _ := a.Consume(e, time.Unix(1001, 0))

	require.NotNil(t, f)
	assert.Equal(t, StatePending, f.State, "an unknown state must not change flow state")
	assert.Equal(t, uint64(1), a.Stats().UnknownStates)
	assert.NotContains(t, f.StatesSeen, events.TCPState(99))
}

// TestTupleReuseStartsNewGeneration ensures a late event after close does not
// resurrect a finalized flow (PLAN.md §13).
func TestTupleReuseStartsNewGeneration(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))
	first, _, _ := a.Consume(stateEvent(1, events.TCPEstablished, events.TCPClose, 100), time.Unix(1002, 0))
	require.Equal(t, StateClosed, first.State)

	// A NEW connect on the same cookie must not merge into the closed flow.
	second, _, _ := a.Consume(connectEvent(1, 200, "10.0.0.9", 8080), time.Unix(1003, 0))

	require.NotNil(t, second)
	assert.NotEqual(t, first.Key.Generation, second.Key.Generation,
		"a reused cookie must get a new generation")
	assert.Equal(t, StatePending, second.State,
		"the new flow must start pending, not inherit the closed state")
	assert.Equal(t, uint32(200), second.Process.PID,
		"the new flow must carry the new process identity")
}

// TestExpirePendingIsFailed is the anti-fabrication guard for expiry: an
// expired pending flow is a failed attempt, never a confirmed connection
// (PLAN.md §13).
func TestExpirePendingIsFailed(t *testing.T) {
	now := time.Unix(1000, 0)
	a := newTestAggregator(t, Options{
		IdleTimeout: 30 * time.Second,
		Now:         func() time.Time { return now },
	})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), now)

	expired := a.Expire(now.Add(60 * time.Second))

	require.Len(t, expired, 1)
	assert.Equal(t, StateFailed, expired[0].State,
		"an expired PENDING flow must be FAILED, never a confirmed connection")
	assert.Equal(t, 0, a.Len())
}

// TestExpireEstablishedIsClosed verifies an established flow that goes silent
// is finalized, but not claimed to have been observed closing.
func TestExpireEstablishedIsClosed(t *testing.T) {
	now := time.Unix(1000, 0)
	a := newTestAggregator(t, Options{
		IdleTimeout: 30 * time.Second,
		Now:         func() time.Time { return now },
	})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), now)
	a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), now.Add(time.Second))

	expired := a.Expire(now.Add(120 * time.Second))

	require.Len(t, expired, 1)
	assert.Equal(t, StateClosed, expired[0].State)
}

// TestNotExpiredWithinTimeout ensures expiry respects the idle timeout.
func TestNotExpiredWithinTimeout(t *testing.T) {
	now := time.Unix(1000, 0)
	a := newTestAggregator(t, Options{
		IdleTimeout: 60 * time.Second,
		Now:         func() time.Time { return now },
	})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), now)

	assert.Empty(t, a.Expire(now.Add(10*time.Second)),
		"a flow seen within the idle timeout must not expire")
	assert.Equal(t, 1, a.Len())
}

// TestBoundIsEnforced ensures the table cannot grow without limit (PLAN.md §22).
func TestBoundIsEnforced(t *testing.T) {
	now := time.Unix(1000, 0)
	a := newTestAggregator(t, Options{
		MaxEntries: 10,
		Now:        func() time.Time { return now },
	})

	for i := uint64(1); i <= 50; i++ {
		a.Consume(connectEvent(i, 100, "10.0.0.1", 443), now)
	}

	assert.LessOrEqual(t, a.Len(), 10, "the flow table must respect MaxEntries")
	assert.Positive(t, a.Stats().Evicted, "evictions must be counted")
}

// TestNonConnectionEventsIgnored ensures UDP and process events never become
// TCP flows. UDP must not be modelled as a connection (PLAN.md §6.6).
func TestNonConnectionEventsIgnored(t *testing.T) {
	a := newTestAggregator(t, Options{})

	for _, typ := range []events.EventType{
		events.EventUDPSend, events.EventDNS,
		events.EventProcExec, events.EventProcExit, events.EventProcFork,
	} {
		e := &events.KernelEvent{Type: typ, Cookie: 1, PID: 100}
		f, changed, _ := a.Consume(e, time.Unix(1000, 0))
		assert.Nil(t, f, "event type %s must not create a TCP flow", typ)
		assert.False(t, changed, "event type %s must not report a change", typ)
	}

	assert.Equal(t, 0, a.Len())
}

// TestAcceptIsInboundAndEstablished verifies an accepted socket is inbound and
// already established.
func TestAcceptIsInboundAndEstablished(t *testing.T) {
	a := newTestAggregator(t, Options{})

	e := &events.KernelEvent{
		Type:      events.EventTCPAccept,
		Cookie:    5,
		PID:       300,
		TGID:      300,
		StartBoot: 999,
		Comm:      "nginx",
		Flags:     events.FlagHasDest | events.FlagHasSrc,
		Tuple: events.NetworkTuple{
			Family:   events.AFInet,
			Protocol: 6,
			Source:   events.Endpoint{IP: net.ParseIP("10.0.0.5"), Port: 8080},
			Dest:     events.Endpoint{IP: net.ParseIP("10.0.0.6"), Port: 51234},
		},
	}

	f, _, _ := a.Consume(e, time.Unix(1000, 0))

	require.NotNil(t, f)
	assert.Equal(t, DirectionInbound, f.Direction)
	assert.Equal(t, StateEstablished, f.State,
		"an accepted socket has completed the handshake")
	assert.Equal(t, "10.0.0.5:8080", f.Source.String())
	assert.Equal(t, "10.0.0.6:51234", f.Dest.String())
}

// TestFlowIDIsOpaque ensures the exported flow ID is not the kernel cookie
// (PLAN.md §6.4).
func TestFlowIDIsOpaque(t *testing.T) {
	a := newTestAggregator(t, Options{FlowIDPrefix: "flow"})

	f, _, _ := a.Consume(connectEvent(0xdeadbeef, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	require.NotNil(t, f)
	assert.NotContains(t, f.FlowID, "deadbeef",
		"the exported flow ID must not leak the kernel socket cookie")
	assert.True(t, strings.HasPrefix(f.FlowID, "flow-"),
		"the ID must keep its prefix so a consumer can recognise it; the exact "+
			"format is not part of the contract")
}

// TestFlowIDsAreUniqueAcrossRestarts is why the nonce exists.
//
// FlowID was "<prefix>-<seq>" and seq restarts at 1 on every process restart.
// bootId does not help: it is per BOOT, not per process. So within one boot a
// restarting sensor reused flow-1, flow-2, ... and a downstream consumer keying
// active flows by flowId would merge two unrelated connections into one edge.
func TestFlowIDsAreUniqueAcrossRestarts(t *testing.T) {
	// Two aggregators with the SAME boot ID and prefix model two process
	// lifetimes on one node.
	a1 := newTestAggregator(t, Options{FlowIDPrefix: "flow", BootID: "boot-1"})
	a2 := newTestAggregator(t, Options{FlowIDPrefix: "flow", BootID: "boot-1"})

	f1, _, _ := a1.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	f2, _, _ := a2.Consume(connectEvent(2, 200, "10.0.0.2", 80), time.Unix(1000, 0))

	require.NotNil(t, f1)
	require.NotNil(t, f2)

	assert.NotEqual(t, f1.FlowID, f2.FlowID,
		"two processes on one boot must not mint the same flow ID for "+
			"different connections")

	// Within one process the sequence must still be distinct and ordered.
	g, _, _ := a1.Consume(connectEvent(3, 100, "10.0.0.3", 22), time.Unix(1001, 0))
	require.NotNil(t, g)
	assert.NotEqual(t, f1.FlowID, g.FlowID, "IDs within one process must differ")
}

// TestFlowIDNonceIsStableWithinProcess verifies the nonce does not change
// per-flow, which would make IDs non-deterministic for no benefit.
func TestFlowIDNonceIsStableWithinProcess(t *testing.T) {
	a := newTestAggregator(t, Options{FlowIDPrefix: "flow"})

	var first string
	for i := 0; i < 5; i++ {
		f, _, _ := a.Consume(
			connectEvent(uint64(i+1), 100, "10.0.0.1", 443), time.Unix(1000, 0))
		require.NotNil(t, f)

		// "<prefix>-<nonce>-<seq>"
		parts := strings.Split(f.FlowID, "-")
		require.Len(t, parts, 3, "expected prefix-nonce-seq, got %q", f.FlowID)

		if first == "" {
			first = parts[1]
		}
		assert.Equal(t, first, parts[1],
			"the nonce must be constant for the process lifetime")
	}
}

// TestSnapshotIsACopy ensures callers cannot mutate internal state.
func TestSnapshotIsACopy(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	snap := a.Snapshot()
	require.Len(t, snap, 1)

	snap[0].State = StateEstablished

	assert.Equal(t, StatePending, a.Snapshot()[0].State,
		"mutating a snapshot must not affect the aggregator")
}

// TestConsumeReportsCreation verifies a new flow is always a change, so the
// first record for a connection is never suppressed.
func TestConsumeReportsCreation(t *testing.T) {
	a := newTestAggregator(t, Options{})

	f, changed, _ := a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	require.NotNil(t, f)
	assert.True(t, changed, "creating a flow is always a material change")
}

// TestConsumeReportsTopLevelTransitions verifies each top-level state advance
// is exported, so a consumer sees pending, established and closed.
func TestConsumeReportsTopLevelTransitions(t *testing.T) {
	a := newTestAggregator(t, Options{})

	_, created, _ := a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	require.True(t, created)

	_, established, _ := a.Consume(
		stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))
	assert.True(t, established, "pending -> established must be exported")

	_, closed, _ := a.Consume(
		stateEvent(1, events.TCPEstablished, events.TCPClose, 100), time.Unix(1002, 0))
	assert.True(t, closed, "established -> closed must be exported")
}

// TestConsumeSuppressesRedundantObservations is the cost-control guarantee.
//
// A connection produces roughly eleven kernel observations. Exporting only on
// material change must collapse those without losing any fact: the intermediate
// states are still recorded in StatesSeen, and ObservationCount still counts
// every observation.
func TestConsumeSuppressesRedundantObservations(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))

	// Intermediate transitions: recorded, but not worth an export.
	intermediate := []events.TCPState{
		events.TCPFinWait1,
		events.TCPFinWait2,
		events.TCPCloseWait,
		events.TCPLastAck,
		events.TCPTimeWait,
		events.TCPClosing,
	}

	for i, st := range intermediate {
		f, changed, _ := a.Consume(
			stateEvent(1, events.TCPEstablished, st, 100),
			time.Unix(1002+int64(i), 0))

		require.NotNil(t, f)
		assert.False(t, changed,
			"intermediate state %s must not trigger an export", st)
		assert.Contains(t, f.StatesSeen, st,
			"intermediate state %s must still be recorded", st)
	}

	f, _, _ := a.Consume(
		stateEvent(1, events.TCPTimeWait, events.TCPClose, 100), time.Unix(1010, 0))

	assert.Equal(t, StateClosed, f.State)
	assert.Equal(t, uint64(1+1+uint64(len(intermediate))+1), f.ObservationCount,
		"every observation must be counted even when not exported")
	assert.Len(t, f.StatesSeen, len(intermediate)+2,
		"the full lifecycle must survive suppression")
}

// TestConsumeReportsRepeatedEstablishedOnce verifies a duplicate ESTABLISHED
// observation does not re-export. The kernel can deliver the same transition
// more than once, and exporting it twice would inflate volume for no new fact.
func TestConsumeReportsRepeatedEstablishedOnce(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))

	_, changed, _ := a.Consume(
		stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1002, 0))

	assert.False(t, changed, "a repeated ESTABLISHED must not re-export")
}

// TestConsumeReportsIdentityUpgrade verifies an identity arriving on a later
// observation is exported. Without this, a flow whose first observation was
// uncorrelated would never get a record naming its process.
func TestConsumeReportsIdentityUpgrade(t *testing.T) {
	a := newTestAggregator(t, Options{})

	// pid 0 models an uncorrelated state event: no identity available.
	f, _, _ := a.Consume(stateEvent(1, events.TCPListen, events.TCPSynRecv, 0), time.Unix(1000, 0))
	require.NotNil(t, f)
	require.False(t, f.IdentityOK, "an uncorrelated event carries no identity")

	// A later observation carries the identity.
	_, changed, _ := a.Consume(
		stateEvent(1, events.TCPSynRecv, events.TCPEstablished, 100), time.Unix(1001, 0))

	assert.True(t, changed, "learning the process identity is a material change")
}

// TestConsumeReportsNewlyKnownSource verifies the source endpoint becoming
// known is exported. At connect time the source port is unknown, so a later
// observation that reveals it adds information.
func TestConsumeReportsNewlyKnownSource(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	e := stateEvent(1, events.TCPSynSent, events.TCPFinWait1, 100)
	e.Flags |= events.FlagHasSrc
	e.Tuple.Source = events.Endpoint{IP: net.ParseIP("10.0.0.2"), Port: 51234}

	f, changed, _ := a.Consume(e, time.Unix(1001, 0))

	require.NotNil(t, f)
	assert.True(t, changed, "a previously unknown source endpoint is new information")
	assert.Equal(t, "10.0.0.2:51234", f.Source.String())
}

// TestConsumeUnknownStateIsNotAChange verifies an invalid TCP state is counted
// but never triggers an export, and never corrupts the flow.
func TestConsumeUnknownStateIsNotAChange(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	f, changed, _ := a.Consume(
		stateEvent(1, events.TCPSynSent, events.TCPState(99), 100), time.Unix(1001, 0))

	require.NotNil(t, f)
	assert.False(t, changed, "an unknown state is not a material change")
	assert.Equal(t, StatePending, f.State, "an unknown state must not change flow state")
	assert.Equal(t, uint64(1), a.Stats().UnknownStates)
}

// TestConsumeFullLifecycleExportsEveryFact is the information-preservation
// guard: a consumer that exports only on change must still be able to
// reconstruct the whole connection.
func TestConsumeFullLifecycleExportsEveryFact(t *testing.T) {
	a := newTestAggregator(t, Options{})

	type step struct {
		event   *events.KernelEvent
		at      time.Time
		export  bool
		wantSt  State
		comment string
	}

	steps := []step{
		{connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0), true, StatePending, "created"},
		{stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0), true, StateEstablished, "established"},
		{stateEvent(1, events.TCPEstablished, events.TCPFinWait1, 100), time.Unix(1002, 0), false, StateEstablished, "fin_wait1"},
		{stateEvent(1, events.TCPFinWait1, events.TCPClose, 100), time.Unix(1003, 0), true, StateClosed, "closed"},
	}

	for _, s := range steps {
		f, changed, _ := a.Consume(s.event, s.at)
		require.NotNil(t, f, s.comment)
		assert.Equal(t, s.export, changed, "step %q export decision", s.comment)
		assert.Equal(t, s.wantSt, f.State, "step %q state", s.comment)
	}

	f := a.Snapshot()[0]
	assert.Equal(t, uint64(4), f.ObservationCount)
	assert.Contains(t, f.StatesSeen, events.TCPEstablished)
	assert.Contains(t, f.StatesSeen, events.TCPFinWait1)
	assert.Contains(t, f.StatesSeen, events.TCPClose)
	assert.Equal(t, uint32(100), f.Process.PID)
}

// TestStatesSeenSurvivesSuppression is the lossless-export guard for the field
// that carries the lifecycle when intermediate transitions are not exported.
//
// The exported record must be able to reconstruct the whole connection from
// its terminal state alone, otherwise export-on-change loses information that
// PLAN.md §6.3 requires.
func TestStatesSeenSurvivesSuppression(t *testing.T) {
	a := newTestAggregator(t, Options{})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))

	for _, st := range []events.TCPState{
		events.TCPFinWait1, events.TCPFinWait2, events.TCPCloseWait,
		events.TCPLastAck, events.TCPTimeWait,
	} {
		a.Consume(stateEvent(1, events.TCPEstablished, st, 100), time.Unix(1002, 0))
	}

	f, changed, _ := a.Consume(
		stateEvent(1, events.TCPTimeWait, events.TCPClose, 100), time.Unix(1003, 0))
	require.True(t, changed, "close must be exported")

	// Every transition is present even though only three records were exported.
	for _, want := range []events.TCPState{
		events.TCPEstablished, events.TCPFinWait1, events.TCPFinWait2,
		events.TCPCloseWait, events.TCPLastAck, events.TCPTimeWait, events.TCPClose,
	} {
		assert.Contains(t, f.StatesSeen, want, "lifecycle must survive suppression")
	}

	// The bound matters: StatesSeen must never grow without limit.
	assert.LessOrEqual(t, len(f.StatesSeen), 12,
		"StatesSeen is bounded by the TCP state enum")
}

// TestEvictedFlowIsReturnedNotDropped is the regression guard for silent
// connection loss.
//
// Before this was fixed, enforceBoundLocked deleted live flows without
// returning them, so Expire() — the only terminal-export path — could never
// report them. At the default settings that is the COMMON case, not an edge
// case: 1000 conn/s produces ~3000 flows/s, filling the 100,000-entry table in
// ~33s against a 60s idleTimeout, so any flow idle longer than ~33s was lost.
// A 3-minute soak dropped 283,237 flows this way.
func TestEvictedFlowIsReturnedNotDropped(t *testing.T) {
	a := newTestAggregator(t, Options{MaxEntries: 4, IdleTimeout: time.Minute})

	// Five connections, each established and never closed.
	//
	// Each gets a DISTINCT LastSeen. With equal timestamps the eviction victim
	// depends on Go map iteration order, which is deliberately randomized: this
	// test was flaky for exactly that reason, asserting that cookie 1 was the
	// victim when it survived 21 of 50 runs.
	var evicted []uint64
	for cookie := uint64(1); cookie <= 5; cookie++ {
		_, _, ev := a.Consume(connectEvent(cookie, 100, "10.0.0.1", 443),
			time.Unix(1000+int64(cookie), 0))
		_, _, ev2 := a.Consume(
			stateEvent(cookie, events.TCPSynSent, events.TCPEstablished, 100),
			time.Unix(1001+int64(cookie), 0))
		for _, f := range append(ev, ev2...) {
			evicted = append(evicted, f.Key.Cookie)
		}
	}

	st := a.Stats()
	require.Greater(t, st.Evicted, uint64(0), "eviction must have occurred")
	require.NotEmpty(t, evicted,
		"the evicted flow must be RETURNED by Consume, not silently deleted")

	// The flow that was evicted must not reappear via Expire: Expire cannot
	// report a flow that no longer exists, which is precisely why eviction has
	// to return it.
	evictedSet := map[uint64]bool{}
	for _, c := range evicted {
		evictedSet[c] = true
	}

	for _, f := range a.Expire(time.Unix(2000, 0)) {
		assert.False(t, evictedSet[f.Key.Cookie],
			"cookie %d was already evicted and must not be resurrectable by Expire",
			f.Key.Cookie)
	}
}

// TestEvictedFlowIsMarkedTruncated verifies an evicted live flow is flagged and
// its state is NOT rewritten to closed.
//
// Claiming "closed" would fabricate a fact: the close was never observed. The
// consumer must be able to distinguish a real close from a truncated record.
func TestEvictedFlowIsMarkedTruncated(t *testing.T) {
	a := newTestAggregator(t, Options{MaxEntries: 2, IdleTimeout: time.Minute})

	// Fill the table with two established flows.
	for cookie := uint64(1); cookie <= 2; cookie++ {
		a.Consume(connectEvent(cookie, 100, "10.0.0.1", 443), time.Unix(1000, 0))
		a.Consume(stateEvent(cookie, events.TCPSynSent, events.TCPEstablished, 100),
			time.Unix(1001, 0))
	}

	// A third connection forces one of the first two out.
	_, _, evicted := a.Consume(
		connectEvent(3, 100, "10.0.0.1", 443), time.Unix(1002, 0))

	require.Len(t, evicted, 1, "exactly one flow must be evicted")

	got := evicted[0]
	assert.True(t, got.Truncated, "an evicted live flow must be marked truncated")
	assert.NotEqual(t, StateClosed, got.State,
		"an unobserved close must never be reported as closed")
	assert.Equal(t, StateEstablished, got.State,
		"the last state actually seen must be preserved")
	assert.Equal(t, uint32(100), got.Process.PID,
		"identity must survive eviction, or the record is useless")
	assert.Contains(t, got.StatesSeen, events.TCPEstablished,
		"the observed lifecycle must survive eviction")
}

// TestFinalizedFlowNeedsNoEvictionRecord verifies already-finalized flows are
// evicted silently. They were exported at their terminal state, so a second
// record would duplicate them.
func TestFinalizedFlowNeedsNoEvictionRecord(t *testing.T) {
	a := newTestAggregator(t, Options{MaxEntries: 2, IdleTimeout: time.Minute})

	for cookie := uint64(1); cookie <= 2; cookie++ {
		a.Consume(connectEvent(cookie, 100, "10.0.0.1", 443), time.Unix(1000, 0))
		a.Consume(stateEvent(cookie, events.TCPSynSent, events.TCPEstablished, 100),
			time.Unix(1001, 0))
		a.Consume(stateEvent(cookie, events.TCPEstablished, events.TCPClose, 100),
			time.Unix(1002, 0))
	}

	_, _, evicted := a.Consume(
		connectEvent(3, 100, "10.0.0.1", 443), time.Unix(1003, 0))

	assert.Empty(t, evicted,
		"a finalized flow was already exported; eviction must not duplicate it")
	assert.Greater(t, a.Stats().Evicted, uint64(0),
		"the finalized flow is still evicted from the table")
}

// TestJustCreatedFlowIsNotEvicted guards the flow the caller is about to apply.
// Evicting it would return a flow the caller can no longer update.
func TestJustCreatedFlowIsNotEvicted(t *testing.T) {
	a := newTestAggregator(t, Options{MaxEntries: 1, IdleTimeout: time.Minute})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	f, created, evicted := a.Consume(
		connectEvent(2, 100, "10.0.0.1", 443), time.Unix(1001, 0))

	require.NotNil(t, f)
	assert.True(t, created)
	assert.Equal(t, uint64(2), f.Key.Cookie, "the new flow must be the one returned")

	for _, e := range evicted {
		assert.NotEqual(t, uint64(2), e.Key.Cookie,
			"the flow just created must never be its own eviction victim")
	}
}

// TestEvictionCounterMatchesReturnedFlows verifies the counter and the returned
// flows agree, so an operator reading kubelium_flow_evictions_total can trust it.
func TestEvictionCounterMatchesReturnedFlows(t *testing.T) {
	a := newTestAggregator(t, Options{MaxEntries: 2, IdleTimeout: time.Minute})

	var returned int
	for cookie := uint64(1); cookie <= 8; cookie++ {
		// Eviction happens only when a flow is CREATED, so the connect call is
		// the one that can force a flow out. The state call never creates a
		// flow and therefore never evicts.
		_, _, evictedOnCreate := a.Consume(
			connectEvent(cookie, 100, "10.0.0.1", 443), time.Unix(1000, 0))
		returned += len(evictedOnCreate)

		_, _, evictedOnState := a.Consume(
			stateEvent(cookie, events.TCPSynSent, events.TCPEstablished, 100),
			time.Unix(1001, 0))
		returned += len(evictedOnState)
	}

	st := a.Stats()
	assert.Equal(t, st.Evicted, uint64(returned),
		"every live eviction must be returned exactly once")
	assert.LessOrEqual(t, st.Entries, 2, "the table must respect its bound")
}

// TestCookieMapsAreBounded is the regression guard for an unbounded leak.
//
// Every finalized cookie added an entry to closedCookie that was only ever
// removed if that SAME cookie was seen again. Socket cookies are not reused, so
// at 1000 conn/s this retained ~3000 entries per second for the life of the
// process: a 50,000-connection run left 50,000 entries behind for 50,000 flows.
// That is why a long soak plateaued at 259MB rather than far lower.
func TestCookieMapsAreBounded(t *testing.T) {
	const maxCookies = 100
	a := newTestAggregator(t, Options{
		MaxEntries:  100000,
		IdleTimeout: time.Minute,
		MaxCookies:  maxCookies,
	})

	// 10,000 connections, each opened and closed with a distinct cookie.
	for cookie := uint64(1); cookie <= 10000; cookie++ {
		a.Consume(connectEvent(cookie, 100, "10.0.0.1", 443), time.Unix(1000, 0))
		a.Consume(stateEvent(cookie, events.TCPSynSent, events.TCPEstablished, 100),
			time.Unix(1001, 0))
		a.Consume(stateEvent(cookie, events.TCPEstablished, events.TCPClose, 100),
			time.Unix(1002, 0))
	}

	a.mu.Lock()
	closed := len(a.closedCookie)
	order := len(a.cookieOrder)
	gen := len(a.generation)
	a.mu.Unlock()

	assert.LessOrEqual(t, closed, maxCookies,
		"closedCookie must stay within its bound")
	assert.LessOrEqual(t, order, maxCookies,
		"the FIFO must not outgrow the bound, or it is its own leak")
	assert.LessOrEqual(t, gen, maxCookies,
		"generation must be dropped alongside closedCookie")

	st := a.Stats()
	assert.Greater(t, st.CookieDrops, uint64(0),
		"dropping must be counted so an operator can see it")
	assert.Equal(t, closed, st.TrackedCookies)
}

// TestLateEventDoesNotResurrectFinalizedFlow is the guarantee the cookie
// tracking exists for, and it must survive the bound.
func TestLateEventDoesNotResurrectFinalizedFlow(t *testing.T) {
	a := newTestAggregator(t, Options{MaxEntries: 100, MaxCookies: 100})

	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))
	closed, _, _ := a.Consume(
		stateEvent(1, events.TCPEstablished, events.TCPClose, 100), time.Unix(1002, 0))

	require.NotNil(t, closed)
	require.Equal(t, StateClosed, closed.State)
	closedID := closed.FlowID

	// A late event for the same cookie must NOT reopen the finalized flow.
	late, _, _ := a.Consume(
		stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1003, 0))

	require.NotNil(t, late)
	assert.NotEqual(t, closedID, late.FlowID,
		"a late event must start a NEW flow, not resurrect the finalized one")
	assert.Equal(t, uint64(1), a.Stats().LateEvents,
		"the late event must be counted")
}

// TestLateEventsCounterIncrements guards a counter that was declared and
// exported but never incremented, so it always reported zero.
func TestLateEventsCounterIncrements(t *testing.T) {
	a := newTestAggregator(t, Options{MaxEntries: 100, MaxCookies: 100})

	assert.Equal(t, uint64(0), a.Stats().LateEvents,
		"a fresh aggregator must report no late events")

	a.Consume(connectEvent(7, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	a.Consume(stateEvent(7, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))
	a.Consume(stateEvent(7, events.TCPEstablished, events.TCPClose, 100), time.Unix(1002, 0))

	// The FIRST event after finalization is late: it bumps the generation and
	// clears the marker.
	a.Consume(stateEvent(7, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1003, 0))

	assert.Equal(t, uint64(1), a.Stats().LateEvents,
		"the first event after finalization must be counted as late")

	// A SECOND event for the same cookie is NOT late: the generation was already
	// advanced, so this is an ordinary observation of the new connection. A
	// reused tuple is a real second connection, not a resurrection.
	a.Consume(stateEvent(7, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1004, 0))

	assert.Equal(t, uint64(1), a.Stats().LateEvents,
		"only events that would have resurrected a finalized flow are late")
}

// TestCookieBoundPreservesNoResurrect verifies that dropping the OLDEST cookie
// tracking does not resurrect a flow that is still in the table.
func TestCookieBoundPreservesNoResurrect(t *testing.T) {
	const maxCookies = 2
	a := newTestAggregator(t, Options{MaxEntries: 1000, MaxCookies: maxCookies})

	// Close cookie 1, then push it out of the tracking bound with cookies 2-4.
	a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
	a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))
	a.Consume(stateEvent(1, events.TCPEstablished, events.TCPClose, 100), time.Unix(1002, 0))

	for cookie := uint64(2); cookie <= 4; cookie++ {
		a.Consume(connectEvent(cookie, 100, "10.0.0.1", 443), time.Unix(1003, 0))
		a.Consume(stateEvent(cookie, events.TCPSynSent, events.TCPEstablished, 100),
			time.Unix(1004, 0))
		a.Consume(stateEvent(cookie, events.TCPEstablished, events.TCPClose, 100),
			time.Unix(1005, 0))
	}

	require.Greater(t, a.Stats().CookieDrops, uint64(0),
		"the bound must have been reached")

	// The flows are all gone from the table, so a late event for cookie 1
	// creates a fresh flow rather than resurrecting anything.
	late, _, _ := a.Consume(
		stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1006, 0))

	require.NotNil(t, late)
	assert.Equal(t, StateEstablished, late.State,
		"a fresh flow must reflect only what was actually observed")
}
