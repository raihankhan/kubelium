// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"net"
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

	f := a.Consume(connectEvent(1, 100, "10.0.0.1", 443), time.Unix(1000, 0))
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
	f := a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 100), time.Unix(1001, 0))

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
	f := a.Consume(stateEvent(1, events.TCPSynSent, events.TCPClose, 100), time.Unix(1001, 0))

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
	f := a.Consume(stateEvent(1, events.TCPEstablished, events.TCPClose, 100), time.Unix(1002, 0))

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
	f := a.Consume(stateEvent(77, events.TCPListen, events.TCPSynRecv, 0), time.Unix(1000, 0))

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
	f := a.Consume(stateEvent(1, events.TCPSynSent, events.TCPEstablished, 0), time.Unix(1001, 0))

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

	f := a.Consume(clos, time.Unix(1002, 0))

	require.NotNil(t, f)
	assert.Equal(t, "10.0.0.2:42000", f.Source.String(),
		"the source port captured at ESTABLISHED must survive a CLOSE that lacks it")
}

// TestZeroCookieIsNotCorrelated ensures a zero cookie is never used as a key.
//
// Treating 0 as a key would merge every uncorrelatable socket into one flow.
func TestZeroCookieIsNotCorrelated(t *testing.T) {
	a := newTestAggregator(t, Options{})

	f := a.Consume(connectEvent(0, 100, "10.0.0.1", 443), time.Unix(1000, 0))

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
	f := a.Consume(e, time.Unix(1001, 0))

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
	first := a.Consume(stateEvent(1, events.TCPEstablished, events.TCPClose, 100), time.Unix(1002, 0))
	require.Equal(t, StateClosed, first.State)

	// A NEW connect on the same cookie must not merge into the closed flow.
	second := a.Consume(connectEvent(1, 200, "10.0.0.9", 8080), time.Unix(1003, 0))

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
		assert.Nil(t, a.Consume(e, time.Unix(1000, 0)),
			"event type %s must not create a TCP flow", typ)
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

	f := a.Consume(e, time.Unix(1000, 0))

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

	f := a.Consume(connectEvent(0xdeadbeef, 100, "10.0.0.1", 443), time.Unix(1000, 0))

	require.NotNil(t, f)
	assert.NotContains(t, f.FlowID, "deadbeef",
		"the exported flow ID must not leak the kernel socket cookie")
	assert.Equal(t, "flow-1", f.FlowID)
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
