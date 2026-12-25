// SPDX-License-Identifier: Apache-2.0

package graphql

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubscribeRequiresScope(t *testing.T) {
	s := NewSubscriberSet(4)

	_, _, err := s.Subscribe("", LevelNamespace)
	require.Error(t, err,
		"a subscription without a scope would receive the whole cluster")
	assert.Contains(t, err.Error(), "scope is required")
}

func TestSubscribeRespectsCap(t *testing.T) {
	s := NewSubscriberSet(2)

	_, c1, err := s.Subscribe("prod", LevelNamespace)
	require.NoError(t, err)
	defer c1()

	_, c2, err := s.Subscribe("prod", LevelNamespace)
	require.NoError(t, err)
	defer c2()

	_, _, err = s.Subscribe("prod", LevelNamespace)
	assert.Error(t, err, "the subscriber cap must bound the fan-out")
}

func TestPublishOnlyReachesMatchingScopeAndLevel(t *testing.T) {
	s := NewSubscriberSet(8)

	prodCh, cancelProd, err := s.Subscribe("prod", LevelNamespace)
	require.NoError(t, err)
	defer cancelProd()

	stagingCh, cancelStaging, err := s.Subscribe("staging", LevelNamespace)
	require.NoError(t, err)
	defer cancelStaging()

	s.Publish(&TopologyEvent{Kind: "DELTA", Sequence: 1}, "prod", LevelNamespace)

	select {
	case ev := <-prodCh:
		assert.Equal(t, 1, ev.Sequence)
	default:
		t.Fatal("the matching subscriber must receive the event")
	}

	select {
	case <-stagingCh:
		t.Fatal("a different scope must not receive the event")
	default:
	}
}

// TestSlowSubscriberIsDisconnected is the gap-visibility guard.
//
// Silently skipping an event would leave a client with a view that no longer
// matches reality, which for a security engineer is worse than an obvious
// disconnect.
func TestSlowSubscriberIsDisconnected(t *testing.T) {
	s := NewSubscriberSet(8)

	ch, cancel, err := s.Subscribe("prod", LevelNamespace)
	require.NoError(t, err)
	defer cancel()

	// Overflow the 64-entry buffer without reading.
	for i := 0; i < 200; i++ {
		s.Publish(&TopologyEvent{Kind: "DELTA", Sequence: i}, "prod", LevelNamespace)
	}

	// The channel must be closed, so the client knows to resync.
	closed := false
	for i := 0; i < 200; i++ {
		select {
		case _, open := <-ch:
			if !open {
				closed = true
			}
		default:
		}
		if closed {
			break
		}
	}

	assert.True(t, closed, "a subscriber that fell behind must be disconnected")
	assert.Greater(t, s.Dropped(), uint64(0), "the disconnect must be counted")
}

func TestCancelIsIdempotent(t *testing.T) {
	s := NewSubscriberSet(4)

	_, cancel, err := s.Subscribe("prod", LevelNamespace)
	require.NoError(t, err)

	assert.NotPanics(t, func() {
		cancel()
		cancel()
	}, "a double cancel must not panic on a closed channel")
	assert.Equal(t, 0, s.Count())
}

func TestCountReflectsSubscribers(t *testing.T) {
	s := NewSubscriberSet(4)
	assert.Equal(t, 0, s.Count())

	_, cancel, err := s.Subscribe("prod", LevelNamespace)
	require.NoError(t, err)
	assert.Equal(t, 1, s.Count())

	cancel()
	assert.Equal(t, 0, s.Count())
}
