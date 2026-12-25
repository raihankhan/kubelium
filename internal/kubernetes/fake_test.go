// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFakeClientSatisfiesInterfaces is the compile-time assertion made
// runnable, so a signature drift fails loudly in a test rather than only at
// build time of whichever caller happens to reference it.
func TestFakeClientSatisfiesInterfaces(t *testing.T) {
	var c Client = &FakeClient{}
	require.NotNil(t, c)

	ctx := context.Background()
	_, err := c.ServerVersion(ctx)
	require.NoError(t, err)
}

// TestEnricherConsumesFakePods exercises the previously untested path:
// Enricher -> watcher channel -> cache.
func TestEnricherConsumesFakePods(t *testing.T) {
	cache := NewCache(CacheOptions{})
	client := &FakeClient{
		Synced: true,
		PodUpdates: []PodUpdate{
			{Pod: testPod("uid-1", "web", "prod", "10.244.1.5")},
			{Pod: testPod("uid-2", "api", "prod", "10.244.1.6")},
		},
	}

	e := NewEnricher(cache, client, "node-1", zerolog.Nop())
	require.NoError(t, e.Start(context.Background()))
	defer func() { _ = e.Close() }()

	require.Eventually(t, func() bool {
		st := e.Stats()
		return st.Cache.Pods == 2
	}, 5*time.Second, 20*time.Millisecond,
		"the enricher must fold both Pod updates into the cache")

	p, err := cache.ResolveByPodUID("uid-1")
	require.NoError(t, err)
	assert.Equal(t, "web", p.Name)
}

// TestEnricherRecordsNodeName verifies the node name reaches the Pods call, so a
// node-scoping regression is visible.
func TestEnricherRecordsNodeName(t *testing.T) {
	client := &FakeClient{Synced: true}
	e := NewEnricher(NewCache(CacheOptions{}), client, "node-42", zerolog.Nop())

	require.NoError(t, e.Start(context.Background()))
	defer func() { _ = e.Close() }()

	require.Eventually(t, func() bool {
		client.mu.Lock()
		defer client.mu.Unlock()
		return len(client.PodNodes) > 0
	}, 5*time.Second, 20*time.Millisecond)

	client.mu.Lock()
	defer client.mu.Unlock()
	assert.Equal(t, "node-42", client.PodNodes[0],
		"the Pod watch must be scoped to the configured node")
}

// TestEnricherHandlesServiceDelete is the regression guard for the ignored
// Delete field: a recycled ClusterIP must not resolve to a deleted Service.
func TestEnricherHandlesServiceDelete(t *testing.T) {
	cache := NewCache(CacheOptions{})
	client := &FakeClient{
		Synced: true,
		ServiceUpdates: []ServiceUpdate{
			{Service: &ServiceInfo{Name: "db", Namespace: "prod", ClusterIP: "10.96.0.10"}},
			{Service: &ServiceInfo{Name: "db", Namespace: "prod", ClusterIP: "10.96.0.10"}, Delete: true},
		},
	}

	e := NewEnricher(cache, client, "node-1", zerolog.Nop())
	require.NoError(t, e.Start(context.Background()))
	defer func() { _ = e.Close() }()

	require.Eventually(t, func() bool {
		_, err := cache.ResolveServiceByIP("10.96.0.10")
		return errors.Is(err, ErrNotFound)
	}, 5*time.Second, 20*time.Millisecond,
		"a deleted Service must stop resolving by IP")
}

// TestEnricherRejectsEmptyNodeName pins the guard that forbids an unscoped Pod
// watch. The weak TestNodeScopedSelector only asserted a non-empty selector
// string, which would not catch a regression here.
func TestEnricherRejectsEmptyNodeName(t *testing.T) {
	e := NewEnricher(NewCache(CacheOptions{}), &FakeClient{}, "", zerolog.Nop())

	err := e.Start(context.Background())
	require.Error(t, err,
		"an empty node name must be refused: it would create one full-cluster "+
			"Pod watch per node (PLAN.md §10.1)")
	assert.Contains(t, err.Error(), "node name")
}

// TestEnricherSurvivesClientError verifies an API failure degrades rather than
// crashing, per PLAN.md §23.
func TestEnricherSurvivesClientError(t *testing.T) {
	client := &FakeClient{PodsErr: errors.New("api server unreachable")}
	e := NewEnricher(NewCache(CacheOptions{}), client, "node-1", zerolog.Nop())

	err := e.Start(context.Background())
	assert.Error(t, err, "a Pod watch failure must be reported")

	// Stop must still be safe after a failed Start.
	assert.NotPanics(t, func() { _ = e.Close() })
}

// TestFakeWatcherReportsError verifies Err() is reachable, which it was not: the
// field was never written, so Stats().WatchErrors was permanently 0.
func TestFakeWatcherReportsError(t *testing.T) {
	w := newFakePodWatcher(nil, true)

	assert.NoError(t, w.Err())
	assert.True(t, w.HasSynced())

	w.SetErr(errors.New("watch broke"))
	assert.Error(t, w.Err())
}

// TestFakeWatcherClosesChannel verifies a consumer sees a closed channel rather
// than blocking forever when updates run out.
func TestFakeWatcherClosesChannel(t *testing.T) {
	w := newFakePodWatcher([]PodUpdate{{Pod: testPod("uid-1", "web", "prod", "1.2.3.4")}}, true)

	_, ok := <-w.Updates()
	require.True(t, ok)

	select {
	case _, ok := <-w.Updates():
		assert.False(t, ok, "the channel must close after the fixture is exhausted")
	case <-time.After(2 * time.Second):
		t.Fatal("the channel must close, not block")
	}
}
