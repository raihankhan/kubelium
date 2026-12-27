// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/raihankhan/kubelium/internal/kubernetes"
)

// newTestService builds a service over a fake client with the given Pods.
func newTestService(t *testing.T, pods []kubernetes.PodUpdate, svcs []kubernetes.ServiceUpdate) *Service {
	t.Helper()

	client := &kubernetes.FakeClient{
		Synced:         true,
		PodUpdates:     pods,
		ServiceUpdates: svcs,
	}

	svc := New(client, Options{Logger: zerolog.Nop()})
	require.NoError(t, svc.Start(context.Background()))
	t.Cleanup(func() { _ = svc.Close() })

	return svc
}

// newTestServiceSubscribed builds a service and subscribes BEFORE Start.
//
// Subscribe has no replay -- a subscriber gets changes published after it
// joins, not the cache's current contents. So a test that calls Start first and
// Subscribe second is racing the informer goroutine that drains the fake's
// channel: if the drain wins, the change is published with no subscriber and the
// test waits for something that will never arrive.
//
// That is not hypothetical. TestChangeStreamCarriesServiceClusterIP failed
// intermittently in CI and passed on rerun, which is the signature of exactly
// this race -- and it blocked two unrelated PRs before being fixed here.
//
// Subscribing first makes the test deterministic: the channel exists before any
// update can be drained, so every change has somewhere to go.
func newTestServiceSubscribed(
	t *testing.T,
	pods []kubernetes.PodUpdate,
	svcs []kubernetes.ServiceUpdate,
) (*Service, <-chan Change, func()) {
	t.Helper()

	client := &kubernetes.FakeClient{
		Synced:         true,
		PodUpdates:     pods,
		ServiceUpdates: svcs,
	}

	svc := New(client, Options{Logger: zerolog.Nop()})

	// Subscribe BEFORE Start, so no update can be drained with no listener.
	ch, cancel, err := svc.Subscribe()
	require.NoError(t, err)
	t.Cleanup(cancel)

	require.NoError(t, svc.Start(context.Background()))
	t.Cleanup(func() { _ = svc.Close() })

	return svc, ch, cancel
}

func pod(uid, name, ns, ip string) kubernetes.PodUpdate {
	return kubernetes.PodUpdate{Pod: kubernetes.PodInfo{
		UID: uid, Name: name, Namespace: ns, PodIP: ip, NodeName: "node-1",
	}}
}

func TestServiceResolvesPodUID(t *testing.T) {
	svc := newTestService(t, []kubernetes.PodUpdate{
		pod("uid-1", "web-0", "prod", "10.244.1.5"),
	}, nil)

	require.Eventually(t, func() bool {
		return svc.LookupByPodUID("uid-1").PodUID == "uid-1"
	}, 5*time.Second, 20*time.Millisecond)

	id := svc.LookupByPodUID("uid-1")
	assert.Equal(t, "web-0", id.PodName)
	assert.Equal(t, "prod", id.Namespace)
	assert.Equal(t, "node-1", id.NodeName)
	assert.False(t, id.Deleted)
}

func TestServiceResolvesUnknownPodUIDAsEmpty(t *testing.T) {
	svc := newTestService(t, nil, nil)

	id := svc.LookupByPodUID("does-not-exist")
	assert.Equal(t, "", id.PodUID,
		"a miss returns a zero identity, not an error: the caller distinguishes "+
			"'not yet synced' from 'absent' via Synced()")
}

func TestServiceEmptyInputIsSafe(t *testing.T) {
	svc := newTestService(t, nil, nil)

	assert.Equal(t, "", svc.LookupByPodUID("").PodUID)
	assert.Equal(t, "", svc.LookupByContainerID("").PodUID)

	_, err := svc.LookupByIP("", time.Now())
	assert.ErrorIs(t, err, kubernetes.ErrNotFound)

	_, err = svc.ServiceForIP("")
	assert.ErrorIs(t, err, kubernetes.ErrNotFound)
}

// TestServiceResolvesIPAtTime verifies the time argument is honoured.
//
// An IP is reused across Pods, so resolving at the wrong time attributes a flow
// to the wrong Pod. This is why the API makes `at` mandatory rather than
// defaulting it.
func TestServiceResolvesIPAtTime(t *testing.T) {
	svc := newTestService(t, []kubernetes.PodUpdate{
		pod("uid-1", "web-0", "prod", "10.244.1.5"),
	}, nil)

	require.Eventually(t, func() bool {
		id, err := svc.LookupByIP("10.244.1.5", time.Now())
		return err == nil && id.PodUID == "uid-1"
	}, 5*time.Second, 20*time.Millisecond)
}

func TestServiceServiceBackingPods(t *testing.T) {
	svc := newTestService(t, nil, []kubernetes.ServiceUpdate{
		{Service: &kubernetes.ServiceInfo{Name: "db", Namespace: "prod", ClusterIP: "10.96.0.10"}},
		{Endpoint: &kubernetes.EndpointInfo{
			Name: "db-abc", Namespace: "prod", ServiceName: "db",
			PodUIDs: []string{"uid-1", "uid-2"},
		}},
	})

	require.Eventually(t, func() bool {
		return len(svc.ServiceBackingPods("prod", "db")) == 2
	}, 5*time.Second, 20*time.Millisecond,
		"the PLAN.md §10.4 chain must resolve Service -> Pods")

	assert.ElementsMatch(t, []string{"uid-1", "uid-2"}, svc.ServiceBackingPods("prod", "db"))
}

// TestSubscribeDisconnectsSlowConsumer verifies a gap is visible rather than
// silent.
//
// A subscriber that falls behind is DISCONNECTED, so the consumer knows to
// resync. Silently dropping a deletion would leave a stale entity forever --
// the same failure the informer's drop-on-full policy had.
func TestSubscribeDisconnectsSlowConsumer(t *testing.T) {
	svc := newTestService(t, nil, nil)

	ch, cancel, err := svc.Subscribe()
	require.NoError(t, err)
	defer cancel()

	// Overflow the 1024-entry buffer without reading.
	for i := 0; i < 1024+50; i++ {
		svc.Publish(Change{Kind: "pod", UID: "uid", At: time.Now()})
	}

	// The channel must be closed, not merely missing entries.
	deadline := time.After(5 * time.Second)
	for {
		select {
		case _, open := <-ch:
			if !open {
				return // closed as expected
			}
		case <-deadline:
			t.Fatal("a subscriber that fell behind must be disconnected, not left " +
				"with a silent gap")
		}
	}
}

func TestSubscribeRespectsCap(t *testing.T) {
	client := &kubernetes.FakeClient{Synced: true}
	svc := New(client, Options{SubscriberCap: 2, Logger: zerolog.Nop()})
	require.NoError(t, svc.Start(context.Background()))
	defer func() { _ = svc.Close() }()

	_, c1, err := svc.Subscribe()
	require.NoError(t, err)
	defer c1()

	_, c2, err := svc.Subscribe()
	require.NoError(t, err)
	defer c2()

	_, _, err = svc.Subscribe()
	assert.Error(t, err, "the subscriber cap must bound the surface")
}

func TestSubscribeCancelIsIdempotent(t *testing.T) {
	svc := newTestService(t, nil, nil)

	_, cancel, err := svc.Subscribe()
	require.NoError(t, err)

	assert.NotPanics(t, func() {
		cancel()
		cancel()
	}, "a double cancel must not panic on a closed channel")
}

// --- API tests -------------------------------------------------------------

func newTestAPI(t *testing.T, pods []kubernetes.PodUpdate, svcs []kubernetes.ServiceUpdate) (*API, *Service) {
	t.Helper()
	svc := newTestService(t, pods, svcs)
	return NewAPI(svc, zerolog.Nop()), svc
}

func TestAPIRequiresUID(t *testing.T) {
	api, _ := newTestAPI(t, nil, nil)

	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/identity/pod", nil))

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestAPIIPRequiresTime is the guard against the attribution bug.
//
// Defaulting `at` to now would let a client resolve a historical IP to whatever
// Pod holds it today -- attributing a past flow to the wrong Pod.
func TestAPIIPRequiresTime(t *testing.T) {
	api, _ := newTestAPI(t, nil, nil)

	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec,
		httptest.NewRequest(http.MethodGet, "/v1/identity/ip?ip=10.244.1.5", nil))

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "at is required",
		"the error must explain WHY the time is mandatory")
}

func TestAPIIPAcceptsRFC3339AndNanos(t *testing.T) {
	api, _ := newTestAPI(t, []kubernetes.PodUpdate{pod("uid-1", "web", "prod", "10.244.1.5")}, nil)

	require.Eventually(t, func() bool {
		id, err := api.svc.LookupByIP("10.244.1.5", time.Now())
		return err == nil && id.PodUID == "uid-1"
	}, 5*time.Second, 20*time.Millisecond)

	now := time.Now()
	for _, at := range []string{
		now.UTC().Format(time.RFC3339Nano),
		strconv.FormatInt(now.UnixNano(), 10),
	} {
		rec := httptest.NewRecorder()
		api.Handler().ServeHTTP(rec,
			httptest.NewRequest(http.MethodGet, "/v1/identity/ip?ip=10.244.1.5&at="+at, nil))
		assert.Equal(t, http.StatusOK, rec.Code, "at=%s must be accepted", at)
	}
}

// TestAPIIPRespectsHistoricalTime is the reason `at` is mandatory.
//
// A fixed timestamp from before the Pod was observed must NOT resolve. This
// test originally used a hardcoded nanosecond value and failed with a 404 --
// which was the CORRECT answer, since that instant predated the observation.
// The failure was in the test's assumption, not in the resolution.
func TestAPIIPRespectsHistoricalTime(t *testing.T) {
	api, _ := newTestAPI(t, []kubernetes.PodUpdate{pod("uid-1", "web", "prod", "10.244.1.5")}, nil)

	require.Eventually(t, func() bool {
		id, err := api.svc.LookupByIP("10.244.1.5", time.Now())
		return err == nil && id.PodUID == "uid-1"
	}, 5*time.Second, 20*time.Millisecond)

	// An instant well before the Pod existed.
	before := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339Nano)

	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec,
		httptest.NewRequest(http.MethodGet, "/v1/identity/ip?ip=10.244.1.5&at="+before, nil))

	assert.Equal(t, http.StatusNotFound, rec.Code,
		"an IP must not resolve at a time before the Pod held it; defaulting `at` "+
			"to now would attribute a historical flow to the wrong Pod")
}

func TestAPIIPRejectsGarbageTime(t *testing.T) {
	api, _ := newTestAPI(t, nil, nil)

	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec,
		httptest.NewRequest(http.MethodGet, "/v1/identity/ip?ip=1.2.3.4&at=not-a-time", nil))

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestAPIReadyReflectsSync verifies /readyz is false before sync.
//
// Reporting ready early would let a consumer treat every miss as authoritative,
// turning "not yet seen" into "does not exist".
func TestAPIReadyReflectsSync(t *testing.T) {
	// A client that reports not-synced.
	client := &kubernetes.FakeClient{Synced: false}
	svc := New(client, Options{Logger: zerolog.Nop()})
	require.NoError(t, svc.Start(context.Background()))
	defer func() { _ = svc.Close() }()

	api := NewAPI(svc, zerolog.Nop())

	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code,
		"not-ready before the initial informer sync")
}

func TestAPIStatusReturnsStats(t *testing.T) {
	api, svc := newTestAPI(t, []kubernetes.PodUpdate{pod("uid-1", "web", "prod", "1.2.3.4")}, nil)

	// Synced is set by a WATCH GOROUTINE, so asserting it immediately after
	// Start is a race: this test failed on roughly 1 run in 5 on an unmodified
	// tree. Wait for the state it is about to assert on.
	require.Eventually(t, svc.Synced, 5*time.Second, 10*time.Millisecond,
		"the informer completes its initial LIST asynchronously")

	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/status", nil))

	require.Equal(t, http.StatusOK, rec.Code)

	var st Stats
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
	assert.True(t, st.Synced)
}

// TestEmptyClusterStillBecomesSynced guards why sync is polled rather than only
// recorded while handling an update.
//
// Synced was previously set exclusively inside the update branch, so a cluster
// with no Pods never reported synced and /readyz returned 503 forever. An
// empty cluster is a legitimate state; a consumer treating "never ready" as
// "still syncing" would wait on it indefinitely.
func TestEmptyClusterStillBecomesSynced(t *testing.T) {
	svc := newTestService(t, nil, nil)

	require.Eventually(t, svc.Synced, 5*time.Second, 10*time.Millisecond,
		"an empty cluster must still reach synced: no updates arrive, so sync "+
			"cannot depend on receiving one")
}

// TestChangesStreamStartsWithAFullSnapshot verifies a joining consumer is
// brought up to date.
//
// The first frame previously carried only counters, so a consumer that
// subscribed after the informer's initial LIST received no entities at all and
// could not distinguish an empty cluster from a late join.
func TestChangesStreamStartsWithAFullSnapshot(t *testing.T) {
	api, svc := newTestAPI(t, []kubernetes.PodUpdate{pod("uid-1", "web", "prod", "1.2.3.4")}, nil)

	require.Eventually(t, svc.Synced, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		return svc.LookupByPodUID("uid-1").PodUID == "uid-1"
	}, 5*time.Second, 10*time.Millisecond)

	// A REAL server, not httptest.NewRecorder: reading a recorder's buffer while
	// the handler writes to it is a data race, and the handler is still writing
	// when the first frame is available.
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/identity/changes", nil)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	// The first frame arrives as soon as it is flushed; the handler then blocks
	// on the stream, so read exactly one line rather than waiting for EOF.
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)

	require.True(t, sc.Scan(), "the first frame must be readable")
	first := sc.Text()

	assert.Contains(t, first, `"kind":"snapshot"`,
		"a joining consumer must receive a full snapshot first")
	assert.Contains(t, first, "uid-1",
		"the snapshot must carry entities, not just counters")
	assert.Contains(t, first, "prod",
		"the snapshot must carry the resolved namespace")
}

// TestChangeStreamCarriesServiceClusterIP verifies a service change carries the
// object, not just its key.
//
// It previously carried only namespace/name, so a stream consumer could learn a
// Service existed and never learn its ClusterIP -- the one field that makes the
// stream useful for resolving a destination address.
func TestChangeStreamCarriesServiceClusterIP(t *testing.T) {
	// Subscribed before Start: see newTestServiceSubscribed for why this test
	// is deterministic only in that order.
	svc, ch, _ := newTestServiceSubscribed(t, nil, []kubernetes.ServiceUpdate{
		{Service: &kubernetes.ServiceInfo{Name: "db", Namespace: "prod", ClusterIP: "10.96.0.10"}},
	})

	require.Eventually(t, func() bool {
		_, serr := svc.ServiceForIP("10.96.0.10")
		return serr == nil
	}, 5*time.Second, 10*time.Millisecond)

	deadline := time.After(5 * time.Second)
	for {
		select {
		case c, open := <-ch:
			if !open {
				t.Fatal("change stream closed before delivering the service change")
			}
			if c.Kind != "service" {
				continue
			}
			require.NotNil(t, c.Service,
				"a service change must carry the resolved object")
			assert.Equal(t, "10.96.0.10", c.Service.ClusterIP)
			return
		case <-deadline:
			t.Fatal("no service change was published: the change stream has no producer")
		}
	}
}

func TestAPIUnknownRouteIs404(t *testing.T) {
	api, _ := newTestAPI(t, nil, nil)

	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nope", nil))

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestAPIOnlyAllowsGET(t *testing.T) {
	api, _ := newTestAPI(t, nil, nil)

	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/status", strings.NewReader("{}")))

	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code,
		"the API is read-only: no route may accept a mutation")
}

// TestClusterWideClientRejectsNodeName verifies the opt-in is exclusive.
//
// A cluster-wide client must not also accept a node name: the two describe
// different deployments, and silently preferring one would make a
// misconfiguration invisible.
func TestClusterWideClientRejectsNodeName(t *testing.T) {
	_, err := kubernetes.NewClient(kubernetes.ClientOptions{
		NodeName:    "node-1",
		ClusterWide: true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mutually exclusive")
}

// TestSensorStillRefusesUnscopedWatch is the guard that must NOT regress.
//
// The identity service's cluster-wide watch is legitimate for ONE deployment.
// The sensor is a DaemonSet, and an unscoped watch there would mean one
// full-cluster Pod watch per node, which PLAN.md §10.1 forbids.
func TestSensorStillRefusesUnscopedWatch(t *testing.T) {
	_, err := kubernetes.NewClient(kubernetes.ClientOptions{})
	require.Error(t, err, "an empty node name must still be refused by default")
	assert.Contains(t, err.Error(), "NodeName is required")

	e := kubernetes.NewEnricher(
		kubernetes.NewCache(kubernetes.CacheOptions{}),
		&kubernetes.FakeClient{}, "", zerolog.Nop())
	err = e.Start(context.Background())
	assert.Error(t, err, "the sensor's enricher must still refuse an unscoped watch")
}
