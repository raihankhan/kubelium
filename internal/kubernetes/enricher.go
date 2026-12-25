// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/raihankhan/kubelium/internal/container"
	"github.com/raihankhan/kubelium/internal/events"
)

// ChangeKind names what a Change carries.
type ChangeKind string

// Change kinds.
const (
	ChangePod           ChangeKind = "pod"
	ChangeService       ChangeKind = "service"
	ChangeEndpointSlice ChangeKind = "endpointslice"
)

// Change is one observed mutation of the Kubernetes cache.
//
// It carries the RESOLVED object rather than a delta, so a consumer can apply
// it without having seen any prior frame. That is what makes a reconnect
// survivable: a delta-only stream leaves a consumer that missed one frame
// permanently wrong, with no way to detect it.
type Change struct {
	Kind    ChangeKind
	Deleted bool
	At      time.Time

	Pod      *PodInfo
	Service  *ServiceInfo
	Endpoint *EndpointInfo
}

// ChangeObserver receives every cache mutation the watches produce.
//
// The enricher previously wrote the cache and returned, so the identity
// service's change stream -- which existed, was bounded, and had tests -- had no
// producer at all and could never emit a frame. An observer is the narrowest
// fix that does not make the cache depend on the identity service.
type ChangeObserver interface {
	OnChange(Change)
}

// Enricher bridges the Kubernetes cache to the container resolver and to the
// event identity model.
//
// It implements container.MetadataSource, so the container package can resolve
// container name/image without importing this package.
type Enricher struct {
	cache  *Cache
	client Client
	log    zerolog.Logger

	nodeName string

	// clusterWide is the explicit opt-in for a single cluster-wide Pod watch,
	// used only by the identity service. The sensor never sets it: PLAN.md
	// §10.1 forbids one full-cluster watch per node.
	clusterWide bool

	// observer, when set, is notified of every cache mutation. Nil for the
	// sensor, which has no change-stream consumer.
	observer ChangeObserver

	// workloads resolves controller objects lazily, for owner-chain walking.
	workloads *lazyWorkloadWatcher

	mu         sync.Mutex
	started    bool
	stopped    []chan struct{}
	svcUpdates uint64

	// Counters.
	updates    uint64
	watchErrs  uint64
	resyncOK   bool
	lastSynced time.Time
}

// NewEnricher returns an Enricher over a cache and client.
func NewEnricher(cache *Cache, client Client, nodeName string, log zerolog.Logger) *Enricher {
	return &Enricher{
		cache:    cache,
		client:   client,
		nodeName: nodeName,
		log:      log,
	}
}

// NewClusterEnricher returns an Enricher that watches EVERY Pod in the cluster.
//
// This is for the identity service only: one deployment, one cluster-wide
// watch. PLAN.md §10.1 forbids the same thing replicated per node, which is why
// the sensor path refuses an empty node name and this constructor is separate
// rather than an "empty means cluster-wide" convention.
//
// observer may be nil.
func NewClusterEnricher(
	cache *Cache, client Client, log zerolog.Logger, observer ChangeObserver,
) *Enricher {
	return &Enricher{
		cache:       cache,
		client:      client,
		log:         log,
		clusterWide: true,
		observer:    observer,
	}
}

// notify delivers a change to the observer.
//
// It is called with NO enricher lock held, and the observer must not block:
// this runs on the watch goroutine, so a slow observer would stall every watch
// behind it -- the same class of failure as the drop-on-full channel this
// package already had to reason about.
func (e *Enricher) notify(c Change) {
	if e.observer == nil {
		return
	}
	if c.At.IsZero() {
		c.At = time.Now()
	}
	e.observer.OnChange(c)
}

// Start begins the node-scoped watches.
//
// A watch failure is logged and retried, never fatal: collection must continue
// from the kernel and from cache during an API server outage (PLAN.md §23).
func (e *Enricher) Start(ctx context.Context) error {
	if e.client == nil {
		e.log.Info().Msg("kubernetes client not configured; kubernetes attribution disabled")
		return nil
	}

	// An empty node name would produce an UNSCOPED, cluster-wide Pod watch from
	// every node, which PLAN.md §10.1 forbids and which also matches no Pod.
	// Refuse rather than silently degrade.
	if e.nodeName == "" && !e.clusterWide {
		return fmt.Errorf(
			"node name is required: a cluster-wide Pod watch per node is not permitted")
	}

	pods, err := e.client.Pods(ctx, e.nodeName)
	if err != nil {
		return fmt.Errorf("start node-scoped pod watch: %w", err)
	}

	stop := make(chan struct{})
	e.trackStop(stop)

	go e.consumePods(ctx, pods, stop)

	// Services and EndpointSlices are watched because a destination IP cannot be
	// mapped to a Service with a point GET: there is no API to ask "which
	// Service owns this ClusterIP". These are small, bounded object counts, so
	// one watch per node is acceptable; the Pod watch stays node-scoped.
	if svc, serr := e.client.Services(ctx); serr != nil {
		e.log.Warn().Err(serr).Msg("service watch unavailable; service attribution degraded")
	} else {
		svcStop := make(chan struct{})
		e.trackStop(svcStop)
		go e.consumeServices(ctx, svc, svcStop)
	}

	// Controller objects are resolved LAZILY, not watched: a cluster-wide
	// controller watch per node is what PLAN.md §10.1 forbids.
	if ww, werr := e.client.Workloads(ctx); werr != nil {
		e.log.Warn().Err(werr).Msg("workload resolver unavailable; owner chain degraded")
	} else if lw, ok := ww.(*lazyWorkloadWatcher); ok {
		e.mu.Lock()
		e.workloads = lw
		e.mu.Unlock()
	}

	e.mu.Lock()
	e.started = true
	e.mu.Unlock()

	return nil
}

// consumeServices folds Service and EndpointSlice updates into the cache.
//
// The channel is obtained ONCE, outside the loop. serviceWatcher.Updates()
// merges two internal channels into a fresh one and starts a goroutine per
// call, so calling it in the select expression of a loop would spawn a new
// goroutine every iteration and drop every update: each new channel starts
// empty while the previous one is abandoned.
func (e *Enricher) consumeServices(ctx context.Context, w ServiceWatcher, stop chan struct{}) {
	updates := w.Updates()

	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return

		case upd, ok := <-updates:
			if !ok {
				e.log.Warn().Msg("service watch closed; continuing from cache")
				return
			}

			e.mu.Lock()
			e.svcUpdates++
			e.mu.Unlock()

			// The Delete field was previously IGNORED entirely, so deleted
			// Services and EndpointSlices accumulated in the cache forever and a
			// recycled ClusterIP resolved to the old Service -- silently
			// attributing traffic to an object that no longer exists.
			switch {
			case upd.Service != nil:
				if upd.Delete {
					e.cache.DeleteService(upd.Service.Namespace, upd.Service.Name)
				} else {
					e.cache.UpsertService(*upd.Service)
				}
				// The change carries the cache's own post-mutation copy, not the
				// watcher's: the cache stamps ObservedAt and Deleted, and a
				// consumer that received the watcher's version would disagree with
				// what a lookup returns.
				if svc := e.cache.Service(upd.Service.Namespace, upd.Service.Name); svc != nil {
					e.notify(Change{Kind: ChangeService, Deleted: upd.Delete, Service: svc})
				}
			case upd.Endpoint != nil:
				if upd.Delete {
					e.cache.DeleteEndpointSlice(upd.Endpoint.Namespace, upd.Endpoint.Name)
				} else {
					e.cache.UpsertEndpointSlice(*upd.Endpoint)
				}
				if ep := e.cache.EndpointSlice(upd.Endpoint.Namespace, upd.Endpoint.Name); ep != nil {
					e.notify(Change{Kind: ChangeEndpointSlice, Deleted: upd.Delete, Endpoint: ep})
				}
			}
		}
	}
}

func (e *Enricher) trackStop(stop chan struct{}) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopped = append(e.stopped, stop)
}

// consumePods folds Pod updates into the cache.
func (e *Enricher) consumePods(ctx context.Context, w PodWatcher, stop chan struct{}) {
	// Obtained once: a watcher is free to return a fresh channel per call, and
	// re-evaluating this in the select would abandon updates.
	updates := w.Updates()

	// Sync is polled independently of the update stream.
	//
	// It was previously set only while handling an UPDATE, so a cluster with no
	// Pods -- or a watch whose initial LIST produced no objects -- never
	// reported synced, and /readyz stayed 503 forever. An empty cluster is a
	// legitimate state, not a permanent failure, and a consumer that treats
	// "never ready" as "still syncing" would wait on it indefinitely.
	//
	// Polling is still not sufficient on its own: a watch that closes its
	// channel immediately -- which is what an empty initial LIST does -- returns
	// from this function before the first tick. So sync is also observed once
	// up front and once on every exit path.
	e.observeSync(w)
	defer e.observeSync(w)

	syncTicker := time.NewTicker(time.Second)
	defer syncTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return

		case <-syncTicker.C:
			e.observeSync(w)

		case upd, ok := <-updates:
			if !ok {
				// The watch channel closed. Collection continues from cache.
				e.log.Warn().Msg("pod watch closed; continuing from cache")
				return
			}

			e.mu.Lock()
			e.updates++
			e.mu.Unlock()

			if upd.Delete {
				e.cache.DeletePod(upd.Pod.UID)
			} else {
				e.cache.UpsertPod(upd.Pod)
			}

			// A delete of a Pod the cache never held produces no Change: there is
			// nothing to carry, and emitting an empty frame would tell a consumer
			// to remove something it never had.
			if pod, perr := e.cache.ResolveByPodUID(upd.Pod.UID); perr == nil && pod != nil {
				cp := *pod
				e.notify(Change{Kind: ChangePod, Deleted: upd.Delete, Pod: &cp})
			}

			e.observeSync(w)
		}
	}
}

// observeSync records that the informer has completed its initial LIST.
//
// It is called from the ticker as well as from the update path, so a cluster
// with no Pods still reaches synced.
func (e *Enricher) observeSync(w PodWatcher) {
	if !w.HasSynced() {
		return
	}

	e.mu.Lock()
	// lastSynced is only advanced on the transition. It means "when did sync
	// first complete", and re-stamping it every second would make it useless
	// as a staleness signal.
	if !e.resyncOK {
		e.lastSynced = time.Now()
		e.resyncOK = true
	}
	e.mu.Unlock()
}

// ContainerMetadata implements container.MetadataSource.
func (e *Enricher) ContainerMetadata(_ context.Context, containerID string) (container.ContainerMetadata, error) {
	pod, err := e.cache.ResolveByContainerID(containerID)
	if err != nil {
		// Propagate ErrNotFound unchanged: the resolver treats a miss as an
		// expected outcome for a pod sandbox.
		return container.ContainerMetadata{}, mapErr(err)
	}

	// Find the specific container so the name and image belong to THIS
	// container, not just any container in the Pod.
	for _, cs := range pod.Containers {
		if normalizeContainerID(cs.ID) == normalizeContainerID(containerID) {
			return container.ContainerMetadata{
				Name:        cs.Name,
				Image:       cs.Image,
				ImageDigest: cs.ImageID,
				PodUID:      pod.UID,
				PodName:     pod.Name,
				Namespace:   pod.Namespace,
			}, nil
		}
	}

	return container.ContainerMetadata{}, container.ErrNotFound
}

// PodMetadata implements container.MetadataSource for the sandbox fallback.
func (e *Enricher) PodMetadata(_ context.Context, podUID string) (container.PodMetadata, error) {
	pod, err := e.cache.ResolveByPodUID(podUID)
	if err != nil {
		return container.PodMetadata{}, mapErr(err)
	}

	return container.PodMetadata{
		PodUID:    pod.UID,
		PodName:   pod.Name,
		Namespace: pod.Namespace,
	}, nil
}

// mapErr translates cache errors into the container package's vocabulary.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case err == ErrNotFound:
		return container.ErrNotFound
	default:
		return err
	}
}

// Identity returns the Kubernetes identity for a container ID, falling back to
// the Pod UID for a sandbox.
//
// The owner chain is resolved LAZILY: a Pod's ownerReference names its
// controller, so each DISTINCT controller is fetched at most once and cached.
// This avoids the cluster-wide controller watch per node that PLAN.md §10.1
// forbids, while still completing Pod -> ReplicaSet -> Deployment.
func (e *Enricher) Identity(containerID, podUID string) events.KubernetesIdentity {
	pod, err := e.cache.ResolveByContainerID(containerID)
	if err != nil && podUID != "" {
		pod, err = e.cache.ResolveByPodUID(podUID)
	}
	if err != nil || pod == nil {
		return events.KubernetesIdentity{}
	}

	e.mu.Lock()
	ww := e.workloads
	e.mu.Unlock()

	id := e.cache.ToKubernetesIdentity(pod)

	// Walk the owner chain beyond what the cache already knows.
	if ww != nil && id.WorkloadKind != "" && id.WorkloadKind != "Pod" {
		kind, name := id.WorkloadKind, id.WorkloadName

		const maxDepth = 5
		for depth := 0; depth < maxDepth; depth++ {
			w, ok := ww.ResolveOwner(context.Background(), kind, pod.Namespace, name)
			if !ok || w == nil {
				break
			}

			var next *OwnerRef
			for i := range w.Owners {
				if w.Owners[i].Controller {
					next = &w.Owners[i]
					break
				}
			}
			if next == nil {
				break
			}

			// Feed the resolved controller into the cache so a later lookup is
			// a cache hit.
			e.cache.UpsertWorkload(*w)

			kind, name = next.Kind, next.Name
			id.WorkloadKind, id.WorkloadName = kind, name
		}
	}

	return id
}

// IdentityByIP resolves an IP to a Pod identity, time-aware.
func (e *Enricher) IdentityByIP(ip string, at time.Time) (events.KubernetesIdentity, error) {
	pod, err := e.cache.ResolveByIP(ip, at)
	if err != nil {
		return events.KubernetesIdentity{}, err
	}

	return e.cache.ToKubernetesIdentity(pod), nil
}

// ServiceForIP returns the Service backing an IP, if any.
func (e *Enricher) ServiceForIP(ip string) (*ServiceInfo, error) {
	return e.cache.ResolveServiceByIP(ip)
}

// Stats is a snapshot of enricher state.
type Stats struct {
	Cache       CacheStats `json:"cache"`
	Updates     uint64     `json:"updates"`
	WatchErrors uint64     `json:"watchErrors"`
	Synced      bool       `json:"synced"`
	LastSynced  time.Time  `json:"lastSynced"`
	NodeScoped  bool       `json:"nodeScoped"`
}

// Stats returns a snapshot of enricher state.
func (e *Enricher) Stats() Stats {
	e.mu.Lock()
	updates := e.updates
	watchErrs := e.watchErrs
	synced := e.resyncOK
	lastSynced := e.lastSynced
	e.mu.Unlock()

	return Stats{
		Cache:       e.cache.Stats(),
		Updates:     updates,
		WatchErrors: watchErrs,
		Synced:      synced,
		LastSynced:  lastSynced,
		NodeScoped:  e.nodeName != "",
	}
}

// Close stops the watches.
func (e *Enricher) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, stop := range e.stopped {
		close(stop)
	}
	e.stopped = nil

	if e.client != nil {
		return e.client.Close()
	}

	return nil
}
