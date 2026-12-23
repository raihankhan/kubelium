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
	if e.nodeName == "" {
		return fmt.Errorf("node name is required: a cluster-wide Pod watch per node is not permitted")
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

			switch {
			case upd.Service != nil:
				e.cache.UpsertService(*upd.Service)
			case upd.Endpoint != nil:
				e.cache.UpsertEndpointSlice(*upd.Endpoint)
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

	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return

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

			if w.HasSynced() {
				e.mu.Lock()
				e.resyncOK = true
				e.lastSynced = time.Now()
				e.mu.Unlock()
			}

		}
	}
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
