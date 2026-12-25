// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"context"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
)

// workloadGetter resolves a controller object on demand.
//
// WHY A LAZY GET RATHER THAN A WATCH:
//
// Resolving Pod -> ReplicaSet -> Deployment needs controller objects, but
// watching every Deployment/ReplicaSet/StatefulSet/DaemonSet/Job/CronJob in the
// cluster from every node would put a cluster-wide watch per node on the API
// server, which is exactly what PLAN.md §10.1 forbids.
//
// A Pod's ownerReference names its controller, so the chain can be walked with
// one GET per DISTINCT owner, cached. The number of GETs is bounded by the
// number of distinct controllers on the node, not by cluster size, and each is
// fetched at most once.
type workloadGetter struct {
	client  *clientsetClient
	timeout time.Duration

	mu       sync.Mutex
	resolved map[string]*WorkloadInfo // kind/namespace/name
	misses   map[string]bool          // negative cache: object does not exist
	gets     uint64
	hits     uint64
	errors   uint64
}

// newWorkloadGetter returns a lazy workload resolver.
func newWorkloadGetter(c *clientsetClient) *workloadGetter {
	return &workloadGetter{
		client:   c,
		timeout:  5 * time.Second,
		resolved: make(map[string]*WorkloadInfo),
		misses:   make(map[string]bool),
	}
}

// get returns a controller object, fetching it at most once.
//
// A negative result is cached too: a Pod whose controller no longer exists must
// not generate a GET on every event.
func (g *workloadGetter) get(ctx context.Context, kind, namespace, name string) (*WorkloadInfo, bool) {
	if kind == "" || name == "" {
		return nil, false
	}

	key := kind + "/" + namespace + "/" + name

	g.mu.Lock()
	if w, ok := g.resolved[key]; ok {
		g.hits++
		out := *w
		g.mu.Unlock()
		return &out, true
	}
	if g.misses[key] {
		g.hits++
		g.mu.Unlock()
		return nil, false
	}
	g.gets++
	g.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()

	info, err := g.fetch(ctx, kind, namespace, name)

	g.mu.Lock()
	defer g.mu.Unlock()

	if err != nil {
		g.errors++
		// A transient error is NOT negatively cached: the object may exist and
		// a retry should be allowed. Only a definite absence is cached.
		return nil, false
	}
	if info == nil {
		g.misses[key] = true
		return nil, false
	}

	g.resolved[key] = info
	out := *info
	return &out, true
}

// fetch reads one controller object by kind.
//
// Only stable, long-lived APIs are used (apps/v1, batch/v1), which is what keeps
// the 1.31-1.38 range working without version checks.
func (g *workloadGetter) fetch(ctx context.Context, kind, namespace, name string) (*WorkloadInfo, error) {
	cs := g.client.cs

	switch kind {
	case "ReplicaSet":
		obj, err := cs.AppsV1().ReplicaSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return &WorkloadInfo{
			Kind: kind, Name: obj.Name, Namespace: obj.Namespace, UID: string(obj.UID),
			Owners: ownerRefsToModel(obj.OwnerReferences),
		}, nil

	case "Deployment":
		obj, err := cs.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return &WorkloadInfo{
			Kind: kind, Name: obj.Name, Namespace: obj.Namespace, UID: string(obj.UID),
			Owners: ownerRefsToModel(obj.OwnerReferences),
		}, nil

	case "StatefulSet":
		obj, err := cs.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return &WorkloadInfo{
			Kind: kind, Name: obj.Name, Namespace: obj.Namespace, UID: string(obj.UID),
			Owners: ownerRefsToModel(obj.OwnerReferences),
		}, nil

	case "DaemonSet":
		obj, err := cs.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return &WorkloadInfo{
			Kind: kind, Name: obj.Name, Namespace: obj.Namespace, UID: string(obj.UID),
			Owners: ownerRefsToModel(obj.OwnerReferences),
		}, nil

	case "Job":
		obj, err := cs.BatchV1().Jobs(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return &WorkloadInfo{
			Kind: kind, Name: obj.Name, Namespace: obj.Namespace, UID: string(obj.UID),
			Owners: ownerRefsToModel(obj.OwnerReferences),
		}, nil

	case "CronJob":
		obj, err := cs.BatchV1().CronJobs(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return &WorkloadInfo{
			Kind: kind, Name: obj.Name, Namespace: obj.Namespace, UID: string(obj.UID),
			Owners: ownerRefsToModel(obj.OwnerReferences),
		}, nil

	default:
		// An unknown kind is not an error: the chain is simply reported as far
		// as it is known. Custom controllers and CRDs fall here.
		return nil, nil
	}
}

// ownerRefsToModel converts API ownerReferences to the sensor's shape.
func ownerRefsToModel(refs []metav1.OwnerReference) []OwnerRef {
	out := make([]OwnerRef, 0, len(refs))
	for _, r := range refs {
		out = append(out, OwnerRef{
			Kind:       r.Kind,
			Name:       r.Name,
			UID:        string(r.UID),
			Controller: r.Controller != nil && *r.Controller,
		})
	}
	return out
}

// stats returns the getter's counters.
func (g *workloadGetter) stats() (gets, hits, errs uint64, cached int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gets, g.hits, g.errors, len(g.resolved)
}

// serviceWatcher watches Services and EndpointSlices.
//
// Unlike workloads, these need a WATCH: mapping a destination IP to a Service
// cannot be done with a point GET, because there is no API to ask "which
// Service owns this ClusterIP". Services and EndpointSlices are small, bounded
// object counts, so a single watch per node is acceptable; the Pod watch, which
// is the large one, remains node-scoped.
type serviceWatcher struct {
	svcCh chan ServiceUpdate
	epCh  chan ServiceUpdate

	svcInformer cache.SharedIndexInformer
	epInformer  cache.SharedIndexInformer

	mu     sync.Mutex
	err    error
	closed bool
}

func newServiceWatcher(ctx context.Context, c *clientsetClient) (*serviceWatcher, error) {
	w := &serviceWatcher{
		svcCh: make(chan ServiceUpdate, 64),
		epCh:  make(chan ServiceUpdate, 64),
	}

	svcLW := &cache.ListWatch{
		ListFunc: func(o metav1.ListOptions) (runtime.Object, error) {
			return c.cs.CoreV1().Services(metav1.NamespaceAll).List(ctx, o)
		},
		WatchFunc: func(o metav1.ListOptions) (watch.Interface, error) {
			return c.cs.CoreV1().Services(metav1.NamespaceAll).Watch(ctx, o)
		},
	}

	epLW := &cache.ListWatch{
		ListFunc: func(o metav1.ListOptions) (runtime.Object, error) {
			return c.cs.DiscoveryV1().EndpointSlices(metav1.NamespaceAll).List(ctx, o)
		},
		WatchFunc: func(o metav1.ListOptions) (watch.Interface, error) {
			return c.cs.DiscoveryV1().EndpointSlices(metav1.NamespaceAll).Watch(ctx, o)
		},
	}

	w.svcInformer = cache.NewSharedIndexInformer(svcLW, &corev1.Service{}, c.resync, cache.Indexers{})
	w.epInformer = cache.NewSharedIndexInformer(epLW, &discoveryv1.EndpointSlice{}, c.resync, cache.Indexers{})

	// Surface watch failures. Err() was declared on the interface but never
	// written, so Stats().WatchErrors was permanently 0 -- a counter that
	// cannot fire reads as "no errors".
	onErr := func(what string) func(*cache.Reflector, error) {
		return func(_ *cache.Reflector, err error) {
			w.mu.Lock()
			if w.err == nil {
				w.err = err
			}
			w.mu.Unlock()
			c.log.Warn().Err(err).Str("watch", what).
				Msg("kubernetes watch error; client-go will retry")
		}
	}
	_ = w.svcInformer.SetWatchErrorHandler(onErr("services"))
	_ = w.epInformer.SetWatchErrorHandler(onErr("endpointslices"))

	_, _ = w.svcInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if s, ok := obj.(*corev1.Service); ok {
				w.send(w.svcCh, ServiceUpdate{Service: serviceToInfo(s)})
			}
		},
		UpdateFunc: func(_, newObj any) {
			if s, ok := newObj.(*corev1.Service); ok {
				w.send(w.svcCh, ServiceUpdate{Service: serviceToInfo(s)})
			}
		},
		DeleteFunc: func(obj any) {
			if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = d.Obj
			}
			if s, ok := obj.(*corev1.Service); ok {
				w.send(w.svcCh, ServiceUpdate{Service: serviceToInfo(s), Delete: true})
			}
		},
	})

	_, _ = w.epInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if e, ok := obj.(*discoveryv1.EndpointSlice); ok {
				w.send(w.epCh, ServiceUpdate{Endpoint: endpointToInfo(e)})
			}
		},
		UpdateFunc: func(_, newObj any) {
			if e, ok := newObj.(*discoveryv1.EndpointSlice); ok {
				w.send(w.epCh, ServiceUpdate{Endpoint: endpointToInfo(e)})
			}
		},
		DeleteFunc: func(obj any) {
			if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = d.Obj
			}
			if e, ok := obj.(*discoveryv1.EndpointSlice); ok {
				w.send(w.epCh, ServiceUpdate{Endpoint: endpointToInfo(e), Delete: true})
			}
		},
	})

	return w, nil
}

func (w *serviceWatcher) send(ch chan ServiceUpdate, u ServiceUpdate) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()

	select {
	case ch <- u:
	default:
		// A full channel means the consumer is behind; the resync will
		// re-deliver, and blocking here would stall the informer.
	}
}

// Updates merges the Service and EndpointSlice channels into one stream.
func (w *serviceWatcher) Updates() <-chan ServiceUpdate {
	out := make(chan ServiceUpdate, 128)

	go func() {
		defer close(out)
		for {
			select {
			case u, ok := <-w.svcCh:
				if !ok {
					return
				}
				select {
				case out <- u:
				case <-time.After(time.Second):
				}
			case u, ok := <-w.epCh:
				if !ok {
					return
				}
				select {
				case out <- u:
				case <-time.After(time.Second):
				}
			}
		}
	}()

	return out
}

func (w *serviceWatcher) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func (w *serviceWatcher) HasSynced() bool {
	return w.svcInformer.HasSynced() && w.epInformer.HasSynced()
}

func (w *serviceWatcher) run(stop chan struct{}) {
	go w.svcInformer.Run(stop)
	go w.epInformer.Run(stop)
}

// serviceToInfo converts a corev1.Service.
//
// ClusterIPs is preferred over ClusterIP so a dual-stack Service resolves by
// either address; ClusterIP is the fallback for older API versions.
func serviceToInfo(s *corev1.Service) *ServiceInfo {
	info := &ServiceInfo{
		Name:       s.Name,
		Namespace:  s.Namespace,
		UID:        string(s.UID),
		ClusterIP:  s.Spec.ClusterIP,
		ClusterIPs: append([]string(nil), s.Spec.ClusterIPs...),
	}
	return info
}

// endpointToInfo converts a discoveryv1.EndpointSlice.
//
// The owning Service comes from the well-known label, not from the name, which
// carries a generated suffix.
func endpointToInfo(e *discoveryv1.EndpointSlice) *EndpointInfo {
	info := &EndpointInfo{
		Name:      e.Name,
		Namespace: e.Namespace,
		// The label is the documented way to find the owning Service.
		ServiceName: e.Labels["kubernetes.io/service-name"],
		AddressType: string(e.AddressType),
	}

	// Addresses live on each Endpoint, not on the slice itself.
	for i := range e.Endpoints {
		for _, a := range e.Endpoints[i].Addresses {
			if a != "" {
				info.Addresses = append(info.Addresses, a)
			}
		}

		ref := e.Endpoints[i].TargetRef
		if ref != nil && ref.Kind == "Pod" && ref.UID != "" {
			info.PodUIDs = append(info.PodUIDs, string(ref.UID))
		}
	}

	return info
}

// lazyWorkloadWatcher resolves controllers on demand rather than by watching.
//
// It emits no updates: the owner chain is resolved by the cache calling into
// the getter, which is a pull model. The interface is kept so a future
// watch-based implementation can be swapped in without changing callers.
type lazyWorkloadWatcher struct {
	getter *workloadGetter
}

// Updates is nil: resolution is pull-based, not push-based. Callers must not
// range over it.
func (w *lazyWorkloadWatcher) Updates() <-chan WorkloadUpdate { return nil }
func (w *lazyWorkloadWatcher) Err() error                     { return nil }
func (w *lazyWorkloadWatcher) HasSynced() bool                { return true }

// ResolveOwner fetches a controller and its owners, for chain walking.
func (w *lazyWorkloadWatcher) ResolveOwner(
	ctx context.Context, kind, namespace, name string,
) (*WorkloadInfo, bool) {
	return w.getter.get(ctx, kind, namespace, name)
}
