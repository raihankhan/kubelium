// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"context"
	"fmt"
	"github.com/rs/zerolog"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

// ClientOptions configures a client-go backed Client.
type ClientOptions struct {
	// Kubeconfig is empty in-cluster (the service account is used) and may be
	// set for local development.
	Kubeconfig string
	// NodeName scopes the Pod watch. Required: an unscoped watch would put one
	// full-cluster watch per node on the API server (PLAN.md §10.1).
	NodeName string
	// ResyncPeriod is the informer resync interval.
	//
	// Zero now selects DefaultResyncPeriod rather than disabling resync. With
	// resync disabled the drop-on-full-channel policy had no recovery path: a
	// dropped DELETE left a permanently wrong mapping until a watch reconnect.
	// The comment claiming "the resync will re-deliver" was therefore false
	// whenever this was zero, which it always was -- no caller set it.
	ResyncPeriod time.Duration

	// Logger receives watch diagnostics. A zero value is replaced with a
	// no-op logger.
	Logger zerolog.Logger

	// ClusterWide opts into a single cluster-wide Pod watch, for the identity
	// service.
	//
	// It is an EXPLICIT opt-in rather than "empty node name means cluster-wide",
	// because the sensor's guard against an unscoped watch is load-bearing:
	// PLAN.md §10.1 forbids one full-cluster Pod watch per node, and that is
	// what an empty node name would silently create on a DaemonSet. An explicit
	// flag keeps the sensor refusing by default while allowing the one
	// deployment that legitimately watches the whole cluster.
	//
	// NodeName and ClusterWide are mutually exclusive: setting both is a
	// configuration error, not a precedence question.
	ClusterWide bool
}

// DefaultResyncPeriod bounds how long a dropped update can go uncorrected.
const DefaultResyncPeriod = 5 * time.Minute

// clientsetClient implements Client with client-go.
type clientsetClient struct {
	cs       kubernetes.Interface
	nodeName string
	resync   time.Duration
	log      zerolog.Logger

	// clusterWide mirrors ClientOptions.ClusterWide.
	clusterWide bool

	// workloads is the lazy controller resolver, created on first use.
	workloads *workloadGetter

	mu      sync.Mutex
	stopped []chan struct{}
	closed  bool
}

// NewClient returns a Client backed by client-go.
//
// The Pod watch is NODE-SCOPED via a fieldSelector on spec.nodeName, which is
// the whole point: a DaemonSet replica must not watch every Pod in the cluster.
func NewClient(opts ClientOptions) (Client, error) {
	if opts.NodeName == "" && !opts.ClusterWide {
		return nil, fmt.Errorf(
			"NodeName is required: a per-node full-cluster Pod watch is not permitted " +
				"(set ClusterWide only for a single cluster-scoped deployment)")
	}
	if opts.NodeName != "" && opts.ClusterWide {
		return nil, fmt.Errorf(
			"NodeName and ClusterWide are mutually exclusive: a node-scoped watch " +
				"and a cluster-wide watch are different deployments")
	}

	var (
		cfg *rest.Config
		err error
	)

	if opts.Kubeconfig != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", opts.Kubeconfig)
	} else {
		cfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, fmt.Errorf("build kubernetes config: %w", err)
	}

	// A modest burst limit: the sensor must not be able to overwhelm the API
	// server (PLAN.md §22).
	cfg.QPS = 10
	cfg.Burst = 20

	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("build clientset: %w", err)
	}

	resync := opts.ResyncPeriod
	if resync <= 0 {
		resync = DefaultResyncPeriod
	}

	log := opts.Logger
	if log.GetLevel() == zerolog.Disabled {
		log = zerolog.Nop()
	}

	return &clientsetClient{
		cs:          cs,
		nodeName:    opts.NodeName,
		resync:      resync,
		log:         log,
		clusterWide: opts.ClusterWide,
	}, nil
}

// ServerVersion returns the API server version, for the capability record.
//
// It is informational only: an out-of-range version is a warning, never a
// failure, because the sensor must keep collecting from the kernel.
func (c *clientsetClient) ServerVersion(ctx context.Context) (string, error) {
	v, err := c.cs.Discovery().ServerVersion()
	if err != nil {
		return "", fmt.Errorf("read server version: %w", err)
	}
	return v.GitVersion, nil
}

// Pods returns a node-scoped Pod watcher.
func (c *clientsetClient) Pods(ctx context.Context, nodeName string) (PodWatcher, error) {
	if nodeName == "" {
		nodeName = c.nodeName
	}

	// A node-scoped watch MUST carry the fieldSelector; a cluster-wide one must
	// NOT. Both directions matter: omitting it on a DaemonSet would watch every
	// Pod from every node, and adding it here would make the identity service
	// watch only one node's Pods and resolve nothing else.
	var selector string
	switch {
	case c.clusterWide:
		// Deliberately no fieldSelector: this is the single cluster-wide watch.
		if nodeName != "" {
			return nil, fmt.Errorf(
				"cluster-wide client cannot start a node-scoped Pod watch for %q", nodeName)
		}
	default:
		if nodeName == "" {
			return nil, fmt.Errorf("node name is required for a node-scoped Pod watch")
		}
		selector = NodeScopedSelector(nodeName)
	}

	lw := &cache.ListWatch{
		ListFunc: func(options metav1.ListOptions) (runtime.Object, error) {
			options.FieldSelector = selector
			return c.cs.CoreV1().Pods(metav1.NamespaceAll).List(ctx, options)
		},
		WatchFunc: func(options metav1.ListOptions) (watch.Interface, error) {
			options.FieldSelector = selector
			return c.cs.CoreV1().Pods(metav1.NamespaceAll).Watch(ctx, options)
		},
	}

	w := &podWatcher{updates: make(chan PodUpdate, 128), log: c.log}

	// A SharedIndexInformer gives list-then-watch semantics with reconnect and
	// resync handled by client-go, which is what keeps collection running across
	// a temporary API server outage (PLAN.md §23).
	informer := cache.NewSharedIndexInformer(lw, &corev1.Pod{}, c.resync, cache.Indexers{})

	// Surface watch failures. Err() was declared on the interface but never
	// written, so Stats().WatchErrors was permanently 0 -- a counter
	// structurally incapable of firing reads as "no errors" and is worse than
	// no counter at all.
	//
	// Without SetWatchErrorHandler, client-go retries silently and logs to
	// klog, which the sensor never sees.
	_ = informer.SetWatchErrorHandler(func(_ *cache.Reflector, err error) {
		w.mu.Lock()
		if w.err == nil {
			w.err = err
		}
		w.mu.Unlock()
		w.log.Warn().Err(err).Msg("pod watch error; client-go will retry")
	})

	_, _ = informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if p, ok := obj.(*corev1.Pod); ok {
				w.send(PodUpdate{Pod: podToInfo(p)})
			}
		},
		UpdateFunc: func(_, newObj any) {
			if p, ok := newObj.(*corev1.Pod); ok {
				w.send(PodUpdate{Pod: podToInfo(p)})
			}
		},
		DeleteFunc: func(obj any) {
			// A DeletedFinalStateUnknown wrapper must be unwrapped, or a Pod
			// deleted during a watch gap would be missed.
			if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = d.Obj
			}
			if p, ok := obj.(*corev1.Pod); ok {
				w.send(PodUpdate{Pod: podToInfo(p), Delete: true})
			}
		},
	})

	w.informer = informer

	stop := make(chan struct{})
	w.stop = stop
	c.trackStop(stop)

	go informer.Run(stop)

	return w, nil
}

// Workloads returns a lazy controller resolver.
//
// A cluster-wide watch of every controller per node is exactly what PLAN.md
// §10.1 forbids, so controllers are fetched on demand: one GET per DISTINCT
// owner, cached, with negative caching. The number of GETs is bounded by the
// number of distinct controllers on the node, not by cluster size.
func (c *clientsetClient) Workloads(ctx context.Context) (WorkloadWatcher, error) {
	if c.workloads == nil {
		c.workloads = newWorkloadGetter(c)
	}
	return &lazyWorkloadWatcher{getter: c.workloads}, nil
}

// Services returns a watcher for Services and EndpointSlices.
func (c *clientsetClient) Services(ctx context.Context) (ServiceWatcher, error) {
	w, err := newServiceWatcher(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("start service watch: %w", err)
	}

	stop := make(chan struct{})
	c.trackStop(stop)
	w.run(stop)

	return w, nil
}

func (c *clientsetClient) trackStop(stop chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = append(c.stopped, stop)
}

// Close releases every watch.
func (c *clientsetClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil
	}
	c.closed = true

	for _, stop := range c.stopped {
		close(stop)
	}
	c.stopped = nil

	return nil
}

// podWatcher adapts a SharedIndexInformer to the PodWatcher interface.
type podWatcher struct {
	updates  chan PodUpdate
	informer cache.SharedIndexInformer
	stop     chan struct{}
	log      zerolog.Logger

	mu     sync.Mutex
	err    error
	closed bool
}

func (w *podWatcher) send(u PodUpdate) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()

	select {
	case w.updates <- u:
	default:
		// A full channel means the consumer is behind. Dropping is preferable
		// to blocking the informer's goroutine, which would stall every watch;
		// the resync will re-deliver.
	}
}

func (w *podWatcher) Updates() <-chan PodUpdate { return w.updates }

func (w *podWatcher) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func (w *podWatcher) HasSynced() bool {
	if w.informer == nil {
		return false
	}
	return w.informer.HasSynced()
}

// podToInfo converts a corev1.Pod into the sensor's own shape.
//
// Every field is read defensively: a field that is absent on a given Kubernetes
// version or runtime becomes an empty value, never an error. This is what keeps
// the 1.31-1.38 range working without version checks.
func podToInfo(p *corev1.Pod) PodInfo {
	info := PodInfo{
		UID:       string(p.UID),
		Name:      p.Name,
		Namespace: p.Namespace,
		NodeName:  p.Spec.NodeName,
		PodIP:     p.Status.PodIP,
		HostIP:    p.Status.HostIP,
	}

	if p.CreationTimestamp.Time.IsZero() {
		info.StartTime = time.Now()
	} else {
		info.StartTime = p.CreationTimestamp.Time
	}

	if len(p.Labels) > 0 {
		info.Labels = make(map[string]string, len(p.Labels))
		for k, v := range p.Labels {
			info.Labels[k] = v
		}
	}

	for _, ref := range p.OwnerReferences {
		info.Owners = append(info.Owners, OwnerRef{
			Kind:       ref.Kind,
			Name:       ref.Name,
			UID:        string(ref.UID),
			Controller: ref.Controller != nil && *ref.Controller,
		})
	}

	for i := range p.Status.ContainerStatuses {
		cs := &p.Status.ContainerStatuses[i]
		info.Containers = append(info.Containers, ContainerStatus{
			ID:      cs.ContainerID,
			Name:    cs.Name,
			Image:   cs.Image,
			ImageID: cs.ImageID,
			Running: cs.State.Running != nil,
		})
	}

	// Init containers can also own a socket that generated an event, so they are
	// indexed too.
	for i := range p.Status.InitContainerStatuses {
		cs := &p.Status.InitContainerStatuses[i]
		info.Containers = append(info.Containers, ContainerStatus{
			ID:      cs.ContainerID,
			Name:    cs.Name,
			Image:   cs.Image,
			ImageID: cs.ImageID,
			Running: cs.State.Running != nil,
		})
	}

	if p.DeletionTimestamp != nil {
		info.Deleted = true
	}

	return info
}

// NodeScopedSelector renders the field selector used for the Pod watch.
//
// Exposed so a test can assert the watch really is node-scoped, which is the
// property that protects the API server.
func NodeScopedSelector(nodeName string) string {
	return "spec.nodeName=" + nodeName
}

// SupportedVersionRange documents the tested API range.
const SupportedVersionRange = "1.31-1.38"

// VersionInRange reports whether a server version falls in the supported range.
//
// It returns false for an out-of-range version, which callers treat as a
// WARNING: the sensor keeps collecting from the kernel regardless.
func VersionInRange(gitVersion string) bool {
	v := strings.TrimPrefix(gitVersion, "v")

	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}

	var major, minor int
	if _, err := fmt.Sscanf(parts[0], "%d", &major); err != nil {
		return false
	}
	if _, err := fmt.Sscanf(parts[1], "%d", &minor); err != nil {
		return false
	}

	if major != 1 {
		return false
	}

	return minor >= 31 && minor <= 38
}
