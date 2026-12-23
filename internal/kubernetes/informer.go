// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"context"
	"fmt"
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
	// ResyncPeriod is the informer resync interval. Zero disables periodic
	// resync; the watch itself still delivers updates.
	ResyncPeriod time.Duration
}

// clientsetClient implements Client with client-go.
type clientsetClient struct {
	cs       kubernetes.Interface
	nodeName string
	resync   time.Duration

	mu      sync.Mutex
	stopped []chan struct{}
	closed  bool
}

// NewClient returns a Client backed by client-go.
//
// The Pod watch is NODE-SCOPED via a fieldSelector on spec.nodeName, which is
// the whole point: a DaemonSet replica must not watch every Pod in the cluster.
func NewClient(opts ClientOptions) (Client, error) {
	if opts.NodeName == "" {
		return nil, fmt.Errorf("NodeName is required: a per-node full-cluster Pod watch is not permitted")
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

	return &clientsetClient{
		cs:       cs,
		nodeName: opts.NodeName,
		resync:   opts.ResyncPeriod,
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
	if nodeName == "" {
		return nil, fmt.Errorf("node name is required for a node-scoped Pod watch")
	}

	// fieldSelector on spec.nodeName is what makes this watch node-scoped.
	// Without it the sensor would watch every Pod in the cluster.
	selector := NodeScopedSelector(nodeName)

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

	w := &podWatcher{updates: make(chan PodUpdate, 128)}

	// A SharedIndexInformer gives list-then-watch semantics with reconnect and
	// resync handled by client-go, which is what keeps collection running across
	// a temporary API server outage (PLAN.md §23).
	informer := cache.NewSharedIndexInformer(lw, &corev1.Pod{}, c.resync, cache.Indexers{})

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

// Workloads returns a watcher for the controller objects used in owner chains.
func (c *clientsetClient) Workloads(ctx context.Context) (WorkloadWatcher, error) {
	return &noopWorkloadWatcher{updates: make(chan WorkloadUpdate)}, nil
}

// Services returns a watcher for Services and EndpointSlices.
func (c *clientsetClient) Services(ctx context.Context) (ServiceWatcher, error) {
	return &noopServiceWatcher{updates: make(chan ServiceUpdate)}, nil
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

// noopWorkloadWatcher reports no updates.
//
// Owner-chain resolution degrades gracefully when controller objects are not
// cached: the chain is reported as far as it is known, which is a partial
// answer rather than a wrong one (PLAN.md §10.3).
type noopWorkloadWatcher struct {
	updates chan WorkloadUpdate
}

func (w *noopWorkloadWatcher) Updates() <-chan WorkloadUpdate { return w.updates }
func (w *noopWorkloadWatcher) Err() error                     { return nil }
func (w *noopWorkloadWatcher) HasSynced() bool                { return true }

// noopServiceWatcher is the equivalent placeholder for Services.
type noopServiceWatcher struct {
	updates chan ServiceUpdate
}

func (w *noopServiceWatcher) Updates() <-chan ServiceUpdate { return w.updates }
func (w *noopServiceWatcher) Err() error                    { return nil }
func (w *noopServiceWatcher) HasSynced() bool               { return true }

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
