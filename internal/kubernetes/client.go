// SPDX-License-Identifier: Apache-2.0

// Package kubernetes resolves Kubernetes identity for observed network events.
//
// SUPPORTED RANGE: Kubernetes 1.31 through 1.38.
//
// All access goes through the Client interface below, so no client-go type
// leaks past this package and the supported range is a deliberate contract
// rather than an accident of a dependency version. The shipped implementation
// pins client-go at the FLOOR of the range (v0.31.14): a newer client against
// an older server is the failure direction that matters, while an older client
// against a newer server is the direction Kubernetes supports for reads.
// See docs/IMPLEMENTATION_PLAN.md §5.1.
//
// Range-safety rules that keep 1.31-1.38 green:
//   - Read only stable, long-lived APIs: core v1 Pods/Services,
//     discovery.k8s.io/v1 EndpointSlices, apps/v1, batch/v1.
//   - Treat every absent field as empty, never as an error. containerStatuses
//     may lack ImageID on some runtimes; EndpointSlice may be IPv4/IPv6/dual.
//   - No feature introduced after 1.31 (no WatchList / streaming list).
//   - An out-of-range server version is a WARNING, never a failure: the sensor
//     must keep collecting from the kernel regardless.
//
// Watches are NODE-SCOPED. A full-cluster Pod watch per node would put one
// watch per node on the API server, which PLAN.md §10.1 forbids.
package kubernetes

import (
	"context"
	"time"
)

// Client is the only Kubernetes surface the rest of the sensor sees.
//
// FakeClient (fake.go) implements it, so no test requires a live API server.
// That implementation was added later than this comment claimed: the claim was
// false for most of this package's life, and informer.go, watchers.go and
// enricher.go had zero coverage as a result.
type Client interface {
	// ServerVersion returns the API server version string, for the capability
	// record. It is informational only.
	ServerVersion(ctx context.Context) (string, error)

	// Pods returns a node-scoped Pod watcher.
	Pods(ctx context.Context, nodeName string) (PodWatcher, error)

	// Workloads returns a watcher for the controller objects used to resolve
	// owner chains.
	Workloads(ctx context.Context) (WorkloadWatcher, error)

	// Services returns a watcher for Services and EndpointSlices.
	Services(ctx context.Context) (ServiceWatcher, error)

	// Close releases all watches.
	Close() error
}

// PodInfo is the subset of a Pod the sensor needs.
//
// Pod UID is the stable identity; name and IP are not (PLAN.md §10.2).
//
// The JSON tags are load-bearing, not decoration. This type crosses a process
// boundary on the identity change stream, and without tags Go's encoder emits
// the Go field names ("UID", "PodIP") while a decoder on the other side matches
// them only case-insensitively against ITS OWN field names. A consumer using a
// differently-named field -- or a projection that says "podUID" -- silently
// receives an empty record rather than an error, which is how a mirror can
// report being primed with 55 pods and resolve none of them.
type PodInfo struct {
	UID       string `json:"uid"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	NodeName  string `json:"nodeName"`
	PodIP     string `json:"podIP"`
	// HostIP is the node the Pod runs on.
	HostIP string `json:"hostIP"`
	// Labels are copied because they are small and bounded by the API server's
	// own limits. They are never used as a metric label.
	Labels map[string]string `json:"labels,omitempty"`
	// Owners are the Pod's ownerReferences, used to resolve the workload chain.
	Owners []OwnerRef `json:"owners,omitempty"`
	// Containers are the Pod's containerStatuses, used to map a container ID to
	// a name and image without a runtime client.
	Containers []ContainerStatus `json:"containers,omitempty"`
	// StartTime is when the Pod was created, used for time-aware IP resolution.
	StartTime time.Time `json:"startTime"`
	// Deleted is set when the Pod was observed terminating, so a historical
	// mapping can be retained without being treated as current.
	Deleted bool `json:"deleted"`
	// ObservedAt is when this record was last updated.
	ObservedAt time.Time `json:"observedAt"`
}

// OwnerRef is a controller reference.
type OwnerRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid"`
	// Controller is true for the managing controller.
	Controller bool `json:"controller"`
}

// ContainerStatus maps a container ID to its name and image.
//
// This is what removes the need for a containerd client: the Pod status already
// carries the container ID, name, image and image digest.
type ContainerStatus struct {
	// ID is the container ID as reported by the runtime, normally prefixed
	// (for example "containerd://<64hex>"). The prefix is stripped before use.
	ID string `json:"id"`
	// Name is the container name within the Pod.
	Name string `json:"name"`
	// Image is the image reference.
	Image string `json:"image"`
	// ImageID is the resolved image digest.
	ImageID string `json:"imageID"`
	// Running reports whether the container is currently running.
	Running bool `json:"running"`
}

// PodWatcher delivers Pod updates.
type PodWatcher interface {
	// Updates returns a channel of Pod changes. It is closed when the watch
	// stops.
	Updates() <-chan PodUpdate
	// Err returns the last watch error, if any. A transient error must not stop
	// collection: the sensor continues from cache (PLAN.md §23).
	Err() error
	// HasSynced reports whether the initial list has been processed.
	HasSynced() bool
}

// PodUpdate is a Pod add, update or delete.
type PodUpdate struct {
	Pod    PodInfo
	Delete bool
}

// WorkloadInfo is a controller object used for owner-chain resolution.
type WorkloadInfo struct {
	Kind      string     `json:"kind"`
	Name      string     `json:"name"`
	Namespace string     `json:"namespace"`
	UID       string     `json:"uid"`
	Owners    []OwnerRef `json:"owners,omitempty"`
}

// WorkloadWatcher delivers controller updates.
type WorkloadWatcher interface {
	Updates() <-chan WorkloadUpdate
	Err() error
	HasSynced() bool
}

// WorkloadUpdate is a controller add, update or delete.
type WorkloadUpdate struct {
	Workload WorkloadInfo
	Delete   bool
}

// ServiceInfo is a Service.
type ServiceInfo struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	UID       string `json:"uid"`
	ClusterIP string `json:"clusterIP"`
	// ClusterIPs includes all assigned IPs, for dual-stack Services.
	ClusterIPs []string `json:"clusterIPs,omitempty"`

	// Deleted marks a Service that has been removed. The record is retained so
	// a late event can still resolve; only the live IP index is dropped.
	Deleted bool `json:"deleted"`
	// ObservedAt is when the cache last saw this object.
	ObservedAt time.Time `json:"observedAt"`
}

// EndpointInfo is one EndpointSlice.
type EndpointInfo struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	// ServiceName is the owning Service, from the
	// kubernetes.io/service-name label.
	ServiceName string `json:"serviceName"`
	// Addresses are the endpoint IPs in this slice.
	Addresses []string `json:"addresses,omitempty"`
	// PodUIDs are the Pods backing these endpoints, where the slice references
	// them by targetRef.
	PodUIDs []string `json:"podUIDs,omitempty"`
	// AddressType is IPv4, IPv6 or FQDN.
	AddressType string `json:"addressType"`

	// Deleted marks a slice that has been removed. The record is retained so a
	// late event can still resolve; only the Service index is dropped.
	Deleted bool `json:"deleted"`
	// ObservedAt is when the cache last saw this object.
	ObservedAt time.Time `json:"observedAt"`
}

// ServiceWatcher delivers Service and EndpointSlice updates.
type ServiceWatcher interface {
	Updates() <-chan ServiceUpdate
	Err() error
	HasSynced() bool
}

// ServiceUpdate is a Service or EndpointSlice change.
type ServiceUpdate struct {
	Service  *ServiceInfo
	Endpoint *EndpointInfo
	Delete   bool
}
