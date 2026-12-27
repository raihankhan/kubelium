// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/raihankhan/kubelium/internal/events"
	"github.com/raihankhan/kubelium/internal/kubernetes"
)

// Resolver attributes a record's endpoints using the identity service's view.
//
// It exists because the sensor no longer has a ClusterRole. The wire contract
// keeps `kubernetes.*`, but that object is empty once enrichment moves out of
// the privileged DaemonSet -- the whole point of the move. Decoding namespaces
// from it, as this package previously did, would therefore have produced a graph
// where every pod collapsed into `unknown`, and the failure would have looked
// like a sensor bug rather than an architecture gap.
//
// It holds a LOCAL MIRROR of identity rather than making a lookup RPC per
// record. At ~5,900 records/s per node, per-record RPCs are not viable, and the
// aggregation in this package cannot be computed without identity at all.
//
// The mirror is fed by the identity service's change stream and is queried
// through the SAME kubernetes.Cache the identity service uses, so the
// time-aware IP resolution and the delete-retains-history semantics are not
// reimplemented here. A second implementation of that logic is exactly how the
// two would drift and disagree about which pod owned an IP at a given instant.
type Resolver struct {
	cache  *kubernetes.Cache
	log    zerolog.Logger
	url    string
	client *http.Client

	// synced reports whether the mirror has received a snapshot. Until it has,
	// a miss means "not known yet", NOT "does not exist", and the caller must
	// not conclude that an endpoint is unattributable.
	mu     sync.RWMutex
	synced bool

	// workloads maps pod UID to its RESOLVED owner chain.
	//
	// It is kept here rather than derived from the mirror's own pod records
	// because resolving an ownerReference needs the controller objects
	// (ReplicaSet -> Deployment), which only the identity service watches. A
	// pod record alone names its immediate owner and nothing above it, so
	// deriving the workload here would group pods by ReplicaSet and label them
	// with a hash suffix -- which is precisely what the workload view must not
	// do.
	workloads map[string]events.KubernetesIdentity
}

// ResolverOptions configures a Resolver.
type ResolverOptions struct {
	// IdentityURL is the identity service base URL. Empty disables the mirror,
	// which is a legitimate deployment: the sensor's own enrichment is then the
	// only source, and unresolved endpoints become visible unknown nodes.
	IdentityURL string

	// MaxPods bounds the mirror, mirroring the identity service's own bound.
	MaxPods int

	// MaxIPHistory bounds retained IP history.
	MaxIPHistory int

	Logger zerolog.Logger
}

// NewResolver builds a resolver.
func NewResolver(opts ResolverOptions) *Resolver {
	if opts.MaxPods <= 0 {
		opts.MaxPods = 10000
	}
	if opts.MaxIPHistory <= 0 {
		opts.MaxIPHistory = 50000
	}
	if opts.Logger.GetLevel() == zerolog.Disabled {
		opts.Logger = zerolog.Nop()
	}

	return &Resolver{
		cache: kubernetes.NewCache(kubernetes.CacheOptions{
			MaxPods:      opts.MaxPods,
			MaxIPHistory: opts.MaxIPHistory,
		}),
		log:       opts.Logger,
		url:       strings.TrimRight(opts.IdentityURL, "/"),
		client:    &http.Client{Timeout: 0}, // streaming; per-request timeout is set by ctx
		workloads: make(map[string]events.KubernetesIdentity),
	}
}

// setWorkloads replaces the resolved-workload index.
//
// It replaces rather than merges because it is only called on a snapshot, which
// is a wholesale restatement of the cluster. Merging would retain a workload for
// a pod that has since been deleted.
func (r *Resolver) setWorkloads(m map[string]events.KubernetesIdentity) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.workloads = m
}

// setWorkload folds one pod's resolved owner chain into the index.
func (r *Resolver) setWorkload(id events.KubernetesIdentity) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.workloads[id.PodUID] = id
}

// workloadFor returns the resolved owner chain for a pod UID.
//
// The second return value is false when the pod is unknown to the identity
// service, which is different from a pod whose owner chain is genuinely empty:
// the caller must not treat "not known yet" as "has no controller".
func (r *Resolver) workloadFor(podUID string) (events.KubernetesIdentity, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.workloads[podUID]
	return id, ok
}

// Synced reports whether the mirror has been primed.
func (r *Resolver) Synced() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.synced
}

// podDeleted reports whether the mirror believes a pod has terminated.
//
// It exists because the receiver's node registry is written per record, and a
// deleted pod sends no more records — so the registry alone can never observe a
// tombstone arriving after the last record. Two pods replaced by my own rollout
// reported deleted=false indefinitely on a live cluster for exactly that reason,
// with the field correctly plumbed from here all the way to the UI.
//
// An unknown UID returns false rather than true: "the mirror has never seen this
// pod" is not evidence that it was deleted, and marking every unresolved node as
// a tombstone would dim live traffic.
func (r *Resolver) podDeleted(podUID string) bool {
	pod, err := r.cache.ResolveByPodUID(podUID)
	if err != nil || pod == nil {
		return false
	}
	return pod.Deleted
}

// Run consumes the identity change stream until ctx is cancelled.
//
// It reconnects on failure rather than exiting: identity is a dependency, not a
// precondition. While it is disconnected the mirror ages, endpoints resolve to
// unknown, and the degradation is visible in the graph -- which is the intended
// failure mode, and much better than refusing to ingest.
//
// It returns only when ctx is done.
func (r *Resolver) Run(ctx context.Context) {
	if r.url == "" {
		r.log.Info().Msg("identity url not configured; records resolve from sensor fields only")
		return
	}

	backoff := time.Second
	const maxBackoff = 30 * time.Second

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		err := r.streamOnce(ctx)
		if ctx.Err() != nil {
			return
		}

		if err != nil {
			r.log.Warn().Err(err).
				Dur("retryIn", backoff).
				Msg("identity change stream failed; resolving from cache until it returns")
		}

		// The mirror is now STALE. Saying so explicitly means a consumer can
		// distinguish "identity says this does not exist" from "identity is
		// behind", which are different facts with different remedies.
		r.mu.Lock()
		r.synced = false
		r.mu.Unlock()

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}

		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

// streamOnce reads one connection to the change stream.
func (r *Resolver) streamOnce(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url+"/v1/identity/changes", nil)
	if err != nil {
		return err
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("connect identity changes: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("identity changes: status %d", resp.StatusCode)
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 256<<10), 8<<20)

	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}

		var frame struct {
			Kind string `json:"kind"`

			Sequence uint64 `json:"sequence"`
			Synced   bool   `json:"synced"`

			Pods      []kubernetes.PodInfo      `json:"pods"`
			Services  []kubernetes.ServiceInfo  `json:"services"`
			Endpoints []kubernetes.EndpointInfo `json:"endpoints"`

			// Identities are the RESOLVED projections, carrying the owner chain
			// walked to its top. The raw pod record above does not have that:
			// it holds ownerReferences, and resolving them requires the
			// controller objects, which only the identity service holds.
			//
			// They are keyed by pod UID rather than positional, because the two
			// arrays are produced by independent iterations and a consumer that
			// assumed they line up would silently attach one pod's workload to
			// another pod.
			Identities []events.KubernetesIdentity `json:"identities"`

			// Change fields.
			Deleted  bool                      `json:"deleted"`
			Pod      *kubernetes.PodInfo       `json:"pod"`
			Identity events.KubernetesIdentity `json:"identity"`
			Service  *kubernetes.ServiceInfo   `json:"service"`
			Endpoint *kubernetes.EndpointInfo  `json:"endpoint"`
		}

		if err := json.Unmarshal(line, &frame); err != nil {
			r.log.Warn().Err(err).Msg("undecodable identity frame; continuing")
			continue
		}

		switch frame.Kind {
		case "snapshot":
			// A snapshot REPLACES the mirror wholesale. Merging would keep
			// entities the identity service has forgotten, which is how a
			// phantom node survives in a live graph.
			r.applySnapshot(frame.Pods, frame.Services, frame.Endpoints)

			workloads := make(map[string]events.KubernetesIdentity, len(frame.Identities))
			for _, id := range frame.Identities {
				if id.PodUID != "" {
					workloads[id.PodUID] = id
				}
			}
			r.setWorkloads(workloads)

			r.mu.Lock()
			r.synced = frame.Synced
			r.mu.Unlock()

			r.log.Info().
				Int("pods", len(frame.Pods)).
				Int("services", len(frame.Services)).
				Int("endpoints", len(frame.Endpoints)).
				Bool("synced", frame.Synced).
				Msg("identity mirror primed")

		case "pod", "service", "endpointslice":
			r.applyChange(frame.Kind, frame.Deleted, frame.Pod, frame.Service, frame.Endpoint)

			// A pod change also carries the freshly-resolved owner chain. Without
			// folding it in, a pod created after the snapshot would keep an empty
			// workload for the life of the mirror and never roll up.
			if frame.Kind == "pod" && frame.Identity.PodUID != "" {
				r.setWorkload(frame.Identity)
			}

		case "resync":
			// The service disconnected us for falling behind. Reconnect to get a
			// fresh snapshot rather than trying to patch the gap.
			return errors.New("identity service requested resync")

		default:
			// Unknown frame kind: a newer service adding a kind must not break
			// this consumer.
		}
	}

	if err := sc.Err(); err != nil {
		return fmt.Errorf("read identity changes: %w", err)
	}
	return errors.New("identity change stream ended")
}

// applySnapshot replaces the mirror contents.
func (r *Resolver) applySnapshot(
	pods []kubernetes.PodInfo,
	svcs []kubernetes.ServiceInfo,
	eps []kubernetes.EndpointInfo,
) {
	for i := range pods {
		r.cache.UpsertPod(pods[i])
	}
	for i := range svcs {
		r.cache.UpsertService(svcs[i])
	}
	for i := range eps {
		r.cache.UpsertEndpointSlice(eps[i])
	}
}

// applyChange folds one change into the mirror.
//
// A frame with no object for its kind is ignored rather than treated as a
// delete: an empty frame cannot identify what to remove, and acting on it would
// make a consumer forget a live entity.
func (r *Resolver) applyChange(
	kind string,
	deleted bool,
	pod *kubernetes.PodInfo,
	svc *kubernetes.ServiceInfo,
	ep *kubernetes.EndpointInfo,
) {
	switch kind {
	case "pod":
		if pod == nil {
			return
		}
		if deleted {
			r.cache.DeletePod(pod.UID)
		} else {
			r.cache.UpsertPod(*pod)
		}
	case "service":
		if svc == nil {
			return
		}
		if deleted {
			r.cache.DeleteService(svc.Namespace, svc.Name)
		} else {
			r.cache.UpsertService(*svc)
		}
	case "endpointslice":
		if ep == nil {
			return
		}
		if deleted {
			r.cache.DeleteEndpointSlice(ep.Namespace, ep.Name)
		} else {
			r.cache.UpsertEndpointSlice(*ep)
		}
	}
}

// ResolveSource enriches a source node from the mirror.
//
// It returns the node unchanged when the mirror cannot improve on it. That is
// deliberate: a sensor-resolved node is already correct, and the mirror only
// ADDS the fields the sensor no longer has permission to read.
func (r *Resolver) ResolveSource(n NodeRef, podUID, containerID string) NodeRef {
	if n.Kind == NodePod && podUID != "" {
		if pod, err := r.cache.ResolveByPodUID(podUID); err == nil && pod != nil {
			n.Namespace = pod.Namespace
			n.Name = pod.Name
			if pod.NodeName != "" {
				n.Node = pod.NodeName
			}
			// The UID is filled in here, not left to the caller.
			//
			// Decode builds the key from the sensor's podUID but does not carry
			// it onto the node, so this path produced a node whose key named a
			// pod while its PodUID was empty. That silently broke the tombstone
			// refresh, which keys on PodUID, and would have broken any consumer
			// reaching for a pod's identity — including the pod-level graph
			// node, where the UID is what makes two records about one pod the
			// same node.
			n.PodUID = pod.UID
			r.withWorkload(&n)
			withPodDetail(&n, pod)
			return n
		}
	}

	// The container ID is a second path to the same pod, and it is the one that
	// works when the sensor's podUID is absent.
	if containerID != "" {
		if pod, err := r.cache.ResolveByContainerID(containerID); err == nil && pod != nil {
			n = NodeRef{
				Key:       nodeKey(NodePod, pod.UID),
				Kind:      NodePod,
				PodUID:    pod.UID,
				Namespace: pod.Namespace,
				Name:      pod.Name,
				Node:      pod.NodeName,
			}
			r.withWorkload(&n)
			withPodDetail(&n, pod)
			return n
		}
	}

	return n
}

// withPodDetail copies a pod's labels, container images and tombstone state onto
// its node.
//
// Labels and containers are COPIED rather than aliased. The cache hands out a
// shallow copy of the PodInfo struct, so its Labels map and Containers slice
// still point at the cache's own memory — a later informer update would mutate a
// node already handed to a consumer, and the graph would silently change
// underneath a reader looking at it.
//
// This is the same hand-off where the workload and geo fields were once
// dropped: the data was in the mirror the whole time and died on the way to the
// node. A field that exists on the input, survives ingest, and is dropped in
// resolution is indistinguishable from one that was never implemented.
func withPodDetail(n *NodeRef, pod *kubernetes.PodInfo) {
	if len(pod.Labels) > 0 {
		labels := make(map[string]string, len(pod.Labels))
		for k, v := range pod.Labels {
			labels[k] = v
		}
		n.Labels = labels
	}

	if len(pod.Containers) > 0 {
		out := make([]ContainerRef, 0, len(pod.Containers))
		for _, c := range pod.Containers {
			out = append(out, ContainerRef{
				// The ID is what lets an edge process be matched to this
				// container rather than to the pod's first one.
				ID:      normalizeContainerID(c.ID),
				Name:    c.Name,
				Image:   c.Image,
				ImageID: c.ImageID,
				Running: c.Running,
			})
		}
		n.Containers = out
	}

	// The tombstone is copied UNCONDITIONALLY, not guarded by an `if pod.Deleted`.
	//
	// A pod that was deleted and is then recreated under the same UID is a real
	// Kubernetes sequence, and the mirror reports it by upserting with
	// Deleted=false. Guarding the assignment would leave a node stuck as deleted
	// after it came back, so the flag has to be able to clear as well as set.
	n.Deleted = pod.Deleted
}

// withWorkload fills in the owning controller for a pod node.
//
// It leaves the fields empty when the identity service has not resolved the
// pod, which the graph treats as "no controller known" rather than "is a bare
// pod". Conflating the two would collapse every unresolved pod into one
// workload node named "".
func (r *Resolver) withWorkload(n *NodeRef) {
	if n.PodUID == "" {
		return
	}
	id, ok := r.workloadFor(n.PodUID)
	if !ok {
		return
	}
	n.WorkloadKind = id.WorkloadKind
	n.WorkloadName = id.WorkloadName
}

// ResolveDest enriches a destination node from the mirror.
//
// The destination is where the PLAN.md §10.4 chain earns its keep: a private
// address may be a Pod IP, a Service ClusterIP, or neither. Resolution is
// time-aware, so a recycled IP is attributed to the pod that held it when the
// flow was seen rather than to whoever holds it now.
//
// CGNAT is resolved too. A pod or Service can legitimately sit in 100.64/10 —
// managed node pools routinely use it — and gating on isPrivateIP alone would
// return early and leave a real pod looking like an unattributable LAN peer. The
// guard only excludes what cannot be in the mirror at all: an empty address, or
// a public one.
func (r *Resolver) ResolveDest(n NodeRef, ip string, at time.Time) NodeRef {
	// A destination the sensor identified as the node itself is never
	// re-resolved.
	//
	// Decode made a positive identification from the node's own routing table.
	// This function's job is to turn an UNATTRIBUTED private address into a pod
	// or Service, and a node's own address is not unattributed. Upgrading it
	// would be a regression: a ClusterIP or pod IP that happens to equal one of
	// the node's own addresses would be relabelled, and the self node would
	// vanish from the graph.
	//
	// The mirror cannot see the node's interfaces, so it has no way to reach the
	// same conclusion -- which is why the sensor supplies the answer and this
	// step must not overwrite it.
	//
	// NodeHost is the kind self-recognition uses, so this also protects the
	// systemd-unit host nodes Decode produces. Those already carried no IP for
	// the mirror to resolve, so the guard costs them nothing.
	if n.Kind == NodeHost {
		return n
	}

	// IMDS is never re-resolved. 169.254.169.254 is link-local, so it passes the
	// private check below, and a cluster that happens to have a pod or Service on
	// that address would turn the single most security-relevant endpoint in the
	// graph into an ordinary internal dependency.
	//
	// A pod IP that collides with an IMDS address is not a real configuration: the
	// address is reserved by the cloud provider for metadata and is not routable
	// as a pod IP. Refusing to resolve it costs nothing and keeps the finding.
	if isIMDS(ip) {
		return n
	}

	if ip == "" || (!isPrivateIP(ip) && !isCGNAT(ip)) {
		return n
	}

	// ClusterIP first: it is the stable, named thing an operator recognises, and
	// the pod behind it is what the edge should ultimately attribute to.
	if svc, err := r.cache.ResolveServiceByIP(ip); err == nil && svc != nil {
		return NodeRef{
			Key:       nodeKey(NodeService, svc.Namespace+"/"+svc.Name),
			Kind:      NodeService,
			Namespace: svc.Namespace,
			Name:      svc.Name,
		}
	}

	if pod, err := r.cache.ResolveByIP(ip, at); err == nil && pod != nil {
		n = NodeRef{
			Key:       nodeKey(NodePod, pod.UID),
			Kind:      NodePod,
			PodUID:    pod.UID,
			Namespace: pod.Namespace,
			Name:      pod.Name,
			Node:      pod.NodeName,
		}
		r.withWorkload(&n)
		withPodDetail(&n, pod)
		return n
	}

	// Unresolved. It stays keyed by IP so it remains a stable node rather than
	// collapsing into one anonymous bucket, and its kind stays whatever Decode
	// decided -- which for an unattributable address is not a claim.
	return n
}

// Stats reports mirror state for the health surface.
func (r *Resolver) Stats() (synced bool, cache kubernetes.CacheStats) {
	r.mu.RLock()
	synced = r.synced
	r.mu.RUnlock()
	return synced, r.cache.Stats()
}
