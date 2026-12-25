// SPDX-License-Identifier: Apache-2.0

// Package identity is the cluster-wide Kubernetes identity service.
//
// It exists so the node sensor can stop watching the API server. The sensor is
// a privileged DaemonSet (root, hostPID, BPF capabilities, seccomp Unconfined);
// giving it a ClusterRole meant the most privileged process on every node also
// held credentials to read every Pod in the cluster. This service holds that
// role instead, as ONE deployment running ONE cluster-wide watch, which is the
// production mode PLAN.md §10.1 and §18 already describe.
//
// The sensor still emits the join keys it can derive from the cgroup path with
// no API call -- containerID, podUID, runtime, QoS -- and this service resolves
// them to names. Nothing is lost end to end; the names simply come from a
// component with a cluster-wide view rather than from N sensors each with a
// node-scoped one.
package identity

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/raihankhan/kubelium/internal/events"
	"github.com/raihankhan/kubelium/internal/kubernetes"
)

// Options configures the service.
type Options struct {
	// MaxPods bounds the Pod cache. Zero selects 10000.
	MaxPods int

	// MaxIPHistory bounds the retained Pod-IP history. Zero selects 50000.
	MaxIPHistory int

	// ChangeBuffer is how many change events may queue for slow subscribers.
	// Zero selects 1024.
	ChangeBuffer int

	// SubscriberCap bounds concurrent change-stream subscribers.
	// Zero selects 32.
	//
	// An unbounded subscriber count is a cheap denial of service: each one
	// holds a buffered channel and a goroutine.
	SubscriberCap int

	Logger zerolog.Logger
}

// Service owns the cluster-wide cache and serves lookups.
type Service struct {
	cache    *kubernetes.Cache
	enricher *kubernetes.Enricher
	log      zerolog.Logger

	// subscribers receive identity changes. A subscriber that cannot keep up is
	// DISCONNECTED rather than silently skipped: a consumer with a gap must
	// resync, and hiding the gap would leave it permanently wrong.
	subMu       sync.Mutex
	subscribers map[int]*subscription
	nextID      int
	cap         int
	buffer      int

	// seq orders changes and snapshots. It is read and written only under
	// subMu, so a snapshot's Sequence and the changes around it are consistent
	// with each other -- a consumer applying "changes with a higher sequence"
	// cannot race a concurrent publish.
	seq uint64
}

// subscription is one change-stream consumer.
type subscription struct {
	ch     chan Change
	closed bool
}

// Change is one identity mutation, as it appears on the wire.
//
// It carries the RESOLVED object, never a delta. A delta-only stream forces a
// consumer to have observed every prior frame; one lost frame leaves it
// permanently wrong with no way to detect it, which is exactly the failure the
// disconnect-on-full policy exists to make visible.
type Change struct {
	// Kind is "pod", "service" or "endpointslice".
	Kind string `json:"kind"`

	// UID is the Pod UID, empty for a Service or EndpointSlice.
	UID string `json:"uid,omitempty"`

	// Key is namespace/name for a Service or EndpointSlice.
	Key string `json:"key,omitempty"`

	// Deleted marks a removal. The record may still be retained for late
	// events, so a consumer must treat Deleted as authoritative and drop the
	// entity from its own view.
	Deleted bool `json:"deleted"`

	// Identity is the resolved identity, present for a Pod change.
	Identity events.KubernetesIdentity `json:"identity"`

	// Pod carries the full PodInfo for a Pod change.
	//
	// It is not redundant with Identity. Identity is a display projection and
	// omits the indexes a mirror needs -- container IDs, IPs, the owner chain --
	// so a consumer could not rebuild a pod's entries from it. Carrying only the
	// projection is how a stream consumer ends up able to name a pod but not to
	// resolve an address to it, which is the entire job.
	Pod *kubernetes.PodInfo `json:"pod,omitempty"`

	// Service and Endpoint are the full resolved objects for their kinds.
	//
	// These were previously absent: a service change carried only its key, so a
	// stream consumer could learn that a Service existed and never learn its
	// ClusterIP -- which is the one field that makes the stream useful for
	// resolving a destination address. The snapshot frame had the same hole.
	Service  *kubernetes.ServiceInfo  `json:"service,omitempty"`
	Endpoint *kubernetes.EndpointInfo `json:"endpoint,omitempty"`

	// At is when the change was observed.
	At time.Time `json:"at"`

	// Sequence orders changes. A consumer that has taken a snapshot applies
	// only changes with a sequence STRICTLY greater than the snapshot's, which
	// is what makes the two safe to interleave.
	Sequence uint64 `json:"sequence"`
}

// Snapshot is the full current state, for a consumer that is joining or
// resyncing.
//
// A change stream cannot bootstrap a consumer that subscribed after the
// informer's initial LIST: it would receive only future deltas and would have
// no way to distinguish "the cluster is empty" from "I joined late". It would
// then render a confident, empty topology. Every reconnect is also a join, so
// this is the normal path, not an edge case.
type Snapshot struct {
	// Sequence is the change-stream sequence the snapshot is consistent with.
	// A consumer applies changes with a higher sequence on top of it.
	Sequence uint64 `json:"sequence"`

	// Synced reports whether the informer had completed its initial LIST when
	// the snapshot was taken. A snapshot taken before sync is INCOMPLETE, and a
	// consumer must not treat a miss in it as "does not exist".
	Synced bool `json:"synced"`

	// Pods carries the FULL resolved pod records, not the display projection.
	//
	// It used to be []events.KubernetesIdentity, which made the snapshot
	// useless for the one job it exists for: bootstrapping a consumer's mirror.
	// A consumer decoding that projection into its own pod type got a record
	// with no UID, no name and no owner chain, because those fields are named
	// differently on the wire ("podUID") than the mirror's own type ("UID") and
	// a projection cannot rebuild them. The result was a mirror that logged
	// "primed with 55 pods" while containing nothing a lookup could match, so
	// every address fell through to an anonymous node.
	//
	// The Identity projection is retained alongside it: it carries the RESOLVED
	// workload (the owner chain walked to its top), which the raw pod record
	// does not, and which is what a consumer needs in order to group pods by
	// controller without reimplementing the walk.
	Pods       []kubernetes.PodInfo        `json:"pods"`
	Identities []events.KubernetesIdentity `json:"identities"`
	Services   []kubernetes.ServiceInfo    `json:"services"`
	Endpoints  []kubernetes.EndpointInfo   `json:"endpoints"`

	At time.Time `json:"at"`
}

// New builds a service around a cluster-wide client.
func New(client kubernetes.Client, opts Options) *Service {
	if opts.MaxPods <= 0 {
		opts.MaxPods = 10000
	}
	if opts.MaxIPHistory <= 0 {
		opts.MaxIPHistory = 50000
	}
	if opts.ChangeBuffer <= 0 {
		opts.ChangeBuffer = 1024
	}
	if opts.SubscriberCap <= 0 {
		opts.SubscriberCap = 32
	}
	if opts.Logger.GetLevel() == zerolog.Disabled {
		opts.Logger = zerolog.Nop()
	}

	cache := kubernetes.NewCache(kubernetes.CacheOptions{
		MaxPods:      opts.MaxPods,
		MaxIPHistory: opts.MaxIPHistory,
	})

	s := &Service{
		cache:       cache,
		log:         opts.Logger,
		subscribers: make(map[int]*subscription),
		cap:         opts.SubscriberCap,
		buffer:      opts.ChangeBuffer,
	}
	// The service observes its own enricher. This is the producer the change
	// stream never had: Publish existed, was bounded, and was tested, but
	// nothing ever called it.
	s.enricher = kubernetes.NewClusterEnricher(cache, client, opts.Logger, s)

	return s
}

// Start begins the cluster-wide watches.
func (s *Service) Start(ctx context.Context) error {
	if err := s.enricher.Start(ctx); err != nil {
		return fmt.Errorf("start cluster-wide watch: %w", err)
	}

	s.log.Info().Msg("identity service watching cluster-wide")
	return nil
}

// Close stops the watches and disconnects every subscriber.
func (s *Service) Close() error {
	s.subMu.Lock()
	for id, sub := range s.subscribers {
		if !sub.closed {
			sub.closed = true
			close(sub.ch)
		}
		delete(s.subscribers, id)
	}
	s.subMu.Unlock()

	if s.enricher == nil {
		return nil
	}
	return s.enricher.Close()
}

// resolveIdentity resolves a pod's identity INCLUDING its full owner chain.
//
// The cache alone stops at the immediate controller: it holds only the
// controllers someone has already asked it to fetch. The enricher's getter is
// what completes Pod -> ReplicaSet -> Deployment, so every path that reports an
// identity to a consumer goes through here rather than through the cache
// directly. The distinction is not cosmetic -- grouping by ReplicaSet instead of
// Deployment is what makes a workload view useless.
func (s *Service) resolveIdentity(pod *kubernetes.PodInfo) events.KubernetesIdentity {
	if pod == nil {
		return events.KubernetesIdentity{}
	}
	if s.enricher == nil {
		return s.cache.ToKubernetesIdentity(pod)
	}
	return s.enricher.Identity("", pod.UID)
}

// LookupByPodUID resolves a Pod UID.
//
// A miss returns a zero identity and no error: a Pod may simply not have
// reached the informer yet, and distinguishing "not synced" from "absent" is
// the caller's job via Synced().
func (s *Service) LookupByPodUID(uid string) events.KubernetesIdentity {
	if uid == "" {
		return events.KubernetesIdentity{}
	}

	pod, err := s.cache.ResolveByPodUID(uid)
	if err != nil {
		return events.KubernetesIdentity{}
	}
	return s.resolveIdentity(pod)
}

// LookupByContainerID resolves a container ID to Pod identity.
func (s *Service) LookupByContainerID(containerID string) events.KubernetesIdentity {
	if containerID == "" {
		return events.KubernetesIdentity{}
	}

	pod, err := s.cache.ResolveByContainerID(containerID)
	if err != nil {
		return events.KubernetesIdentity{}
	}
	return s.resolveIdentity(pod)
}

// LookupByIP resolves a Pod IP at an observation time.
//
// The time argument is load-bearing: an IP is reused across Pods, so resolving
// without the observation time can attribute a flow to the wrong Pod. Passing
// time.Now() for a historical event is a correctness bug, not an approximation.
func (s *Service) LookupByIP(ip string, at time.Time) (events.KubernetesIdentity, error) {
	if ip == "" {
		return events.KubernetesIdentity{}, kubernetes.ErrNotFound
	}

	pod, err := s.cache.ResolveByIP(ip, at)
	if err != nil {
		return events.KubernetesIdentity{}, err
	}
	return s.resolveIdentity(pod), nil
}

// ServiceForIP resolves a ClusterIP to its Service.
func (s *Service) ServiceForIP(ip string) (*kubernetes.ServiceInfo, error) {
	if ip == "" {
		return nil, kubernetes.ErrNotFound
	}
	return s.cache.ResolveServiceByIP(ip)
}

// ServiceBackingPods completes the PLAN.md §10.4 chain: ClusterIP -> Service ->
// EndpointSlice -> Pod UIDs.
func (s *Service) ServiceBackingPods(namespace, name string) []string {
	return s.cache.ServiceBackingPods(namespace, name)
}

// Synced reports whether the informer has completed its initial sync.
//
// Until it has, a lookup miss means "not yet seen", not "does not exist".
// Consumers must not treat misses as authoritative before this is true.
func (s *Service) Synced() bool {
	return s.enricher.Stats().Synced
}

// Stats returns the underlying cache and watcher counters.
func (s *Service) Stats() Stats {
	es := s.enricher.Stats()

	s.subMu.Lock()
	subs := len(s.subscribers)
	s.subMu.Unlock()

	return Stats{
		Pods:            es.Cache.Pods,
		Containers:      es.Cache.Containers,
		IPBindings:      es.Cache.IPBindings,
		Services:        es.Cache.Services,
		EndpointSlices:  es.Cache.EndpointSlices,
		Workloads:       es.Cache.Workloads,
		PodEvents:       es.Cache.PodEvents,
		IPAmbiguous:     es.Cache.IPAmbiguous,
		IPNotFound:      es.Cache.IPNotFound,
		OwnerUnresolved: es.Cache.OwnerUnresolved,
		Evictions:       es.Cache.Evictions,
		Synced:          es.Synced,
		LastSynced:      es.LastSynced,
		Subscribers:     subs,
	}
}

// Stats is the service's counter snapshot.
type Stats struct {
	Pods            int       `json:"pods"`
	Containers      int       `json:"containers"`
	IPBindings      int       `json:"ipBindings"`
	Services        int       `json:"services"`
	EndpointSlices  int       `json:"endpointSlices"`
	Workloads       int       `json:"workloads"`
	PodEvents       uint64    `json:"podEvents"`
	IPAmbiguous     uint64    `json:"ipAmbiguous"`
	IPNotFound      uint64    `json:"ipNotFound"`
	OwnerUnresolved uint64    `json:"ownerUnresolved"`
	Evictions       uint64    `json:"evictions"`
	Synced          bool      `json:"synced"`
	LastSynced      time.Time `json:"lastSynced"`
	Subscribers     int       `json:"subscribers"`
}

// Subscribe returns a change stream and an unsubscribe function.
//
// The ORDER is load-bearing: a consumer must Subscribe FIRST and take its
// Snapshot SECOND. Subscribing first means every change published from that
// instant is queued, and the snapshot's Sequence then tells the consumer which
// of those queued changes are already reflected in it. The reverse order loses
// every change in the gap between the two calls, silently.
//
// It fails when the subscriber cap is reached. A subscriber whose buffer fills
// is DISCONNECTED: the channel is closed so the consumer sees the gap and
// resyncs, rather than silently missing a deletion and keeping a stale entity
// forever.
func (s *Service) Subscribe() (<-chan Change, func(), error) {
	s.subMu.Lock()
	defer s.subMu.Unlock()

	if len(s.subscribers) >= s.cap {
		return nil, nil, fmt.Errorf("subscriber cap reached (%d)", s.cap)
	}

	id := s.nextID
	s.nextID++
	sub := &subscription{ch: make(chan Change, s.buffer)}
	s.subscribers[id] = sub

	cancel := func() {
		s.subMu.Lock()
		defer s.subMu.Unlock()
		if cur, ok := s.subscribers[id]; ok && !cur.closed {
			cur.closed = true
			close(cur.ch)
		}
		delete(s.subscribers, id)
	}

	return sub.ch, cancel, nil
}

// Publish delivers a change to every subscriber.
//
// A subscriber that cannot keep up is disconnected rather than skipped, so a
// gap is visible. This is the same reasoning as the informer drop policy, but
// with a real consequence instead of a silent one.
func (s *Service) Publish(c Change) {
	s.subMu.Lock()
	defer s.subMu.Unlock()

	s.seq++
	c.Sequence = s.seq
	if c.At.IsZero() {
		c.At = time.Now()
	}

	for id, sub := range s.subscribers {
		if sub.closed {
			continue
		}
		select {
		case sub.ch <- c:
		default:
			// Buffer full. Disconnect so the consumer resyncs rather than
			// silently missing a deletion.
			sub.closed = true
			close(sub.ch)
			delete(s.subscribers, id)
			s.log.Warn().
				Str("kind", c.Kind).
				Str("key", c.Key).
				Msg("change subscriber fell behind; disconnected so it resyncs")
		}
	}
}

// OnChange implements kubernetes.ChangeObserver.
//
// It is the only producer of the change stream. It must not block: it runs on
// the enricher's watch goroutine, so a slow subscriber is handled by the
// disconnect policy in Publish rather than by stalling the watches.
func (s *Service) OnChange(kc kubernetes.Change) {
	c := Change{
		Kind:    string(kc.Kind),
		Deleted: kc.Deleted,
		At:      kc.At,
	}

	switch {
	case kc.Pod != nil:
		c.UID = kc.Pod.UID
		c.Identity = s.resolveIdentity(kc.Pod)
		// Copied so a consumer cannot alias, and mutated, the cache's own
		// record through the pointer.
		pod := *kc.Pod
		c.Pod = &pod
	case kc.Service != nil:
		c.Key = kc.Service.Namespace + "/" + kc.Service.Name
		svc := *kc.Service
		c.Service = &svc
	case kc.Endpoint != nil:
		c.Key = kc.Endpoint.Namespace + "/" + kc.Endpoint.Name
		ep := *kc.Endpoint
		c.Endpoint = &ep
	default:
		// Nothing to carry. Emitting an empty frame would tell a consumer to
		// reconcile an entity it cannot identify.
		return
	}

	s.Publish(c)
}

// Snapshot returns the full current state.
//
// It is taken under the same lock that assigns change sequences, so the
// Sequence it reports is consistent with the changes a subscriber may already
// have queued: applying every change with a higher sequence to this snapshot
// cannot miss or double-apply one.
func (s *Service) Snapshot() Snapshot {
	s.subMu.Lock()
	seq := s.seq
	s.subMu.Unlock()

	pods := s.cache.Pods()
	ids := make([]events.KubernetesIdentity, 0, len(pods))
	for i := range pods {
		// Through the ENRICHER, not the cache.
		//
		// ToKubernetesIdentity walks only what the cache already holds, which
		// stops at the ReplicaSet because the controller objects are fetched
		// lazily by the enricher's getter rather than watched. The snapshot is
		// where a consumer learns each pod's controller, so routing it here
		// leaves every consumer grouping by ReplicaSet and labelling workloads
		// with a hash suffix -- the exact defect the WORKLOAD view exists to
		// avoid.
		ids = append(ids, s.resolveIdentity(&pods[i]))
	}

	return Snapshot{
		Sequence:   seq,
		Synced:     s.Synced(),
		Pods:       pods,
		Identities: ids,
		Services:   s.cache.Services(),
		Endpoints:  s.cache.EndpointSlices(),
		At:         time.Now(),
	}
}
