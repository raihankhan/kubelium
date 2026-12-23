// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"errors"
	"sync"
	"time"

	"github.com/raihankhan/kubelium/internal/events"
)

// ErrNotFound means no object matched.
var ErrNotFound = errors.New("kubernetes object not found")

// ErrAmbiguous means several candidates matched and no single one can be chosen
// safely.
//
// A Pod is NEVER assigned to an event solely because an IP matches when
// multiple historical candidates exist (PLAN.md §3.4, §10.2).
var ErrAmbiguous = errors.New("ambiguous: multiple kubernetes candidates")

// CacheOptions configures a Cache.
type CacheOptions struct {
	// MaxPods bounds the Pod cache.
	MaxPods int
	// MaxIPHistory bounds retained historical IP mappings.
	MaxIPHistory int
	// Now is injectable for deterministic tests.
	Now func() time.Time
}

// Default bounds.
const (
	DefaultMaxPods      = 10000
	DefaultMaxIPHistory = 50000
	defaultIPEntryTTL   = 24 * time.Hour
)

// Cache maintains node-scoped Kubernetes metadata.
//
// Indexes (PLAN.md §10.2):
//   - by Pod UID (the stable identity)
//   - by container ID
//   - by Pod IP, supporting MULTIPLE candidates and TIME-AWARE resolution
//   - by namespace/name
//
// IP indexes are the dangerous ones: a Pod IP is reused after a Pod is
// rescheduled, so a naive "IP -> Pod" map would attribute a new Pod's traffic
// to the old one. Resolution is therefore time-aware and refuses to guess when
// several candidates overlap.
type Cache struct {
	mu  sync.RWMutex
	now func() time.Time

	maxPods      int
	maxIPHistory int

	byUID        map[string]*PodInfo
	byContainer  map[string]string // container ID -> Pod UID
	byName       map[string]string // namespace/name -> Pod UID
	byIP         map[string][]ipCandidate
	workloads    map[string]*WorkloadInfo // kind/namespace/name
	services     map[string]*ServiceInfo  // namespace/name
	serviceByIP  map[string][]string      // ClusterIP -> namespace/name
	endpoints    map[string]*EndpointInfo // namespace/name
	endpointByIP map[string][]string      // endpoint IP -> namespace/name

	// Counters for the health surface.
	podEvents       uint64
	ipAmbiguous     uint64
	ipNotFound      uint64
	containerMiss   uint64
	evictions       uint64
	ownerUnresolved uint64
}

// ipCandidate is one historical binding of an IP to a Pod.
type ipCandidate struct {
	podUID string
	// firstSeen and lastSeen bound the period during which this Pod held the IP.
	firstSeen time.Time
	lastSeen  time.Time
	// deleted marks a binding that ended because the Pod went away.
	deleted bool
}

// NewCache returns an empty Cache.
func NewCache(opts CacheOptions) *Cache {
	if opts.MaxPods <= 0 {
		opts.MaxPods = DefaultMaxPods
	}
	if opts.MaxIPHistory <= 0 {
		opts.MaxIPHistory = DefaultMaxIPHistory
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	return &Cache{
		now:          opts.Now,
		maxPods:      opts.MaxPods,
		maxIPHistory: opts.MaxIPHistory,
		byUID:        make(map[string]*PodInfo),
		byContainer:  make(map[string]string),
		byName:       make(map[string]string),
		byIP:         make(map[string][]ipCandidate),
		workloads:    make(map[string]*WorkloadInfo),
		services:     make(map[string]*ServiceInfo),
		serviceByIP:  make(map[string][]string),
		endpoints:    make(map[string]*EndpointInfo),
		endpointByIP: make(map[string][]string),
	}
}

// UpsertPod records or updates a Pod.
func (c *Cache) UpsertPod(p PodInfo) {
	if p.UID == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	p.ObservedAt = now
	c.podEvents++

	existing, ok := c.byUID[p.UID]
	if ok {
		// Preserve the historical IP binding's firstSeen so a refreshed record
		// does not look like a brand-new IP assignment.
		p.StartTime = existing.StartTime
	} else {
		if p.StartTime.IsZero() {
			p.StartTime = now
		}
	}

	c.byUID[p.UID] = &p
	c.byName[p.Namespace+"/"+p.Name] = p.UID

	// Container index. The runtime prefix is stripped so a cgroup-derived ID
	// matches the Pod status's "containerd://<id>" form.
	for _, cs := range p.Containers {
		if id := normalizeContainerID(cs.ID); id != "" {
			c.byContainer[id] = p.UID
		}
	}

	if p.PodIP != "" {
		c.recordIPLocked(p.PodIP, p.UID, now, false)
	}
	if p.HostIP != "" {
		// HostIP is the NODE address, not a Pod address. It is deliberately NOT
		// indexed as a Pod IP: attributing node traffic to a Pod that happens to
		// share the node IP would be wrong.
		_ = p.HostIP
	}

	c.enforceBoundsLocked(now)
}

// DeletePod marks a Pod as gone while RETAINING its historical IP mapping.
//
// Retention is required: a flow observed slightly after a Pod disappears must
// still resolve to the Pod that actually owned the address
// (PLAN.md §10.2, §6).
func (c *Cache) DeletePod(uid string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	p, ok := c.byUID[uid]
	if !ok {
		return
	}

	p.Deleted = true
	p.ObservedAt = c.now()

	if p.PodIP != "" {
		c.recordIPLocked(p.PodIP, uid, c.now(), true)
	}

	// The Pod record is retained so a late event can still resolve; it is
	// evicted only when the cache bound requires it.
}

// recordIPLocked updates the IP history.
func (c *Cache) recordIPLocked(ip, uid string, now time.Time, deleted bool) {
	cands := c.byIP[ip]

	for i := range cands {
		if cands[i].podUID == uid {
			cands[i].lastSeen = now
			if deleted {
				cands[i].deleted = true
			}
			c.byIP[ip] = cands
			return
		}
	}

	cands = append(cands, ipCandidate{
		podUID:    uid,
		firstSeen: now,
		lastSeen:  now,
		deleted:   deleted,
	})

	c.byIP[ip] = cands
}

// ResolveByPodUID returns a Pod by its UID.
func (c *Cache) ResolveByPodUID(uid string) (*PodInfo, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	p, ok := c.byUID[uid]
	if !ok {
		return nil, ErrNotFound
	}

	out := *p
	return &out, nil
}

// ResolveByContainerID returns the Pod that owns a container.
//
// The container ID is normalised so a cgroup-derived bare ID matches the Pod
// status's prefixed form.
func (c *Cache) ResolveByContainerID(containerID string) (*PodInfo, error) {
	id := normalizeContainerID(containerID)
	if id == "" {
		return nil, ErrNotFound
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	uid, ok := c.byContainer[id]
	if !ok {
		c.containerMiss++
		return nil, ErrNotFound
	}

	p, ok := c.byUID[uid]
	if !ok {
		return nil, ErrNotFound
	}

	out := *p
	return &out, nil
}

// ResolveByIP resolves a Pod IP to a Pod, time-aware.
//
// This is the dangerous lookup. An IP is reused after a Pod is rescheduled, so:
//   - A single live candidate resolves.
//   - A single HISTORICAL candidate resolves when the observation falls inside
//     its window, which is what lets a flow observed just after a Pod died
//     still attribute correctly.
//   - Multiple overlapping candidates return ErrAmbiguous. The sensor must not
//     guess (PLAN.md §3.4).
func (c *Cache) ResolveByIP(ip string, at time.Time) (*PodInfo, error) {
	// A full Lock, not RLock: the ambiguity and miss counters are written here,
	// and writing under a read lock is a data race.
	c.mu.Lock()
	defer c.mu.Unlock()

	cands, ok := c.byIP[ip]
	if !ok || len(cands) == 0 {
		c.ipNotFound++
		return nil, ErrNotFound
	}

	if at.IsZero() {
		at = c.now()
	}

	// Candidates whose ownership window contains the observation.
	var live []ipCandidate
	var historical []ipCandidate

	for _, cand := range cands {
		if at.Before(cand.firstSeen) {
			continue
		}
		// A binding that ended before the observation cannot be responsible.
		if cand.deleted && at.After(cand.lastSeen) {
			historical = append(historical, cand)
			continue
		}
		if !cand.deleted {
			live = append(live, cand)
		} else {
			historical = append(historical, cand)
		}
	}

	switch {
	case len(live) == 1:
		return c.podByUIDLocked(live[0].podUID)

	case len(live) > 1:
		// Two live Pods claiming one IP means the cache is inconsistent, which
		// must never be resolved by picking one.
		c.ipAmbiguous++
		return nil, ErrAmbiguous

	case len(historical) == 1:
		return c.podByUIDLocked(historical[0].podUID)

	case len(historical) > 1:
		c.ipAmbiguous++
		return nil, ErrAmbiguous
	}

	c.ipNotFound++
	return nil, ErrNotFound
}

func (c *Cache) podByUIDLocked(uid string) (*PodInfo, error) {
	p, ok := c.byUID[uid]
	if !ok {
		return nil, ErrNotFound
	}
	out := *p
	return &out, nil
}

// ResolveByName returns a Pod by namespace and name.
func (c *Cache) ResolveByName(namespace, name string) (*PodInfo, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	uid, ok := c.byName[namespace+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}

	return c.podByUIDLocked(uid)
}

// UpsertWorkload records a controller object.
func (c *Cache) UpsertWorkload(w WorkloadInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := w.Kind + "/" + w.Namespace + "/" + w.Name
	c.workloads[key] = &w
}

// UpsertService records a Service.
func (c *Cache) UpsertService(s ServiceInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := s.Namespace + "/" + s.Name
	c.services[key] = &s

	ips := s.ClusterIPs
	if len(ips) == 0 && s.ClusterIP != "" {
		ips = []string{s.ClusterIP}
	}

	for _, ip := range ips {
		if ip == "" || ip == "None" {
			// A headless Service has no ClusterIP; attributing it by IP would be
			// wrong.
			continue
		}
		if !contains(c.serviceByIP[ip], key) {
			c.serviceByIP[ip] = append(c.serviceByIP[ip], key)
		}
	}
}

// UpsertEndpointSlice records an EndpointSlice.
func (c *Cache) UpsertEndpointSlice(e EndpointInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := e.Namespace + "/" + e.Name
	c.endpoints[key] = &e

	for _, ip := range e.Addresses {
		if ip == "" {
			continue
		}
		if !contains(c.endpointByIP[ip], key) {
			c.endpointByIP[ip] = append(c.endpointByIP[ip], key)
		}
	}
}

// ResolveServiceByIP returns the Service backing an IP.
//
// An IP may belong to several Services (for example a shared ClusterIP is not
// possible, but a Service and an EndpointSlice can overlap), so ambiguity is
// reported rather than guessed.
func (c *Cache) ResolveServiceByIP(ip string) (*ServiceInfo, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	keys, ok := c.serviceByIP[ip]
	if !ok || len(keys) == 0 {
		return nil, ErrNotFound
	}
	if len(keys) > 1 {
		return nil, ErrAmbiguous
	}

	s, ok := c.services[keys[0]]
	if !ok {
		return nil, ErrNotFound
	}

	out := *s
	return &out, nil
}

// ResolveOwnerChain walks a Pod's ownerReferences to the top-level workload.
//
// Pod -> ReplicaSet -> Deployment is the common chain; StatefulSet, DaemonSet
// and Job -> CronJob are also supported. A Pod with no controller owner is
// returned as-is: not every Pod has one (PLAN.md §10.3).
func (c *Cache) ResolveOwnerChain(pod *PodInfo) (kind, name string) {
	if pod == nil {
		return "", ""
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.resolveOwnerChainLocked(pod)
}

// resolveOwnerChainLocked walks the owner chain. The caller must hold c.mu.
func (c *Cache) resolveOwnerChainLocked(pod *PodInfo) (kind, name string) {
	// A Pod with no controller owner is a bare Pod.
	owner := controllerOf(pod.Owners)
	if owner == nil {
		return "Pod", pod.Name
	}

	kind, name = owner.Kind, owner.Name

	// Walk up at most a few levels. A cycle or an unexpectedly deep chain must
	// not loop forever.
	const maxDepth = 5

	for depth := 0; depth < maxDepth; depth++ {
		key := kind + "/" + pod.Namespace + "/" + name
		w, ok := c.workloads[key]
		if !ok {
			// The controller object is not cached. The chain is reported as far
			// as it is known, which is a partial answer rather than a wrong one.
			c.ownerUnresolved++
			return kind, name
		}

		next := controllerOf(w.Owners)
		if next == nil {
			return kind, name
		}

		kind, name = next.Kind, next.Name
	}

	return kind, name
}

// controllerOf returns the controlling owner reference, if any.
func controllerOf(refs []OwnerRef) *OwnerRef {
	for i := range refs {
		if refs[i].Controller {
			return &refs[i]
		}
	}
	return nil
}

// ToKubernetesIdentity converts a Pod plus its owner chain into the exported
// identity shape.
func (c *Cache) ToKubernetesIdentity(pod *PodInfo) events.KubernetesIdentity {
	if pod == nil {
		return events.KubernetesIdentity{}
	}

	c.mu.Lock()
	kind, name := c.resolveOwnerChainLocked(pod)
	c.mu.Unlock()

	id := events.KubernetesIdentity{
		PodUID:       pod.UID,
		PodName:      pod.Name,
		Namespace:    pod.Namespace,
		NodeName:     pod.NodeName,
		PodIP:        pod.PodIP,
		WorkloadKind: kind,
		WorkloadName: name,
	}

	// Labels are copied rather than aliased, so a caller cannot mutate the cache.
	if len(pod.Labels) > 0 {
		id.Labels = make(map[string]string, len(pod.Labels))
		for k, v := range pod.Labels {
			id.Labels[k] = v
		}
	}

	return id
}

// enforceBoundsLocked keeps the cache within its limits.
func (c *Cache) enforceBoundsLocked(now time.Time) {
	if len(c.byUID) > c.maxPods {
		// Evict deleted Pods first: they are the least likely to be needed.
		for uid, p := range c.byUID {
			if len(c.byUID) <= c.maxPods {
				break
			}
			if p.Deleted {
				delete(c.byUID, uid)
				c.evictions++
			}
		}
	}

	// Bound the IP history and drop entries far past their usefulness.
	total := 0
	for _, cands := range c.byIP {
		total += len(cands)
	}

	if total > c.maxIPHistory {
		for ip, cands := range c.byIP {
			kept := cands[:0]
			for _, cand := range cands {
				if now.Sub(cand.lastSeen) <= defaultIPEntryTTL {
					kept = append(kept, cand)
				} else {
					c.evictions++
				}
			}
			if len(kept) == 0 {
				delete(c.byIP, ip)
			} else {
				c.byIP[ip] = kept
			}
		}
	}
}

// CacheStats is a snapshot of cache counters.
type CacheStats struct {
	Pods            int    `json:"pods"`
	Containers      int    `json:"containers"`
	IPBindings      int    `json:"ipBindings"`
	Services        int    `json:"services"`
	EndpointSlices  int    `json:"endpointSlices"`
	Workloads       int    `json:"workloads"`
	PodEvents       uint64 `json:"podEvents"`
	IPAmbiguous     uint64 `json:"ipAmbiguous"`
	IPNotFound      uint64 `json:"ipNotFound"`
	ContainerMisses uint64 `json:"containerMisses"`
	Evictions       uint64 `json:"evictions"`
	OwnerUnresolved uint64 `json:"ownerUnresolved"`
}

// Stats returns a snapshot of the cache's counters.
func (c *Cache) Stats() CacheStats {
	c.mu.RLock()
	defer c.mu.RUnlock()

	ipCount := 0
	for _, cands := range c.byIP {
		ipCount += len(cands)
	}

	return CacheStats{
		Pods:            len(c.byUID),
		Containers:      len(c.byContainer),
		IPBindings:      ipCount,
		Services:        len(c.services),
		EndpointSlices:  len(c.endpoints),
		Workloads:       len(c.workloads),
		PodEvents:       c.podEvents,
		IPAmbiguous:     c.ipAmbiguous,
		IPNotFound:      c.ipNotFound,
		ContainerMisses: c.containerMiss,
		Evictions:       c.evictions,
		OwnerUnresolved: c.ownerUnresolved,
	}
}

// normalizeContainerID strips a runtime scheme prefix from a container ID.
//
// The Pod status reports "containerd://<64hex>" while a cgroup path yields the
// bare ID. Both must normalise to the same key or the join silently fails.
func normalizeContainerID(id string) string {
	if id == "" {
		return ""
	}

	for _, prefix := range []string{
		"containerd://", "cri-o://", "docker://", "cri-containerd://",
	} {
		if len(id) > len(prefix) && id[:len(prefix)] == prefix {
			return id[len(prefix):]
		}
	}

	return id
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
