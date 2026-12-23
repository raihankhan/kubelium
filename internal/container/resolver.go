// SPDX-License-Identifier: Apache-2.0

package container

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/raihankhan/kubelium/internal/events"
)

// ErrNotFound means no container identity could be derived.
var ErrNotFound = errors.New("container identity not found")

// Resolver derives container identity.
//
// The interface is retained so a runtime-backed implementation (containerd
// gRPC) can be added later without changing callers. The shipped
// implementation needs no runtime socket at all.
type Resolver interface {
	// ResolveByID resolves a container by its 64-hex ID.
	ResolveByID(ctx context.Context, containerID string) (*events.ContainerIdentity, error)

	// ResolveByCgroup resolves a container from a cgroup v2 path.
	ResolveByCgroup(ctx context.Context, cgroupPath string) (*events.ContainerIdentity, error)
}

// MetadataSource supplies container name/image/digest, normally from the Pod's
// containerStatuses in the node-scoped informer.
//
// It is an interface so the container package does not depend on the Kubernetes
// package, which would create an import cycle.
type MetadataSource interface {
	// ContainerMetadata returns name, image and digest for a container ID.
	// A miss returns ErrNotFound.
	ContainerMetadata(ctx context.Context, containerID string) (ContainerMetadata, error)
}

// ContainerMetadata is the runtime detail a Pod status provides.
type ContainerMetadata struct {
	Name        string
	Image       string
	ImageDigest string
	PodUID      string
	PodName     string
	Namespace   string
}

// CgroupResolver derives identity from cgroup paths, enriched by a
// MetadataSource.
//
// It is safe for concurrent use.
type CgroupResolver struct {
	meta MetadataSource

	mu    sync.RWMutex
	cache map[string]events.ContainerIdentity

	// Counters for the health surface.
	parsed     uint64
	enriched   uint64
	hostProcs  uint64
	notFound   uint64
	lookupFail uint64
}

// NewCgroupResolver returns a resolver.
//
// meta may be nil, in which case only cgroup-derived fields are populated and
// the identity is reported as partial.
func NewCgroupResolver(meta MetadataSource) *CgroupResolver {
	return &CgroupResolver{
		meta:  meta,
		cache: make(map[string]events.ContainerIdentity),
	}
}

// ResolveByID resolves a container by ID.
func (r *CgroupResolver) ResolveByID(ctx context.Context, containerID string) (*events.ContainerIdentity, error) {
	if containerID == "" {
		return nil, ErrNotFound
	}

	r.mu.RLock()
	cached, ok := r.cache[containerID]
	r.mu.RUnlock()
	if ok {
		return &cached, nil
	}

	id := events.ContainerIdentity{ID: containerID}

	if r.meta == nil {
		return &id, nil
	}

	md, err := r.meta.ContainerMetadata(ctx, containerID)
	if err != nil {
		r.mu.Lock()
		if errors.Is(err, ErrNotFound) {
			r.notFound++
		} else {
			r.lookupFail++
		}
		r.mu.Unlock()
		// A metadata miss leaves the cgroup-derived identity intact, which is
		// a PARTIAL identity rather than a failure (PLAN.md §9).
		return &id, nil
	}

	id.Name = md.Name
	id.Image = md.Image
	id.ImageDigest = md.ImageDigest
	id.PodUID = md.PodUID

	r.mu.Lock()
	r.enriched++
	r.cache[containerID] = id
	r.mu.Unlock()

	return &id, nil
}

// ResolveByCgroup resolves a container from a cgroup v2 path.
func (r *CgroupResolver) ResolveByCgroup(ctx context.Context, cgroupPath string) (*events.ContainerIdentity, error) {
	parsed := ParseCgroupPath(cgroupPath)

	r.mu.Lock()
	r.parsed++
	if !parsed.IsContainer {
		r.hostProcs++
	}
	r.mu.Unlock()

	if !parsed.IsContainer {
		// A host process is not a container. This is an explicit outcome, not a
		// failure: host and container processes must be distinguishable
		// (PLAN.md §9).
		return nil, ErrNotFound
	}

	id := &events.ContainerIdentity{
		ID:      parsed.ContainerID,
		Runtime: parsed.Runtime,
		PodUID:  parsed.PodUID,
	}

	if r.meta == nil {
		return id, nil
	}

	md, err := r.meta.ContainerMetadata(ctx, parsed.ContainerID)
	if err != nil {
		r.mu.Lock()
		if errors.Is(err, ErrNotFound) {
			r.notFound++
		} else {
			r.lookupFail++
		}
		r.mu.Unlock()
		return id, nil
	}

	id.Name = md.Name
	id.Image = md.Image
	id.ImageDigest = md.ImageDigest
	if md.PodUID != "" {
		id.PodUID = md.PodUID
	}

	r.mu.Lock()
	r.enriched++
	r.cache[parsed.ContainerID] = *id
	r.mu.Unlock()

	return id, nil
}

// Forget drops a cached container, called when a Pod or container disappears.
func (r *CgroupResolver) Forget(containerID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cache, containerID)
}

// Stats is a snapshot of resolver counters.
type Stats struct {
	Cached       int    `json:"cached"`
	Parsed       uint64 `json:"parsed"`
	Enriched     uint64 `json:"enriched"`
	HostProcs    uint64 `json:"hostProcesses"`
	NotFound     uint64 `json:"metadataNotFound"`
	LookupFailed uint64 `json:"metadataLookupFailures"`
}

// Stats returns a snapshot of the resolver's counters.
func (r *CgroupResolver) Stats() Stats {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return Stats{
		Cached:       len(r.cache),
		Parsed:       r.parsed,
		Enriched:     r.enriched,
		HostProcs:    r.hostProcs,
		NotFound:     r.notFound,
		LookupFailed: r.lookupFail,
	}
}

// String renders an identity for diagnostics.
func (i Identity) String() string {
	if !i.IsContainer {
		if i.SystemdUnit != "" {
			return fmt.Sprintf("host(%s)", i.SystemdUnit)
		}
		return "host"
	}
	return fmt.Sprintf("container(%s, pod=%s)", shortID(i.ContainerID), shortID(i.PodUID))
}

func shortID(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
