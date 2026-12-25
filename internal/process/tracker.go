// SPDX-License-Identifier: Apache-2.0

package process

import (
	"errors"
	"sync"
	"time"

	"github.com/raihankhan/kubelium/internal/events"
)

// Key identifies a process across PID reuse.
//
// PID alone is NOT an identity (PLAN.md §3.3): the kernel reuses PIDs, so a
// stale PID can resolve to an entirely different process. StartBoottime is
// group_leader->start_boottime, which matches /proc/<pid>/stat field 22 in
// clock ticks (docs/IMPLEMENTATION_PLAN.md §2.10).
type Key struct {
	PID           uint32
	StartBoottime uint64
}

// Entry is a resolved process identity plus its cache metadata.
type Entry struct {
	Identity events.ProcessIdentity

	// FirstSeen and LastSeen bound the entry's observed lifetime.
	FirstSeen time.Time
	LastSeen  time.Time

	// Exited is set when a process exit was observed. The entry is RETAINED
	// rather than deleted, because a socket it opened may still be
	// mid-correlation and a late state event must still resolve (PLAN.md §6.5).
	Exited   bool
	ExitedAt time.Time
}

// Tracker resolves process identity with a bounded, PID-reuse-safe cache.
//
// It is safe for concurrent use: the ring-buffer reader and the enrichment path
// may both touch it.
type Tracker struct {
	mu sync.RWMutex

	fs    *ProcFS
	now   func() time.Time
	cache map[Key]*Entry

	// maxEntries bounds the cache. When exceeded, the least-recently-seen
	// entries are evicted. Bounded growth is a hard requirement (PLAN.md §22).
	maxEntries int

	// ttl is how long an exited entry is retained before becoming eligible for
	// eviction. It must exceed the correlation window so late state events can
	// still be attributed.
	ttl time.Duration

	// Counters, exposed via the health surface.
	lookups       uint64
	hits          uint64
	misses        uint64
	pidReuse      uint64
	evictions     uint64
	partial       uint64
	procfsErrors  uint64
	exeUnreadable uint64
}

// TrackerOptions configures a Tracker.
type TrackerOptions struct {
	// MaxEntries bounds the cache. Zero selects a sane default.
	MaxEntries int
	// TTL is how long an exited process is retained. Zero selects a default.
	TTL time.Duration
	// Now is injectable for deterministic tests.
	Now func() time.Time
}

// Default cache bounds.
const (
	DefaultMaxEntries = 32768
	DefaultTTL        = 10 * time.Minute
)

// NewTracker returns a Tracker backed by the given procfs.
func NewTracker(fs *ProcFS, opts TrackerOptions) *Tracker {
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultMaxEntries
	}
	if opts.TTL <= 0 {
		opts.TTL = DefaultTTL
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	return &Tracker{
		fs:         fs,
		now:        opts.Now,
		cache:      make(map[Key]*Entry),
		maxEntries: opts.MaxEntries,
		ttl:        opts.TTL,
	}
}

// Observe records a kernel process-lifecycle event.
//
// Exec refreshes identity. Fork records the child. Exit marks the entry exited
// but deliberately retains it: deleting on exit would turn a still-correlating
// socket into a fabricated "unresolved" identity (PLAN.md §6.5).
func (t *Tracker) Observe(e *events.KernelEvent) {
	if e == nil {
		return
	}

	switch e.Type {
	case events.EventProcExec, events.EventProcFork, events.EventProcExit:
	default:
		return
	}

	// A lifecycle event without a start time cannot be keyed safely. Recording
	// it would risk attributing a later, unrelated process to this entry.
	if e.StartBoot == 0 {
		return
	}

	key := Key{PID: e.PID, StartBoottime: e.StartBoot}
	now := t.now()

	t.mu.Lock()
	defer t.mu.Unlock()

	entry, ok := t.cache[key]
	if !ok {
		entry = &Entry{
			Identity: events.ProcessIdentity{
				PID:           e.PID,
				TGID:          e.TGID,
				StartBoottime: e.StartBoot,
			},
			FirstSeen: now,
		}
		t.cache[key] = entry
	}

	entry.LastSeen = now
	entry.Identity.PPID = e.PPID
	entry.Identity.UID = e.UID
	entry.Identity.GID = e.GID
	entry.Identity.NetnsInum = e.NetnsInum
	if e.Comm != "" {
		entry.Identity.Comm = e.Comm
	}
	if e.Filename != "" {
		entry.Identity.ExePath = e.Filename
	}

	// The kernel event carries a cgroup ID, not a cgroup PATH, and container
	// resolution needs the path (the container ID and Pod UID are encoded in
	// it). Reading procfs on every exec would be wasteful, so the path is
	// resolved lazily on lookup and cached here.
	if entry.Identity.CgroupPath == "" && e.PID != 0 {
		if cg, err := t.fs.ReadCgroup(e.PID); err == nil {
			entry.Identity.CgroupPath = cg
		}
	}

	switch e.Type {
	case events.EventProcExec:
		// Exec is an identity refresh: a new executable replaced the old one.
		entry.Exited = false
		entry.ExitedAt = time.Time{}
	case events.EventProcExit:
		entry.Exited = true
		entry.ExitedAt = now
	}
}

// Resolve returns the identity for a (pid, startBoottime) pair.
//
// The start time is mandatory: without it the result cannot be trusted, and a
// resolution that silently ignored it would risk attributing events to a
// different process that reused the PID.
func (t *Tracker) Resolve(pid uint32, startBoottime uint64) (*events.ProcessIdentity, error) {
	if startBoottime == 0 {
		return nil, errors.New("startBoottime is required: PID alone is not an identity")
	}

	key := Key{PID: pid, StartBoottime: startBoottime}
	now := t.now()

	t.mu.Lock()
	t.lookups++
	entry, cached := t.cache[key]
	if cached {
		t.hits++
		entry.LastSeen = now
		ident := entry.Identity
		t.mu.Unlock()
		return &ident, nil
	}
	t.misses++
	t.mu.Unlock()

	// Cache miss: resolve from procfs, then validate against PID reuse.
	ident, err := t.resolveFromProcFS(pid, startBoottime)
	if err != nil {
		if errors.Is(err, ErrProcessGone) || errors.Is(err, ErrStartTimeMismatch) {
			// Both are expected outcomes, not agent failures: the process may
			// have exited, or the PID may have been reused. Either way the
			// identity is partial, never fabricated.
			t.mu.Lock()
			if errors.Is(err, ErrStartTimeMismatch) {
				t.pidReuse++
			}
			t.partial++
			t.mu.Unlock()
		} else {
			t.mu.Lock()
			t.procfsErrors++
			t.mu.Unlock()
		}
		return ident, err
	}

	t.mu.Lock()
	// Another goroutine may have inserted meanwhile; prefer the existing entry
	// to avoid resurrecting a stale identity.
	if existing, ok := t.cache[key]; ok {
		existing.LastSeen = now
		merged := existing.Identity
		t.mu.Unlock()
		return &merged, nil
	}
	t.cache[key] = &Entry{
		Identity:  *ident,
		FirstSeen: now,
		LastSeen:  now,
	}
	t.evictLocked(now)
	t.mu.Unlock()

	return ident, nil
}

// resolveFromProcFS reads process metadata from procfs.
//
// The start time is validated BEFORE and AFTER collecting metadata. If it
// changed, the PID was reused mid-read and the collected data belongs to a
// different process, so it is discarded (PLAN.md §8.1).
func (t *Tracker) resolveFromProcFS(pid uint32, startBoottime uint64) (*events.ProcessIdentity, error) {
	statBefore, err := t.fs.ReadStat(pid)
	if err != nil {
		return nil, err
	}

	observed := statBefore.StartTimeNS(t.fs.ClockTicks)

	// The kernel reports start_boottime in nanoseconds; procfs reports ticks.
	// Allow a small tolerance because the two are derived from the same value
	// but converted through integer division, which can lose sub-tick
	// precision.
	if !startTimeMatches(observed, startBoottime, t.fs.ClockTicks) {
		return nil, ErrStartTimeMismatch
	}

	ident := &events.ProcessIdentity{
		PID:           pid,
		TGID:          pid,
		PPID:          statBefore.PPID,
		StartBoottime: startBoottime,
		Comm:          statBefore.Comm,
	}

	if exe, err := t.fs.ReadExe(pid); err == nil {
		ident.ExePath = exe
	} else if errors.Is(err, ErrExeUnreadable) {
		// The sensor lacks CAP_SYS_PTRACE. This is an expected privilege
		// boundary, not a failure: comm, cgroup and stat were all readable, so
		// the identity is partial rather than unresolved. Requesting
		// SYS_PTRACE would widen the sensor's privilege for a single optional
		// field.
		t.mu.Lock()
		t.exeUnreadable++
		t.mu.Unlock()
	} else if !errors.Is(err, ErrProcessGone) {
		t.mu.Lock()
		t.procfsErrors++
		t.mu.Unlock()
	}

	if cg, err := t.fs.ReadCgroup(pid); err == nil {
		ident.CgroupPath = cg
	} else if !errors.Is(err, ErrProcessGone) {
		t.mu.Lock()
		t.procfsErrors++
		t.mu.Unlock()
	}

	if inum, err := t.fs.ReadNetnsInum(pid); err == nil {
		ident.NetnsInum = inum
	} else if !errors.Is(err, ErrProcessGone) {
		t.mu.Lock()
		t.procfsErrors++
		t.mu.Unlock()
	}

	// Re-validate after collection: if the start time moved, the PID was reused
	// while we were reading and everything above may describe the wrong process.
	statAfter, err := t.fs.ReadStat(pid)
	if err != nil {
		if errors.Is(err, ErrProcessGone) {
			// The process exited during collection. The identity is partial but
			// was consistent when first read, so it is still usable.
			return ident, nil
		}
		return ident, err
	}

	after := statAfter.StartTimeNS(t.fs.ClockTicks)
	if !startTimeMatches(after, startBoottime, t.fs.ClockTicks) {
		return nil, ErrStartTimeMismatch
	}

	return ident, nil
}

// startTimeMatches compares a procfs-derived start time against the kernel's.
//
// The conversion from nanoseconds to ticks is integer division, so an exact
// comparison would produce false mismatches. One tick of tolerance is
// sufficient: a genuinely reused PID differs by far more than one tick.
func startTimeMatches(procfsNS, kernelNS uint64, clockTicks uint64) bool {
	if clockTicks == 0 {
		return false
	}

	tickNS := 1_000_000_000 / clockTicks
	if tickNS == 0 {
		return false
	}

	diff := procfsNS
	if kernelNS > procfsNS {
		diff = kernelNS - procfsNS
	} else {
		diff = procfsNS - kernelNS
	}

	return diff <= tickNS
}

// evictLocked enforces the cache bound.
//
// Eviction is counted because it is a correctness event, not a housekeeping
// detail: an evicted entry downgrades a later attribution to unresolved.
func (t *Tracker) evictLocked(now time.Time) {
	if len(t.cache) <= t.maxEntries {
		return
	}

	// First pass: drop exited entries past their TTL.
	for k, e := range t.cache {
		if e.Exited && !e.ExitedAt.IsZero() && now.Sub(e.ExitedAt) > t.ttl {
			delete(t.cache, k)
			t.evictions++
		}
	}

	if len(t.cache) <= t.maxEntries {
		return
	}

	// Second pass: drop the least-recently-seen entries until within bound.
	for len(t.cache) > t.maxEntries {
		var oldestKey Key
		var oldest time.Time
		found := false

		for k, e := range t.cache {
			if !found || e.LastSeen.Before(oldest) {
				oldestKey = k
				oldest = e.LastSeen
				found = true
			}
		}

		if !found {
			break
		}
		delete(t.cache, oldestKey)
		t.evictions++
	}
}

// Len returns the current cache size.
func (t *Tracker) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.cache)
}

// Stats is a snapshot of the tracker's counters.
type Stats struct {
	Entries       int    `json:"entries"`
	MaxEntries    int    `json:"maxEntries"`
	Lookups       uint64 `json:"lookups"`
	Hits          uint64 `json:"hits"`
	Misses        uint64 `json:"misses"`
	PIDReuse      uint64 `json:"pidReuseDetections"`
	Evictions     uint64 `json:"evictions"`
	Partial       uint64 `json:"partialResolutions"`
	ProcfsErrors  uint64 `json:"procfsErrors"`
	ExeUnreadable uint64 `json:"exeUnreadable"`
}

// Stats returns a snapshot of the tracker's counters.
func (t *Tracker) Stats() Stats {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return Stats{
		Entries:       len(t.cache),
		MaxEntries:    t.maxEntries,
		Lookups:       t.lookups,
		Hits:          t.hits,
		Misses:        t.misses,
		PIDReuse:      t.pidReuse,
		Evictions:     t.evictions,
		Partial:       t.partial,
		ProcfsErrors:  t.procfsErrors,
		ExeUnreadable: t.exeUnreadable,
	}
}
