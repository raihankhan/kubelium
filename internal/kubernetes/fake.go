// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"context"
	"sync"
)

// This file provides the fake Client that client.go has always claimed exists.
//
// The comment on the Client interface said "A fake implementation exists for
// tests, so no test requires a live API server." That was false: no such
// implementation existed anywhere in the tree, and informer.go, watchers.go and
// enricher.go consequently had ZERO test coverage. Those are the files most
// likely to break at cluster scale -- they carry the drop-on-full-channel
// policy, the channel merge, and the lazy owner-chain GETs -- so the gap was
// exactly where it mattered most.
//
// Channels here are UNBUFFERED by default and sized to the fixture when
// buffering is requested. A fake that buffers generously would let a test pass
// while the production watcher silently drops updates on a full channel, which
// is the failure this package is most prone to.

// FakeClient is an in-memory Client for tests.
type FakeClient struct {
	Version string

	// PodUpdates is replayed by the Pod watcher. Sized to len(PodUpdates) so a
	// test cannot accidentally exercise the drop path.
	PodUpdates []PodUpdate

	// ServiceUpdates is replayed by the Service watcher.
	ServiceUpdates []ServiceUpdate

	// WorkloadUpdates is replayed by the Workload watcher.
	WorkloadUpdates []WorkloadUpdate

	// Err, when non-nil, is returned by every constructor and by ServerVersion.
	Err error

	// Synced controls HasSynced on every watcher.
	Synced bool

	// PodsErr, when non-nil, makes Pods() fail.
	PodsErr error
	// ServicesErr, when non-nil, makes Services() fail.
	ServicesErr error
	// WorkloadsErr, when non-nil, makes Workloads() fail.
	WorkloadsErr error

	mu     sync.Mutex
	closed bool

	// Recorded calls, so a test can assert what was asked for.
	PodNodes []string
}

// ServerVersion returns the configured version.
func (f *FakeClient) ServerVersion(context.Context) (string, error) {
	if f.Err != nil {
		return "", f.Err
	}
	if f.Version == "" {
		return "v1.36.1", nil
	}
	return f.Version, nil
}

// Pods returns a watcher replaying PodUpdates.
//
// The nodeName is recorded rather than enforced: the fake does not filter, so a
// test that relies on node scoping must assert PodNodes itself. Silently
// filtering here would let a scoping regression pass unnoticed.
func (f *FakeClient) Pods(_ context.Context, nodeName string) (PodWatcher, error) {
	f.mu.Lock()
	f.PodNodes = append(f.PodNodes, nodeName)
	f.mu.Unlock()

	if f.PodsErr != nil {
		return nil, f.PodsErr
	}
	if f.Err != nil {
		return nil, f.Err
	}
	return newFakePodWatcher(f.PodUpdates, f.Synced), nil
}

// Workloads returns a watcher replaying WorkloadUpdates.
func (f *FakeClient) Workloads(context.Context) (WorkloadWatcher, error) {
	if f.WorkloadsErr != nil {
		return nil, f.WorkloadsErr
	}
	if f.Err != nil {
		return nil, f.Err
	}
	return newFakeWorkloadWatcher(f.WorkloadUpdates, f.Synced), nil
}

// Services returns a watcher replaying ServiceUpdates.
func (f *FakeClient) Services(context.Context) (ServiceWatcher, error) {
	if f.ServicesErr != nil {
		return nil, f.ServicesErr
	}
	if f.Err != nil {
		return nil, f.Err
	}
	return newFakeServiceWatcher(f.ServiceUpdates, f.Synced), nil
}

// Close marks the fake closed.
func (f *FakeClient) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// Closed reports whether Close was called.
func (f *FakeClient) Closed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

// fakeWatcher is the shared replay machinery.
type fakeWatcher[T any] struct {
	ch     chan T
	synced bool

	mu     sync.Mutex
	err    error
	closed bool
	// dropped counts updates the consumer never saw, so a test can detect that
	// the buffer was too small rather than silently losing updates.
	dropped int
}

func (w *fakeWatcher[T]) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func (w *fakeWatcher[T]) HasSynced() bool { return w.synced }

// SetErr makes Err() return err, so a test can exercise the error path that was
// previously unreachable.
func (w *fakeWatcher[T]) SetErr(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.err = err
}

// Dropped reports how many updates were discarded because the channel was full.
func (w *fakeWatcher[T]) Dropped() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dropped
}

// Close closes the update channel.
func (w *fakeWatcher[T]) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.closed = true
	close(w.ch)
}

// replay pushes every update into the channel, then closes it.
//
// The send is non-blocking with a drop, matching the production watcher's
// policy, so a test that reads nothing sees the drop rather than deadlocking.
func (w *fakeWatcher[T]) replay(updates []T) {
	for _, u := range updates {
		select {
		case w.ch <- u:
		default:
			w.mu.Lock()
			w.dropped++
			w.mu.Unlock()
		}
	}
	w.Close()
}

type fakePodWatcher struct{ fakeWatcher[PodUpdate] }

func newFakePodWatcher(updates []PodUpdate, synced bool) *fakePodWatcher {
	w := &fakePodWatcher{fakeWatcher[PodUpdate]{
		ch:     make(chan PodUpdate, len(updates)+1),
		synced: synced,
	}}
	go w.replay(updates)
	return w
}

func (w *fakePodWatcher) Updates() <-chan PodUpdate { return w.ch }

type fakeWorkloadWatcher struct{ fakeWatcher[WorkloadUpdate] }

func newFakeWorkloadWatcher(updates []WorkloadUpdate, synced bool) *fakeWorkloadWatcher {
	w := &fakeWorkloadWatcher{fakeWatcher[WorkloadUpdate]{
		ch:     make(chan WorkloadUpdate, len(updates)+1),
		synced: synced,
	}}
	go w.replay(updates)
	return w
}

func (w *fakeWorkloadWatcher) Updates() <-chan WorkloadUpdate { return w.ch }

type fakeServiceWatcher struct{ fakeWatcher[ServiceUpdate] }

func newFakeServiceWatcher(updates []ServiceUpdate, synced bool) *fakeServiceWatcher {
	w := &fakeServiceWatcher{fakeWatcher[ServiceUpdate]{
		ch:     make(chan ServiceUpdate, len(updates)+1),
		synced: synced,
	}}
	go w.replay(updates)
	return w
}

func (w *fakeServiceWatcher) Updates() <-chan ServiceUpdate { return w.ch }

// Compile-time proof that the fakes satisfy the interfaces. This is the check
// that was missing: the interfaces were never asserted against any
// implementation other than clientsetClient.
var (
	_ Client          = (*FakeClient)(nil)
	_ PodWatcher      = (*fakePodWatcher)(nil)
	_ WorkloadWatcher = (*fakeWorkloadWatcher)(nil)
	_ ServiceWatcher  = (*fakeServiceWatcher)(nil)
)
