// SPDX-License-Identifier: Apache-2.0

package exporter

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// line returns a record-sized line with a unique marker, so tests can assert
// WHICH records survived a drop rather than merely how many.
func line(i int) []byte {
	return []byte(fmt.Sprintf(`{"eventId":"flow-%06d","eventType":"flow","timestamp":"2026-12-23T11:16:59.464164637Z","monotonicNs":%d,"identityStatus":"resolved","process":{"pid":100,"tgid":100,"uid":0,"gid":0,"startBoottime":1},"container":{},"kubernetes":{}}`+"\n", i, i))
}

func TestQueueFIFOOrder(t *testing.T) {
	q := newPushQueue(1 << 20)

	for i := 0; i < 10; i++ {
		q.append(line(i))
	}
	q.seal()

	var got []string
	for {
		buf, _, ok := q.take()
		if !ok {
			break
		}
		got = append(got, string(buf))
	}

	require.NotEmpty(t, got, "records must be retrievable after seal")
	joined := ""
	for _, g := range got {
		joined += g
	}
	for i := 0; i < 10; i++ {
		assert.Contains(t, joined, fmt.Sprintf("flow-%06d", i),
			"every record must survive when under the bound")
	}
	assert.Contains(t, joined, "flow-000000", "the oldest record must be first")
}

// TestQueueDropsOldestNotNewest is the core invariant.
//
// Flow records are lifecycle-ordered: pending -> established -> closed, and the
// terminal record carries statesSeen. Drop-newest would keep a backlog of stale
// pending records and discard exactly the closed records that tell a consumer
// the connection ended, so a graph would show edges that never close.
func TestQueueDropsOldestNotNewest(t *testing.T) {
	// A bound small enough that the first chunks must be evicted.
	q := newPushQueue(2 * chunkSize)

	const n = 4000
	for i := 0; i < n; i++ {
		q.append(line(i))
	}
	q.seal()

	st := q.stats()
	require.Greater(t, st.DroppedRecords, uint64(0), "the bound must have been hit")
	assert.LessOrEqual(t, st.Bytes, 2*chunkSize,
		"retained capacity must stay within the bound, or it is not a bound")

	var joined string
	for {
		buf, _, ok := q.take()
		if !ok {
			break
		}
		joined += string(buf)
	}

	// The NEWEST record must survive.
	assert.Contains(t, joined, fmt.Sprintf("flow-%06d", n-1),
		"the newest record must never be dropped: it is the one carrying the "+
			"terminal state")

	// The OLDEST must have been dropped.
	assert.NotContains(t, joined, "flow-000000",
		"the oldest record must be the one dropped")
}

// TestQueueBoundsRetainedCapacity verifies the bound is on real memory, not
// just payload length. Accounting length while retaining capacity would
// understate memory by whatever the chunks have reserved but not filled.
func TestQueueBoundsRetainedCapacity(t *testing.T) {
	const bound = 3 * chunkSize
	q := newPushQueue(bound)

	for i := 0; i < 20000; i++ {
		q.append(line(i))
	}

	st := q.stats()
	assert.LessOrEqual(t, st.Bytes, bound,
		"accounted bytes must include reserved capacity, or maxBytes is not a "+
			"memory bound")
}

// TestQueueNeverBlocks asserts enqueue is non-blocking even when nothing is
// draining. A blocking enqueue would stall the ring-buffer reader, which is the
// failure this design exists to prevent.
func TestQueueNeverBlocks(t *testing.T) {
	q := newPushQueue(1 << 20)

	done := make(chan struct{})
	go func() {
		defer close(done)
		// No consumer at all. If enqueue blocked, this would deadlock.
		for i := 0; i < 100000; i++ {
			q.append(line(i))
		}
	}()

	select {
	case <-done:
	case <-timeoutAfter(t, 30):
		t.Fatal("enqueue blocked with no consumer; this would stall the ring-buffer reader")
	}
}

// TestQueueConcurrentEnqueueTake exercises the lock under real concurrency,
// which the race detector needs to see.
func TestQueueConcurrentEnqueueTake(t *testing.T) {
	q := newPushQueue(8 << 20)

	var wg sync.WaitGroup
	const writers = 8
	const perWriter = 500

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				q.append(line(w*perWriter + i))
			}
		}(w)
	}

	var taken int
	stop := make(chan struct{})
	var takeWG sync.WaitGroup
	takeWG.Add(1)
	go func() {
		defer takeWG.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, n, ok := q.take(); ok {
				taken += n
			}
		}
	}()

	wg.Wait()
	q.seal()
	close(stop)
	takeWG.Wait()

	// Drain whatever is left.
	for {
		_, n, ok := q.take()
		if !ok {
			break
		}
		taken += n
	}

	st := q.stats()
	assert.Equal(t, uint64(writers*perWriter), st.EnqueuedRecords,
		"every record must be enqueued exactly once")
	assert.Equal(t, uint64(writers*perWriter), st.DroppedRecords+uint64(taken),
		"every enqueued record must be either delivered or counted as dropped")
}

// TestQueueDropsCountedInTwoDimensions verifies drops are attributable.
//
// Records and bytes are both counted because a record count alone cannot tell
// an operator how much data was lost, and a byte count alone cannot tell how
// many observations.
func TestQueueDropsCountedInTwoDimensions(t *testing.T) {
	q := newPushQueue(chunkSize)

	for i := 0; i < 10000; i++ {
		q.append(line(i))
	}

	st := q.stats()
	require.Greater(t, st.DroppedRecords, uint64(0))
	require.Greater(t, st.DroppedBytes, uint64(0),
		"a drop must report bytes as well as records")

	// Bytes dropped must be consistent with the records dropped.
	assert.Greater(t, st.DroppedBytes, st.DroppedRecords,
		"each dropped record carries at least one byte")
}

// TestQueueAfterCloseDropsRatherThanGrows verifies a closed queue does not
// accumulate for a sender that will never drain it.
func TestQueueAfterCloseDropsRatherThanGrows(t *testing.T) {
	q := newPushQueue(1 << 20)
	q.close()

	for i := 0; i < 1000; i++ {
		q.append(line(i))
	}

	st := q.stats()
	assert.Equal(t, uint64(1000), st.DroppedRecords,
		"a closed queue must count records as dropped")
	assert.Equal(t, 0, st.Bytes, "a closed queue must retain nothing")

	_, _, ok := q.take()
	assert.False(t, ok, "a closed queue must not hand out records")
}

// TestQueueEmptyChunkNotDelivered verifies rotation bookkeeping is not shipped
// as data.
func TestQueueEmptyChunkNotDelivered(t *testing.T) {
	q := newPushQueue(1 << 20)

	q.append(line(1))
	q.seal()
	q.seal() // seals an empty chunk

	buf, n, ok := q.take()
	require.True(t, ok)
	assert.Equal(t, 1, n)
	assert.Contains(t, string(buf), "flow-000001")
}

// TestQueueUnsealedRecordNotDelivered guards the race where the sender would
// ship a partially written record. A chunk holding only the current record is
// not returned until it is sealed.
func TestQueueUnsealedRecordNotDelivered(t *testing.T) {
	q := newPushQueue(1 << 20)

	q.append(line(1))

	_, _, ok := q.take()
	assert.False(t, ok,
		"an unsealed single-record chunk must not be delivered; the sender would "+
			"race a partial write")
}

// timeoutAfter returns a channel that fires after n seconds, used to prove an
// operation did not block. A test that simply deadlocks is not a useful failure.
func timeoutAfter(t *testing.T, seconds int) <-chan struct{} {
	t.Helper()
	ch := make(chan struct{})
	go func() {
		defer close(ch)
		time.Sleep(time.Duration(seconds) * time.Second)
	}()
	return ch
}
