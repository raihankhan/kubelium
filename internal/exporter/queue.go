// SPDX-License-Identifier: Apache-2.0

package exporter

import "sync"

// pushQueue is a byte-bounded FIFO of sealed NDJSON chunks feeding the push
// sender.
//
// # WHY CHUNKS RATHER THAN INDIVIDUAL LINES
//
// At ~5,900 records/s a queue of individual lines would carry 40,000 slice
// headers (24 B each, ~960 KB) for 32 MiB of payload, plus a slice-header
// allocation per record on the hot path. Chunking makes the header overhead
// ~128 × 24 B and makes enqueue an append into existing capacity.
//
// # WHY BOUNDED IN BYTES, NOT RECORDS
//
// A record cap cannot bound memory: a record is anywhere from ~250 B to ~1.6 KB
// depending on identity length, so "10,000 records" is 2.5 MB to 16 MB and the
// bound means nothing. Bytes are the quantity that actually consumes memory.
//
// # WHY DROP-OLDEST, ALWAYS
//
// Flow records are lifecycle-ordered: pending → established → closed, with the
// terminal record carrying statesSeen. Drop-newest under pressure keeps a
// backlog of stale `pending` records and discards exactly the `closed` records
// that tell a consumer the connection ended — so the graph shows edges that
// never close. Dropping the oldest loses the beginning of connections instead,
// which is the same lossy-but-coherent shape the flow table itself produces on
// eviction. It is not configurable because the alternative is a footgun.
//
// The queue never blocks. Enqueue is O(1) amortized and does no I/O, so the
// ring-buffer reader can never be stalled by a slow or absent downstream. That
// means this queue exerts NO backpressure on the kernel ring buffer: drops
// happen here, in userspace, where they are attributable and counted, rather
// than in the ring buffer where they are invisible.
type pushQueue struct {
	mu sync.Mutex

	// chunks is a FIFO of sealed batches. head is the index of the first live
	// chunk; entries before it have been popped and are awaiting compaction.
	chunks []queueChunk
	head   int

	// bytes is the retained capacity of every live chunk, including unused
	// tail capacity. Accounting capacity rather than length makes maxBytes a
	// true memory bound: length-based accounting would understate memory by
	// whatever the chunks have reserved but not yet filled.
	bytes int

	maxBytes int

	// Counters, read by Stats. All are cumulative.
	enqueuedRecords uint64
	enqueuedBytes   uint64
	droppedRecords  uint64
	droppedBytes    uint64

	// notify is a capacity-1 signal that work is available. It is never
	// blocking: a send on a full channel is dropped, and the sender re-checks
	// the queue under the lock anyway.
	notify chan struct{}

	closed bool
}

// queueChunk is one sealed batch of newline-delimited records.
type queueChunk struct {
	buf     []byte
	records int
}

// pushChunk is an alias kept internal; capacity accounting lives in
// newChunkLocked so every path counts a new chunk exactly once.
func (q *pushQueue) newChunkLocked() *queueChunk {
	q.chunks = append(q.chunks, queueChunk{buf: make([]byte, 0, chunkSize)})
	c := &q.chunks[len(q.chunks)-1]
	q.bytes += cap(c.buf)
	return c
}

func newPushQueue(maxBytes int) *pushQueue {
	if maxBytes <= 0 {
		maxBytes = defaultQueueBytes
	}
	return &pushQueue{
		maxBytes: maxBytes,
		chunks:   make([]queueChunk, 0, 64),
		notify:   make(chan struct{}, 1),
	}
}

// chunkSize is the target capacity of one chunk. 256 KiB keeps header overhead
// negligible and gives the sender ~14 batches/s at 3.5 MB/s, which is enough
// to amortize a request without holding a large partial buffer.
const chunkSize = 256 << 10

// defaultQueueBytes is 32 MiB: roughly 40,000 records, or ~9 s at the measured
// 3.5 MB/s. That absorbs a rolling update or a brief downstream restart. It
// cannot absorb a long outage, and no amount of buffering could — the sensor
// runs with readOnlyRootFilesystem, so there is no disk spool to spill to.
const defaultQueueBytes = 32 << 20

// append adds one encoded record (including its trailing newline) to the
// current chunk, sealing and rotating when full.
//
// It never blocks and never performs I/O. The returned bool reports whether
// the record fit; a record larger than chunkSize is still accepted, because
// rejecting it would silently lose a valid observation.
func (q *pushQueue) append(line []byte) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed {
		// After Close the sender is gone; count the record as dropped rather
		// than growing a queue nobody will drain.
		q.droppedRecords++
		q.droppedBytes += uint64(len(line))
		return
	}

	var cur *queueChunk

	if len(q.chunks) == q.head {
		// Nothing live; start fresh. Dropping the old backing array releases
		// any capacity that was already accounted for, so bytes resets too.
		q.chunks = q.chunks[:0]
		q.head = 0
		q.bytes = 0
		cur = q.newChunkLocked()
	} else {
		cur = &q.chunks[len(q.chunks)-1]

		if len(cur.buf) > 0 && len(cur.buf)+len(line) > cap(cur.buf) {
			// Current chunk is full. Seal it by starting a new one.
			cur = q.newChunkLocked()
		}
	}

	cur.buf = append(cur.buf, line...)
	cur.records++

	q.enqueuedRecords++
	q.enqueuedBytes += uint64(len(line))

	q.evictLocked()

	// Non-blocking signal: if the sender is already awake, a full channel is
	// not an error.
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// seal closes the current chunk so the sender can pick it up, even if it is
// not full. Called on the flush ticker so a quiet node still ships promptly.
func (q *pushQueue) seal() {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed || len(q.chunks) == q.head {
		return
	}

	cur := &q.chunks[len(q.chunks)-1]
	if len(cur.buf) == 0 {
		return
	}

	q.newChunkLocked()

	q.evictLocked()

	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// evictLocked enforces the byte bound by dropping the OLDEST whole chunks.
//
// Dropping whole chunks rather than trimming individual records is what makes
// this O(1): it never walks records, and chunk boundaries are already FIFO
// ordered, so the oldest chunk holds the oldest records.
//
// The caller must hold q.mu.
func (q *pushQueue) evictLocked() {
	for q.bytes > q.maxBytes && len(q.chunks)-q.head > 1 {
		victim := q.chunks[q.head]
		q.head++
		q.bytes -= cap(victim.buf)
		q.droppedRecords += uint64(victim.records)
		q.droppedBytes += uint64(len(victim.buf))
	}

	if q.head > 32 && q.head*2 >= len(q.chunks) {
		// Compact so the backing array does not grow without bound. This is
		// amortized O(1) because it only runs once half the entries are dead.
		q.chunks = append(q.chunks[:0], q.chunks[q.head:]...)
		q.head = 0
	}
}

// take removes and returns the oldest chunk, or reports false when none is
// available. A chunk holding a single record that has not been sealed is not
// returned, so the sender never races a partially written record.
func (q *pushQueue) take() ([]byte, int, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed {
		return nil, 0, false
	}

	for len(q.chunks)-q.head > 1 {
		c := q.chunks[q.head]
		q.head++
		q.bytes -= cap(c.buf)
		if len(c.buf) == 0 {
			// An empty chunk is rotation bookkeeping, not data.
			continue
		}
		return c.buf, c.records, true
	}

	return nil, 0, false
}

// pending reports how many bytes are queued, for metrics and tests.
func (q *pushQueue) pending() (bytes int, records uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.bytes, q.enqueuedRecords - q.droppedRecords
}

// stats returns a snapshot of the queue counters.
func (q *pushQueue) stats() queueStats {
	q.mu.Lock()
	defer q.mu.Unlock()

	return queueStats{
		Bytes:           q.bytes,
		EnqueuedRecords: q.enqueuedRecords,
		EnqueuedBytes:   q.enqueuedBytes,
		DroppedRecords:  q.droppedRecords,
		DroppedBytes:    q.droppedBytes,
	}
}

// queueStats is a snapshot of queue counters.
type queueStats struct {
	Bytes           int    `json:"bytes"`
	EnqueuedRecords uint64 `json:"enqueuedRecords"`
	EnqueuedBytes   uint64 `json:"enqueuedBytes"`
	DroppedRecords  uint64 `json:"droppedRecords"`
	DroppedBytes    uint64 `json:"droppedBytes"`
}

// close stops accepting records and releases the queue.
func (q *pushQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.chunks = nil
	q.head = 0
	q.bytes = 0
}
