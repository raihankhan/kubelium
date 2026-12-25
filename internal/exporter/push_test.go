// SPDX-License-Identifier: Apache-2.0

package exporter

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/raihankhan/kubelium/internal/events"
)

// collector is a test receiver that records what it was sent.
type collector struct {
	mu      sync.Mutex
	bodies  [][]byte
	headers []http.Header
	status  int

	// stall, when non-nil, blocks the handler until the channel is closed.
	//
	// A plain time.Sleep would hang httptest.Server.Close(), which waits for
	// outstanding requests: a test that models an unresponsive receiver would
	// then hang the whole package rather than failing cleanly.
	stall chan struct{}
}

func (c *collector) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)

		if c.stall != nil {
			select {
			case <-c.stall:
			case <-r.Context().Done():
				return
			}
		}

		c.mu.Lock()
		c.bodies = append(c.bodies, body)
		c.headers = append(c.headers, r.Header.Clone())
		status := c.status
		c.mu.Unlock()

		if status == 0 {
			status = http.StatusAccepted
		}
		w.WriteHeader(status)
	}
}

func (c *collector) lines() []string {
	c.mu.Lock()
	defer c.mu.Unlock()

	var out []string
	for _, b := range c.bodies {
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
		for sc.Scan() {
			if t := sc.Text(); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

func (c *collector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bodies)
}

func testPush(t *testing.T, url string, mutate func(*PushConfig)) *Push {
	t.Helper()
	cfg := PushConfig{
		Endpoint:      url,
		FlushInterval: 20 * time.Millisecond,
		NodeName:      "test-node",
	}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := NewPush(cfg, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// TestPushDeliversRecords is the happy path: records reach the receiver as
// NDJSON, one JSON object per line.
func TestPushDeliversRecords(t *testing.T) {
	c := &collector{}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p := testPush(t, srv.URL, nil)

	for i := 0; i < 50; i++ {
		r := fullRecord()
		r.EventID = "flow-" + itoa(i)
		require.NoError(t, p.Write(r))
	}
	require.NoError(t, p.Flush())

	require.Eventually(t, func() bool {
		return len(c.lines()) >= 50
	}, 5*time.Second, 20*time.Millisecond, "all records must be delivered")

	lines := c.lines()
	require.GreaterOrEqual(t, len(lines), 50)

	for _, l := range lines {
		var v map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &v),
			"every delivered line must be valid JSON: %s", l)
		assert.Equal(t, "flow", v["eventType"])
	}
}

// TestPushSendsNodeHeader verifies the node name travels out of band, so the
// receiver can attribute records without parsing them and a misconfigured
// sensor is obvious.
func TestPushSendsNodeHeader(t *testing.T) {
	c := &collector{}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p := testPush(t, srv.URL, nil)
	require.NoError(t, p.Write(fullRecord()))
	require.NoError(t, p.Flush())

	require.Eventually(t, func() bool { return c.count() > 0 },
		5*time.Second, 20*time.Millisecond)

	c.mu.Lock()
	defer c.mu.Unlock()
	require.NotEmpty(t, c.headers)
	assert.Equal(t, "test-node", c.headers[0].Get("X-Kubelium-Node"))
	assert.Equal(t, "application/x-ndjson", c.headers[0].Get("Content-Type"))
}

// TestPushWriteNeverBlocksOnStalledReceiver is the central guarantee.
//
// Write() runs on the ring-buffer reader goroutine. If it blocked on a slow
// receiver, the kernel ring buffer would fill and drop events invisibly. A
// receiver that never responds must therefore not stop Write() from returning.
func TestPushWriteNeverBlocksOnStalledReceiver(t *testing.T) {
	// A receiver that never responds. The stall is released on cleanup so
	// httptest.Server.Close() does not wait on it.
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	c := &collector{stall: release}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p := testPush(t, srv.URL, func(cfg *PushConfig) {
		cfg.RequestTimeout = time.Second
		// A small bound, so 20,000 records (~13 MB) exceed it and drops occur.
		// The default 32 MiB would absorb them all and the drop assertion
		// below would be vacuous.
		cfg.QueueBytes = 2 << 20
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20000; i++ {
			r := fullRecord()
			r.EventID = "flow-" + itoa(i)
			if err := p.Write(r); err != nil {
				t.Errorf("Write returned an error: %v", err)
				return
			}
		}
	}()

	select {
	case <-done:
	case <-timeoutAfter(t, 20):
		t.Fatal("Write blocked against a stalled receiver; this would stall the " +
			"ring-buffer reader and cause silent kernel-side drops")
	}

	// Drops must be counted, not silent.
	st := p.PushStats()
	assert.Greater(t, st.Enqueued, uint64(0))
	assert.Greater(t, st.Queue.DroppedRecords, uint64(0),
		"a stalled receiver must produce counted drops, not silent loss")
}

// TestPushDropsAreCountedNotSilent verifies the queue bound is enforced and the
// loss is attributable.
func TestPushDropsAreCountedNotSilent(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	c := &collector{stall: release}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p := testPush(t, srv.URL, func(cfg *PushConfig) {
		cfg.QueueBytes = 512 << 10 // small, so drops happen fast
		cfg.RequestTimeout = time.Second
	})

	for i := 0; i < 5000; i++ {
		r := fullRecord()
		r.EventID = "flow-" + itoa(i)
		require.NoError(t, p.Write(r))
	}

	st := p.PushStats()
	assert.Greater(t, st.Queue.DroppedRecords, uint64(0),
		"an unreachable receiver must produce counted drops")
	assert.Greater(t, st.Queue.DroppedBytes, uint64(0),
		"drops must be counted in bytes as well as records")
	assert.LessOrEqual(t, st.Queue.Bytes, 512<<10,
		"retained bytes must stay within the bound")
}

// TestPushCountsPermanentRejection verifies a 4xx is distinguished from a
// transient failure. Retrying a permanent rejection forever would spin.
func TestPushCountsPermanentRejection(t *testing.T) {
	c := &collector{status: http.StatusBadRequest}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p := testPush(t, srv.URL, nil)
	require.NoError(t, p.Write(fullRecord()))
	require.NoError(t, p.Flush())

	require.Eventually(t, func() bool {
		return p.PushStats().DeliverFails > 0
	}, 5*time.Second, 20*time.Millisecond,
		"a rejected batch must be counted as a delivery failure")

	st := p.PushStats()
	assert.Equal(t, uint64(0), st.DeliveredBatches,
		"a 400 must not be counted as delivered")
}

// TestPushDoesNotLogRecordContents is a privacy guard.
//
// Source, destination, exePath, comm, cgroupPath, dns.qname, container.id and
// podUID are sensitive. A failure path that logged a whole record would leak
// them into the sensor's logs.
func TestPushDoesNotLogRecordContents(t *testing.T) {
	// A locked writer: the sender goroutine logs while the test reads, and
	// strings.Builder is not safe for concurrent use.
	logBuf := &lockedBuffer{}
	logger := zerolog.New(logBuf)

	c := &collector{status: http.StatusBadRequest}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p, err := NewPush(PushConfig{
		Endpoint:      srv.URL,
		FlushInterval: 20 * time.Millisecond,
		NodeName:      "test-node",
	}, logger)
	require.NoError(t, err)
	defer func() { _ = p.Close() }()

	r := fullRecord()
	r.Source = "10.1.2.3:54321"
	r.Destination = "10.9.9.9:443"
	r.Process.ExePath = "/secret/path/to/binary"
	r.Process.Comm = "secretcomm"
	r.Container.ID = "secretcontainerid"
	r.Container.PodUID = "secret-pod-uid"
	r.DNS = &events.DNSObservation{QName: "secret.example.internal"}

	require.NoError(t, p.Write(r))
	require.NoError(t, p.Flush())

	require.Eventually(t, func() bool {
		return p.PushStats().DeliverFails > 0
	}, 5*time.Second, 20*time.Millisecond)

	logged := logBuf.String()
	for _, secret := range []string{
		"10.1.2.3", "10.9.9.9", "/secret/path", "secretcomm",
		"secretcontainerid", "secret-pod-uid", "secret.example.internal",
	} {
		assert.NotContains(t, logged, secret,
			"record contents must never reach the log: found %q", secret)
	}
}

// TestPushEncodesUnsafeRecordsViaFallback verifies a record the fast encoder
// declines still ships, via the encoding/json path.
func TestPushEncodesUnsafeRecordsViaFallback(t *testing.T) {
	c := &collector{}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p := testPush(t, srv.URL, nil)

	r := fullRecord()
	r.Process.Comm = "café" // non-ASCII: the fast encoder declines this
	require.NoError(t, p.Write(r))
	require.NoError(t, p.Flush())

	require.Eventually(t, func() bool { return len(c.lines()) > 0 },
		5*time.Second, 20*time.Millisecond)

	var v map[string]any
	require.NoError(t, json.Unmarshal([]byte(c.lines()[0]), &v))

	proc, ok := v["process"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "café", proc["comm"],
		"an unsafe string must still be delivered correctly via the fallback")
}

// TestPushCloseIsIdempotent verifies a double Close does not panic, which
// matters because both the agent and the CLI may close.
func TestPushCloseIsIdempotent(t *testing.T) {
	c := &collector{}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p, err := NewPush(PushConfig{Endpoint: srv.URL}, zerolog.Nop())
	require.NoError(t, err)

	require.NoError(t, p.Close())
	require.NoError(t, p.Close(), "a second Close must be a no-op")

	// Writing after close must not panic; it counts as a drop.
	require.NoError(t, p.Write(fullRecord()))
}

// TestPushWriteAfterCloseDoesNotGrow verifies a closed exporter does not
// accumulate for a sender that will never drain it.
func TestPushWriteAfterCloseDoesNotGrow(t *testing.T) {
	c := &collector{}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p, err := NewPush(PushConfig{Endpoint: srv.URL}, zerolog.Nop())
	require.NoError(t, err)
	require.NoError(t, p.Close())

	for i := 0; i < 100; i++ {
		require.NoError(t, p.Write(fullRecord()))
	}

	st := p.PushStats()
	assert.Equal(t, 0, st.Queue.Bytes, "a closed queue must retain nothing")
}

// TestPushConcurrentWrites exercises the lock under concurrency so the race
// detector has something to see.
func TestPushConcurrentWrites(t *testing.T) {
	c := &collector{}
	srv := httptest.NewServer(c.handler())
	defer srv.Close()

	p := testPush(t, srv.URL, nil)

	var wg sync.WaitGroup
	var wrote atomic.Uint64
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				r := fullRecord()
				r.EventID = "flow-" + itoa(w) + "-" + itoa(i)
				if err := p.Write(r); err == nil {
					wrote.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()

	assert.Equal(t, uint64(8*200), wrote.Load())
	assert.Equal(t, uint64(8*200), p.PushStats().Enqueued,
		"every successful Write must be counted as enqueued")
}

// itoa avoids importing strconv in tests.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	p := len(b)
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		p--
		b[p] = '-'
	}
	return string(b[p:])
}

// lockedBuffer is a concurrency-safe log sink for tests. zerolog writes from
// the sender goroutine while the test reads, so an unguarded buffer races.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestPushSatisfiesExporter pins the interface contract.
//
// The agent holds exporter.Exporter, not a concrete type, so a change that
// breaks this assignment would fail here rather than at the agent's
// construction site.
func TestPushSatisfiesExporter(t *testing.T) {
	var _ Exporter = (*Push)(nil)
	var _ Exporter = (*JSONL)(nil)
	var _ Exporter = (*Discard)(nil)
}

// TestDiscardHonoursNoneMode verifies export.mode "none" really discards.
//
// The mode was validated but never branched on for the sensor's whole life, so
// `none` still wrote every record to stdout — a silent lie to an operator who
// believed they had disabled export.
func TestDiscardHonoursNoneMode(t *testing.T) {
	d := NewDiscard(zerolog.Nop())

	for i := 0; i < 100; i++ {
		require.NoError(t, d.Write(fullRecord()))
	}
	require.NoError(t, d.Flush())
	require.NoError(t, d.Close())

	st := d.Stats()
	assert.Equal(t, uint64(100), st.Written,
		"records must still be COUNTED, so an operator can see what was discarded")
	assert.Equal(t, uint64(0), st.WriteFails)
}
