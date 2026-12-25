// SPDX-License-Identifier: Apache-2.0

// Package exporter writes normalized events to the configured destination.
package exporter

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/raihankhan/kubelium/internal/events"
)

// Record is the exported shape of an observed event.
//
// This is a STABLE wire schema: consumers depend on it, so fields are only
// added, never renamed or removed (PLAN.md §27.19).
//
// Nothing here carries a raw kernel pointer or a socket cookie: the cookie is an
// in-kernel correlation key and is replaced by an opaque per-boot flow ID
// before export (PLAN.md §6.4).
type Record struct {
	EventID   string `json:"eventId"`
	EventType string `json:"eventType"`
	Timestamp string `json:"timestamp"`
	// MonotonicNS is the kernel's monotonic clock, retained for ordering
	// within a boot.
	MonotonicNS uint64 `json:"monotonicNs"`

	// FirstSeen is when the flow was created, as distinct from Timestamp,
	// which is the last observation.
	//
	// This is load-bearing for a downstream window: a record replayed after a
	// reconnect is indistinguishable from a fresh one unless its ORIGINAL
	// timestamp survives. Without it, a replayed record lands in the wrong
	// time bucket and the window double-counts it.
	FirstSeen string `json:"firstSeen,omitempty"`

	// ClusterID identifies the cluster the sensor belongs to. It is a HINT:
	// the sensor has no way to verify it, so a consumer must never reject a
	// record for an empty or unexpected value.
	ClusterID string `json:"clusterId,omitempty"`

	HostID   string `json:"hostId,omitempty"`
	NodeName string `json:"nodeName,omitempty"`
	BootID   string `json:"bootId,omitempty"`

	Process    events.ProcessIdentity    `json:"process"`
	Container  events.ContainerIdentity  `json:"container,omitempty"`
	Kubernetes events.KubernetesIdentity `json:"kubernetes,omitempty"`

	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Family      string `json:"family,omitempty"`

	Direction string `json:"direction,omitempty"`
	State     string `json:"state,omitempty"`
	PrevState string `json:"previousState,omitempty"`

	IdentityStatus     string `json:"identityStatus"`
	IdentityConfidence string `json:"identityConfidence,omitempty"`
	ResolutionMethod   string `json:"resolutionMethod,omitempty"`

	DNS *events.DNSObservation `json:"dns,omitempty"`

	// ObservationCount is how many kernel events were folded into this record.
	// For UDP it reflects the bounded aggregation window, since a chatty flow
	// must not produce one record per datagram (PLAN.md §6.6).
	ObservationCount uint64 `json:"observationCount,omitempty"`

	// StatesSeen is every TCP state observed for this flow, in order of first
	// appearance. It is what makes export-on-change lossless: the individual
	// transitions are not exported as separate records, but the full lifecycle
	// still reaches the consumer on the terminal record (PLAN.md §6.3, §13).
	//
	// Bounded by the number of TCP states, so it cannot grow without limit.
	StatesSeen []string `json:"statesSeen,omitempty"`

	// Truncated is set when the flow was evicted from the table before its
	// lifecycle completed.
	//
	// The state is deliberately NOT rewritten to closed: the close was never
	// observed, and claiming it would fabricate a fact. A consumer sees the
	// last state actually seen plus truncated=true, and knows the tail of the
	// lifecycle is missing. A non-zero kubelium_flow_evictions_total means this
	// is happening, and is the signal to raise flow.maximumEntries.
	Truncated bool `json:"truncated,omitempty"`
}

// Exporter writes records somewhere.
type Exporter interface {
	// Write emits one record. It must be safe for concurrent use.
	//
	// It must not block on a downstream: the caller is the ring-buffer reader,
	// and stalling it would cause silent kernel-side drops.
	Write(Record) error

	// Flush makes any buffered records eligible for delivery.
	Flush() error

	// Close flushes and releases resources.
	Close() error

	// Stats reports counters, so the status API does not need to know which
	// implementation is in use.
	Stats() Stats
}

// JSONL writes newline-delimited JSON.
//
// The writer is buffered and flushed periodically, so an ungraceful exit can
// lose at most one flush interval of records. A flush failure is counted and
// surfaced rather than ignored.
type JSONL struct {
	mu  sync.Mutex
	w   *bufio.Writer
	out io.Writer

	log zerolog.Logger

	// scratch is reused across records to avoid one allocation per record.
	// Guarded by mu, like every other field here.
	scratch []byte

	flushed    uint64
	written    uint64
	writeFails uint64
	flushFails uint64

	// fastPathMisses counts records the hand-written encoder declined and
	// encoding/json handled instead. A high rate means real records contain
	// characters the fast path refuses (non-ASCII comm or path values, for
	// example), which is worth knowing when reading a CPU profile.
	fastPathMisses uint64

	closeOnce sync.Once
}

// NewJSONL returns a JSONL exporter writing to out.
func NewJSONL(out io.Writer, log zerolog.Logger) *JSONL {
	return &JSONL{
		w:   bufio.NewWriterSize(out, 64*1024),
		out: out,
		log: log,
	}
}

// Write emits one record as a single JSON line.
//
// The fast path is a hand-written encoder (encode.go) that avoids the
// reflection and allocation cost of encoding/json, which profiling showed to be
// the single largest cost in the pipeline. It falls back to encoding/json for
// any record it cannot encode byte-identically, so correctness never depends on
// reimplementing JSON string escaping.
//
// A record that cannot be marshalled is counted and skipped: one bad record
// must not stall the pipeline.
func (j *JSONL) Write(r Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	// Reuse the scratch buffer across records: at several thousand records per
	// second, a fresh allocation per record is what drives GC pressure.
	buf := j.scratch[:0]

	b, ok := appendRecord(buf, &r)
	if !ok {
		var err error
		b, err = json.Marshal(r)
		if err != nil {
			j.writeFails++
			j.log.Warn().Err(err).Str("eventType", r.EventType).
				Msg("failed to marshal record; skipping")
			return nil
		}
		j.fastPathMisses++
	} else {
		// Retain the grown buffer so the next record reuses the capacity. The
		// slice is only ever read under this mutex.
		j.scratch = b[:0]
	}

	if _, err := j.w.Write(b); err != nil {
		j.writeFails++
		return fmt.Errorf("write record: %w", err)
	}
	if err := j.w.WriteByte('\n'); err != nil {
		j.writeFails++
		return fmt.Errorf("write newline: %w", err)
	}

	j.written++
	return nil
}

// Flush writes buffered records to the underlying writer.
//
// Callers flush on a timer and at shutdown. A flush failure means records were
// lost, so it is counted and returned.
func (j *JSONL) Flush() error {
	j.mu.Lock()
	defer j.mu.Unlock()

	if err := j.w.Flush(); err != nil {
		j.flushFails++
		return fmt.Errorf("flush: %w", err)
	}

	j.flushed++
	return nil
}

// Close flushes and marks the exporter closed.
func (j *JSONL) Close() error {
	var err error

	j.closeOnce.Do(func() {
		err = j.Flush()
	})

	return err
}

// Stats is a snapshot of exporter counters.
type Stats struct {
	Written    uint64 `json:"written"`
	WriteFails uint64 `json:"writeFailures"`
	Flushes    uint64 `json:"flushes"`
	FlushFails uint64 `json:"flushFailures"`

	// FastPathMisses is how many records fell back to encoding/json. Sustained
	// growth means records routinely contain text the fast encoder declines.
	FastPathMisses uint64 `json:"fastPathMisses"`
}

// Stats returns a snapshot of the exporter's counters.
func (j *JSONL) Stats() Stats {
	j.mu.Lock()
	defer j.mu.Unlock()

	return Stats{
		Written:        j.written,
		WriteFails:     j.writeFails,
		Flushes:        j.flushed,
		FlushFails:     j.flushFails,
		FastPathMisses: j.fastPathMisses,
	}
}

// FormatTimestamp renders a time in RFC3339 with nanosecond precision, so event
// ordering survives a busy node.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// ProtocolName renders an IP protocol number.
func ProtocolName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	default:
		return fmt.Sprintf("proto-%d", p)
	}
}

// FamilyName renders an address family.
func FamilyName(f uint16) string {
	switch f {
	case events.AFInet:
		return "ipv4"
	case events.AFInet6:
		return "ipv6"
	default:
		return ""
	}
}

// marshalStdlib is the encoding/json path, isolated so the hand-written encoder
// and the push exporter share one fallback rather than each calling
// encoding/json directly.
func marshalStdlib(r Record) ([]byte, error) {
	return json.Marshal(r)
}
