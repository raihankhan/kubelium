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
}

// Exporter writes records somewhere.
type Exporter interface {
	// Write emits one record. It must be safe for concurrent use.
	Write(Record) error
	// Close flushes and releases resources.
	Close() error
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

	flushed    uint64
	written    uint64
	writeFails uint64
	flushFails uint64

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
// A record that cannot be marshalled is counted and skipped: one bad record
// must not stall the pipeline.
func (j *JSONL) Write(r Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		j.mu.Lock()
		j.writeFails++
		j.mu.Unlock()
		j.log.Warn().Err(err).Str("eventType", r.EventType).
			Msg("failed to marshal record; skipping")
		return nil
	}

	j.mu.Lock()
	defer j.mu.Unlock()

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
}

// Stats returns a snapshot of the exporter's counters.
func (j *JSONL) Stats() Stats {
	j.mu.Lock()
	defer j.mu.Unlock()

	return Stats{
		Written:    j.written,
		WriteFails: j.writeFails,
		Flushes:    j.flushed,
		FlushFails: j.flushFails,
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
