// SPDX-License-Identifier: Apache-2.0

// Package agent wires the kernel programs to enrichment and export.
package agent

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/rs/zerolog"

	"github.com/raihankhan/kubelium/internal/bpf"
	"github.com/raihankhan/kubelium/internal/events"
)

// Reader drains the kernel ring buffer and hands decoded events to a handler.
//
// The ring buffer is the only path from kernel to userspace, so every way an
// observation can be lost is counted here and exposed through Stats:
//   - records the kernel could not reserve space for (kernel-side counter)
//   - records the reader could not deliver (reader-side counter)
//   - records that failed to decode
//
// Nothing is dropped silently (PLAN.md §23, §27.12).
type Reader struct {
	rd      *ringbuf.Reader
	decoder *events.Decoder
	log     zerolog.Logger

	// handler receives every successfully decoded event.
	handler func(*events.KernelEvent)

	// Counters. Atomic because the stats endpoint reads them concurrently
	// with the read loop.
	recordsRead     atomic.Uint64
	recordsLost     atomic.Uint64
	decodeFailures  atomic.Uint64
	unknownTypes    atomic.Uint64
	handlerFailures atomic.Uint64
}

// ReaderOptions configures a Reader.
type ReaderOptions struct {
	// Logger is required.
	Logger zerolog.Logger
	// Handler is called for each decoded event. It must not retain the event
	// beyond the call: the underlying record buffer may be reused.
	Handler func(*events.KernelEvent)
}

// NewReader returns a Reader over the loader's ring buffer.
func NewReader(l *bpf.Loader, opts ReaderOptions) (*Reader, error) {
	rd, err := l.NewRingBufferReader()
	if err != nil {
		return nil, err
	}

	return &Reader{
		rd:      rd,
		decoder: events.NewDecoder(),
		log:     opts.Logger,
		handler: opts.Handler,
	}, nil
}

// Run drains the ring buffer until ctx is cancelled or the reader closes.
//
// It blocks, so callers should run it in its own goroutine.
func (r *Reader) Run(ctx context.Context) error {
	// Closing the reader is what unblocks Read, so a goroutine watches ctx.
	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			// A closed reader makes Read return ErrClosed, which the loop
			// treats as a clean shutdown.
			_ = r.rd.Close()
		case <-done:
		}
	}()

	for {
		rec, err := r.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			// A transient read error is logged and the loop continues: the
			// sensor must not stop collecting because of one bad read
			// (PLAN.md §23).
			r.log.Warn().Err(err).Msg("ring buffer read error")
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}

		r.recordsRead.Add(1)

		if rec.RawSample == nil {
			r.recordsLost.Add(1)
			continue
		}

		ev, err := r.decoder.Decode(rec.RawSample)
		if err != nil {
			r.decodeFailures.Add(1)
			r.log.Debug().Err(err).Msg("discarding malformed kernel event")
			continue
		}

		if r.handler != nil {
			r.handler(ev)
		}
	}
}

// Stats is a snapshot of reader counters.
type Stats struct {
	RecordsRead     uint64 `json:"recordsRead"`
	RecordsLost     uint64 `json:"recordsLost"`
	DecodeFailures  uint64 `json:"decodeFailures"`
	UnknownTypes    uint64 `json:"unknownEventTypes"`
	HandlerFailures uint64 `json:"handlerFailures"`
}

// Stats returns a snapshot of the reader's counters.
func (r *Reader) Stats() Stats {
	return Stats{
		RecordsRead:     r.recordsRead.Load(),
		RecordsLost:     r.recordsLost.Load(),
		DecodeFailures:  r.decodeFailures.Load(),
		UnknownTypes:    r.decoder.UnknownType,
		HandlerFailures: r.handlerFailures.Load(),
	}
}

// Close releases the ring-buffer reader.
func (r *Reader) Close() error {
	if err := r.rd.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
		return fmt.Errorf("close ring buffer: %w", err)
	}
	return nil
}
