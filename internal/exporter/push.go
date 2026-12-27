// SPDX-License-Identifier: Apache-2.0

package exporter

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// PushConfig configures the HTTP push exporter.
type PushConfig struct {
	// Endpoint is the full URL records are POSTed to.
	Endpoint string

	// QueueBytes bounds the retained queue. Zero selects defaultQueueBytes.
	QueueBytes int

	// FlushInterval seals a partially filled chunk so a quiet node still ships
	// promptly. Zero selects 1s.
	FlushInterval time.Duration

	// BatchBytes bounds one HTTP request body. Zero selects chunkSize.
	BatchBytes int

	// RequestTimeout bounds one delivery attempt. Zero selects 10s.
	RequestTimeout time.Duration

	// TLS, when non-nil, is used for the client. A nil TLS with an https
	// endpoint uses the system roots.
	TLS *tls.Config

	// NodeName is sent as a header so the receiver can attribute records even
	// before parsing them, and so a misconfigured sensor is obvious in logs.
	NodeName string

	// SelfAddrs are the node's own IP addresses, sent as a header so the
	// receiver can tell "this address is the node itself" from "this address is
	// another machine on the LAN".
	//
	// Without it the node's own addresses are drawn as peers: on a default k3s
	// node the CNI bridge gateway (10.42.0.1) becomes a LAN peer, and because
	// every pod routes through it, the largest edge in the graph becomes the
	// node talking to its own bridge. Measured: 1,618 flows.
	//
	// A header rather than a per-record field because it is a property of the
	// node, not of a flow, and repeating it on every record would add bytes to
	// a stream that ships at roughly 5,900 records a second.
	SelfAddrs []string

	// EphemeralFrom is the low end of the node's
	// `net.ipv4.ip_local_port_range`, sent as a header so the receiver collapses
	// client ports using the node's real range rather than a hardcoded default.
	//
	// It is per-node for the same reason SelfAddrs is: the range is a kernel
	// setting, not a constant. The reference cluster uses 10000, which made the
	// 32768 default keep every client port between 10000 and 32767 as its own
	// edge — 1,145 edges on a single relationship.
	EphemeralFrom int
}

// Push ships records to an HTTP endpoint as NDJSON.
//
// # WHY THE SENDER IS A SEPARATE GOROUTINE
//
// Write() runs on the ring-buffer reader goroutine. If it performed I/O, a slow
// or absent downstream would stall that goroutine, the kernel ring buffer would
// fill, and events would be dropped by the kernel — invisibly, because the
// sensor cannot see into the ring buffer's own accounting. So Write() only
// encodes and enqueues, which is bounded and does no I/O, and a sender goroutine
// drains the queue. The push queue therefore exerts NO backpressure on the
// kernel: drops happen in userspace where they are counted.
//
// WHY HTTP/2 + NDJSON RATHER THAN gRPC
//
// The sensor already has a hand-tuned encoder that produces NDJSON. Reusing it
// means no re-serialization and no new dependency — which matters because
// `make verify-pins` fails the build on dependency drift, and gRPC would pull
// in protobuf codegen plus a large transitive tree. Batching already amortizes
// what gRPC streaming would buy.
type Push struct {
	cfg PushConfig
	log zerolog.Logger

	q *pushQueue

	client *http.Client

	// scratch is reused per record. Guarded by writeMu, which is separate from
	// the queue's lock so encoding never contends with the sender.
	writeMu sync.Mutex
	scratch []byte

	// Counters, guarded by statMu.
	statMu           sync.Mutex
	enqueued         uint64
	encodeFails      uint64
	deliveredBatches uint64
	deliveredRecords uint64
	deliveredBytes   uint64
	deliverFails     uint64
	retries          uint64

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	closed   bool
	closeMu  sync.Mutex
}

// NewPush starts a push exporter and its sender goroutine.
func NewPush(cfg PushConfig, log zerolog.Logger) (*Push, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("push exporter: endpoint is required")
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = time.Second
	}
	if cfg.BatchBytes <= 0 {
		cfg.BatchBytes = chunkSize
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 10 * time.Second
	}

	transport := &http.Transport{
		// HTTP/2 is negotiated over TLS automatically. ForceAttemptHTTP2 is
		// needed because setting a non-nil TLSClientConfig disables the
		// automatic upgrade unless it is set explicitly.
		ForceAttemptHTTP2: true,
		TLSClientConfig:   cfg.TLS,
		// A persistent connection is what makes batching worthwhile; without
		// keepalives every batch pays a full handshake.
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
		// The sensor must never wait on DNS or a TCP connect for long: the
		// sender is a background goroutine, and a hung dial would stall
		// delivery indefinitely.
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		ExpectContinueTimeout: time.Second,
	}

	p := &Push{
		cfg:    cfg,
		log:    log,
		q:      newPushQueue(cfg.QueueBytes),
		client: &http.Client{Transport: transport, Timeout: cfg.RequestTimeout},
		stop:   make(chan struct{}),
	}

	p.wg.Add(2)
	go p.flushLoop()
	go p.sendLoop()

	return p, nil
}

// Write encodes one record and enqueues it.
//
// It never performs I/O and never blocks, so the ring-buffer reader can never
// be stalled by a downstream outage.
func (p *Push) Write(r Record) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()

	buf := p.scratch[:0]

	line, ok := appendRecord(buf, &r)
	if !ok {
		// The fast encoder declined: fall back to encoding/json, which handles
		// escaping. Correctness never depends on reimplementing JSON escaping.
		var err error
		line, err = jsonMarshalRecord(r)
		if err != nil {
			p.statMu.Lock()
			p.encodeFails++
			p.statMu.Unlock()
			// Log only the event TYPE, never record contents: source,
			// destination, exePath and comm are sensitive.
			p.log.Warn().Err(err).Str("eventType", r.EventType).
				Msg("push: failed to encode record; skipping")
			return nil
		}
	} else {
		p.scratch = line[:0]
	}

	// Take a copy: `line` aliases the reusable scratch buffer, and the queue
	// must own its bytes because the sender reads them after this returns.
	owned := make([]byte, len(line)+1)
	copy(owned, line)
	owned[len(line)] = '\n'

	p.q.append(owned)

	p.statMu.Lock()
	p.enqueued++
	p.statMu.Unlock()

	return nil
}

// flushLoop seals partial chunks on a ticker so a quiet node still ships.
func (p *Push) flushLoop() {
	defer p.wg.Done()

	t := time.NewTicker(p.cfg.FlushInterval)
	defer t.Stop()

	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.q.seal()
		}
	}
}

// sendLoop drains the queue, one batch at a time.
//
// It is deliberately SINGLE-threaded: the queue is FIFO and a downstream that
// cannot keep up should be felt as queue pressure, not as parallel retries that
// multiply load exactly when the receiver is already struggling.
func (p *Push) sendLoop() {
	defer p.wg.Done()

	// Backoff starts short and doubles, so a brief restart costs almost nothing
	// while a long outage does not spin the CPU.
	backoff := 100 * time.Millisecond
	const maxBackoff = 30 * time.Second

	for {
		select {
		case <-p.stop:
			return
		case <-p.q.notify:
		case <-time.After(p.cfg.FlushInterval):
			// Belt and braces: if a notify was ever missed, the ticker still
			// drives delivery.
		}

		for {
			buf, records, ok := p.q.take()
			if !ok {
				break
			}

			if err := p.deliver(buf, records); err != nil {
				// The batch is dropped rather than requeued. Requeueing would
				// grow the queue past its bound, and the bound is the memory
				// guarantee. The loss is counted, which is the contract.
				p.statMu.Lock()
				p.deliverFails++
				p.statMu.Unlock()

				p.log.Warn().Err(err).
					Int("records", records).
					Int("bytes", len(buf)).
					Msg("push: batch delivery failed; dropping")

				// Back off before the next attempt.
				select {
				case <-p.stop:
					return
				case <-time.After(backoff):
				}
				if backoff *= 2; backoff > maxBackoff {
					backoff = maxBackoff
				}
				continue
			}

			// Success: reset backoff.
			backoff = 100 * time.Millisecond

			p.statMu.Lock()
			p.deliveredBatches++
			p.deliveredRecords += uint64(records)
			p.deliveredBytes += uint64(len(buf))
			p.statMu.Unlock()
		}
	}
}

// deliver POSTs one batch.
func (p *Push) deliver(body []byte, records int) error {
	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.RequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.Endpoint,
		bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "kubelium-sensor")
	if p.cfg.NodeName != "" {
		req.Header.Set("X-Kubelium-Node", p.cfg.NodeName)
	}
	if len(p.cfg.SelfAddrs) > 0 {
		req.Header.Set("X-Kubelium-Self-Addrs", strings.Join(p.cfg.SelfAddrs, ","))
	}
	if p.cfg.EphemeralFrom > 0 {
		req.Header.Set("X-Kubelium-Ephemeral-From", strconv.Itoa(p.cfg.EphemeralFrom))
	}
	req.ContentLength = int64(len(body))

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer func() {
		// Drain so the connection can be reused. A partial read would force a
		// new handshake for the next batch.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	// A 4xx other than 408/429 is permanent: the batch will never be accepted,
	// so retrying would spin. Report it distinctly from a transient failure.
	if resp.StatusCode >= 400 && resp.StatusCode < 500 &&
		resp.StatusCode != http.StatusRequestTimeout &&
		resp.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("push rejected permanently: status %d", resp.StatusCode)
	}

	return fmt.Errorf("push rejected: status %d", resp.StatusCode)
}

// Flush seals the current chunk so it ships on the next sender wake.
func (p *Push) Flush() error {
	p.q.seal()
	return nil
}

// Close stops the sender and releases the queue.
func (p *Push) Close() error {
	p.closeMu.Lock()
	if p.closed {
		p.closeMu.Unlock()
		return nil
	}
	p.closed = true
	p.closeMu.Unlock()

	p.stopOnce.Do(func() { close(p.stop) })
	p.wg.Wait()
	p.q.close()
	p.client.CloseIdleConnections()

	return nil
}

// PushStats is a snapshot of push exporter counters.
type PushStats struct {
	Enqueued         uint64     `json:"enqueued"`
	EncodeFails      uint64     `json:"encodeFailures"`
	DeliveredBatches uint64     `json:"deliveredBatches"`
	DeliveredRecords uint64     `json:"deliveredRecords"`
	DeliveredBytes   uint64     `json:"deliveredBytes"`
	DeliverFails     uint64     `json:"deliverFailures"`
	Retries          uint64     `json:"retries"`
	Queue            queueStats `json:"queue"`
}

// Stats returns the interface-compatible subset of counters.
//
// The queue and delivery detail live in PushStats, which the status API reports
// separately when the push exporter is active.
func (p *Push) Stats() Stats {
	ps := p.PushStats()

	return Stats{
		Written:    ps.DeliveredRecords,
		WriteFails: ps.DeliverFails + ps.EncodeFails,
		Flushes:    ps.DeliveredBatches,
		// A dropped record never reached the wire, which is the exporter's own
		// notion of a write failure.
		FlushFails: ps.Queue.DroppedRecords,
	}
}

// PushStats returns a snapshot.
func (p *Push) PushStats() PushStats {
	p.statMu.Lock()
	defer p.statMu.Unlock()

	return PushStats{
		Enqueued:         p.enqueued,
		EncodeFails:      p.encodeFails,
		DeliveredBatches: p.deliveredBatches,
		DeliveredRecords: p.deliveredRecords,
		DeliveredBytes:   p.deliveredBytes,
		DeliverFails:     p.deliverFails,
		Retries:          p.retries,
		Queue:            p.q.stats(),
	}
}

// jsonMarshalRecord is the encoding/json fallback, split out so the hot path
// stays readable.
func jsonMarshalRecord(r Record) ([]byte, error) {
	return marshalStdlib(r)
}

// LoadTLSConfig builds a TLS config from PEM files.
//
// A nil CA file means the system roots are used, which is the right default for
// a receiver behind a publicly-trusted certificate.
func LoadTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" && caFile == "" {
		return nil, nil
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}

	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, errors.New("tls: certFile and keyFile must be set together")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("tls: load key pair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}

	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("tls: read ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls: no certificates found in %s", caFile)
		}
		cfg.RootCAs = pool
	}

	return cfg, nil
}
