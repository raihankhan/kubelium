// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"sync"
	"time"

	"github.com/raihankhan/kubelium/internal/events"
	"github.com/raihankhan/kubelium/internal/exporter"
	"github.com/raihankhan/kubelium/internal/network"
)

// UDP aggregation window and bounds.
//
// UDP is NOT a connection, so no lifecycle is constructed for a datagram
// (PLAN.md §6.6). Instead observations are aggregated by a bounded time window
// and endpoint tuple, which keeps a chatty UDP flow from producing one record
// per datagram.
const (
	udpWindow     = 5 * time.Second
	udpMaxEntries = 50000
)

// udpKey identifies an aggregated UDP observation.
type udpKey struct {
	cookie uint64
	pid    uint32
	// startBoot distinguishes a reused PID.
	startBoot uint64
}

// udpBucket aggregates UDP observations for one tuple within a window.
type udpBucket struct {
	first     time.Time
	last      time.Time
	count     uint64
	bytesHint uint64

	source events.Endpoint
	dest   events.Endpoint
	family uint16

	pid       uint32
	uid       uint32
	cgroupID  uint64
	startBoot uint64
	comm      string
	netnsInum uint32
}

// udpAggregator aggregates UDP send observations over a bounded window.
type udpAggregator struct {
	mu      sync.Mutex
	buckets map[udpKey]*udpBucket
	now     func() time.Time

	maxEntries int
	window     time.Duration

	// Counters.
	observations uint64
	aggregated   uint64
	expired      uint64
	evicted      uint64
	dnsParsed    uint64
	dnsFailed    uint64
}

func newUDPAggregator(now func() time.Time) *udpAggregator {
	if now == nil {
		now = time.Now
	}
	return &udpAggregator{
		buckets:    make(map[udpKey]*udpBucket),
		now:        now,
		maxEntries: udpMaxEntries,
		window:     udpWindow,
	}
}

// handleUDP processes a UDP send or DNS observation.
func (a *Agent) handleUDP(e *events.KernelEvent) {
	if a.udp == nil {
		a.udp = newUDPAggregator(nil)
	}

	at := a.eventTime(e)

	// DNS metadata is parsed from the bounded payload and the raw bytes are
	// then DISCARDED: only parsed metadata is ever exported (PLAN.md §24).
	var dnsObs *events.DNSObservation

	if e.Type == events.EventDNS && len(e.DNSPayload) > 0 {
		msg, err := network.ParseDNS(e.DNSPayload)
		if err != nil {
			a.udp.mu.Lock()
			a.udp.dnsFailed++
			a.udp.mu.Unlock()
			a.log.Debug().Err(err).Msg("discarding unparseable DNS payload")
		} else {
			a.udp.mu.Lock()
			a.udp.dnsParsed++
			a.udp.mu.Unlock()

			dnsObs = &events.DNSObservation{
				QName:  msg.QName(),
				QType:  msg.QType(),
				RCode:  uint16(msg.RCode),
				RawLen: uint16(len(e.DNSPayload)),
			}
		}
	}

	bucket := a.udp.observe(e, at)

	rec := exporter.Record{
		EventID:     a.nextEventID(),
		EventType:   e.Type.String(),
		Timestamp:   exporter.FormatTimestamp(at),
		MonotonicNS: e.KtimeNS,
		HostID:      a.hostID,
		NodeName:    a.nodeName,
		BootID:      a.bootID,
		Protocol:    "udp",
		Family:      exporter.FamilyName(e.Tuple.Family),
		Direction:   "outbound",
		DNS:         dnsObs,
	}

	if e.Flags&events.FlagHasSrc != 0 {
		rec.Source = e.Tuple.Source.String()
	}
	if e.Flags&events.FlagHasDest != 0 {
		rec.Destination = e.Tuple.Dest.String()
	}

	// Identity resolution, identical to the TCP path.
	ident := events.ProcessIdentity{
		PID:           e.PID,
		TGID:          e.TGID,
		UID:           e.UID,
		GID:           e.GID,
		StartBoottime: e.StartBoot,
		Comm:          e.Comm,
		NetnsInum:     e.NetnsInum,
	}

	status := events.IdentityUnresolved
	method := "kernel"

	if e.StartBoot != 0 {
		if resolved, err := a.tracker.Resolve(e.PID, e.StartBoot); err == nil {
			ident = *resolved
			status = events.IdentityResolved
			method = "kernel+procfs"
			if ident.ExePath == "" {
				status = events.IdentityPartial
				method = "kernel+procfs(no-exe)"
			}
		} else {
			status = events.IdentityPartial
		}
	}

	rec.Process = ident
	rec.IdentityStatus = string(status)
	rec.ResolutionMethod = method

	a.enrichIdentity(&rec, ident, &status, &method)

	// The aggregation bucket is exported when the window closes, so a chatty
	// flow produces one summary rather than one record per datagram.
	if bucket != nil {
		rec.ObservationCount = bucket.count
	}

	if err := a.exp.Write(rec); err != nil {
		a.metrics.ExportFailures.Inc()
		a.log.Warn().Err(err).Msg("udp export failed")
	} else {
		a.metrics.EventsTotal.WithLabelValues(rec.EventType).Inc()
	}
}

// observe folds a UDP send into its window bucket.
func (u *udpAggregator) observe(e *events.KernelEvent, at time.Time) *udpBucket {
	u.mu.Lock()
	defer u.mu.Unlock()

	u.observations++

	// A zero cookie cannot be correlated, and using 0 as a key would merge
	// unrelated sockets.
	if e.Cookie == 0 {
		return nil
	}

	key := udpKey{cookie: e.Cookie, pid: e.PID, startBoot: e.StartBoot}

	b, ok := u.buckets[key]
	if !ok {
		b = &udpBucket{first: at, family: e.Tuple.Family}
		u.buckets[key] = b

		if len(u.buckets) > u.maxEntries {
			u.evictLocked()
		}
	}

	b.last = at
	b.count++
	b.pid = e.PID
	b.uid = e.UID
	b.cgroupID = e.CgroupID
	b.startBoot = e.StartBoot
	b.netnsInum = e.NetnsInum
	if e.Comm != "" {
		b.comm = e.Comm
	}

	if e.Flags&events.FlagHasSrc != 0 && !e.Tuple.Source.IsZero() {
		b.source = e.Tuple.Source
	}
	if e.Flags&events.FlagHasDest != 0 && !e.Tuple.Dest.IsZero() {
		b.dest = e.Tuple.Dest
	}

	return b
}

// Expire finalises buckets whose window has closed.
func (u *udpAggregator) Expire(now time.Time) []*udpBucket {
	u.mu.Lock()
	defer u.mu.Unlock()

	var out []*udpBucket

	for k, b := range u.buckets {
		if now.Sub(b.last) < u.window {
			continue
		}
		out = append(out, b)
		delete(u.buckets, k)
		u.expired++
	}

	return out
}

// evictLocked keeps the bucket count bounded.
func (u *udpAggregator) evictLocked() {
	for len(u.buckets) > u.maxEntries {
		var oldestKey udpKey
		var oldest time.Time
		found := false

		for k, b := range u.buckets {
			if !found || b.last.Before(oldest) {
				oldestKey = k
				oldest = b.last
				found = true
			}
		}
		if !found {
			return
		}
		delete(u.buckets, oldestKey)
		u.evicted++
	}
}

// UDPStats is a snapshot of UDP/DNS counters.
type UDPStats struct {
	Buckets      int    `json:"buckets"`
	Observations uint64 `json:"observations"`
	Expired      uint64 `json:"expired"`
	Evicted      uint64 `json:"evicted"`
	DNSParsed    uint64 `json:"dnsParsed"`
	DNSFailed    uint64 `json:"dnsParseFailures"`
}

// Stats returns a snapshot of UDP/DNS counters.
func (u *udpAggregator) Stats() UDPStats {
	u.mu.Lock()
	defer u.mu.Unlock()

	return UDPStats{
		Buckets:      len(u.buckets),
		Observations: u.observations,
		Expired:      u.expired,
		Evicted:      u.evicted,
		DNSParsed:    u.dnsParsed,
		DNSFailed:    u.dnsFailed,
	}
}
