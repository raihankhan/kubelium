// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"github.com/raihankhan/kubelium/internal/bpf"
	"github.com/raihankhan/kubelium/internal/config"
	"github.com/raihankhan/kubelium/internal/container"
	"github.com/raihankhan/kubelium/internal/events"
	"github.com/raihankhan/kubelium/internal/exporter"
	"github.com/raihankhan/kubelium/internal/flow"
	"github.com/raihankhan/kubelium/internal/health"
	"github.com/raihankhan/kubelium/internal/hostnet"
	"github.com/raihankhan/kubelium/internal/kubernetes"
	"github.com/raihankhan/kubelium/internal/process"
)

// defaultMaxPods bounds the Kubernetes Pod cache.
//
// It is deliberately independent of flow.maximumEntries: tying the two meant
// that raising the flow table bound to survive connection churn silently
// allocated a proportionally larger Pod cache, which is a different workload
// with a different size.
const defaultMaxPods = 10000

// Agent owns the sensor's runtime: kernel programs, event reader, enrichment,
// and export.
type Agent struct {
	cfg  config.Config
	log  zerolog.Logger
	caps bpf.Capabilities

	loader  *bpf.Loader
	reader  *Reader
	tracker *process.Tracker

	// exp is held as the interface so the push exporter can be substituted
	// without the agent knowing. It was previously the concrete *JSONL, which
	// made export.mode unbranchable.
	exp exporter.Exporter

	// push is non-nil only when export.mode is "push", and exists so the status
	// API can report queue and delivery counters.
	push *exporter.Push

	flows *flow.Aggregator

	// rawObservations enables the per-event raw observation stream for TCP.
	// Off by default: see config.ExportConfig.RawObservations.
	rawObservations bool

	// clusterID is operator-supplied cluster identity. It is a HINT: the sensor
	// cannot verify it, so a consumer must never reject a record for an empty
	// or unexpected value.
	clusterID string

	// Previous values of the cumulative loss counters, so Prometheus counters
	// can be advanced by deltas. Mutated only by reportCounters, which runs on
	// a single ticker goroutine.
	lastRecordsLost       uint64
	lastDecodeFailures    uint64
	lastUnknownTypes      uint64
	lastFlowEvicted       uint64
	lastRingbufFailures   uint64
	lastMapUpdateFailures uint64
	lastCorrelationMisses uint64

	// udp aggregates UDP/DNS observations over a bounded window. UDP is never
	// folded into the TCP flow table (PLAN.md §6.6).
	udp *udpAggregator

	// metrics is the Prometheus surface. Never nil.
	metrics *health.Metrics

	// Kubernetes attribution. Both are nil when kubernetes.enabled is false,
	// and every call site must tolerate that.
	k8sCache   *kubernetes.Cache
	enricher   *kubernetes.Enricher
	containers *container.CgroupResolver

	// bootWall and bootMono anchor the kernel's monotonic clock to wall time,
	// so exported timestamps are comparable across nodes.
	bootWall time.Time
	bootMono time.Duration

	hostID   string
	nodeName string
	bootID   string

	// seq numbers exported records monotonically, so a gap is detectable.
	seq atomic.Uint64

	// flowSeq generates opaque flow IDs that replace kernel socket cookies.
	flowSeq atomic.Uint64

	mu      sync.Mutex
	started time.Time
	stopped bool
}

// Options configures an Agent.
type Options struct {
	Config       config.Config
	Logger       zerolog.Logger
	Capabilities bpf.Capabilities
	// Out is where JSONL records are written. Defaults to os.Stdout.
	Out io.Writer
	// ProcFS is injectable for tests.
	ProcFS *process.ProcFS
	// Kubernetes is the metadata client. Nil disables Kubernetes attribution
	// while leaving kernel collection intact.
	Kubernetes kubernetes.Client
}

// New builds an Agent without starting it.
//
// Loading the kernel programs happens here, so a capability failure is
// reported before anything else runs.
func New(opts Options) (*Agent, error) {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}

	log := opts.Logger

	loader, err := bpf.Load(bpf.LoadOptions{
		Capabilities: opts.Capabilities,
		EBPF:         opts.Config.EBPF,
	})
	if err != nil {
		return nil, fmt.Errorf("load kernel programs: %w", err)
	}

	fs := opts.ProcFS
	if fs == nil {
		fs, err = process.NewProcFS(opts.Config.Paths.ProcFS)
		if err != nil {
			_ = loader.Close()
			return nil, fmt.Errorf("open procfs at %s: %w", opts.Config.Paths.ProcFS, err)
		}
	}

	tracker := process.NewTracker(fs, process.TrackerOptions{
		MaxEntries: opts.Config.Flow.MaximumEntries,
		TTL:        opts.Config.Flow.IdleTimeout.Duration(),
	})

	// Kubernetes metadata and container resolution are optional: a node without
	// API access must still collect from the kernel (PLAN.md §23).
	var (
		k8sCache   *kubernetes.Cache
		enricher   *kubernetes.Enricher
		containers *container.CgroupResolver
	)

	// The cgroup resolver is ALWAYS built, with or without Kubernetes.
	//
	// It used to be constructed only inside the Kubernetes branch, which meant
	// that with `kubernetes.enabled: false` NO container identity was resolved
	// at all: every record got an empty container object, no containerID, no
	// podUID and no QoS. Measured on a 3-minute capture, all 1,207,596 flow
	// records carried zero container fields.
	//
	// That is precisely the configuration the topology pipeline needs, since
	// enrichment is moving downstream. The cgroup path alone yields containerID,
	// podUID, runtime and QoS with no API call, and NewCgroupResolver(nil)
	// already supports it.
	//
	// MaxPods is deliberately NOT tied to flow.maximumEntries: raising the flow
	// table bound to survive connection churn would silently allocate a
	// proportionally larger Pod cache, which is a different workload.
	if opts.Config.Kubernetes.Enabled {
		k8sCache = kubernetes.NewCache(kubernetes.CacheOptions{
			MaxPods: defaultMaxPods,
		})
		enricher = kubernetes.NewEnricher(k8sCache, opts.Kubernetes, opts.Config.Agent.NodeName, log)
		containers = container.NewCgroupResolver(enricher)
	} else {
		containers = container.NewCgroupResolver(nil)
	}

	agg := flow.New(flow.Options{
		BootID:       readBootID(),
		MaxEntries:   opts.Config.Flow.MaximumEntries,
		IdleTimeout:  opts.Config.Flow.IdleTimeout.Duration(),
		FlowIDPrefix: "flow",
	})

	// Select the exporter from export.mode.
	//
	// This field was validated but never branched on for the sensor's whole
	// life: `none` still wrote to stdout, which silently lied to an operator
	// who believed they had disabled export.
	var exp exporter.Exporter
	var pushExp *exporter.Push

	switch opts.Config.Export.Mode {
	case "none":
		exp = exporter.NewDiscard(log)

	case "push":
		tlsCfg, terr := exporter.LoadTLSConfig(
			opts.Config.Export.Push.TLSCertFile,
			opts.Config.Export.Push.TLSKeyFile,
			opts.Config.Export.Push.TLSCAFile,
		)
		if terr != nil {
			return nil, fmt.Errorf("push exporter tls: %w", terr)
		}

		// The node's own addresses, read once from the host procfs. They travel
		// as a header so the receiver can tell the node from a LAN peer; see
		// PushConfig.SelfAddrs for why the CNI gateway otherwise becomes the
		// largest edge in the graph.
		//
		// Read from procfs rather than net.InterfaceAddrs because the sensor
		// runs with hostPID but not hostNetwork, so its own netns holds the
		// pod's addresses and would answer the wrong question. An unreadable
		// procfs yields an empty list, which degrades to the old behaviour
		// rather than failing startup.
		selfAddrs := hostnet.Read(opts.Config.Paths.ProcFS)
		var selfAddrList []string
		for _, a := range selfAddrs.All() {
			selfAddrList = append(selfAddrList, a.String())
		}
		if len(selfAddrList) > 0 {
			log.Info().Int("addresses", len(selfAddrList)).
				Msg("node self-addresses resolved; self traffic will not appear as LAN peers")
		}

		p, perr := exporter.NewPush(exporter.PushConfig{
			Endpoint:       opts.Config.Export.Push.Endpoint,
			QueueBytes:     opts.Config.Export.Push.QueueBytes,
			FlushInterval:  opts.Config.Export.Push.FlushInterval.Duration(),
			RequestTimeout: opts.Config.Export.Push.RequestTimeout.Duration(),
			TLS:            tlsCfg,
			NodeName:       opts.Config.Agent.NodeName,
			SelfAddrs:      selfAddrList,
		}, log)
		if perr != nil {
			return nil, fmt.Errorf("push exporter: %w", perr)
		}
		pushExp = p
		exp = p

	default: // stdout, jsonl
		exp = exporter.NewJSONL(opts.Out, log)
	}

	a := &Agent{
		cfg:             opts.Config,
		log:             log,
		caps:            opts.Capabilities,
		loader:          loader,
		tracker:         tracker,
		flows:           agg,
		udp:             newUDPAggregator(nil),
		metrics:         health.NewMetrics(),
		k8sCache:        k8sCache,
		enricher:        enricher,
		containers:      containers,
		exp:             exp,
		push:            pushExp,
		rawObservations: opts.Config.Export.RawObservations,
		bootWall:        time.Now(),
		bootMono:        monotonicNow(),
		clusterID:       opts.Config.Agent.ClusterID,
		hostID:          opts.Config.Agent.HostID,
		nodeName:        opts.Config.Agent.NodeName,
		bootID:          readBootID(),
		started:         time.Now(),
	}

	reader, err := NewReader(loader, ReaderOptions{
		Logger:  log,
		Handler: a.handle,
	})
	if err != nil {
		_ = loader.Close()
		return nil, fmt.Errorf("open ring buffer: %w", err)
	}
	a.reader = reader

	return a, nil
}

// Run starts collection and blocks until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	a.log.Info().
		Str("kernel", a.caps.KernelRelease).
		Str("arch", a.caps.Architecture).
		Bool("btf", a.caps.BTFAvailable).
		Bool("ringBuffer", a.caps.RingBuffer).
		Bool("degraded", a.caps.Degraded()).
		Msg("kubelium sensor starting")

	a.metrics.AgentUp.Set(1)
	a.recordCapabilities()

	for _, att := range a.loader.Attachments() {
		a.metrics.SetProgram(att.Name, string(att.Mode), att.Attached)

		if att.Attached {
			a.log.Info().Str("program", att.Name).Str("target", att.Target).
				Str("mode", string(att.Mode)).Msg("attached")
		} else {
			// A program that did not attach is always reported: a sensor must
			// never report itself healthy while silently missing a feature.
			a.log.Warn().Str("program", att.Name).Str("target", att.Target).
				Str("reason", att.Error).Msg("not attached")
		}
	}

	for _, reason := range a.caps.DegradedReasons {
		a.log.Warn().Str("reason", reason).Msg("degraded capability")
	}

	// Start the node-scoped Kubernetes watches. A failure is logged and
	// collection continues from the kernel and from cache: an API server
	// outage must never stop observation (PLAN.md §23).
	if a.enricher != nil && a.cfg.Kubernetes.Enabled {
		if err := a.enricher.Start(ctx); err != nil {
			a.log.Warn().Err(err).Msg("kubernetes watch failed to start; attribution degraded")
		} else {
			a.log.Info().Str("node", a.cfg.Agent.NodeName).
				Msg("node-scoped kubernetes watch started")
		}
	}

	// Periodic flush so a long-running sensor does not sit on buffered records.
	flushTick := time.NewTicker(time.Second)
	defer flushTick.Stop()

	// Periodic counter reporting so loss is visible without polling the API.
	reportTick := time.NewTicker(30 * time.Second)
	defer reportTick.Stop()

	runErr := make(chan error, 1)

	go func() {
		runErr <- a.reader.Run(ctx)
	}()

	for {
		select {
		case <-ctx.Done():
			return a.shutdown()

		case err := <-runErr:
			if err != nil {
				return fmt.Errorf("event reader stopped: %w", err)
			}
			return a.shutdown()

		case <-flushTick.C:
			if err := a.exp.Flush(); err != nil {
				a.log.Warn().Err(err).Msg("export flush failed")
			}

			// Expire UDP aggregation windows.
			a.udp.Expire(time.Now())

			// Expire idle flows. A PENDING flow that expires is reported as a
			// FAILED attempt, never as a confirmed connection (PLAN.md §13).
			for _, f := range a.flows.Expire(time.Now()) {
				if rec := a.buildFlowRecord(f); rec != nil {
					if err := a.exp.Write(*rec); err != nil {
						a.metrics.ExportFailures.Inc()
						a.log.Warn().Err(err).Msg("expired flow export failed")
					} else {
						a.metrics.EventsTotal.WithLabelValues(rec.EventType).Inc()
					}
				}
			}

		case <-reportTick.C:
			a.reportCounters()
		}
	}
}

// handle enriches and exports one kernel event.
//
// It runs on the reader goroutine and must not block: a slow enrichment path
// would back up the ring buffer and cause the kernel to drop events.
func (a *Agent) handle(e *events.KernelEvent) {
	// Process lifecycle events feed the tracker. They are not exported as
	// flows, but an exec is worth emitting because it is an identity refresh.
	switch e.Type {
	case events.EventProcExec, events.EventProcFork, events.EventProcExit:
		a.tracker.Observe(e)
		if e.Type != events.EventProcExec {
			return
		}

	case events.EventUDPSend, events.EventDNS:
		// UDP is NOT a connection and must never be folded into the TCP flow
		// table (PLAN.md §6.6). DNS additionally carries a bounded payload that
		// is parsed here and then discarded.
		a.handleUDP(e)
		return
	}

	// Fold the observation into the flow table. This is where separate kernel
	// observations become a connection record (PLAN.md §3.2, §13).
	//
	// A record is exported only when the observation materially changed the
	// flow. Exporting on every observation costs an order of magnitude more
	// than the observation itself, for a record identical to the previous one
	// (docs/IMPLEMENTATION_PLAN.md §2.4). Nothing is lost: the flow is created,
	// every transition is recorded in StatesSeen, and the terminal record
	// carries the complete lifecycle.
	f, changed, evicted := a.flows.Consume(e, a.eventTime(e))

	if f != nil && changed {
		if rec := a.buildFlowRecord(f); rec != nil {
			if err := a.exp.Write(*rec); err != nil {
				a.metrics.ExportFailures.Inc()
				a.log.Warn().Err(err).Msg("flow export failed")
			} else {
				a.metrics.EventsTotal.WithLabelValues(rec.EventType).Inc()
			}
		}
	}

	// Flows the table's bound forced out get a terminal record rather than
	// being dropped. Without this a connection that outlives the table's
	// capacity is never reported as ending: Expire() is the only other terminal
	// path and it cannot see a flow that has already been deleted.
	//
	// Consume has already released the aggregator lock, so these writes never
	// serialize hot-path work behind export I/O.
	for _, ef := range evicted {
		if rec := a.buildFlowRecord(ef); rec != nil {
			if err := a.exp.Write(*rec); err != nil {
				a.metrics.ExportFailures.Inc()
				a.log.Warn().Err(err).Msg("evicted flow export failed")
			} else {
				a.metrics.EventsTotal.WithLabelValues(rec.EventType).Inc()
			}
		}
	}

	// The raw observation stream is opt-in. It is useful for kernel-level
	// debugging but multiplies export volume by the number of observations per
	// connection, so it is off by default.
	if !a.rawObservations {
		return
	}

	rec := a.buildRecord(e)
	if err := a.exp.Write(rec); err != nil {
		a.metrics.ExportFailures.Inc()
		a.log.Warn().Err(err).Msg("export failed")
	} else {
		a.metrics.EventsTotal.WithLabelValues(rec.EventType).Inc()
	}
}

// eventTime converts a kernel monotonic timestamp to wall time.
func (a *Agent) eventTime(e *events.KernelEvent) time.Time {
	return e.MonotonicTime(a.bootWall, a.bootMono)
}

// buildRecord converts a kernel event into an exportable record.
func (a *Agent) buildRecord(e *events.KernelEvent) exporter.Record {
	ts := e.MonotonicTime(a.bootWall, a.bootMono)

	rec := exporter.Record{
		EventID:     a.nextEventID(),
		EventType:   e.Type.String(),
		Timestamp:   exporter.FormatTimestamp(ts),
		MonotonicNS: e.KtimeNS,
		HostID:      a.hostID,
		NodeName:    a.nodeName,
		BootID:      a.bootID,
		Protocol:    exporter.ProtocolName(e.Tuple.Protocol),
		Family:      exporter.FamilyName(e.Tuple.Family),
	}

	// Endpoints are only reported when the kernel actually populated them.
	// At connect time the source is unknown, so emitting ":0" would be
	// misleading (docs/IMPLEMENTATION_PLAN.md §2.3).
	if e.Flags&events.FlagHasSrc != 0 {
		rec.Source = e.Tuple.Source.String()
	}
	if e.Flags&events.FlagHasDest != 0 {
		rec.Destination = e.Tuple.Dest.String()
	}

	if e.Tuple.Protocol == 6 {
		rec.Direction = "outbound"
		if e.Type == events.EventTCPAccept {
			rec.Direction = "inbound"
		}
	}

	if e.Type == events.EventTCPState {
		rec.State = e.NewState.String()
		rec.PrevState = e.OldState.String()
	}

	// Identity resolution. A failure to resolve yields an explicit
	// "unresolved" status, never a fabricated identity (PLAN.md §3.4).
	ident := events.ProcessIdentity{
		PID:           e.PID,
		TGID:          e.TGID,
		PPID:          e.PPID,
		UID:           e.UID,
		GID:           e.GID,
		StartBoottime: e.StartBoot,
		Comm:          e.Comm,
		NetnsInum:     e.NetnsInum,
	}

	status := events.IdentityUnresolved
	method := "kernel"

	if e.StartBoot != 0 {
		resolved, err := a.tracker.Resolve(e.PID, e.StartBoot)
		switch {
		case err == nil:
			ident = *resolved
			status = events.IdentityResolved
			method = "kernel+procfs"
			a.metrics.ProcessResolves.WithLabelValues("resolved").Inc()
		case errors.Is(err, process.ErrProcessGone):
			// The process exited before resolution: partial, not a failure.
			status = events.IdentityPartial
			method = "kernel"
			a.metrics.ProcessResolves.WithLabelValues("gone").Inc()
		case errors.Is(err, process.ErrStartTimeMismatch):
			// PID reuse detected: the kernel-reported start time no longer
			// matches procfs, so the PID now belongs to a different process.
			// Reporting the kernel fields alone is safer than trusting a
			// lookup that could describe the wrong process.
			status = events.IdentityUnresolved
			method = "pid-reuse-detected"
			a.metrics.ProcessResolves.WithLabelValues("pid_reuse").Inc()
		default:
			status = events.IdentityPartial
			method = "kernel"
			a.metrics.ProcessResolves.WithLabelValues("error").Inc()
		}

		// A resolved process whose exe symlink could not be read is PARTIAL,
		// not fully resolved: reading /proc/<pid>/exe for another user's
		// process requires CAP_SYS_PTRACE, which the sensor deliberately does
		// not request. comm and cgroupPath are still present and useful.
		if status == events.IdentityResolved && ident.ExePath == "" {
			status = events.IdentityPartial
			method = "kernel+procfs(no-exe)"
		}
	}

	rec.Process = ident
	rec.IdentityStatus = string(status)
	rec.ResolutionMethod = method

	// Container and Kubernetes attribution, from the cgroup path the process
	// resolver captured. A failure here degrades to a partial identity and must
	// never discard the kernel-observed facts above.
	a.enrichIdentity(&rec, ident, &status, &method)

	return rec
}

// enrichIdentity adds container and Kubernetes identity to a record.
//
// Every step is best-effort: an unavailable Kubernetes API, an unrecognised
// cgroup layout or a pod sandbox all yield a PARTIAL identity rather than a
// wrong one (PLAN.md §3.4, §9).
func (a *Agent) enrichIdentity(
	rec *exporter.Record,
	ident events.ProcessIdentity,
	status *events.IdentityStatus,
	method *string,
) {
	if a.containers == nil {
		return
	}

	if ident.CgroupPath == "" {
		return
	}

	ctx := context.Background()

	ctr, err := a.containers.ResolveByCgroup(ctx, ident.CgroupPath)
	if err != nil {
		// A host process is not a container. That is an explicit outcome, not
		// a failure, so the record is left as-is -- but its systemd unit is
		// still worth carrying, so host traffic is attributable to a named
		// service rather than appearing anonymous in a topology.
		a.metrics.ContainerResolve.WithLabelValues("not_container").Inc()

		if ident.SystemdUnit == "" {
			ident.SystemdUnit = a.containers.HostUnit(ident.CgroupPath)
			if ident.SystemdUnit != "" {
				rec.Process = ident
				*method = *method + "+systemd"
			}
		}
		return
	}

	rec.Container = *ctr
	*method = *method + "+cgroup"
	a.metrics.ContainerResolve.WithLabelValues("resolved").Inc()

	if a.enricher == nil {
		return
	}

	kid := a.enricher.Identity(ctr.ID, ctr.PodUID)
	if kid.PodUID == "" {
		// A container with no Pod identity is still a container; the record
		// stays partial rather than being dropped.
		a.metrics.K8sResolves.WithLabelValues("unresolved").Inc()
		if *status == events.IdentityResolved {
			*status = events.IdentityPartial
		}
		return
	}

	rec.Kubernetes = kid
	*method = *method + "+kubernetes"
	a.metrics.K8sResolves.WithLabelValues("resolved").Inc()

	// The destination may be a Service ClusterIP rather than a Pod IP.
	if dest := rec.Destination; dest != "" {
		if host, _, splitErr := net.SplitHostPort(dest); splitErr == nil {
			a.attributeService(rec, host, time.Now())
		}
	}

	if *status == events.IdentityUnresolved || *status == events.IdentityPartial {
		*status = events.IdentityResolved
	}

	rec.IdentityStatus = string(*status)
	rec.ResolutionMethod = *method
}

// attributeService resolves a DESTINATION IP to a Service.
//
// The original socket destination is always preserved separately: an inferred
// Service identity is enrichment, never a replacement for what the kernel
// actually observed (PLAN.md §10.4).
func (a *Agent) attributeService(rec *exporter.Record, destIP string, at time.Time) {
	if a.enricher == nil || destIP == "" {
		return
	}

	svc, err := a.enricher.ServiceForIP(destIP)
	if err != nil || svc == nil {
		// Not a ClusterIP, or ambiguous. Either way the raw destination stands.
		return
	}

	rec.Kubernetes.ServiceName = svc.Name
	rec.Kubernetes.ServiceNS = svc.Namespace
}

// nextEventID returns a monotonic, per-process event identifier.
func (a *Agent) nextEventID() string {
	n := a.seq.Add(1)
	return fmt.Sprintf("%s-%d", a.bootID, n)
}

// recordCapabilities publishes the capability probe as metrics.
func (a *Agent) recordCapabilities() {
	c := a.caps

	a.metrics.SetCapability("btf", c.BTFAvailable)
	a.metrics.SetCapability("tracing", c.Tracing)
	a.metrics.SetCapability("raw_tracepoint", c.RawTracepoint)
	a.metrics.SetCapability("ring_buffer", c.RingBuffer)
	a.metrics.SetCapability("bounded_loops", c.BoundedLoops)
	a.metrics.SetCapability("socket_cookie", c.SocketCookieTracing)
	a.metrics.SetCapability("cgroup_id", c.CgroupIDTracing)
	a.metrics.SetCapability("tcp_connect", c.TCPConnect)
	a.metrics.SetCapability("tcp_accept", c.TCPAccept)
	a.metrics.SetCapability("tcp_state", c.TCPState)
	a.metrics.SetCapability("process_lifecycle", c.ProcessLifecycle)
	a.metrics.SetCapability("udp", c.UDP)
	a.metrics.SetCapability("dns", c.DNS)

	a.metrics.Degraded.Set(float64(len(c.DegradedReasons)))
}

// addCounterDelta advances a Prometheus counter by the change in a cumulative
// source since the previous report.
//
// The source values are cumulative and monotonic, while a Prometheus counter
// must be advanced by a delta. Only reportCounters mutates these, and it runs on
// a single ticker goroutine, so no synchronization is needed.
func (a *Agent) addCounterDelta(last *uint64, current uint64, add func(float64)) {
	if current <= *last {
		// A counter that went backwards means the source was reset (a process
		// restart, or a map re-created). Reporting a negative delta is invalid,
		// so re-baseline instead of emitting garbage.
		*last = current
		return
	}
	add(float64(current - *last))
	*last = current
}

// reportCounters logs the loss and throughput counters and updates the gauges.
func (a *Agent) reportCounters() {
	rs := a.reader.Stats()
	fs := a.flows.Stats()

	// Bounded label sets only: no PID, Pod UID, IP or container ID
	// (PLAN.md §19).
	a.metrics.ProcessCache.Set(float64(a.tracker.Len()))
	a.metrics.FlowTable.Set(float64(a.flows.Len()))

	// Prometheus counters are monotonic and must be advanced by the DELTA since
	// the last report. Passing the cumulative value would double-count on every
	// tick; passing a constant left these metrics permanently at zero, so an
	// operator watching for loss saw a healthy sensor while events were being
	// dropped.
	a.addCounterDelta(&a.lastRecordsLost, rs.RecordsLost,
		func(d float64) { a.metrics.EventsDropped.WithLabelValues("reader_lost").Add(d) })
	a.addCounterDelta(&a.lastDecodeFailures, rs.DecodeFailures,
		func(d float64) { a.metrics.EventsDropped.WithLabelValues("decode_failure").Add(d) })
	a.addCounterDelta(&a.lastUnknownTypes, rs.UnknownTypes,
		func(d float64) { a.metrics.EventsDropped.WithLabelValues("unknown_type").Add(d) })
	a.addCounterDelta(&a.lastFlowEvicted, fs.Evicted,
		func(d float64) { a.metrics.FlowEvictions.Add(d) })

	for _, m := range a.loader.MapInfos() {
		if m.Name == bpf.MapActiveSockets {
			a.metrics.SocketCache.Set(float64(m.Entries))
			a.metrics.SocketCacheCapacity.Set(float64(m.MaxEntries))
		}
	}

	if kc, err := a.loader.Counters(); err == nil {
		a.addCounterDelta(&a.lastRingbufFailures, kc[bpf.CounterRingbufReserveFail.Name()],
			func(d float64) { a.metrics.RingbufFailures.Add(d) })
		a.addCounterDelta(&a.lastMapUpdateFailures, kc[bpf.CounterMapUpdateFail.Name()],
			func(d float64) { a.metrics.EventsDropped.WithLabelValues("map_update_failure").Add(d) })
		// The correlation lookup is the only source of identity for a flow's
		// source, so this is the counter that explains `unknown:unattributed`.
		// It was reachable only via the status socket; measured live at 144,832
		// and climbing while every scrapeable counter read zero.
		a.addCounterDelta(&a.lastCorrelationMisses, kc[bpf.CounterCorrelationMiss.Name()],
			func(d float64) { a.metrics.CorrelationMisses.Add(d) })
	}

	a.log.Info().
		Uint64("recordsRead", rs.RecordsRead).
		Uint64("recordsLost", rs.RecordsLost).
		Uint64("decodeFailures", rs.DecodeFailures).
		Uint64("unknownTypes", rs.UnknownTypes).
		Msg("event reader counters")

	if kc, err := a.loader.Counters(); err == nil {
		a.log.Info().
			Uint64("eventsSubmitted", kc[bpf.CounterEventsSubmitted.Name()]).
			Uint64("ringbufReserveFailures", kc[bpf.CounterRingbufReserveFail.Name()]).
			Uint64("mapUpdateFailures", kc[bpf.CounterMapUpdateFail.Name()]).
			Uint64("correlationMisses", kc[bpf.CounterCorrelationMiss.Name()]).
			Msg("kernel counters")
	}
}

// Status is a snapshot of the sensor's runtime state.
type Status struct {
	Started      time.Time        `json:"started"`
	Uptime       string           `json:"uptime"`
	HostID       string           `json:"hostId,omitempty"`
	NodeName     string           `json:"nodeName,omitempty"`
	BootID       string           `json:"bootId,omitempty"`
	Capabilities bpf.Capabilities `json:"capabilities"`
	Attachments  []bpf.Attachment `json:"attachments"`
	Maps         []bpf.MapInfo    `json:"maps"`
	Reader       Stats            `json:"reader"`
	Process      process.Stats    `json:"processCache"`
	Flows        flow.Stats       `json:"flowTable"`
	UDP          UDPStats         `json:"udp"`
	Containers   container.Stats  `json:"containers,omitempty"`
	Kubernetes   kubernetes.Stats `json:"kubernetes,omitempty"`
	Export       exporter.Stats   `json:"export"`

	// Push is present only when export.mode is "push". It carries queue and
	// delivery detail that the generic Export counters cannot express, most
	// importantly how many records were DROPPED and in which direction the
	// pressure was applied.
	Push   *exporter.PushStats `json:"push,omitempty"`
	Kernel map[string]uint64   `json:"kernelCounters,omitempty"`
}

// Metrics exposes the Prometheus collectors, so the caller can serve them.
func (a *Agent) Metrics() *health.Metrics { return a.metrics }

// Status returns a snapshot of the sensor's runtime state.
func (a *Agent) Status() Status {
	a.mu.Lock()
	started := a.started
	a.mu.Unlock()

	st := Status{
		Started:      started,
		Uptime:       time.Since(started).Round(time.Second).String(),
		HostID:       a.hostID,
		NodeName:     a.nodeName,
		BootID:       a.bootID,
		Capabilities: a.caps,
		Attachments:  a.loader.Attachments(),
		Maps:         a.loader.MapInfos(),
		Process:      a.tracker.Stats(),
		Flows:        a.flows.Stats(),
		UDP:          a.udp.Stats(),
		Export:       a.exp.Stats(),
	}

	if a.push != nil {
		ps := a.push.PushStats()
		st.Push = &ps
	}

	if a.reader != nil {
		st.Reader = a.reader.Stats()
	}

	if a.containers != nil {
		st.Containers = a.containers.Stats()
	}
	if a.enricher != nil {
		st.Kubernetes = a.enricher.Stats()
	}

	if kc, err := a.loader.Counters(); err == nil {
		st.Kernel = kc
	}

	return st
}

// shutdown releases every resource exactly once.
func (a *Agent) shutdown() error {
	a.mu.Lock()
	if a.stopped {
		a.mu.Unlock()
		return nil
	}
	a.stopped = true
	a.mu.Unlock()

	var errs []error

	if a.enricher != nil {
		if err := a.enricher.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if a.reader != nil {
		if err := a.reader.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if err := a.exp.Close(); err != nil {
		errs = append(errs, err)
	}

	if err := a.loader.Close(); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

// Close releases the agent's resources without running it.
func (a *Agent) Close() error { return a.shutdown() }
