// SPDX-License-Identifier: Apache-2.0

// Package health exposes Prometheus metrics and readiness state.
//
// LABEL CARDINALITY IS BOUNDED BY CONSTRUCTION. PID, Pod UID, IP address,
// connection ID and container ID are NEVER used as label values, because a
// metric with an unbounded label set exhausts memory on a busy node
// (PLAN.md §19).
//
// Node name and namespace are excluded for the same reason: a large cluster has
// thousands of namespaces and hundreds of nodes, so a per-namespace label is an
// unbounded label set wearing a disguise. TestMetricsCarryBoundedLabelsOnly
// enforces the whole list against the registry.
package health

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds every exported collector.
type Metrics struct {
	registry *prometheus.Registry

	AgentUp          prometheus.Gauge
	ProgramLoaded    *prometheus.GaugeVec
	EventsTotal      *prometheus.CounterVec
	EventsDropped    *prometheus.CounterVec
	RingbufFailures  prometheus.Counter
	ProcessResolves  *prometheus.CounterVec
	ContainerResolve *prometheus.CounterVec
	K8sResolves      *prometheus.CounterVec
	SocketCache      prometheus.Gauge
	ProcessCache     prometheus.Gauge
	FlowTable        prometheus.Gauge
	FlowEvictions    prometheus.Counter
	ExportFailures   prometheus.Counter
	KernelCapability *prometheus.GaugeVec
	Degraded         prometheus.Gauge

	// CorrelationMisses counts state events whose socket correlation entry was
	// absent. That lookup is the ONLY source of process identity for a flow, so a
	// miss is an unattributable source — the `unknown:unattributed` node.
	//
	// It was reachable only through the status unix socket, so an operator
	// scraping /metrics could not see that identity was being lost. Measured on
	// the reference node: 144,832 misses, climbing ~100 per 12s, while every
	// other loss counter read zero.
	//
	// The kernel increments KUBELIUM_COUNTER_MAP_LOOKUP_MISS at the same call
	// site with the same value (bpf/state.h:90-91), so it is deliberately NOT
	// exported separately: two series for one event would imply a distinction
	// the kernel does not draw.
	CorrelationMisses prometheus.Counter

	// SocketCacheCapacity is the LRU's max_entries.
	//
	// SocketCache alone reports 64,757, which reads as plenty of headroom until
	// you know the ceiling is 65,536 — 98.9% full, at which point the kernel
	// evicts silently and each miss becomes an unattributed source. A gauge
	// without its capacity cannot express saturation.
	//
	// There is deliberately no capacity for ProcessCache. That gauge reports the
	// USERSPACE tracker, while the kernel's process_state map is a different
	// quantity — and process_state is write-only (bpf/process.h writes it; no
	// lookup reads it, in the kernel or in userspace). Pairing the two would
	// have implied that saturating process_state loses attribution, which it
	// does not.
	SocketCacheCapacity prometheus.Gauge

	mu sync.Mutex
}

// NewMetrics builds and registers every collector.
//
// A dedicated registry is used rather than the default one, so the sensor does
// not accidentally export Go runtime or process collectors it did not intend
// to, and so tests can use a fresh registry.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()

	m := &Metrics{
		registry: reg,

		AgentUp: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kubelium_agent_up",
			Help: "1 when the sensor is running and collecting.",
		}),

		// The label is a PROGRAM NAME, which is a fixed, small set.
		ProgramLoaded: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "kubelium_ebpf_program_loaded",
			Help: "1 when a kernel program is loaded and attached.",
		}, []string{"program", "mode"}),

		// Bounded label: the event type enum.
		EventsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kubelium_events_total",
			Help: "Kernel events processed, by type.",
		}, []string{"type"}),

		// Bounded label: a fixed set of loss reasons.
		EventsDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kubelium_events_dropped_total",
			Help: "Events lost, by reason.",
		}, []string{"reason"}),

		RingbufFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "kubelium_ringbuf_reserve_failures_total",
			Help: "Kernel ring-buffer reservation failures: events the kernel could not deliver.",
		}),

		ProcessResolves: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kubelium_process_resolution_total",
			Help: "Process identity resolutions, by outcome.",
		}, []string{"outcome"}),

		ContainerResolve: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kubelium_container_resolution_total",
			Help: "Container identity resolutions, by outcome.",
		}, []string{"outcome"}),

		K8sResolves: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "kubelium_kubernetes_resolution_total",
			Help: "Kubernetes identity resolutions, by outcome.",
		}, []string{"outcome"}),

		SocketCache: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kubelium_socket_cache_entries",
			Help: "Entries in the kernel socket correlation map. Compare against " +
				"kubelium_socket_cache_capacity: at the ceiling the LRU evicts " +
				"silently and correlation misses follow.",
		}),

		SocketCacheCapacity: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kubelium_socket_cache_capacity",
			Help: "max_entries of the kernel socket correlation map.",
		}),

		ProcessCache: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kubelium_process_cache_entries",
			Help: "Entries in the userspace process identity cache.",
		}),

		FlowTable: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kubelium_flow_table_entries",
			Help: "Entries in the userspace flow table.",
		}),

		// Eviction is the one loss path that fires at the sensor's DESIGNED
		// rate: at 1000 conn/s the default table fills in ~33s against a 60s
		// idleTimeout, so flows are evicted before they can expire. Without
		// this metric an operator watching /metrics sees a healthy sensor while
		// connections are being dropped.
		//
		// A non-zero rate means flow.maximumEntries is too small for the
		// connection rate. Evicted flows are still exported, marked
		// truncated=true, so this is data degradation rather than loss.
		FlowEvictions: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "kubelium_flow_evictions_total",
			Help: "Flows evicted from the table before their lifecycle completed. " +
				"Evicted flows are exported with truncated=true. A sustained rate " +
				"means flow.maximumEntries is too small for the connection rate.",
		}),

		ExportFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "kubelium_export_failures_total",
			Help: "Records that could not be exported.",
		}),

		// Bounded label: a fixed set of capability names.
		KernelCapability: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "kubelium_kernel_capability",
			Help: "1 when a kernel capability is available.",
		}, []string{"capability"}),

		Degraded: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kubelium_degraded_reasons",
			Help: "Number of degraded capability reasons.",
		}),

		CorrelationMisses: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "kubelium_correlation_misses_total",
			Help: "State events whose socket correlation entry was absent, so no " +
				"process identity could be attached. This lookup is the only source " +
				"of identity for a flow's SOURCE, so each miss is a flow that can " +
				"never be attributed. A sustained rate means the active_sockets LRU " +
				"is evicting, or sockets predate the sensor.",
		}),
	}

	reg.MustRegister(
		m.AgentUp,
		m.ProgramLoaded,
		m.EventsTotal,
		m.EventsDropped,
		m.RingbufFailures,
		m.ProcessResolves,
		m.ContainerResolve,
		m.K8sResolves,
		m.SocketCache,
		m.SocketCacheCapacity,
		m.ProcessCache,
		m.FlowTable,
		m.FlowEvictions,
		m.ExportFailures,
		m.KernelCapability,
		m.Degraded,
		m.CorrelationMisses,
	)

	// Initialise every bounded label combination to zero.
	//
	// A CounterVec emits NOTHING for a label value it has never observed, so
	// `kubelium_events_dropped_total{reason="reader_lost"}` was absent from
	// /metrics entirely on a healthy sensor. That is the worst possible state
	// for a loss counter: an operator scraping it sees no series, which reads as
	// "this sensor does not report loss" rather than "no loss has occurred", and
	// a dashboard built on the metric shows a gap instead of a zero. `absent()`
	// cannot alert on it either, because the series was never there.
	//
	// The same reasoning applies to the other bounded vectors: a zero is a fact,
	// and its absence is not. It is deliberately NOT applied to EventsTotal's
	// type label — an event type that never occurs is not the same claim as a
	// loss reason that never fired, and pre-creating every type would suggest
	// the sensor was observing event types it does not attach.
	for _, reason := range dropReasons {
		m.EventsDropped.WithLabelValues(reason)
	}
	for _, outcome := range processResolveOutcomes {
		m.ProcessResolves.WithLabelValues(outcome)
	}
	for _, outcome := range containerResolveOutcomes {
		m.ContainerResolve.WithLabelValues(outcome)
	}
	for _, outcome := range k8sResolveOutcomes {
		m.K8sResolves.WithLabelValues(outcome)
	}

	return m
}

// dropReasons are the bounded loss reasons on EventsDropped.
//
// The set is closed and enumerated here rather than inferred from call sites, so
// a reason added in the agent and not listed here is caught by
// TestEveryBoundedLabelIsInitialised rather than shipping as a series that
// appears only after the first loss.
var dropReasons = []string{
	"reader_lost",
	"decode_failure",
	"unknown_type",
	"map_update_failure",
}

// processResolveOutcomes are the outcomes on ProcessResolves.
//
// The three vectors have DIFFERENT outcome sets, and conflating them would
// pre-create labels that no code path can ever produce — which is its own lie,
// just in the other direction. Each list below is the set its own call sites
// actually use.
var processResolveOutcomes = []string{
	"resolved",
	"gone",
	"pid_reuse",
	"error",
}

// containerResolveOutcomes are the outcomes on ContainerResolve.
//
// `not_container` is an explicit outcome rather than a failure: a host process is
// not a container, and it is the common case on any node running systemd units.
var containerResolveOutcomes = []string{
	"resolved",
	"not_container",
}

// k8sResolveOutcomes are the outcomes on K8sResolves.
//
// `unresolved` means a container with no Pod identity — still a container, and
// the record stays partial rather than being dropped.
var k8sResolveOutcomes = []string{
	"resolved",
	"unresolved",
}

// Registry exposes the registry, for testing.
func (m *Metrics) Registry() *prometheus.Registry { return m.registry }

// Handler returns the /metrics handler.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{
		// Bounded timeout so a slow scrape cannot pile up goroutines.
		Timeout: 10 * time.Second,
	})
}

// SetCapability records a capability probe result.
func (m *Metrics) SetCapability(name string, available bool) {
	v := 0.0
	if available {
		v = 1.0
	}
	m.KernelCapability.WithLabelValues(name).Set(v)
}

// SetProgram records a program's attach state.
func (m *Metrics) SetProgram(name, mode string, attached bool) {
	v := 0.0
	if attached {
		v = 1.0
	}
	m.ProgramLoaded.WithLabelValues(name, mode).Set(v)
}

// Server serves /metrics and /healthz.
type Server struct {
	srv *http.Server
	ln  interface{ Close() error }

	mu     sync.Mutex
	closed bool
}

// NewServer starts a metrics server on addr.
func NewServer(addr string, m *Metrics) (*Server, error) {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})

	s := &Server{
		srv: &http.Server{
			Addr:              addr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    8 << 10,
		},
	}

	return s, nil
}

// Serve runs until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutdownCtx)
	}()

	err := s.srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Close shuts the server down.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.closed = true

	return s.srv.Close()
}
