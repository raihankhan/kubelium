// SPDX-License-Identifier: Apache-2.0

// Package health exposes Prometheus metrics and readiness state.
//
// LABEL CARDINALITY IS BOUNDED BY CONSTRUCTION. PID, Pod UID, IP address,
// connection ID and container ID are NEVER used as label values, because a
// metric with an unbounded label set exhausts memory on a busy node
// (PLAN.md §19).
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
	ExportFailures   prometheus.Counter
	KernelCapability *prometheus.GaugeVec
	Degraded         prometheus.Gauge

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
			Help: "Entries in the kernel socket correlation map.",
		}),

		ProcessCache: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kubelium_process_cache_entries",
			Help: "Entries in the userspace process identity cache.",
		}),

		FlowTable: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "kubelium_flow_table_entries",
			Help: "Entries in the userspace flow table.",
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
		m.ProcessCache,
		m.FlowTable,
		m.ExportFailures,
		m.KernelCapability,
		m.Degraded,
	)

	return m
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
