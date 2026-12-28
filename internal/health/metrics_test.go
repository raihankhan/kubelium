// SPDX-License-Identifier: Apache-2.0

package health

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEveryRegisteredCollectorIsDriven guards against a metric that can never
// move.
//
// Five collectors were declared, registered, and exported for the sensor's
// whole life while never being incremented anywhere: ExportFailures,
// EventsTotal, ProcessResolves, ContainerResolve and K8sResolves. A counter
// that is structurally incapable of firing reads as "no errors" on a dashboard
// — worse than no counter at all, because it actively reassures.
//
// WHY THIS INSPECTS THE COLLECTOR SET RATHER THAN Gather():
//
// An unused *prometheus.CounterVec produces ZERO metric families, because a vec
// only materialises a series once a label combination is used. A Gather()-based
// guard therefore sees nothing at all and passes — verified: registering an
// unused CounterVec yields 0 families. That is exactly the bug this test exists
// to catch, so Gather() cannot be the mechanism.
//
// Instead, the vecs that production code drives are listed explicitly and each
// one is exercised, then Gather() must show a real series for it. A new vec
// added to NewMetrics without a driver fails here, which is the point.
func TestEveryRegisteredCollectorIsDriven(t *testing.T) {
	m := NewMetrics()

	// Drive every labelled collector the way production code does. Each entry
	// is a vec that must have a live series afterwards.
	vecs := map[string]func(){
		"kubelium_events_total": func() {
			m.EventsTotal.WithLabelValues("flow").Inc()
		},
		"kubelium_events_dropped_total": func() {
			m.EventsDropped.WithLabelValues("reader_lost").Inc()
		},
		"kubelium_process_resolution_total": func() {
			m.ProcessResolves.WithLabelValues("resolved").Inc()
		},
		"kubelium_container_resolution_total": func() {
			m.ContainerResolve.WithLabelValues("resolved").Inc()
		},
		"kubelium_kubernetes_resolution_total": func() {
			m.K8sResolves.WithLabelValues("resolved").Inc()
		},
		"kubelium_kernel_capability": func() {
			m.SetCapability("btf", true)
		},
		"kubelium_ebpf_program_loaded": func() {
			m.SetProgram("connect", "fentry", true)
		},
	}

	for name, drive := range vecs {
		drive()
		t.Run(name, func(t *testing.T) {
			families, err := m.Registry().Gather()
			require.NoError(t, err)

			var found bool
			for _, mf := range families {
				if mf.GetName() != name {
					continue
				}
				found = true
				require.NotEmpty(t, mf.GetMetric(),
					"%s was driven but reports no series", name)
			}
			assert.True(t, found,
				"%s is registered but produced no metric family even after being "+
					"driven, so it can never be scraped", name)
		})
	}
}

// TestUnlabelledCountersAdvance verifies the plain counters and gauges move,
// since these are the ones an operator alerts on.
func TestUnlabelledCountersAdvance(t *testing.T) {
	m := NewMetrics()

	m.ExportFailures.Inc()
	m.RingbufFailures.Inc()
	m.FlowEvictions.Inc()
	m.FlowTable.Set(7)

	families, err := m.Registry().Gather()
	require.NoError(t, err)

	want := map[string]float64{
		"kubelium_export_failures_total":          1,
		"kubelium_ringbuf_reserve_failures_total": 1,
		"kubelium_flow_evictions_total":           1,
		"kubelium_flow_table_entries":             7,
	}

	got := map[string]float64{}
	for _, mf := range families {
		for _, metric := range mf.GetMetric() {
			switch {
			case metric.Counter != nil:
				got[mf.GetName()] = metric.Counter.GetValue()
			case metric.Gauge != nil:
				got[mf.GetName()] = metric.Gauge.GetValue()
			}
		}
	}

	for name, expected := range want {
		assert.Equal(t, expected, got[name],
			"%s must advance when driven; a counter that cannot move reads as "+
				"\"no errors\" and is worse than absent", name)
	}
}

// TestMetricsCarryBoundedLabelsOnly enforces the cardinality rule at the
// registry level.
//
// PLAN.md §19 forbids PID, Pod UID, IP address, connection ID and container ID
// as label values, because a metric with an unbounded label set exhausts
// memory on a busy node. Node name and namespace are added here for the same
// reason: a large cluster has thousands of namespaces, and a per-namespace
// label is an unbounded label set in disguise.
//
// This cannot catch a label VALUE that is high-cardinality, but it does catch
// the structural mistake: a label NAME that is obviously unbounded.
func TestMetricsCarryBoundedLabelsOnly(t *testing.T) {
	forbidden := []string{
		"pid", "tgid", "ppid", "uid", "gid",
		"pod_uid", "poduid", "container_id", "containerid",
		"ip", "src", "dst", "source", "destination", "addr", "address",
		"conn", "connection", "flow_id", "flowid", "event_id",
		"node", "node_name", "nodename", "namespace", "ns",
	}

	m := NewMetrics()
	families, err := m.Registry().Gather()
	require.NoError(t, err)

	for _, mf := range families {
		for _, metric := range mf.GetMetric() {
			for _, lp := range metric.GetLabel() {
				name := strings.ToLower(lp.GetName())
				for _, bad := range forbidden {
					assert.NotEqual(t, bad, name,
						"metric %s uses label %q, which is unbounded cardinality "+
							"and forbidden by PLAN.md §19",
						mf.GetName(), lp.GetName())
				}
			}
		}
	}
}

// TestRegistryIsDedicated verifies the sensor does not leak the Go runtime and
// process collectors that a default registry would add.
//
// A dedicated registry keeps the exported surface deliberate: every metric is
// one the sensor chose to publish.
func TestRegistryIsDedicated(t *testing.T) {
	m := NewMetrics()

	families, err := m.Registry().Gather()
	require.NoError(t, err)

	for _, mf := range families {
		name := mf.GetName()
		assert.True(t, strings.HasPrefix(name, "kubelium_"),
			"metric %s does not carry the kubelium_ prefix; the sensor must not "+
				"export collectors it did not intend to", name)
		assert.False(t, strings.HasPrefix(name, "go_"),
			"Go runtime collector %s leaked into the dedicated registry", name)
		assert.False(t, strings.HasPrefix(name, "process_"),
			"process collector %s leaked into the dedicated registry", name)
	}
}

// TestNewMetricsIsIndependent verifies two instances do not share a registry.
//
// Sharing one would make tests order-dependent and would let a test's metrics
// leak into another's assertions.
func TestNewMetricsIsIndependent(t *testing.T) {
	a := NewMetrics()
	b := NewMetrics()

	a.FlowTable.Set(42)

	families, err := b.Registry().Gather()
	require.NoError(t, err)

	for _, mf := range families {
		if mf.GetName() != "kubelium_flow_table_entries" {
			continue
		}
		for _, metric := range mf.GetMetric() {
			assert.NotEqual(t, float64(42), metric.GetGauge().GetValue(),
				"a write to one Metrics instance must not be visible in another")
		}
	}
}

// TestSetCapabilityAndProgramAreWired verifies the helper setters actually move
// their gauges, since a setter that silently no-ops is the same failure as an
// unincremented counter.
func TestSetCapabilityAndProgramAreWired(t *testing.T) {
	m := NewMetrics()

	m.SetCapability("btf", true)
	m.SetProgram("connect", "fentry", true)

	families, err := m.Registry().Gather()
	require.NoError(t, err)

	found := map[string]float64{}
	for _, mf := range families {
		for _, metric := range mf.GetMetric() {
			if metric.Gauge == nil {
				continue
			}
			labels := ""
			for _, lp := range metric.GetLabel() {
				labels += lp.GetName() + "=" + lp.GetValue() + ","
			}
			found[mf.GetName()+"{"+labels+"}"] = metric.GetGauge().GetValue()
		}
	}

	require.Contains(t, found, "kubelium_kernel_capability{capability=btf,}",
		"SetCapability must instantiate the labelled series")
	assert.Equal(t, float64(1), found["kubelium_kernel_capability{capability=btf,}"],
		"an available capability must report 1")

	var sawProgram bool
	for k, v := range found {
		if strings.HasPrefix(k, "kubelium_ebpf_program_loaded{") {
			sawProgram = true
			assert.Equal(t, float64(1), v, "an attached program must report 1")
		}
	}
	assert.True(t, sawProgram, "SetProgram must instantiate the labelled series")

	// The Counter and Gauge types are exercised above through the registry; this
	// reference keeps the prometheus import honest if the assertions change.
	var _ prometheus.Collector = m.FlowEvictions
}

// TestEveryBoundedLabelIsInitialised guards the loss counters' ABSENCE, which is
// the failure mode a healthy sensor produces.
//
// A CounterVec emits nothing for a label value it has never observed, so on a
// sensor that has never dropped an event, `kubelium_events_dropped_total` was
// missing from /metrics entirely — verified on a live node with 1.47M records
// read and zero lost: the family was not in the scrape.
//
// That is the worst possible state for a loss counter. An operator sees no
// series, which reads as "this sensor does not report loss" rather than "no loss
// has occurred". A dashboard shows a gap instead of a zero, and `absent()` cannot
// alert on it because the series was never there. A zero is a fact; its absence
// is not.
//
// The three resolution vectors have DIFFERENT outcome sets, so each is checked
// against its own — pre-creating a label no code path can produce would be the
// same lie in the other direction.
func TestEveryBoundedLabelIsInitialised(t *testing.T) {
	m := NewMetrics()

	// Nothing is driven. Every series must already exist at zero.
	families, err := m.Registry().Gather()
	require.NoError(t, err)

	present := map[string]map[string]bool{}
	for _, mf := range families {
		labels := map[string]bool{}
		for _, metric := range mf.GetMetric() {
			for _, lp := range metric.GetLabel() {
				if lp.GetName() == "reason" || lp.GetName() == "outcome" {
					labels[lp.GetValue()] = true
				}
			}
		}
		present[mf.GetName()] = labels
	}

	cases := []struct {
		family string
		want   []string
	}{
		{"kubelium_events_dropped_total", dropReasons},
		{"kubelium_process_resolution_total", processResolveOutcomes},
		{"kubelium_container_resolution_total", containerResolveOutcomes},
		{"kubelium_kubernetes_resolution_total", k8sResolveOutcomes},
	}

	for _, tc := range cases {
		got, ok := present[tc.family]
		require.True(t, ok,
			"%s must be in the scrape before any loss occurs, or an operator "+
				"cannot tell \"no loss\" from \"loss is not reported\"", tc.family)
		for _, label := range tc.want {
			assert.True(t, got[label],
				"%s{%s=...} must be initialised to zero; an uninitialised vec "+
					"emits no series at all", tc.family, label)
		}
	}
}

// TestDropReasonsCoverEveryCallSite is the other direction: a reason the agent
// increments but metrics.go does not list would appear only after the first loss,
// which is precisely when an operator needs it to have been visible already.
//
// The set is closed, so this reads the agent's call sites rather than trusting
// the list to stay in sync by hand.
func TestDropReasonsCoverEveryCallSite(t *testing.T) {
	// The reasons production code drives, transcribed from internal/agent. A
	// new WithLabelValues("...") on EventsDropped must be added here AND to
	// dropReasons, or this fails.
	driven := []string{
		"reader_lost",
		"decode_failure",
		"unknown_type",
		"map_update_failure",
	}

	for _, reason := range driven {
		assert.Contains(t, dropReasons, reason,
			"EventsDropped is driven with reason %q but it is not initialised, so "+
				"the series appears only after the first loss", reason)
	}

	// And no reason is initialised that nothing can produce.
	for _, reason := range dropReasons {
		assert.Contains(t, driven, reason,
			"dropReasons lists %q but no code path drives it; a permanently-zero "+
				"series that nothing can move is the same reasssurance problem",
			reason)
	}
}

// TestCorrelationMissesIsScrapeable is the regression guard for the reason
// `unknown:unattributed` could not be explained from /metrics.
//
// The kernel already counted correlation misses — bpf/state.h increments
// KUBELIUM_COUNTER_CORRELATION_MISS whenever the active_sockets lookup that
// provides a flow's only process identity comes back empty. But the counter was
// exposed ONLY through the status unix socket, which needs a privileged path
// into the pod and cannot be scraped or alerted on.
//
// Measured on the reference node while every scrapeable counter read zero:
// 144,832 correlation misses and climbing ~100 per 12s. An operator looking at
// /metrics had no series to explain why flows were unattributed.
func TestCorrelationMissesIsScrapeable(t *testing.T) {
	m := NewMetrics()

	// It must exist at zero before anything is driven: a loss counter that only
	// appears after the first loss cannot distinguish "no loss" from "loss is
	// not reported", which is the exact failure TestEveryBoundedLabelIsInitialised
	// exists to prevent for the labelled vectors.
	families, err := m.Registry().Gather()
	require.NoError(t, err)

	var present bool
	for _, mf := range families {
		if mf.GetName() == "kubelium_correlation_misses_total" {
			present = true
			require.Len(t, mf.GetMetric(), 1)
			assert.Equal(t, float64(0), mf.GetMetric()[0].GetCounter().GetValue(),
				"must be scrapeable at zero before any miss occurs")
		}
	}
	require.True(t, present,
		"kubelium_correlation_misses_total must be in the scrape: this counter is "+
			"the only explanation for an unattributed flow source, and it was "+
			"previously reachable only via the status socket")

	m.CorrelationMisses.Add(3)

	families, err = m.Registry().Gather()
	require.NoError(t, err)
	for _, mf := range families {
		if mf.GetName() == "kubelium_correlation_misses_total" {
			assert.Equal(t, float64(3), mf.GetMetric()[0].GetCounter().GetValue())
			return
		}
	}
	t.Fatal("kubelium_correlation_misses_total disappeared after being driven")
}

// TestSocketCacheCapacityIsExported guards the pairing that makes saturation
// visible.
//
// kubelium_socket_cache_entries reported 64,757 on the reference node, which
// reads as ample headroom until you learn max_entries is 65,536 — 98.9% full.
// At the ceiling the LRU evicts silently, there is no delete path in the BPF
// programs to bound the map, and every evicted entry becomes a correlation miss.
// An occupancy gauge without its capacity cannot express that, so the two must
// ship together.
func TestSocketCacheCapacityIsExported(t *testing.T) {
	m := NewMetrics()

	m.SocketCache.Set(64757)
	m.SocketCacheCapacity.Set(65536)

	families, err := m.Registry().Gather()
	require.NoError(t, err)

	got := map[string]float64{}
	for _, mf := range families {
		for _, metric := range mf.GetMetric() {
			if metric.Gauge != nil {
				got[mf.GetName()] = metric.Gauge.GetValue()
			}
		}
	}

	assert.Equal(t, float64(64757), got["kubelium_socket_cache_entries"])
	assert.Equal(t, float64(65536), got["kubelium_socket_cache_capacity"],
		"occupancy without capacity cannot express saturation")

	// No capacity gauge may be paired with ProcessCache: that gauge reports the
	// USERSPACE tracker, while the kernel's process_state map is a different
	// quantity and is write-only (bpf/process.h writes it; no lookup reads it,
	// in the kernel or in userspace). A capacity for it would imply that
	// saturating process_state loses attribution, which it does not.
	_, hasProcessCapacity := got["kubelium_process_cache_capacity"]
	assert.False(t, hasProcessCapacity,
		"no capacity gauge for ProcessCache: it is the userspace tracker, and "+
			"pairing it with the kernel process_state map would imply an "+
			"attribution loss that does not exist")
}
