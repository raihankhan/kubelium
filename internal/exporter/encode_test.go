// SPDX-License-Identifier: Apache-2.0

package exporter

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/raihankhan/kubelium/internal/events"
)

// The hand-written encoder exists to save CPU, but the wire schema is STABLE and
// consumers depend on it (PLAN.md §27.19). Byte-compatibility with
// encoding/json is therefore a correctness requirement, not a nicety.
//
// Every test here compares against encoding/json as the oracle. If the encoder
// ever diverges, these fail rather than letting a subtly-wrong record reach a
// consumer.

// fullRecord is a record with every field populated, so the comparison covers
// field order and presence rather than just the empty case.
func fullRecord() Record {
	return Record{
		EventID:            "flow-12345",
		EventType:          "flow",
		Timestamp:          "2026-12-23T11:16:59.464164637Z",
		MonotonicNS:        1234567890,
		FirstSeen:          "2026-12-23T11:16:50.000000000Z",
		ClusterID:          "cluster-abc",
		HostID:             "host-abc",
		NodeName:           "bm-54-39",
		BootID:             "45f7af70-0860-4749-bc72-9bc7c85ac71d",
		Source:             "10.0.0.2:51234",
		Destination:        "10.0.0.1:443",
		Protocol:           "tcp",
		Family:             "ipv4",
		Direction:          "outbound",
		State:              "closed",
		PrevState:          "time_wait",
		IdentityStatus:     "resolved",
		IdentityConfidence: "resolved",
		ResolutionMethod:   "kernel+procfs",
		ObservationCount:   4,
		StatesSeen:         []string{"ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2", "CLOSE"},
		Truncated:          true,
		Process: events.ProcessIdentity{
			PID: 100, TGID: 100, PPID: 1, UID: 0, GID: 0,
			StartBoottime: 987654321,
			Comm:          "curl",
			ExePath:       "/usr/bin/curl",
			CgroupPath:    "/sys/fs/cgroup/system.slice",
			SystemdUnit:   "app.service",
			NetnsInum:     4026531992,
		},
		Container: events.ContainerIdentity{
			ID: "abc123", Name: "web", Image: "nginx:1.25",
			ImageDigest: "sha256:deadbeef", Runtime: "containerd",
			PodUID: "pod-uid-1", PodNamespace: "default",
			QoS: "burstable",
		},
		Kubernetes: events.KubernetesIdentity{
			PodUID: "pod-uid-1", PodName: "web-0", Namespace: "default",
			NodeName: "node-1", PodIP: "10.244.0.5",
			WorkloadKind: "StatefulSet", WorkloadName: "web",
			ServiceName: "web-svc", ServiceNS: "default",
			Labels: map[string]string{"app": "web", "tier": "frontend", "a": "b"},
		},
		DNS: &events.DNSObservation{
			QName: "example.com", QType: 1, RCode: 0, RawLen: 29,
		},
	}
}

// assertMatchesStdlib is the oracle check.
func assertMatchesStdlib(t *testing.T, r Record, desc string) {
	t.Helper()

	want, err := json.Marshal(r)
	require.NoError(t, err, "%s: stdlib marshal failed", desc)

	got, ok := appendRecord(nil, &r)
	if !ok {
		// Declining is always safe: the caller falls back to the stdlib.
		return
	}

	assert.Equal(t, string(want), string(got),
		"%s: fast encoder diverged from encoding/json", desc)
}

func TestEncoderMatchesStdlibFullRecord(t *testing.T) {
	assertMatchesStdlib(t, fullRecord(), "full record")
}

func TestEncoderMatchesStdlibEmptyRecord(t *testing.T) {
	// The empty record is the case that catches omitempty mistakes: which
	// fields survive, and which collapse to nothing.
	assertMatchesStdlib(t, Record{}, "empty record")
}

func TestEncoderMatchesStdlibPartialRecords(t *testing.T) {
	full := fullRecord()

	cases := []struct {
		name   string
		mutate func(*Record)
	}{
		{"no process identity", func(r *Record) { r.Process = events.ProcessIdentity{} }},
		{"no container", func(r *Record) { r.Container = events.ContainerIdentity{} }},
		{"no kubernetes", func(r *Record) { r.Kubernetes = events.KubernetesIdentity{} }},
		{"no labels", func(r *Record) { r.Kubernetes.Labels = nil }},
		{"empty labels map", func(r *Record) { r.Kubernetes.Labels = map[string]string{} }},
		{"no dns", func(r *Record) { r.DNS = nil }},
		{"no firstSeen", func(r *Record) { r.FirstSeen = "" }},
		{"no clusterId", func(r *Record) { r.ClusterID = "" }},
		{"no qos", func(r *Record) { r.Container.QoS = "" }},
		{"empty dns", func(r *Record) { r.DNS = &events.DNSObservation{} }},
		{"no statesSeen", func(r *Record) { r.StatesSeen = nil }},
		{"empty statesSeen", func(r *Record) { r.StatesSeen = []string{} }},
		{"single state", func(r *Record) { r.StatesSeen = []string{"ESTABLISHED"} }},
		{"not truncated", func(r *Record) { r.Truncated = false }},
		{"zero observationCount", func(r *Record) { r.ObservationCount = 0 }},
		{"zero monotonicNs", func(r *Record) { r.MonotonicNS = 0 }},
		{"empty identityStatus", func(r *Record) { r.IdentityStatus = "" }},
		{"max uint64", func(r *Record) { r.MonotonicNS = ^uint64(0); r.ObservationCount = ^uint64(0) }},
		{"zero pid", func(r *Record) { r.Process.PID = 0 }},
		{"empty strings", func(r *Record) {
			r.EventID, r.EventType, r.Timestamp = "", "", ""
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := full
			tc.mutate(&r)
			assertMatchesStdlib(t, r, tc.name)
		})
	}
}

// TestEncoderDeclinesUnsafeStrings is the reason the fast path exists at all:
// rather than reimplement JSON string escaping, it refuses anything that would
// need it. Every one of these MUST be declined, or a record would be emitted
// that encoding/json would have encoded differently.
func TestEncoderDeclinesUnsafeStrings(t *testing.T) {
	unsafe := []struct {
		name string
		val  string
	}{
		{"quote", `a"b`},
		{"backslash", `a\b`},
		{"less than", "a<b"},
		{"greater than", "a>b"},
		{"ampersand", "a&b"},
		{"newline", "a\nb"},
		{"tab", "a\tb"},
		{"null byte", "a\x00b"},
		{"carriage return", "a\rb"},
		{"control char", "a\x1fb"},
		{"delete char", "a\x7fb"},
		{"non-ascii", "café"},
		{"emoji", "a\U0001F600b"},
		{"u2028 line separator", "a\u2028b"},
		{"invalid utf8", "a\xffb"},
		{"leading space is fine but high byte is not", "\x80"},
	}

	for _, tc := range unsafe {
		t.Run(tc.name, func(t *testing.T) {
			r := fullRecord()
			r.Process.Comm = tc.val

			_, ok := appendRecord(nil, &r)
			assert.False(t, ok,
				"encoder must DECLINE %q; emitting it would risk divergence from encoding/json",
				tc.name)
		})
	}
}

// TestEncoderDeclinesUnsafeStringsInEveryField guards against a field being
// added to the encoder without a matching safety check.
func TestEncoderDeclinesUnsafeStringsInEveryField(t *testing.T) {
	bad := "a<b"

	mutators := map[string]func(*Record){
		"eventId":                func(r *Record) { r.EventID = bad },
		"eventType":              func(r *Record) { r.EventType = bad },
		"timestamp":              func(r *Record) { r.Timestamp = bad },
		"hostId":                 func(r *Record) { r.HostID = bad },
		"nodeName":               func(r *Record) { r.NodeName = bad },
		"bootId":                 func(r *Record) { r.BootID = bad },
		"source":                 func(r *Record) { r.Source = bad },
		"destination":            func(r *Record) { r.Destination = bad },
		"protocol":               func(r *Record) { r.Protocol = bad },
		"family":                 func(r *Record) { r.Family = bad },
		"direction":              func(r *Record) { r.Direction = bad },
		"state":                  func(r *Record) { r.State = bad },
		"previousState":          func(r *Record) { r.PrevState = bad },
		"identityStatus":         func(r *Record) { r.IdentityStatus = bad },
		"identityConfidence":     func(r *Record) { r.IdentityConfidence = bad },
		"resolutionMethod":       func(r *Record) { r.ResolutionMethod = bad },
		"process.comm":           func(r *Record) { r.Process.Comm = bad },
		"process.exePath":        func(r *Record) { r.Process.ExePath = bad },
		"process.cgroupPath":     func(r *Record) { r.Process.CgroupPath = bad },
		"process.systemdUnit":    func(r *Record) { r.Process.SystemdUnit = bad },
		"container.id":           func(r *Record) { r.Container.ID = bad },
		"container.name":         func(r *Record) { r.Container.Name = bad },
		"container.image":        func(r *Record) { r.Container.Image = bad },
		"container.imageDigest":  func(r *Record) { r.Container.ImageDigest = bad },
		"container.runtime":      func(r *Record) { r.Container.Runtime = bad },
		"container.podUID":       func(r *Record) { r.Container.PodUID = bad },
		"container.podNamespace": func(r *Record) { r.Container.PodNamespace = bad },
		"container.qos":          func(r *Record) { r.Container.QoS = bad },
		"firstSeen":              func(r *Record) { r.FirstSeen = bad },
		"clusterId":              func(r *Record) { r.ClusterID = bad },
		"k8s.podUID":             func(r *Record) { r.Kubernetes.PodUID = bad },
		"k8s.podName":            func(r *Record) { r.Kubernetes.PodName = bad },
		"k8s.namespace":          func(r *Record) { r.Kubernetes.Namespace = bad },
		"k8s.nodeName":           func(r *Record) { r.Kubernetes.NodeName = bad },
		"k8s.podIP":              func(r *Record) { r.Kubernetes.PodIP = bad },
		"k8s.workloadKind":       func(r *Record) { r.Kubernetes.WorkloadKind = bad },
		"k8s.workloadName":       func(r *Record) { r.Kubernetes.WorkloadName = bad },
		"k8s.serviceName":        func(r *Record) { r.Kubernetes.ServiceName = bad },
		"k8s.serviceNamespace":   func(r *Record) { r.Kubernetes.ServiceNS = bad },
		"k8s.labels.key": func(r *Record) {
			r.Kubernetes.Labels = map[string]string{bad: "ok"}
		},
		"k8s.labels.value": func(r *Record) {
			r.Kubernetes.Labels = map[string]string{"ok": bad}
		},
		"statesSeen": func(r *Record) { r.StatesSeen = []string{"ESTABLISHED", bad} },
		"dns.qname":  func(r *Record) { r.DNS.QName = bad },
	}

	for name, mutate := range mutators {
		t.Run(name, func(t *testing.T) {
			r := fullRecord()
			mutate(&r)

			_, ok := appendRecord(nil, &r)
			assert.False(t, ok,
				"field %s: an unsafe string must be declined, not encoded", name)
		})
	}
}

// TestEncoderSortsMapKeys verifies label keys are sorted, as encoding/json
// does. An unsorted map would produce records that differ run to run, breaking
// any consumer that diffs or hashes them.
func TestEncoderSortsMapKeys(t *testing.T) {
	r := fullRecord()
	r.Kubernetes.Labels = map[string]string{
		"zeta": "1", "alpha": "2", "mid": "3", "Beta": "4", "0": "5",
	}

	want, err := json.Marshal(r)
	require.NoError(t, err)

	got, ok := appendRecord(nil, &r)
	require.True(t, ok)

	assert.Equal(t, string(want), string(got),
		"map keys must be emitted in the same order as encoding/json")

	// Repeated encoding must be stable, not merely equal once.
	for i := 0; i < 50; i++ {
		again, ok := appendRecord(nil, &r)
		require.True(t, ok)
		require.Equal(t, string(got), string(again), "encoding must be deterministic")
	}
}

// TestEncoderRandomizedDifferential is the broad guard: generate many records
// with random field presence and values, and require the encoder to either
// decline or match encoding/json exactly.
func TestEncoderRandomizedDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(20261223))

	strs := []string{
		"", "a", "flow-1", "ESTABLISHED", "10.0.0.1:443",
		"/usr/bin/curl", "nginx:1.25", "sha256:deadbeef",
		"default", "node-1", "kernel+procfs",
		// Unsafe values, which must cause a decline rather than a divergence.
		`quote"inside`, `back\slash`, "lt<gt>amp&", "tab\there", "café",
	}

	pick := func() string { return strs[rng.Intn(len(strs))] }
	upick := func() uint64 {
		switch rng.Intn(4) {
		case 0:
			return 0
		case 1:
			return 1
		case 2:
			return uint64(rng.Intn(1 << 20))
		default:
			return ^uint64(0) - uint64(rng.Intn(3))
		}
	}

	for i := 0; i < 3000; i++ {
		r := Record{
			EventID:            pick(),
			EventType:          pick(),
			Timestamp:          pick(),
			MonotonicNS:        upick(),
			FirstSeen:          pick(),
			ClusterID:          pick(),
			HostID:             pick(),
			NodeName:           pick(),
			BootID:             pick(),
			Source:             pick(),
			Destination:        pick(),
			Protocol:           pick(),
			Family:             pick(),
			Direction:          pick(),
			State:              pick(),
			PrevState:          pick(),
			IdentityStatus:     pick(),
			IdentityConfidence: pick(),
			ResolutionMethod:   pick(),
			ObservationCount:   upick(),
			Truncated:          rng.Intn(2) == 0,
			Process: events.ProcessIdentity{
				PID: uint32(upick()), TGID: uint32(upick()),
				PPID: uint32(upick()), UID: uint32(upick()),
				GID: uint32(upick()), StartBoottime: upick(),
				Comm: pick(), ExePath: pick(), CgroupPath: pick(),
				SystemdUnit: pick(), NetnsInum: uint32(upick()),
			},
			Container: events.ContainerIdentity{
				ID: pick(), Name: pick(), Image: pick(),
				ImageDigest: pick(), Runtime: pick(),
				PodUID: pick(), PodNamespace: pick(), QoS: pick(),
			},
			Kubernetes: events.KubernetesIdentity{
				PodUID: pick(), PodName: pick(), Namespace: pick(),
				NodeName: pick(), PodIP: pick(), WorkloadKind: pick(),
				WorkloadName: pick(), ServiceName: pick(), ServiceNS: pick(),
			},
		}

		if rng.Intn(3) == 0 {
			r.StatesSeen = make([]string, rng.Intn(5))
			for j := range r.StatesSeen {
				r.StatesSeen[j] = pick()
			}
		}
		if rng.Intn(3) == 0 {
			r.Kubernetes.Labels = map[string]string{}
			for j := 0; j < rng.Intn(4); j++ {
				r.Kubernetes.Labels[pick()] = pick()
			}
		}
		if rng.Intn(3) == 0 {
			r.DNS = &events.DNSObservation{
				QName: pick(), QType: uint16(upick()),
				RCode: uint16(upick()), RawLen: uint16(upick()),
			}
		}

		want, err := json.Marshal(r)
		require.NoError(t, err)

		got, ok := appendRecord(nil, &r)
		if !ok {
			continue
		}

		if string(got) != string(want) {
			t.Fatalf("iteration %d diverged\nrecord: %+v\nstdlib: %s\nfast:   %s",
				i, r, want, got)
		}
	}
}

// TestWriteProducesValidJSONL verifies the integrated path: whatever route a
// record takes, the output is one valid JSON object per line.
func TestWriteProducesValidJSONL(t *testing.T) {
	var buf bytes.Buffer
	exp := NewJSONL(&buf, zerolog.Nop())

	require.NoError(t, exp.Write(fullRecord()))
	require.NoError(t, exp.Write(Record{EventType: "flow", IdentityStatus: "unresolved"}))

	// A record with an unsafe string must still produce valid output via the
	// stdlib fallback.
	unsafe := fullRecord()
	unsafe.Process.Comm = "café"
	require.NoError(t, exp.Write(unsafe))

	require.NoError(t, exp.Close())

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	require.Len(t, lines, 3, "one line per record")

	for i, line := range lines {
		var v map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &v),
			"line %d is not valid JSON: %s", i, line)
	}

	stats := exp.Stats()
	assert.Equal(t, uint64(3), stats.Written)
	assert.Equal(t, uint64(1), stats.FastPathMisses,
		"the non-ASCII record must have taken the stdlib fallback")
	assert.Equal(t, uint64(0), stats.WriteFails)
}

// TestWriteMatchesStdlibExactly checks the fast path actually fires for normal
// records, so the optimization is not silently inert.
func TestWriteMatchesStdlibExactly(t *testing.T) {
	var buf bytes.Buffer
	exp := NewJSONL(&buf, zerolog.Nop())

	r := fullRecord()
	require.NoError(t, exp.Write(r))
	require.NoError(t, exp.Close())

	want, err := json.Marshal(r)
	require.NoError(t, err)

	assert.Equal(t, string(want)+"\n", buf.String(),
		"a normal record must take the fast path and match encoding/json")

	assert.Equal(t, uint64(0), exp.Stats().FastPathMisses,
		"a normal record must not fall back")
}

// BenchmarkStdlibMarshal is the baseline the hand-written encoder replaces.
func BenchmarkStdlibMarshal(b *testing.B) {
	r := fullRecord()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := json.Marshal(r); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkFastEncoder measures the replacement.
func BenchmarkFastEncoder(b *testing.B) {
	r := fullRecord()
	buf := make([]byte, 0, 2048)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, ok := appendRecord(buf[:0], &r)
		if !ok {
			b.Fatal("fast path declined a normal record")
		}
		_ = out
	}
}

// TestNewFieldsAreEncoded guards the fields added for the topology pipeline.
//
// A field omitted from BOTH encode paths would still pass the differential
// tests, because both would agree on the wrong answer. This asserts the field
// is actually present in the output.
func TestNewFieldsAreEncoded(t *testing.T) {
	r := fullRecord()
	r.FirstSeen = "2026-12-23T11:16:50.000000000Z"
	r.ClusterID = "cluster-abc"
	r.Container.QoS = "burstable"

	got, ok := appendRecord(nil, &r)
	require.True(t, ok, "the new fields are safe ASCII, so the fast path must accept them")

	var m map[string]any
	require.NoError(t, json.Unmarshal(got, &m))

	assert.Equal(t, "2026-12-23T11:16:50.000000000Z", m["firstSeen"],
		"firstSeen is load-bearing: a replayed record cannot be placed in the right "+
			"time bucket without its ORIGINAL timestamp")
	assert.Equal(t, "cluster-abc", m["clusterId"], "clusterId must be emitted")

	c, isMap := m["container"].(map[string]any)
	require.True(t, isMap, "container must be an object")
	assert.Equal(t, "burstable", c["qos"], "container.qos must be emitted")
}

// TestNewFieldsOmittedWhenEmpty verifies omitempty semantics for the additions.
func TestNewFieldsOmittedWhenEmpty(t *testing.T) {
	r := fullRecord()
	r.FirstSeen = ""
	r.ClusterID = ""
	r.Container.QoS = ""

	got, ok := appendRecord(nil, &r)
	require.True(t, ok)

	var m map[string]any
	require.NoError(t, json.Unmarshal(got, &m))

	assert.NotContains(t, m, "firstSeen", "empty firstSeen must be omitted")
	assert.NotContains(t, m, "clusterId", "empty clusterId must be omitted")

	c, isMap := m["container"].(map[string]any)
	require.True(t, isMap)
	assert.NotContains(t, c, "qos", "empty qos must be omitted")
}
