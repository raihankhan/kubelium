// SPDX-License-Identifier: Apache-2.0

package exporter

import (
	"sort"
	"strconv"

	"github.com/raihankhan/kubelium/internal/events"
)

// This file is a hand-written encoder for Record.
//
// WHY: encoding/json is reflection-driven and allocation-heavy. Profiling the
// sensor at 1000 conn/s showed json.Marshal at 16.8% of CPU and GC at 22.8%,
// with most of that GC driven by the reflection allocations. Together that is
// roughly 40% of the process, which is the single largest cost in the pipeline.
//
// WHY NOT SIMPLER: the wire schema is STABLE and consumers depend on it
// (PLAN.md §27.19), so the output must be byte-identical to encoding/json for
// the same input. Rather than reimplement JSON string escaping — where a subtle
// divergence (control characters, U+2028, invalid UTF-8, HTML escaping) would
// silently corrupt records — this encoder handles only strings that need NO
// escaping and declines the whole record otherwise, letting encoding/json
// produce it. Real records are overwhelmingly plain ASCII, so the fast path
// carries the traffic and correctness never depends on reimplementing escaping.
//
// encode_test.go holds a differential test against encoding/json covering the
// edge cases; it is the guard that keeps this encoder honest.

// safeString reports whether s can be emitted verbatim between quotes.
//
// The accepted set matches encoding/json's htmlSafeSet: printable ASCII
// excluding the quote, the backslash, and the three characters encoding/json
// escapes for HTML safety (<, >, &). Everything else — control characters,
// non-ASCII, invalid UTF-8 — declines to the stdlib path.
func safeString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
		switch c {
		case '"', '\\', '<', '>', '&':
			return false
		}
	}
	return true
}

// recordSafe reports whether every string in r can take the fast path.
func recordSafe(r *Record) bool {
	if !safeString(r.EventID) || !safeString(r.EventType) || !safeString(r.Timestamp) ||
		!safeString(r.FirstSeen) || !safeString(r.ClusterID) ||
		!safeString(r.HostID) || !safeString(r.NodeName) || !safeString(r.BootID) ||
		!safeString(r.Source) || !safeString(r.Destination) || !safeString(r.Protocol) ||
		!safeString(r.Family) || !safeString(r.Direction) || !safeString(r.State) ||
		!safeString(r.PrevState) || !safeString(r.IdentityStatus) ||
		!safeString(r.IdentityConfidence) || !safeString(r.ResolutionMethod) {
		return false
	}

	p := &r.Process
	if !safeString(p.Comm) || !safeString(p.ExePath) || !safeString(p.CgroupPath) ||
		!safeString(p.SystemdUnit) {
		return false
	}

	c := &r.Container
	if !safeString(c.ID) || !safeString(c.Name) || !safeString(c.Image) ||
		!safeString(c.ImageDigest) || !safeString(c.Runtime) || !safeString(c.PodUID) ||
		!safeString(c.PodNamespace) || !safeString(c.QoS) {
		return false
	}

	k := &r.Kubernetes
	if !safeString(k.PodUID) || !safeString(k.PodName) || !safeString(k.Namespace) ||
		!safeString(k.NodeName) || !safeString(k.PodIP) || !safeString(k.WorkloadKind) ||
		!safeString(k.WorkloadName) || !safeString(k.ServiceName) || !safeString(k.ServiceNS) {
		return false
	}
	for key, val := range k.Labels {
		if !safeString(key) || !safeString(val) {
			return false
		}
	}

	for _, s := range r.StatesSeen {
		if !safeString(s) {
			return false
		}
	}

	if r.DNS != nil && !safeString(r.DNS.QName) {
		return false
	}

	return true
}

// appendKey writes `,"key":` or `{"key":` depending on whether dst is empty.
func appendKey(dst []byte, first *bool, key string) []byte {
	if *first {
		dst = append(dst, '"')
		*first = false
	} else {
		dst = append(dst, ',', '"')
	}
	dst = append(dst, key...)
	return append(dst, '"', ':')
}

// appendStringField writes an omitempty string field.
func appendStringField(dst []byte, first *bool, key, val string) []byte {
	if val == "" {
		return dst
	}
	dst = appendKey(dst, first, key)
	dst = append(dst, '"')
	dst = append(dst, val...)
	return append(dst, '"')
}

// appendUintField writes an omitempty unsigned field.
func appendUintField(dst []byte, first *bool, key string, val uint64) []byte {
	if val == 0 {
		return dst
	}
	dst = appendKey(dst, first, key)
	return strconv.AppendUint(dst, val, 10)
}

// appendUintAlways writes a field with no omitempty, so zero is emitted.
func appendUintAlways(dst []byte, first *bool, key string, val uint64) []byte {
	dst = appendKey(dst, first, key)
	return strconv.AppendUint(dst, val, 10)
}

// appendStringAlways writes a field with no omitempty, so "" is emitted as "".
func appendStringAlways(dst []byte, first *bool, key, val string) []byte {
	dst = appendKey(dst, first, key)
	dst = append(dst, '"')
	dst = append(dst, val...)
	return append(dst, '"')
}

// appendProcess encodes ProcessIdentity in field order.
//
// pid, tgid, uid, gid and startBoottime carry no omitempty, so they are always
// present — matching encoding/json, which emits `"pid":0` rather than omitting.
func appendProcess(dst []byte, p *events.ProcessIdentity) []byte {
	dst = append(dst, '{')
	first := true

	dst = appendUintAlways(dst, &first, "pid", uint64(p.PID))
	dst = appendUintAlways(dst, &first, "tgid", uint64(p.TGID))
	dst = appendUintField(dst, &first, "ppid", uint64(p.PPID))
	dst = appendUintAlways(dst, &first, "uid", uint64(p.UID))
	dst = appendUintAlways(dst, &first, "gid", uint64(p.GID))
	dst = appendUintAlways(dst, &first, "startBoottime", p.StartBoottime)
	dst = appendStringField(dst, &first, "comm", p.Comm)
	dst = appendStringField(dst, &first, "exePath", p.ExePath)
	dst = appendStringField(dst, &first, "cgroupPath", p.CgroupPath)
	dst = appendStringField(dst, &first, "systemdUnit", p.SystemdUnit)
	dst = appendUintField(dst, &first, "netnsInum", uint64(p.NetnsInum))

	return append(dst, '}')
}

// appendContainer encodes ContainerIdentity.
//
// Every field is omitempty, and encoding/json's omitempty does NOT apply to
// structs, so the object itself is always emitted — as `{}` when empty. The
// observed output contains `"container":{}`, which this preserves.
func appendContainer(dst []byte, c *events.ContainerIdentity) []byte {
	dst = append(dst, '{')
	first := true

	dst = appendStringField(dst, &first, "id", c.ID)
	dst = appendStringField(dst, &first, "name", c.Name)
	dst = appendStringField(dst, &first, "image", c.Image)
	dst = appendStringField(dst, &first, "imageDigest", c.ImageDigest)
	dst = appendStringField(dst, &first, "runtime", c.Runtime)
	dst = appendStringField(dst, &first, "podUID", c.PodUID)
	dst = appendStringField(dst, &first, "podNamespace", c.PodNamespace)
	dst = appendStringField(dst, &first, "qos", c.QoS)

	return append(dst, '}')
}

// appendKubernetes encodes KubernetesIdentity.
//
// Labels is a map, and encoding/json emits map keys in SORTED order. The sort is
// not optional: a consumer diffing records, or any byte-comparison test, would
// see spurious differences otherwise.
func appendKubernetes(dst []byte, k *events.KubernetesIdentity) []byte {
	dst = append(dst, '{')
	first := true

	dst = appendStringField(dst, &first, "podUID", k.PodUID)
	dst = appendStringField(dst, &first, "podName", k.PodName)
	dst = appendStringField(dst, &first, "namespace", k.Namespace)
	dst = appendStringField(dst, &first, "nodeName", k.NodeName)
	dst = appendStringField(dst, &first, "podIP", k.PodIP)
	dst = appendStringField(dst, &first, "workloadKind", k.WorkloadKind)
	dst = appendStringField(dst, &first, "workloadName", k.WorkloadName)
	dst = appendStringField(dst, &first, "serviceName", k.ServiceName)
	dst = appendStringField(dst, &first, "serviceNamespace", k.ServiceNS)

	if k.Deleted {
		dst = appendKey(dst, &first, "deleted")
		dst = append(dst, "true"...)
	}

	if len(k.Labels) > 0 {
		keys := make([]string, 0, len(k.Labels))
		for key := range k.Labels {
			keys = append(keys, key)
		}
		sort.Strings(keys)

		dst = appendKey(dst, &first, "labels")
		dst = append(dst, '{')
		lf := true
		for _, key := range keys {
			dst = appendKey(dst, &lf, key)
			dst = append(dst, '"')
			dst = append(dst, k.Labels[key]...)
			dst = append(dst, '"')
		}
		dst = append(dst, '}')
	}

	return append(dst, '}')
}

// appendDNS encodes a DNSObservation.
func appendDNS(dst []byte, d *events.DNSObservation) []byte {
	dst = append(dst, '{')
	first := true

	dst = appendStringField(dst, &first, "qname", d.QName)
	dst = appendUintField(dst, &first, "qtype", uint64(d.QType))
	dst = appendUintField(dst, &first, "rcode", uint64(d.RCode))
	dst = appendUintField(dst, &first, "rawLen", uint64(d.RawLen))

	return append(dst, '}')
}

// appendRecord encodes r into dst, appending to it.
//
// It reports false when the record contains anything the fast path cannot
// encode identically to encoding/json, in which case dst is unmodified and the
// caller must use the stdlib.
func appendRecord(dst []byte, r *Record) ([]byte, bool) {
	if !recordSafe(r) {
		return dst, false
	}

	dst = append(dst, '{')
	first := true

	dst = appendStringAlways(dst, &first, "eventId", r.EventID)
	dst = appendStringAlways(dst, &first, "eventType", r.EventType)
	dst = appendStringAlways(dst, &first, "timestamp", r.Timestamp)
	dst = appendUintAlways(dst, &first, "monotonicNs", r.MonotonicNS)
	dst = appendStringField(dst, &first, "firstSeen", r.FirstSeen)
	dst = appendStringField(dst, &first, "clusterId", r.ClusterID)

	dst = appendStringField(dst, &first, "hostId", r.HostID)
	dst = appendStringField(dst, &first, "nodeName", r.NodeName)
	dst = appendStringField(dst, &first, "bootId", r.BootID)

	dst = appendKey(dst, &first, "process")
	dst = appendProcess(dst, &r.Process)

	dst = appendKey(dst, &first, "container")
	dst = appendContainer(dst, &r.Container)

	dst = appendKey(dst, &first, "kubernetes")
	dst = appendKubernetes(dst, &r.Kubernetes)

	dst = appendStringField(dst, &first, "source", r.Source)
	dst = appendStringField(dst, &first, "destination", r.Destination)
	dst = appendStringField(dst, &first, "protocol", r.Protocol)
	dst = appendStringField(dst, &first, "family", r.Family)

	dst = appendStringField(dst, &first, "direction", r.Direction)
	dst = appendStringField(dst, &first, "state", r.State)
	dst = appendStringField(dst, &first, "previousState", r.PrevState)

	dst = appendStringAlways(dst, &first, "identityStatus", r.IdentityStatus)
	dst = appendStringField(dst, &first, "identityConfidence", r.IdentityConfidence)
	dst = appendStringField(dst, &first, "resolutionMethod", r.ResolutionMethod)

	if r.DNS != nil {
		dst = appendKey(dst, &first, "dns")
		dst = appendDNS(dst, r.DNS)
	}

	dst = appendUintField(dst, &first, "observationCount", r.ObservationCount)

	if len(r.StatesSeen) > 0 {
		dst = appendKey(dst, &first, "statesSeen")
		dst = append(dst, '[')
		for i, s := range r.StatesSeen {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = append(dst, '"')
			dst = append(dst, s...)
			dst = append(dst, '"')
		}
		dst = append(dst, ']')
	}

	if r.Truncated {
		dst = appendKey(dst, &first, "truncated")
		dst = append(dst, "true"...)
	}

	return append(dst, '}'), true
}
