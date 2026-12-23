// SPDX-License-Identifier: Apache-2.0

// Package bpf loads, attaches and reports on the sensor's kernel programs.
package bpf

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
)

// Capabilities is the per-node feature record.
//
// Support is decided by RUNTIME PROBES, never by comparing a kernel version
// string (PLAN.md §16). A production fleet spans 5.10 through 6.12 and both
// architectures, so a version-string check would be both wrong and misleading.
//
// This record is exposed via `kubelium capabilities`, `kubelium status` and the
// metrics endpoint. It is what makes a heterogeneous fleet auditable: an
// operator must be able to see, per node, exactly which hook and which fallback
// rung is in use.
type Capabilities struct {
	KernelRelease string `json:"kernelRelease"`
	Architecture  string `json:"architecture"`

	BTFAvailable bool   `json:"btfAvailable"`
	BTFReason    string `json:"btfReason,omitempty"`

	// Program-type support.
	Tracing       bool   `json:"tracing"` // fentry / fexit / tp_btf
	TracingReason string `json:"tracingReason,omitempty"`
	RawTracepoint bool   `json:"rawTracepoint"`
	RingBuffer    bool   `json:"ringBuffer"`
	BoundedLoops  bool   `json:"boundedLoops"`

	// Helper availability, probed per program type where it matters.
	// bpf_get_socket_cookie is NOT available in every program type, so this is
	// probed for each one rather than assumed (PLAN.md §6.4).
	SocketCookieTracing   bool   `json:"socketCookieTracing"`
	SocketCookieReason    string `json:"socketCookieReason,omitempty"`
	CgroupIDTracing       bool   `json:"cgroupIDTracing"`
	RingbufReserveTracing bool   `json:"ringbufReserveTracing"`

	// Feature-level verdicts, derived from the probes above.
	TCPConnect       bool `json:"tcpConnect"`
	TCPAccept        bool `json:"tcpAccept"`
	TCPState         bool `json:"tcpState"`
	ProcessLifecycle bool `json:"processLifecycle"`
	UDP              bool `json:"udp"`
	DNS              bool `json:"dns"`

	// Kernel signature variants that require runtime program selection.
	// inet_csk_accept changed shape in 6.12; see ProbeAcceptSignature.
	AcceptProtoArg bool `json:"acceptProtoArg"`

	// DegradedReasons lists every capability that is unavailable and why.
	// A sensor that starts with fewer features must say so explicitly rather
	// than reporting itself healthy (PLAN.md §16, §27.11).
	DegradedReasons []string `json:"degradedReasons,omitempty"`
}

// Degraded reports whether the sensor is running with reduced capability.
func (c Capabilities) Degraded() bool { return len(c.DegradedReasons) > 0 }

// Probe performs every capability check and returns a complete record.
//
// It never panics and never returns a partially populated record: a probe that
// cannot be evaluated is recorded as unavailable with its reason.
func Probe(btfPath string) Capabilities {
	c := Capabilities{
		KernelRelease: kernelRelease(),
		Architecture:  runtime.GOARCH,
	}

	// --- BTF ---
	//
	// Without BTF, CO-RE relocation fails and none of the kernel programs can
	// load. This is detected and reported rather than worked around.
	if spec, err := btf.LoadKernelSpec(); err != nil {
		c.BTFAvailable = false
		c.BTFReason = err.Error()
		c.DegradedReasons = append(c.DegradedReasons, "BTF unavailable: "+err.Error())
	} else {
		c.BTFAvailable = true
		c.AcceptProtoArg = hasProtoAcceptArg(spec)
	}

	// If BTF is present but at a non-default path, note it: the loader reads
	// from the configured path, and a mismatch is worth surfacing.
	if c.BTFAvailable && btfPath != "" {
		if _, err := os.Stat(btfPath); err != nil {
			c.DegradedReasons = append(c.DegradedReasons,
				fmt.Sprintf("configured BTF path %s unreadable: %v", btfPath, err))
		}
	}

	// --- program types ---
	if err := features.HaveProgramType(ebpf.Tracing); err != nil {
		c.TracingReason = err.Error()
		c.DegradedReasons = append(c.DegradedReasons, "fentry/fexit/tp_btf unavailable: "+err.Error())
	} else {
		c.Tracing = true
	}

	if err := features.HaveProgramType(ebpf.RawTracepoint); err != nil {
		c.DegradedReasons = append(c.DegradedReasons, "raw_tracepoint unavailable: "+err.Error())
	} else {
		c.RawTracepoint = true
	}

	if err := features.HaveMapType(ebpf.RingBuf); err != nil {
		c.DegradedReasons = append(c.DegradedReasons, "ring buffer unavailable: "+err.Error())
	} else {
		c.RingBuffer = true
	}

	if err := features.HaveBoundedLoops(); err != nil {
		c.DegradedReasons = append(c.DegradedReasons, "bounded loops unavailable: "+err.Error())
	} else {
		c.BoundedLoops = true
	}

	// --- helpers, probed by loading the real programs ---
	//
	// A synthetic probe is NOT reliable for tracing programs. features.
	// HaveProgramHelper has no table for ebpf.Tracing (it returns
	// "no feature probe for Tracing/FnGetSocketCookie"), and hand-rolling a
	// minimal program produces FALSE NEGATIVES: a bare
	// `call bpf_get_socket_cookie` with no arguments is rejected with
	// "R1 type=ctx expected=sock_common", because the helper requires a real
	// sock pointer. The same happens for bpf_ringbuf_reserve, which wants a map
	// pointer. A probe that reports these as unavailable would refuse to start
	// on every supported kernel.
	//
	// The conclusive test is therefore to load the actual compiled program,
	// which supplies the arguments each helper needs. That result is cached and
	// reused by the loader, so the probe costs one extra load, not two.
	if c.BTFAvailable && c.Tracing && c.RingBuffer {
		helpers, err := probeProgramHelpers()
		if err != nil {
			c.DegradedReasons = append(c.DegradedReasons,
				"could not probe helper availability: "+err.Error())
		} else {
			c.SocketCookieTracing = helpers.socketCookie
			c.CgroupIDTracing = helpers.cgroupID
			c.RingbufReserveTracing = helpers.ringbufReserve

			if !helpers.socketCookie {
				c.SocketCookieReason = helpers.socketCookieErr
				c.DegradedReasons = append(c.DegradedReasons,
					"bpf_get_socket_cookie unavailable in tracing programs: "+helpers.socketCookieErr)
			}
			if !helpers.cgroupID {
				c.DegradedReasons = append(c.DegradedReasons,
					"bpf_get_current_cgroup_id unavailable: "+helpers.cgroupIDErr)
			}
			if !helpers.ringbufReserve {
				c.DegradedReasons = append(c.DegradedReasons,
					"bpf_ringbuf_reserve unavailable: "+helpers.ringbufReserveErr)
			}
		}
	}

	// --- derived feature verdicts ---
	//
	// A feature is only reported available when every input it depends on is
	// available. This prevents a partially-capable node from advertising a
	// feature that would silently produce incomplete data.
	base := c.BTFAvailable && c.Tracing && c.RingBuffer && c.RingbufReserveTracing

	c.TCPConnect = base && c.SocketCookieTracing
	c.TCPState = base && c.SocketCookieTracing
	c.ProcessLifecycle = base

	// TCP accept additionally requires the 6.12+ inet_csk_accept signature.
	//
	// On an older kernel no accept program can be compiled or loaded, so
	// reporting it as available would make the sensor claim health while
	// silently missing every inbound connection. The reason is recorded so the
	// gap is explicit rather than hidden (PLAN.md §27.11).
	c.TCPAccept = base && c.SocketCookieTracing && c.AcceptProtoArg

	c.UDP = base && c.SocketCookieTracing
	c.DNS = base

	if !c.TCPConnect {
		c.DegradedReasons = append(c.DegradedReasons, "tcp.connect unavailable")
	}
	if !c.TCPAccept {
		if c.BTFAvailable && !c.AcceptProtoArg {
			c.DegradedReasons = append(c.DegradedReasons,
				"tcp.accept unavailable: kernel lacks struct proto_accept_arg "+
					"(inet_csk_accept uses the pre-6.12 signature; no accept program is shipped)")
		} else {
			c.DegradedReasons = append(c.DegradedReasons, "tcp.accept unavailable")
		}
	}
	if !c.TCPState {
		c.DegradedReasons = append(c.DegradedReasons, "tcp.lifecycle unavailable")
	}
	if !c.ProcessLifecycle {
		c.DegradedReasons = append(c.DegradedReasons, "process lifecycle unavailable")
	}
	if !c.UDP {
		c.DegradedReasons = append(c.DegradedReasons, "udp unavailable")
	}
	if !c.DNS {
		c.DegradedReasons = append(c.DegradedReasons, "dns unavailable")
	}

	return c
}

// hasProtoAcceptArg reports whether the running kernel's BTF contains
// struct proto_accept_arg.
//
// inet_csk_accept changed signature in 6.12: it now takes
// `struct proto_accept_arg *` and returns the accepted socket, where older
// kernels took `(struct sock *, int *, bool *)`. A BPF_PROG argument list is
// fixed at compile time, so the sensor ships two accept programs and selects one
// at runtime using this probe. Attaching both is never correct.
//
// See docs/IMPLEMENTATION_PLAN.md §2.1 and §2.12.
func hasProtoAcceptArg(spec *btf.Spec) bool {
	_, err := spec.AnyTypeByName("proto_accept_arg")
	return err == nil
}

// kernelRelease reads the kernel release from /proc, falling back to
// os.Uname-equivalent information available in Go.
//
// The release string is REPORTED, never used to make a support decision.
func kernelRelease() string {
	for _, p := range []string{"/proc/sys/kernel/osrelease", "/host/proc/sys/kernel/osrelease"} {
		b, err := os.ReadFile(p)
		if err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return "unknown"
}

// ErrUnsupported indicates a required kernel capability is missing.
var ErrUnsupported = errors.New("required kernel capability unavailable")
