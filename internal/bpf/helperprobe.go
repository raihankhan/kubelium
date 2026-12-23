// SPDX-License-Identifier: Apache-2.0

package bpf

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/cilium/ebpf"

	"github.com/raihankhan/kubelium/internal/bpf/gen"
)

// helperSupport records which helpers the sensor's real programs were able to
// use on this kernel.
type helperSupport struct {
	socketCookie      bool
	socketCookieErr   string
	cgroupID          bool
	cgroupIDErr       string
	ringbufReserve    bool
	ringbufReserveErr string
}

var (
	helperOnce   sync.Once
	helperResult helperSupport
	helperErr    error
)

// probeProgramHelpers determines helper availability by loading the actual
// compiled programs.
//
// WHY NOT A SYNTHETIC PROBE: features.HaveProgramHelper has no table for
// ebpf.Tracing and returns "no feature probe for Tracing/FnGetSocketCookie". A
// hand-rolled minimal program is also wrong: a bare
// `call bpf_get_socket_cookie` with no arguments is rejected with
// "R1 type=ctx expected=sock_common", and bpf_ringbuf_reserve is rejected with
// "R1 type=ctx expected=map_ptr". Those are ARGUMENT-TYPE errors, not
// "helper unavailable", so a synthetic probe would report every supported
// kernel as lacking the helper and the sensor would refuse to start.
//
// Loading the real program supplies the arguments each helper needs, so a
// verifier rejection is conclusive. The result is cached because Load performs
// the same load moments later.
//
// See docs/IMPLEMENTATION_PLAN.md §2.4.
func probeProgramHelpers() (helperSupport, error) {
	helperOnce.Do(func() {
		helperResult, helperErr = doProbeProgramHelpers()
	})
	return helperResult, helperErr
}

// probeProgramNames are the programs whose helper usage is representative.
//
// The connect programs use the socket cookie, the cgroup ID and the ring
// buffer, so a successful load proves all three are usable in a tracing program
// on this kernel.
var probeProgramNames = []string{
	ProgConnectV4,
	ProgConnectV6,
}

func doProbeProgramHelpers() (helperSupport, error) {
	var out helperSupport

	spec, err := gen.LoadKubelium()
	if err != nil {
		return out, fmt.Errorf("load embedded object: %w", err)
	}

	// Load only the probe programs, not the whole collection: this keeps the
	// probe cheap and avoids creating map instances that the real Load call
	// would then duplicate.
	subset := &ebpf.CollectionSpec{
		Maps:     spec.Maps,
		Programs: map[string]*ebpf.ProgramSpec{},
	}

	var present int
	for _, name := range probeProgramNames {
		p, ok := spec.Programs[name]
		if !ok {
			continue
		}
		subset.Programs[name] = p
		present++
	}

	if present == 0 {
		return out, fmt.Errorf("no probe program found in compiled object")
	}

	coll, err := ebpf.NewCollection(subset)
	if err != nil {
		var verr *ebpf.VerifierError
		if !errors.As(err, &verr) {
			return out, fmt.Errorf("load probe programs: %w", err)
		}

		// A verifier error names the failing helper. Attribute it so the
		// capability record is specific rather than generic.
		msg := verr.Error()
		out.socketCookieErr = msg
		out.cgroupIDErr = msg
		out.ringbufReserveErr = msg

		switch {
		case strings.Contains(msg, "bpf_get_socket_cookie"):
			out.socketCookieErr = firstLine(msg)
		case strings.Contains(msg, "bpf_get_current_cgroup_id"):
			out.cgroupIDErr = firstLine(msg)
		case strings.Contains(msg, "bpf_ringbuf_reserve"):
			out.ringbufReserveErr = firstLine(msg)
		}

		return out, nil
	}
	coll.Close()

	// The programs loaded, so every helper they call is usable.
	out.socketCookie = true
	out.cgroupID = true
	out.ringbufReserve = true

	return out, nil
}

// firstLine trims a multi-line verifier log to its most informative line, so a
// degraded reason stays readable in `kubelium capabilities`.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, "call bpf_") || strings.Contains(line, "invalid") {
			return line
		}
	}

	if i := strings.IndexByte(s, '\n'); i > 0 {
		return s[:i]
	}
	return s
}
