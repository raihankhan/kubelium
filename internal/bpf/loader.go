// SPDX-License-Identifier: Apache-2.0

package bpf

import (
	"errors"
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/raihankhan/kubelium/internal/bpf/gen"
	"github.com/raihankhan/kubelium/internal/config"
)

// Program names as they appear in the compiled object.
//
// These are the kernel-side program names from bpf/*.h. They are also what an
// operator sees in `bpftool prog show`, so they are kept stable and prefixed.
const (
	ProgConnectV4 = "kubelium_flw_connect_v4"
	ProgConnectV6 = "kubelium_flw_connect_v6"
	ProgProcExec  = "kubelium_flw_process_exec"
	ProgProcExit  = "kubelium_flw_process_exit"
	ProgProcFork  = "kubelium_flw_process_fork"
	ProgState     = "kubelium_flw_state"
	ProgUDPSend   = "kubelium_flw_udp_send"
	ProgUDPSendV6 = "kubelium_flw_udp_send_v6"

	// Two mutually exclusive accept programs, one per build. Which one compiles
	// is decided by KUBELIUM_HAVE_PROTO_ACCEPT_ARG from the target kernel's BTF,
	// so only one is ever present in the object and attaching both is
	// impossible.
	//
	// The legacy variant exists because the sensor was otherwise blind to
	// inbound connections on every pre-6.12 kernel, which is most of them. No
	// accept hook means every flow reads as outbound or unknown, and an inbound
	// connection from the public internet — the finding this surface exists to
	// surface — is indistinguishable from an outbound one. Measured on a live
	// k3s node: 244 outbound flows, 0 inbound, while the node was serving SSH
	// from the internet.
	//
	// It was not shipped earlier because its signature could not be verified
	// then, and a wrong signature fails the ENTIRE object load rather than
	// degrading. It now can be verified: read from the BTF of a running 5.15
	// kernel. See bpf/accept.h.
	ProgAccept       = "kubelium_flw_accept"
	ProgAcceptLegacy = "kubelium_flw_accept_legacy"
)

// Map names as they appear in the compiled object.
const (
	MapEvents        = "events"
	MapActiveSockets = "active_sockets"
	MapProcessState  = "process_state"
	MapAgentCounters = "agent_counters"
	MapAgentConfig   = "agent_config"
)

// ConfigABIValue must equal KUBELIUM_ABI_VERSION in bpf/common.h.
//
// The kernel programs honour a configuration record only when its abi_version
// matches. Writing a mismatched version would make the programs fall back to
// collecting everything, which is safe but would silently ignore the operator's
// configuration.
const ConfigABIValue uint32 = 1

// AttachMode records how a program was attached, so a degraded node can be
// reported precisely rather than described in prose.
type AttachMode string

// Attachment modes.
const (
	// AttachFEntry is the preferred trampoline-based attachment.
	AttachFEntry AttachMode = "fentry"
	// AttachFExit is the return-path trampoline attachment.
	AttachFExit AttachMode = "fexit"
	// AttachTPBTF is a BTF-typed tracepoint. Preferred over a perf-event
	// tracepoint because it needs no tracefs mount and can call
	// bpf_get_socket_cookie (docs/IMPLEMENTATION_PLAN.md §2.4, §2.5).
	AttachTPBTF AttachMode = "tp_btf"
	// AttachNone means the program was loaded but not attached.
	AttachNone AttachMode = "none"
)

// Attachment describes one loaded and attached program.
type Attachment struct {
	Name string     `json:"name"`
	Mode AttachMode `json:"mode"`
	// Target is the kernel symbol or tracepoint the program attached to.
	Target string `json:"target"`
	// Loaded is true when the program was loaded into the kernel.
	Loaded bool `json:"loaded"`
	// Attached is true when the program is actually running.
	Attached bool `json:"attached"`
	// Error records why loading or attaching failed, if it did.
	Error string `json:"error,omitempty"`
}

// Loader owns the kernel-side state: the loaded collection, the attachment
// links, and the ring-buffer reader.
//
// Close MUST be called to release kernel resources. The sensor never pins
// programs to bpffs, so all state is tied to the process and disappears with
// it.
type Loader struct {
	mu sync.Mutex

	coll  *ebpf.Collection
	links []link.Link

	caps   Capabilities
	cfg    config.EBPFConfig
	attach []Attachment

	closed bool
}

// LoadOptions configures Load.
type LoadOptions struct {
	// Capabilities is the probe result. Load refuses to attach a program whose
	// dependencies are missing, rather than attaching it and letting it
	// produce silently incomplete data.
	Capabilities Capabilities
	// EBPF is the feature configuration.
	EBPF config.EBPFConfig
}

// Load loads the compiled object and attaches every enabled program.
//
// It returns a Loader even when some programs could not be attached, with each
// failure recorded in Attachments(). This is deliberate: a sensor running with
// a subset of features must be observable, not absent (PLAN.md §16).
func Load(opts LoadOptions) (*Loader, error) {
	caps := opts.Capabilities

	// Fail fast on the capabilities the object as a whole requires. Attaching
	// anything without BTF or a ring buffer would produce a sensor that cannot
	// deliver events at all.
	if !caps.BTFAvailable {
		return nil, fmt.Errorf("%w: BTF unavailable (%s)", ErrUnsupported, caps.BTFReason)
	}
	if !caps.RingBuffer {
		return nil, fmt.Errorf("%w: ring buffer unavailable", ErrUnsupported)
	}
	if !caps.Tracing {
		return nil, fmt.Errorf("%w: fentry/fexit/tp_btf unavailable (%s)",
			ErrUnsupported, caps.TracingReason)
	}

	spec, err := gen.LoadKubelium()
	if err != nil {
		return nil, fmt.Errorf("load BPF spec: %w", err)
	}

	// SELECTIVE PROGRAM LOADING.
	//
	// An accept program whose argument list does not match the running kernel
	// fails the ENTIRE object: libbpf aborts with "func 'inet_csk_accept' doesn't
	// have 4-th argument" and NOTHING attaches, including the programs that were
	// perfectly fine.
	//
	// So whichever accept program does not belong is excluded from the spec
	// before NewCollection. Only one is compiled per build, so in practice this
	// is a belt-and-braces check against a build/runtime mismatch — for example
	// a binary built against a 6.12 vmlinux.h and run on 5.15. Excluding it
	// degrades one feature; including it would disable the whole sensor.
	filtered := &ebpf.CollectionSpec{
		Maps:     spec.Maps,
		Programs: make(map[string]*ebpf.ProgramSpec, len(spec.Programs)),
	}
	for name, p := range spec.Programs {
		switch name {
		case ProgAccept:
			if !caps.AcceptProtoArg {
				continue
			}
		case ProgAcceptLegacy:
			if caps.AcceptProtoArg {
				continue
			}
		}
		filtered.Programs[name] = p
	}

	coll, err := ebpf.NewCollection(filtered)
	if err != nil {
		return nil, fmt.Errorf("load BPF collection: %w", err)
	}

	l := &Loader{
		coll: coll,
		caps: caps,
		cfg:  opts.EBPF,
	}

	// The configuration must be written BEFORE attaching, so a program never
	// observes a half-written record.
	if err := l.writeConfig(); err != nil {
		coll.Close()
		return nil, fmt.Errorf("write agent config: %w", err)
	}

	l.attachAll()

	return l, nil
}

// kernelConfig mirrors struct kubelium_config in bpf/maps.h.
type kernelConfig struct {
	ABIVersion        uint32
	CollectTCPConnect uint32
	CollectTCPAccept  uint32
	CollectTCPState   uint32
	CollectProcess    uint32
	CollectUDP        uint32
	CollectDNS        uint32
	Reserved          uint32
}

// writeConfig populates the agent_config map.
//
// The collect_* fields are written as explicit 0/1 rather than Go bools so the
// kernel-side u32 layout is unambiguous.
func (l *Loader) writeConfig() error {
	m, ok := l.coll.Maps[MapAgentConfig]
	if !ok {
		return fmt.Errorf("map %s missing from object", MapAgentConfig)
	}

	kcfg := kernelConfig{
		ABIVersion:        ConfigABIValue,
		CollectTCPConnect: boolToU32(l.cfg.TCP.Connect),
		CollectTCPAccept:  boolToU32(l.cfg.TCP.Accept),
		CollectTCPState:   boolToU32(l.cfg.TCP.Lifecycle),
		CollectProcess:    boolToU32(true),
		CollectUDP:        boolToU32(l.cfg.UDP.Enabled),
		CollectDNS:        boolToU32(l.cfg.DNS.Enabled),
	}

	var key uint32
	if err := m.Put(key, kcfg); err != nil {
		return fmt.Errorf("put %s: %w", MapAgentConfig, err)
	}

	return nil
}

func boolToU32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// attachAll attaches every enabled program and records the outcome.
//
// Programs are attached independently so one failure does not prevent the
// others from running. Every failure is recorded and surfaced.
func (l *Loader) attachAll() {
	type spec struct {
		name    string
		target  string
		mode    AttachMode
		enabled bool
		// needed is the capability gate that must hold for this program to
		// produce correct data.
		needed func(Capabilities) bool
	}

	specs := []spec{
		{
			name: ProgConnectV4, target: "tcp_v4_connect", mode: AttachFEntry,
			enabled: l.cfg.TCP.Connect,
			needed:  func(c Capabilities) bool { return c.TCPConnect },
		},
		{
			name: ProgConnectV6, target: "tcp_v6_connect", mode: AttachFEntry,
			enabled: l.cfg.TCP.Connect,
			needed:  func(c Capabilities) bool { return c.TCPConnect },
		},
		{
			name: ProgAccept, target: "inet_csk_accept", mode: AttachFExit,
			enabled: l.cfg.TCP.Accept,
			// Requires the 6.12+ signature. On an older kernel this program was
			// excluded from the collection, so attaching it must not be
			// attempted; the capability gate prevents that.
			needed: func(c Capabilities) bool { return c.TCPAccept && c.AcceptProtoArg },
		},
		{
			name: ProgAcceptLegacy, target: "inet_csk_accept", mode: AttachFExit,
			enabled: l.cfg.TCP.Accept,
			// The pre-6.12 signature. Excluded from the collection on 6.12+, for
			// the mirror reason above.
			needed: func(c Capabilities) bool { return c.TCPAccept && !c.AcceptProtoArg },
		},
		{
			name: ProgState, target: "inet_sock_set_state", mode: AttachTPBTF,
			enabled: l.cfg.TCP.Lifecycle,
			needed:  func(c Capabilities) bool { return c.TCPState },
		},
		{
			name: ProgUDPSend, target: "udp_send_skb", mode: AttachFEntry,
			enabled: l.cfg.UDP.Enabled,
			needed:  func(c Capabilities) bool { return c.UDP },
		},
		{
			name: ProgUDPSendV6, target: "udp_v6_send_skb", mode: AttachFEntry,
			enabled: l.cfg.UDP.Enabled,
			needed:  func(c Capabilities) bool { return c.UDP },
		},
		{
			name: ProgProcExec, target: "sched_process_exec", mode: AttachTPBTF,
			enabled: true,
			needed:  func(c Capabilities) bool { return c.ProcessLifecycle },
		},
		{
			name: ProgProcExit, target: "sched_process_exit", mode: AttachTPBTF,
			enabled: true,
			needed:  func(c Capabilities) bool { return c.ProcessLifecycle },
		},
		{
			name: ProgProcFork, target: "sched_process_fork", mode: AttachTPBTF,
			enabled: true,
			needed:  func(c Capabilities) bool { return c.ProcessLifecycle },
		},
	}

	for _, s := range specs {
		l.attach = append(l.attach, l.attachOne(s.name, s.target, s.mode, s.enabled, s.needed))
	}
}

func (l *Loader) attachOne(
	name, target string,
	mode AttachMode,
	enabled bool,
	needed func(Capabilities) bool,
) Attachment {
	a := Attachment{Name: name, Mode: mode, Target: target}

	if !enabled {
		a.Error = "disabled by configuration"
		return a
	}

	if !needed(l.caps) {
		a.Error = "required kernel capability unavailable"
		return a
	}

	prog, ok := l.coll.Programs[name]
	if !ok {
		a.Error = "program missing from compiled object"
		return a
	}
	a.Loaded = true

	var (
		lk  link.Link
		err error
	)

	switch mode {
	case AttachFEntry:
		lk, err = link.AttachTracing(link.TracingOptions{
			Program:    prog,
			AttachType: ebpf.AttachTraceFEntry,
		})
	case AttachFExit:
		lk, err = link.AttachTracing(link.TracingOptions{
			Program:    prog,
			AttachType: ebpf.AttachTraceFExit,
		})
	case AttachTPBTF:
		lk, err = link.AttachTracing(link.TracingOptions{
			Program:    prog,
			AttachType: ebpf.AttachTraceRawTp,
		})
	default:
		a.Error = fmt.Sprintf("unsupported attach mode %q", mode)
		return a
	}

	if err != nil {
		a.Error = err.Error()
		return a
	}

	l.links = append(l.links, lk)
	a.Attached = true

	return a
}

// Attachments returns the outcome of every attach attempt.
func (l *Loader) Attachments() []Attachment {
	l.mu.Lock()
	defer l.mu.Unlock()

	out := make([]Attachment, len(l.attach))
	copy(out, l.attach)
	return out
}

// Capabilities returns the capability record the loader was built with.
func (l *Loader) Capabilities() Capabilities { return l.caps }

// Collection exposes the loaded collection for map inspection.
func (l *Loader) Collection() *ebpf.Collection {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.coll
}

// EventsMap returns the ring-buffer map.
func (l *Loader) EventsMap() (*ebpf.Map, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	m, ok := l.coll.Maps[MapEvents]
	if !ok {
		return nil, fmt.Errorf("map %s missing", MapEvents)
	}
	return m, nil
}

// NewRingBufferReader returns a reader over the events ring buffer.
func (l *Loader) NewRingBufferReader() (*ringbuf.Reader, error) {
	m, err := l.EventsMap()
	if err != nil {
		return nil, err
	}

	rd, err := ringbuf.NewReader(m)
	if err != nil {
		return nil, fmt.Errorf("open ring buffer: %w", err)
	}

	return rd, nil
}

// MapInfo describes one map's geometry and occupancy.
type MapInfo struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	KeySize    uint32 `json:"keySize"`
	ValueSize  uint32 `json:"valueSize"`
	MaxEntries uint32 `json:"maxEntries"`
	// Entries is the current occupancy, where the kernel reports it. Ring
	// buffers and per-CPU arrays do not have a meaningful entry count.
	Entries uint64 `json:"entries,omitempty"`
}

// MapInfos returns geometry and occupancy for every map.
//
// LRU eviction silently drops attribution, so occupancy must be observable
// (PLAN.md §7).
func (l *Loader) MapInfos() []MapInfo {
	l.mu.Lock()
	defer l.mu.Unlock()

	var out []MapInfo
	for name, m := range l.coll.Maps {
		info := MapInfo{
			Name:       name,
			Type:       m.Type().String(),
			KeySize:    m.KeySize(),
			ValueSize:  m.ValueSize(),
			MaxEntries: m.MaxEntries(),
		}

		// Count entries for hash-type maps only. Ring buffers and arrays have
		// fixed key spaces, so counting them is meaningless.
		switch m.Type() {
		case ebpf.Hash, ebpf.LRUHash:
			if n, err := countEntries(m); err == nil {
				info.Entries = n
			}
		}

		out = append(out, info)
	}

	return out
}

// countEntries iterates a hash map to count its live entries.
//
// This is O(n) and is intended for the status/debug path, not the hot path.
//
// The key and value buffers must both be non-nil and correctly sized: passing a
// nil value destination makes MapIterator.Next panic with a nil pointer
// dereference, which took down the status endpoint. ValueSize() is used so the
// buffer matches the map's actual value width.
func countEntries(m *ebpf.Map) (uint64, error) {
	key := make([]byte, m.KeySize())
	value := make([]byte, m.ValueSize())

	var (
		n    uint64
		iter = m.Iterate()
	)

	for iter.Next(&key, &value) {
		n++
	}

	if err := iter.Err(); err != nil {
		return 0, err
	}

	return n, nil
}

// CounterSlot identifies an agent_counters slot.
//
// These mirror KUBELIUM_COUNTER_* in bpf/maps.h.
type CounterSlot uint32

// Counter slots.
const (
	CounterEventsSubmitted    CounterSlot = 0
	CounterRingbufReserveFail CounterSlot = 1
	CounterMapUpdateFail      CounterSlot = 2
	CounterMapLookupMiss      CounterSlot = 3
	CounterCorrelationMiss    CounterSlot = 4
	CounterTruncated          CounterSlot = 5
	CounterSockCtxFull        CounterSlot = 6
	CounterProcCtxFull        CounterSlot = 7
	CounterDNSTooShort        CounterSlot = 8
	CounterDNSSkipped         CounterSlot = 9
)

// Name returns the counter's stable name.
func (c CounterSlot) Name() string {
	switch c {
	case CounterEventsSubmitted:
		return "events_submitted"
	case CounterRingbufReserveFail:
		return "ringbuf_reserve_failures"
	case CounterMapUpdateFail:
		return "map_update_failures"
	case CounterMapLookupMiss:
		return "map_lookup_misses"
	case CounterCorrelationMiss:
		return "correlation_misses"
	case CounterTruncated:
		return "truncated"
	case CounterSockCtxFull:
		return "socket_context_full"
	case CounterProcCtxFull:
		return "process_context_full"
	case CounterDNSTooShort:
		return "dns_too_short"
	case CounterDNSSkipped:
		return "dns_skipped"
	default:
		return fmt.Sprintf("slot_%d", uint32(c))
	}
}

// AllCounterSlots lists every slot the sensor defines.
var AllCounterSlots = []CounterSlot{
	CounterEventsSubmitted,
	CounterRingbufReserveFail,
	CounterMapUpdateFail,
	CounterMapLookupMiss,
	CounterCorrelationMiss,
	CounterTruncated,
	CounterSockCtxFull,
	CounterProcCtxFull,
	CounterDNSTooShort,
	CounterDNSSkipped,
}

// Counters reads the per-CPU counters and sums them across CPUs.
//
// Every loss path must be observable: a ring-buffer reserve failure is a lost
// observation, and PLAN.md §27.12 requires it to be exposed rather than hidden.
func (l *Loader) Counters() (map[string]uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	m, ok := l.coll.Maps[MapAgentCounters]
	if !ok {
		return nil, fmt.Errorf("map %s missing", MapAgentCounters)
	}

	out := make(map[string]uint64, len(AllCounterSlots))

	for _, slot := range AllCounterSlots {
		var perCPU []uint64
		key := uint32(slot)

		if err := m.Lookup(key, &perCPU); err != nil {
			// A slot that cannot be read is reported as absent rather than
			// silently zero, so a mismatch is visible.
			return nil, fmt.Errorf("read counter %s: %w", slot.Name(), err)
		}

		var total uint64
		for _, v := range perCPU {
			total += v
		}
		out[slot.Name()] = total
	}

	return out, nil
}

// Close releases every kernel resource.
//
// It is idempotent, so a shutdown path may call it more than once.
func (l *Loader) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}
	l.closed = true

	var errs []error

	for _, lk := range l.links {
		if err := lk.Close(); err != nil {
			errs = append(errs, fmt.Errorf("detach: %w", err))
		}
	}
	l.links = nil

	if l.coll != nil {
		l.coll.Close()
		l.coll = nil
	}

	return errors.Join(errs...)
}
