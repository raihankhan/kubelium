// SPDX-License-Identifier: Apache-2.0

// Package events defines the normalized event model and the kernel event
// decoder.
//
// The decoder is the single place where bytes from the kernel become Go values.
// Everything arriving from the ring buffer is treated as UNTRUSTED input:
// fixed-size reads only, explicit bounds checks, and a malformed record is
// counted and discarded rather than partially trusted (PLAN.md §23).
package events

import (
	"fmt"
	"net"
	"time"
)

// EventType identifies the kind of observation.
//
// These values mirror KUBELIUM_EVENT_* in bpf/events.h and are part of the
// kernel<->userspace ABI: never renumber, only append.
type EventType uint32

const (
	// EventTCPConnect is an outbound connection ATTEMPT. It is not proof that
	// a connection succeeded (PLAN.md §3.2).
	EventTCPConnect EventType = 1
	// EventTCPAccept is an inbound connection accepted by a process.
	EventTCPAccept EventType = 2
	// EventTCPState is a TCP state transition. It is a lifecycle observation,
	// NOT a source of process identity: it may run in a different execution
	// context than the process that created the socket.
	EventTCPState EventType = 3
	// EventProcExec is a process exec, which refreshes executable identity.
	EventProcExec EventType = 4
	// EventProcExit is a process exit.
	EventProcExit EventType = 5
	// EventProcFork is a process fork. Modelled separately from exec because a
	// fork does not necessarily create a new executable identity.
	EventProcFork EventType = 6
	// EventUDPSend is a UDP send observation. UDP is not a connection and is
	// never modelled as one.
	EventUDPSend EventType = 7
	// EventDNS is a DNS observation.
	EventDNS EventType = 8
)

// String returns the stable wire name of the event type.
func (t EventType) String() string {
	switch t {
	case EventTCPConnect:
		return "tcp.connect"
	case EventTCPAccept:
		return "tcp.accept"
	case EventTCPState:
		return "tcp.state"
	case EventProcExec:
		return "process.exec"
	case EventProcExit:
		return "process.exit"
	case EventProcFork:
		return "process.fork"
	case EventUDPSend:
		return "udp.send"
	case EventDNS:
		return "dns.query"
	default:
		return fmt.Sprintf("unknown(%d)", uint32(t))
	}
}

// Valid reports whether the event type is one this build understands.
func (t EventType) Valid() bool {
	return t >= EventTCPConnect && t <= EventDNS
}

// TCPState mirrors the kernel's TCP state enum.
//
// Values match KUBELIUM_TCP_* in bpf/common.h. They are duplicated rather than
// taken from the kernel enum so that a userspace/kernel numbering difference
// cannot go unnoticed.
type TCPState int32

// TCP states, in kernel order.
const (
	TCPEstablished TCPState = 1
	TCPSynSent     TCPState = 2
	TCPSynRecv     TCPState = 3
	TCPFinWait1    TCPState = 4
	TCPFinWait2    TCPState = 5
	TCPTimeWait    TCPState = 6
	TCPClose       TCPState = 7
	TCPCloseWait   TCPState = 8
	TCPLastAck     TCPState = 9
	TCPListen      TCPState = 10
	TCPClosing     TCPState = 11
	TCPNewSynRecv  TCPState = 12
)

// String returns the conventional TCP state name.
func (s TCPState) String() string {
	switch s {
	case TCPEstablished:
		return "ESTABLISHED"
	case TCPSynSent:
		return "SYN_SENT"
	case TCPSynRecv:
		return "SYN_RECV"
	case TCPFinWait1:
		return "FIN_WAIT1"
	case TCPFinWait2:
		return "FIN_WAIT2"
	case TCPTimeWait:
		return "TIME_WAIT"
	case TCPClose:
		return "CLOSE"
	case TCPCloseWait:
		return "CLOSE_WAIT"
	case TCPLastAck:
		return "LAST_ACK"
	case TCPListen:
		return "LISTEN"
	case TCPClosing:
		return "CLOSING"
	case TCPNewSynRecv:
		return "NEW_SYN_RECV"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", int32(s))
	}
}

// Valid reports whether the state is one this build understands.
//
// An unknown transition is recorded in diagnostics but must never corrupt the
// flow table (PLAN.md §6.3).
func (s TCPState) Valid() bool { return s >= TCPEstablished && s <= TCPNewSynRecv }

// IdentityStatus describes how completely an event's identity was resolved.
//
// Identity is confidence-aware by design: a Pod is never assigned to an event
// solely because an IP address matches when multiple historical candidates
// exist (PLAN.md §3.4).
type IdentityStatus string

// Identity resolution outcomes.
const (
	// IdentityResolved means the full chain was resolved.
	IdentityResolved IdentityStatus = "resolved"
	// IdentityPartial means some fields resolved and others did not.
	IdentityPartial IdentityStatus = "partial"
	// IdentityUnresolved means nothing resolved. This is an explicit outcome,
	// never a fabricated identity.
	IdentityUnresolved IdentityStatus = "unresolved"
	// IdentityAmbiguous means multiple candidates matched and no single one can
	// be chosen safely.
	IdentityAmbiguous IdentityStatus = "ambiguous"
)

// Flags mirror KUBELIUM_FLAG_* in bpf/events.h.
const (
	FlagHasDest   uint32 = 1 << 0
	FlagHasSrc    uint32 = 1 << 1
	FlagIPv6      uint32 = 1 << 2
	FlagTruncated uint32 = 1 << 3
)

// Address families. Mirrors KUBELIUM_AF_* in bpf/common.h.
const (
	AFInet  uint16 = 2
	AFInet6 uint16 = 10
)

// Endpoint is one side of a network tuple.
type Endpoint struct {
	IP   net.IP `json:"ip,omitempty"`
	Port uint16 `json:"port"`
}

// IsZero reports whether the endpoint carries no information at all.
//
// An endpoint with a known port but no address is NOT zero: the port was
// genuinely observed.
func (e Endpoint) IsZero() bool { return len(e.IP) == 0 && e.Port == 0 }

// IsUnspecified reports whether the address is absent or the unspecified
// address (0.0.0.0 or ::).
//
// A connect to the unspecified address is a REAL observation, not a decoding
// failure: a test program connecting to 0.0.0.0 produced exactly that value in
// the kernel map. Callers must not treat it as "destination missing", but it is
// not a routable peer either, so it is worth distinguishing.
func (e Endpoint) IsUnspecified() bool {
	if len(e.IP) == 0 {
		return true
	}
	return e.IP.IsUnspecified()
}

// String renders the endpoint as ip:port, bracketing IPv6.
//
// The brackets are load-bearing, not cosmetic. A bare IPv6 address already
// contains colons, so `2a00:1450:4001:80f::200e:443` is ambiguous: a consumer
// cannot tell where the address ends and the port begins. On a real cluster the
// downstream parser passed the whole string through as the address, which
// produced nodes labelled `2a00:::443` -- the port masquerading as part of the
// IP. net.SplitHostPort requires the bracketed form and parses it correctly.
func (e Endpoint) String() string {
	if len(e.IP) == 0 {
		return fmt.Sprintf(":%d", e.Port)
	}
	// To4 returns non-nil only for a genuine IPv4 address, so an IPv4-mapped
	// IPv6 address (::ffff:10.0.0.1) is rendered as the IPv4 it is.
	if v4 := e.IP.To4(); v4 != nil {
		return fmt.Sprintf("%s:%d", v4.String(), e.Port)
	}
	return fmt.Sprintf("[%s]:%d", e.IP.String(), e.Port)
}

// NetworkTuple is the observed 5-tuple.
//
// Ports are already in HOST byte order: the kernel programs normalise them
// before storing, because the byte order of the underlying fields differs
// (docs/IMPLEMENTATION_PLAN.md §2.2). Userspace never converts.
type NetworkTuple struct {
	Family   uint16   `json:"family"`
	Protocol uint8    `json:"protocol"`
	Source   Endpoint `json:"source"`
	Dest     Endpoint `json:"destination"`
}

// ProcessIdentity identifies a process.
//
// PID alone is NOT sufficient: it is reused. StartBoottime is
// group_leader->start_boottime, which matches /proc/<pid>/stat field 22 in
// clock ticks (docs/IMPLEMENTATION_PLAN.md §2.10).
type ProcessIdentity struct {
	PID           uint32 `json:"pid"`
	TGID          uint32 `json:"tgid"`
	PPID          uint32 `json:"ppid,omitempty"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
	StartBoottime uint64 `json:"startBoottime"`
	Comm          string `json:"comm,omitempty"`
	// ExePath is resolved in userspace from /host/proc/<pid>/exe.
	ExePath string `json:"exePath,omitempty"`
	// CgroupPath is resolved in userspace from /host/proc/<pid>/cgroup.
	CgroupPath string `json:"cgroupPath,omitempty"`
	// SystemdUnit is resolved from the cgroup hierarchy for host processes.
	SystemdUnit string `json:"systemdUnit,omitempty"`
	// NetnsInum is the network namespace inode.
	NetnsInum uint32 `json:"netnsInum,omitempty"`
}

// ContainerIdentity identifies a container.
type ContainerIdentity struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name,omitempty"`
	Image       string `json:"image,omitempty"`
	ImageDigest string `json:"imageDigest,omitempty"`
	Runtime     string `json:"runtime,omitempty"`
	PodUID      string `json:"podUID,omitempty"`
	// PodNamespace is set when a container resolves to a Pod but the API does
	// not expose a container name, which is the case for a pod sandbox.
	PodNamespace string `json:"podNamespace,omitempty"`

	// QoS is the Pod's quality-of-service class (besteffort, burstable,
	// guaranteed), derived from the cgroup path alone.
	//
	// It was already parsed by container.ParseCgroupPath but never reached a
	// record, because this struct had no field for it. Unlike Name and Image it
	// needs no Kubernetes API call, so it survives when enrichment moves to a
	// downstream service.
	QoS string `json:"qos,omitempty"`
}

// KubernetesIdentity identifies the workload an event belongs to.
type KubernetesIdentity struct {
	PodUID       string            `json:"podUID,omitempty"`
	PodName      string            `json:"podName,omitempty"`
	Namespace    string            `json:"namespace,omitempty"`
	NodeName     string            `json:"nodeName,omitempty"`
	PodIP        string            `json:"podIP,omitempty"`
	WorkloadKind string            `json:"workloadKind,omitempty"`
	WorkloadName string            `json:"workloadName,omitempty"`
	ServiceName  string            `json:"serviceName,omitempty"`
	ServiceNS    string            `json:"serviceNamespace,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`

	// Deleted marks a Pod that has been removed but is still retained so a late
	// event can resolve.
	//
	// Without it a consumer cannot tell a live Pod from a tombstone, which
	// renders as a phantom node in a live topology: the record is deliberately
	// kept after deletion, and the name, namespace and labels all still look
	// current.
	Deleted bool `json:"deleted,omitempty"`
}

// DNSObservation carries parsed DNS metadata.
//
// Only parsed metadata is exported. The raw packet bytes are read by the
// kernel into a bounded buffer, parsed in userspace, and never emitted
// (docs/IMPLEMENTATION_PLAN.md §2.6, PLAN.md §24).
type DNSObservation struct {
	QName string `json:"qname,omitempty"`
	QType uint16 `json:"qtype,omitempty"`
	RCode uint16 `json:"rcode,omitempty"`
	// RawLen is how many payload bytes were available, for diagnostics.
	RawLen uint16 `json:"rawLen,omitempty"`
}

// KernelEvent is a decoded kernel observation, before enrichment.
type KernelEvent struct {
	Type      EventType
	KtimeNS   uint64
	Cookie    uint64
	CgroupID  uint64
	StartBoot uint64

	PID       uint32
	TGID      uint32
	PPID      uint32
	UID       uint32
	GID       uint32
	NetnsInum uint32
	OldState  TCPState
	NewState  TCPState
	Retval    int32
	Flags     uint32

	Tuple NetworkTuple

	// Process fields, populated for exec/exit/fork events.
	Comm     string
	Filename string

	// DNS payload, bounded. Parsed by the DNS decoder; never exported raw.
	DNSPayload []byte
}

// MonotonicTime converts the kernel monotonic timestamp to a time.Time.
//
// The kernel clock is monotonic since boot and is not comparable to wall time
// directly, so the agent anchors it to a wall-clock reading taken at startup.
func (e *KernelEvent) MonotonicTime(bootWall time.Time, bootMono time.Duration) time.Time {
	return bootWall.Add(time.Duration(e.KtimeNS) - bootMono)
}
