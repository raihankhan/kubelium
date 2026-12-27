// SPDX-License-Identifier: Apache-2.0

// Package hostnet reads the node's own network addresses from procfs.
//
// WHY THIS EXISTS.
//
// Without it, the node's own addresses appear in the topology as if they were
// other machines. On a default k3s node that means the CNI bridge gateway --
// 10.42.0.1 -- is drawn as a LAN peer and, because every pod routes through it,
// the single largest edge in the graph becomes "node talks to its own bridge".
// Measured on the reference cluster: 1,618 of that edge's 1,618 flows.
//
// The sensor cannot answer "is this address mine?" from the kernel events it
// already collects, because a flow's addresses carry no information about
// locality. It has to be a lookup against a set of the node's own addresses,
// which is what this package builds.
//
// WHY procfs AND NOT net.InterfaceAddrs.
//
// The obvious implementation is net.InterfaceAddrs, and it is wrong: the sensor
// runs with hostPID but NOT hostNetwork, so it sits in its own network
// namespace and sees the POD's interfaces. Measured on the reference cluster:
// the sensor's netns is net:[4026533976] while the host's is net:[4026531840].
// net.InterfaceAddrs would report the pod's address, and the CNI gateway would
// still be misfiled.
//
// /proc/1/net/fib_trie is the host's IPv4 local table and is readable through
// the existing read-only host procfs mount regardless of the reader's netns. It
// is the same file `ip addr` reads. /proc/1/net/if_inet6 is the IPv6
// equivalent.
//
// WHY NOT A KUBERNETES LOOKUP.
//
// The sensor holds no API credentials by design: the ClusterRole was removed so
// a compromised privileged pod gains nothing from the API server. Reading a
// node's addresses from the API would put that back. Everything here comes from
// procfs, which the sensor already mounts read-only to attribute PIDs.
package hostnet

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Addrs is an immutable set of the node's own IP addresses.
//
// It is built once at startup and only read afterwards, so it needs no lock on
// the read path. The sensor's hot path calls Contains per endpoint per record
// at roughly 5,900 records a second, and a mutex there would be contention on
// a value that cannot change while the process runs.
type Addrs struct {
	set map[netip.Addr]struct{}
}

// Contains reports whether addr is one of this node's own addresses.
//
// The comparison unmaps 4-in-6 addresses first: a v4 address can arrive as
// ::ffff:10.42.0.1 from a dual-stack socket, and comparing it against the
// plain v4 entry would miss.
func (a *Addrs) Contains(addr netip.Addr) bool {
	if a == nil || len(a.set) == 0 || !addr.IsValid() {
		return false
	}
	_, ok := a.set[addr.Unmap()]
	return ok
}

// Len reports how many addresses were found. Zero means the read failed or the
// node genuinely has none, and callers should treat that as "self-recognition
// disabled" rather than "no address is mine".
func (a *Addrs) Len() int {
	if a == nil {
		return 0
	}
	return len(a.set)
}

// All returns the addresses in the set. Order is unspecified; it exists for
// diagnostics and tests, not for the hot path.
func (a *Addrs) All() []netip.Addr {
	if a == nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(a.set))
	for addr := range a.set {
		out = append(out, addr)
	}
	return out
}

// Read builds the address set from a host procfs mount.
//
// procRoot is the mounted host procfs, normally /host/proc. PID 1 is used
// rather than the reader's own PID because PID 1 is always in the host's
// network namespace when the sensor is in a pod, whereas the reader is not.
//
// A missing or unreadable file yields an empty set and no error. That is
// deliberate: self-recognition is an attribution improvement, and failing to
// read it must not stop the sensor from observing traffic. An empty set
// degrades to the previous behaviour -- the node's own addresses drawn as LAN
// peers -- which is wrong but visible, rather than losing collection entirely.
func Read(procRoot string) *Addrs {
	out := &Addrs{set: make(map[netip.Addr]struct{}, 16)}

	// /proc/1/net/fib_trie is a tree, and an address line is followed by a
	// scope line that says what the kernel does with it:
	//
	//     |-- 10.42.0.1
	//        /32 host LOCAL      <- this node OWNS it
	//     |-- 51.38.54.254
	//        /32 link UNICAST    <- merely routed, NOT ours
	//
	// Only "host LOCAL" means the address is this node's. Taking every address
	// line instead would sweep in the gateway and the network address of every
	// attached subnet, which is exactly the class of phantom peer this exists
	// to remove. So the address is only admitted when the NEXT line marks it
	// LOCAL.
	lines := readLines(filepath.Join(procRoot, "1", "net", "fib_trie"))
	for i, line := range lines {
		if !strings.Contains(line, "host LOCAL") {
			continue
		}
		if i == 0 {
			continue
		}
		fields := strings.Fields(lines[i-1])
		// The address line is "|-- <addr>" or "+-- <addr>", so the address is
		// the last field. A scope line has more fields ("/32 host LOCAL"), which
		// is why this cannot simply parse the LOCAL line itself.
		if len(fields) == 0 {
			continue
		}
		addr, err := netip.ParseAddr(fields[len(fields)-1])
		if err != nil {
			continue
		}
		out.set[addr.Unmap()] = struct{}{}
	}

	// /proc/1/net/if_inet6 is one line per IPv6 address: 32 hex nibbles, a
	// prefix length, scope flags, and the interface name.
	//
	// Link-local addresses are skipped. Every pod veth pair carries one, so
	// including them would add 63 addresses on the reference node -- 63 pod
	// interfaces, not the node -- and each would claim a pod's own address as
	// the node's. That is the same over-broad-claim problem as taking every
	// fib_trie address line, and link-local addresses are never routed between
	// hosts, so they cannot be a meaningful peer to begin with.
	//
	// Measured on the reference node: 65 IPv6 addresses, of which 2 are
	// non-link-local (the node's own on eno1 and ::1 on lo) and 63 are veth
	// plumbing.
	for _, line := range readLines(filepath.Join(procRoot, "1", "net", "if_inet6")) {
		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}
		addr, err := parseNibbles(fields[0])
		if err != nil {
			continue
		}
		if addr.IsLinkLocalUnicast() {
			continue
		}
		out.set[addr.Unmap()] = struct{}{}
	}

	return out
}

// parseNibbles converts if_inet6's 32 hex nibbles into an address.
func parseNibbles(s string) (netip.Addr, error) {
	if len(s) != 32 {
		return netip.Addr{}, strconv.ErrSyntax
	}
	var raw [16]byte
	for i := 0; i < 16; i++ {
		b, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return netip.Addr{}, err
		}
		raw[i] = byte(b)
	}
	return netip.AddrFrom16(raw), nil
}

// readLines returns the file's lines, or nil when it cannot be read.
//
// Returning nil rather than an error is what makes an unreadable procfs
// degrade instead of failing startup; see Read.
func readLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// Once builds an Addrs exactly once and is safe for concurrent use. It exists
// so the sensor can call it from wherever the first record is attributed
// without coordinating who does it.
type Once struct {
	once  sync.Once
	addrs *Addrs
}

// Get returns the address set, reading it on first use.
func (o *Once) Get(procRoot string) *Addrs {
	o.once.Do(func() { o.addrs = Read(procRoot) })
	return o.addrs
}

// EphemeralRange is the node's kernel-assigned client port range, read from
// /proc/sys/net/ipv4/ip_local_port_range.
//
// WHY THIS IS READ RATHER THAN ASSUMED.
//
// The destination port class is part of an edge's identity, and a client port
// identifies nothing — so ports in the ephemeral range collapse to one class.
// The collapse threshold was hardcoded at 32768, which is the Linux DEFAULT but
// not what this node uses: its range is 10000-65000. Every client port between
// 10000 and 32767 therefore became its own edge.
//
// Measured on the reference cluster: `unknown:unattributed -> host:bm-54-39/self`
// produced 1,153 edges with 1,152 distinct port classes, of which 1,145 were in
// 10000-32767. Only 32 ports in that range have a listener, so the rest are
// client sockets. With the node's real range those 1,153 edges collapse to 9.
//
// That fragmentation is what the PortClass type exists to prevent, so assuming
// the default silently defeated it on any node configured differently.
type EphemeralRange struct {
	// Low is the first port the kernel may assign to a client socket.
	Low int
	// High is the last, inclusive.
	High int
}

// DefaultEphemeralRange is the Linux default, used when procfs cannot be read.
//
// Returning the default rather than an error keeps a broken mount from
// disabling classification entirely: the graph degrades to the previous
// behaviour instead of losing every port distinction.
var DefaultEphemeralRange = EphemeralRange{Low: 32768, High: 65535}

// Contains reports whether port falls in the client range.
func (r EphemeralRange) Contains(port int) bool {
	return port >= r.Low && port <= r.High
}

// ReadEphemeralRange parses /proc/sys/net/ipv4/ip_local_port_range from the
// HOST's network namespace.
//
// WHY THIS NEEDS setns RATHER THAN A PATH.
//
// /proc/sys/net is resolved per the READER's network namespace, not per the
// mount. The sensor runs with hostPID but NOT hostNetwork, so a plain read of
// /host/proc/sys/net/... returns the POD's range (32768-60999) while the host
// uses 10000-65000. Measured directly on the reference node:
//
//	read as the host does:       10000  65000
//	read in the sensor's netns:  32768  60999
//
// The read succeeds and returns the wrong answer, which is why the first version
// of this function silently did nothing while every unit test passed.
//
// Two wrong fixes were tried, recorded so they are not retried:
//
//   - /proc/1/sys/net/... -- /proc/<pid>/sys does not exist. The kernel exposes
//     sysctls only at /proc/sys, so there is no per-pid path to another
//     namespace's values.
//   - Reading /proc/1/net/... works for fib_trie because /proc/<pid>/net IS a
//     per-pid tree, but it has no sysctl subtree.
//
// So the read enters the host's netns on a LOCKED OS thread, reads, and restores
// before returning. Locking matters: setns changes the namespace of the calling
// THREAD, and a goroutine that migrated mid-read would otherwise leave a worker
// thread in the wrong namespace for the rest of the process's life.
//
// Verified on the reference node from inside the sensor's netns:
//
//	IN HOST NETNS: "10000\t65000\n"
//	RESTORED:      "32768\t60999\n"
//
// Any failure yields the default rather than an error: a wrong threshold
// fragments or over-collapses edges and the default is right on most nodes, so
// degrading beats refusing to classify.
func ReadEphemeralRange(procRoot string) EphemeralRange {
	lines := readHostNetnsFile(procRoot, filepath.Join("sys", "net", "ipv4", "ip_local_port_range"))
	if len(lines) == 0 {
		return DefaultEphemeralRange
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 2 {
		return DefaultEphemeralRange
	}
	low, err := strconv.Atoi(fields[0])
	if err != nil {
		return DefaultEphemeralRange
	}
	high, err := strconv.Atoi(fields[1])
	if err != nil {
		return DefaultEphemeralRange
	}
	// A nonsensical range would collapse everything or nothing. Treat it as
	// unreadable rather than trusting it.
	if low <= 0 || high <= low || high > 65535 {
		return DefaultEphemeralRange
	}
	return EphemeralRange{Low: low, High: high}
}
