// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"net/netip"
	"strings"
	"sync"
)

// SelfAddrs is the set of IP addresses belonging to the node that sent a batch.
//
// WHY THIS IS A DISTINCT TYPE RATHER THAN A map[netip.Addr]struct{}.
//
// The set is per-NODE, not per-process: a cluster has one sensor per node, and
// each reports its own addresses. Keying by node name is what lets a node with
// several of its own addresses -- public, CNI bridge, tunnel, loopback --
// collapse into ONE self node instead of becoming a phantom peer per interface.
// It is also what stops a single node's addresses from being applied to another
// node's records when two sensors push to the same receiver.
//
// Values are immutable once built and reads take an RLock, so the ingest hot
// path -- once per endpoint per record, at roughly 5,900 records a second -- is
// a map lookup under a read lock rather than parsing.
type SelfAddrs struct {
	mu sync.RWMutex
	// byNode maps a node name to that node's own addresses.
	byNode map[string]map[netip.Addr]struct{}

	// ephemeralFrom maps a node name to the low end of that node's
	// `net.ipv4.ip_local_port_range`.
	//
	// Per-node for the same reason byNode is: the range is a kernel setting.
	// The reference cluster uses 10000, so a hardcoded 32768 kept every client
	// port between 10000 and 32767 as its own edge -- 1,145 edges on one
	// relationship, collapsing to 9 with the real range.
	ephemeralFrom map[string]int
}

// NewSelfAddrs builds an empty set.
func NewSelfAddrs() *SelfAddrs {
	return &SelfAddrs{
		byNode:        make(map[string]map[netip.Addr]struct{}, 8),
		ephemeralFrom: make(map[string]int, 8),
	}
}

// Set records the addresses one node owns, replacing any previous set for it.
//
// Replacement rather than merge: a node's addresses change when an interface
// comes or goes, and a stale address left in the set would keep filing a
// now-external address as self.
func (s *SelfAddrs) Set(node string, addrs []netip.Addr) {
	if s == nil || node == "" {
		return
	}
	set := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		if a.IsValid() {
			set[a.Unmap()] = struct{}{}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(set) == 0 {
		delete(s.byNode, node)
		return
	}
	s.byNode[node] = set
}

// Contains reports whether host is one of node's own addresses.
//
// An unknown node, an empty node name or an unparseable host all return false,
// which leaves classification exactly as it was before self-recognition
// existed. That is the safe default: misfiling an address as a LAN peer is a
// visible oddity, while misfiling a real external peer as self would hide it.
func (s *SelfAddrs) Contains(node, host string) bool {
	if s == nil || node == "" || host == "" {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	set, ok := s.byNode[node]
	if !ok {
		return false
	}
	_, found := set[addr.Unmap()]
	return found
}

// SetEphemeralFrom records one node's client-port range start.
func (s *SelfAddrs) SetEphemeralFrom(node string, from int) {
	if s == nil || node == "" || from <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ephemeralFrom[node] = from
}

// EphemeralFrom returns the node's client-port range start, or 0 when unknown.
//
// 0 rather than a default: the caller substitutes one, and a node that never
// sent the header must not silently inherit another node's range.
func (s *SelfAddrs) EphemeralFrom(node string) int {
	if s == nil || node == "" {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ephemeralFrom[node]
}

// Len reports how many nodes have registered addresses. Diagnostics only.
func (s *SelfAddrs) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byNode)
}

// ParseSelfAddrs turns an X-Kubelium-Self-Addrs header into addresses.
//
// Malformed entries are skipped rather than failing the batch: the header is an
// attribution hint, and refusing a batch of real flow records because one
// address failed to parse would turn a cosmetic problem into data loss.
//
// A comma-separated list keeps the header small. It is built by the sensor from
// the host's own routing table, so it is trusted input rather than a
// user-supplied one, and the worst a malformed value can do is disable
// self-recognition for that node.
func ParseSelfAddrs(header string) []netip.Addr {
	if header == "" {
		return nil
	}
	parts := strings.Split(header, ",")
	out := make([]netip.Addr, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if addr, err := netip.ParseAddr(p); err == nil {
			out = append(out, addr)
		}
	}
	return out
}
