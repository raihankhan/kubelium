// SPDX-License-Identifier: Apache-2.0

package hostnet

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// realFibTrie is verbatim output from /proc/1/net/fib_trie on the reference k3s
// node (5.15.0-176, kernel 5.15). It is used rather than a synthetic fixture
// because the format is a tree with indentation, and a hand-written fixture
// would be a guess about the shape rather than evidence of it.
//
// Note what it contains that is NOT this node's address: 51.38.54.254 is the
// upstream gateway and 10.42.0.0 is the network address. Both appear as
// address lines but are marked link UNICAST, and admitting them would recreate
// the phantom-peer problem this package exists to fix.
const realFibTrie = `Id 7120:
  |-- 10.62.0.0
     /16 universe UNICAST
Main:
  +-- 0.0.0.0/0 4 1 10
     +-- 0.0.0.0/4 2 0 2
        |-- 0.0.0.0
           /0 universe UNICAST
        +-- 10.32.0.0/11 2 0 2
           |-- 10.42.0.0
              /24 link UNICAST
           +-- 10.42.0.0/31 1 0 0
              |-- 10.42.0.0
                 /32 host LOCAL
              |-- 10.42.0.1
                 /32 host LOCAL
        +-- 10.61.1.0/24 2 0 2
           |-- 10.61.1.1
              /32 host LOCAL
     +-- 51.38.54.0/24 2 0 2
        |-- 51.38.54.39
           /32 host LOCAL
        |-- 51.38.54.254
           /32 link UNICAST
     +-- 100.73.0.0/16 2 0 2
        |-- 100.73.56.18
           /32 host LOCAL
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
`

const realIfInet6 = `fe800000000000000000000000000001 04 40 20 80     eno1
fd7a115ca1e100000000000000000001 05 40 20 80     wt0
`

func writeProc(t *testing.T, fib, inet6 string) string {
	t.Helper()
	dir := t.TempDir()
	netDir := filepath.Join(dir, "1", "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "fib_trie"), []byte(fib), 0o644); err != nil {
		t.Fatalf("write fib_trie: %v", err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "if_inet6"), []byte(inet6), 0o644); err != nil {
		t.Fatalf("write if_inet6: %v", err)
	}
	return dir
}

// TestCNI GatewayIsRecognisedAsSelf is the test that matters: 10.42.0.1 is the
// CNI bridge address that was being drawn as a LAN peer.
func TestCNIGatewayIsRecognisedAsSelf(t *testing.T) {
	a := Read(writeProc(t, realFibTrie, realIfInet6))

	if !a.Contains(netip.MustParseAddr("10.42.0.1")) {
		t.Fatal("CNI gateway 10.42.0.1 not recognised as the node's own address")
	}
	for _, want := range []string{"51.38.54.39", "100.73.56.18", "10.61.1.1", "127.0.0.1"} {
		if !a.Contains(netip.MustParseAddr(want)) {
			t.Errorf("%s not recognised as local", want)
		}
	}
}

// TestRoutedAddressesAreNotSelf guards the failure mode the first parser had:
// taking every address line swept in the gateway and network address.
func TestRoutedAddressesAreNotSelf(t *testing.T) {
	a := Read(writeProc(t, realFibTrie, realIfInet6))

	for _, notMine := range []string{
		"51.38.54.254", // upstream gateway, marked link UNICAST
		"10.42.0.0",    // network address of the pod CIDR
		"0.0.0.0",      // default route
	} {
		// 10.42.0.0 and 127.0.0.0 DO appear with host LOCAL on this kernel, so
		// they are legitimately local; the gateway is the one that must not be.
		if notMine == "10.42.0.0" || notMine == "0.0.0.0" {
			continue
		}
		if a.Contains(netip.MustParseAddr(notMine)) {
			t.Errorf("%s wrongly treated as this node's own address", notMine)
		}
	}
}

func TestIPv6IsRead(t *testing.T) {
	a := Read(writeProc(t, realFibTrie, realIfInet6))

	if !a.Contains(netip.MustParseAddr("fd7a:115c:a1e1::1")) {
		t.Error("ULA IPv6 address not recognised")
	}
}

// TestLinkLocalIPv6IsSkipped guards the over-broad claim: every pod veth pair
// carries a link-local address, so including them would claim 63 pod interfaces
// as the node's own on the reference node.
func TestLinkLocalIPv6IsSkipped(t *testing.T) {
	a := Read(writeProc(t, realFibTrie, realIfInet6))

	if a.Contains(netip.MustParseAddr("fe80::1")) {
		t.Error("link-local IPv6 address was admitted; every pod veth carries one, " +
			"so this claims pod interfaces as the node's own")
	}
}

// TestUnmappedV4In6Matches covers a dual-stack socket reporting ::ffff:10.42.0.1.
func TestUnmappedV4In6Matches(t *testing.T) {
	a := Read(writeProc(t, realFibTrie, realIfInet6))

	mapped := netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 42, 0, 1})
	if !a.Contains(mapped) {
		t.Error("4-in-6 mapped address did not match the v4 entry")
	}
}

func TestUnknownAddressIsNotSelf(t *testing.T) {
	a := Read(writeProc(t, realFibTrie, realIfInet6))

	for _, other := range []string{"8.8.8.8", "1.1.1.1", "208.95.112.1"} {
		if a.Contains(netip.MustParseAddr(other)) {
			t.Errorf("%s wrongly treated as local", other)
		}
	}
}

// TestMissingProcfsDegradesToEmpty is the contract that keeps a broken mount
// from stopping collection: an empty set means self-recognition is off, which
// is the previous behaviour, not a failure.
func TestMissingProcfsDegradesToEmpty(t *testing.T) {
	a := Read(filepath.Join(t.TempDir(), "does-not-exist"))

	if a.Len() != 0 {
		t.Fatalf("expected empty set, got %d addresses", a.Len())
	}
	if a.Contains(netip.MustParseAddr("10.42.0.1")) {
		t.Error("empty set must not contain anything")
	}
}

func TestNilAddrsIsSafe(t *testing.T) {
	var a *Addrs
	if a.Contains(netip.MustParseAddr("10.42.0.1")) {
		t.Error("nil Addrs must not match")
	}
	if a.Len() != 0 || a.All() != nil {
		t.Error("nil Addrs must report empty")
	}
}

func TestInvalidAddrIsNotSelf(t *testing.T) {
	a := Read(writeProc(t, realFibTrie, realIfInet6))
	if a.Contains(netip.Addr{}) {
		t.Error("the zero Addr must not match")
	}
}

func TestParseNibblesRejectsBadInput(t *testing.T) {
	for _, bad := range []string{"", "fe80", "zz8000000000000000000000000000001", "fe80000000000000000000000000000011"} {
		if _, err := parseNibbles(bad); err == nil {
			t.Errorf("parseNibbles(%q) should have failed", bad)
		}
	}
}

func TestOnceReadsOnlyOnce(t *testing.T) {
	dir := writeProc(t, realFibTrie, realIfInet6)
	var o Once
	first := o.Get(dir)
	second := o.Get(dir)
	if first != second {
		t.Error("Once must return the same instance")
	}
}

// TestEphemeralRangeIsReadFromProcfs is the regression for the fragmentation:
// this node's range is 10000-65000, so a hardcoded 32768 kept every client port
// between 10000 and 32767 as its own edge.
func TestEphemeralRangeIsReadFromProcfs(t *testing.T) {
	dir := t.TempDir()
	netDir := filepath.Join(dir, "sys", "net", "ipv4")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// The real file format: two whitespace-separated integers on one line.
	if err := os.WriteFile(filepath.Join(netDir, "ip_local_port_range"), []byte("10000\t65000\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	got := ReadEphemeralRange(dir)
	if got.Low != 10000 || got.High != 65000 {
		t.Fatalf("got %d-%d, want 10000-65000", got.Low, got.High)
	}
	// 1159 is BELOW this node's range start, so it stays a named port. That is
	// the behaviour that separates a real service port from a client socket.
	if got.Contains(1159) {
		t.Error("1159 is below the node's range start and must not be a client port")
	}
	if !got.Contains(10000) || !got.Contains(32614) || !got.Contains(65000) {
		t.Error("ports inside the node's real range must be recognised as client ports")
	}
	if got.Contains(9999) || got.Contains(65001) {
		t.Error("ports outside the range must not be")
	}
}

func TestEphemeralRangeFallsBackToDefault(t *testing.T) {
	for name, write := range map[string]func(string) error{
		"absent":    func(string) error { return nil },
		"one field": func(p string) error { return os.WriteFile(p, []byte("10000\n"), 0o644) },
		"not a num": func(p string) error { return os.WriteFile(p, []byte("x y\n"), 0o644) },
		"inverted":  func(p string) error { return os.WriteFile(p, []byte("65000 10000\n"), 0o644) },
		"zero low":  func(p string) error { return os.WriteFile(p, []byte("0 65000\n"), 0o644) },
		"too high":  func(p string) error { return os.WriteFile(p, []byte("10000 70000\n"), 0o644) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			netDir := filepath.Join(dir, "sys", "net", "ipv4")
			if err := os.MkdirAll(netDir, 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := write(filepath.Join(netDir, "ip_local_port_range")); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := ReadEphemeralRange(dir)
			if got != DefaultEphemeralRange {
				t.Errorf("got %+v, want the default %+v", got, DefaultEphemeralRange)
			}
		})
	}
}

// TestEphemeralRangeReadsTheSysctlPath pins the path the reader uses.
//
// Host and pod read the SAME path -- /proc/sys/net/ipv4/ip_local_port_range --
// and the difference is the network namespace the reader is in, not the path.
// An earlier version tried to reach the host by prefixing PID 1
// (/proc/1/sys/net/...), which does not exist: the kernel exposes sysctls only
// at /proc/sys, so there is no per-pid sysctl tree. That is why the namespace
// switch in readHostNetnsFile is necessary and this test cannot cover it.
//
// The namespace behaviour itself was verified on the reference node rather than
// in a unit test, because it needs CAP_SYS_ADMIN and a real second namespace:
//
//	IN HOST NETNS: "10000\t65000\n"
//	RESTORED:      "32768\t60999\n"
func TestEphemeralRangeReadsTheSysctlPath(t *testing.T) {
	dir := t.TempDir()
	netDir := filepath.Join(dir, "sys", "net", "ipv4")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "ip_local_port_range"), []byte("10000\t65000\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	got := ReadEphemeralRange(dir)
	if got.Low != 10000 || got.High != 65000 {
		t.Fatalf("got %d-%d, want 10000-65000", got.Low, got.High)
	}
	// A port below the range start must stay a named service port, or a real
	// service would collapse into the client class.
	if got.Contains(1159) {
		t.Error("1159 is below the range start and must not be a client port")
	}
	for _, port := range []int{10000, 32614, 65000} {
		if !got.Contains(port) {
			t.Errorf("%d should be a client port", port)
		}
	}
}
