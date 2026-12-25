// SPDX-License-Identifier: Apache-2.0

package bpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoBPF_CORE_READ_INTOOnByteArray guards the bug that made every IPv6
// address render as `[::]`.
//
// BPF_CORE_READ_INTO sizes its copy from the destination:
//
//	read_fn((void *)(dst), sizeof(*(dst)), &((src_type)(src))->accessor)
//
// For `__u8 dst[16]`, `*(dst)` is the first element, so sizeof(*(dst)) is 1 and
// the macro copies ONE byte. All four IPv6 read sites passed a __u8[16], so
// every address carried one real byte and fifteen zeros.
//
// The failure is invisible at the point of use. `::` is a legitimate address, so
// the decoder correctly preserved it rather than rejecting it — which made the
// bug look like "this cluster has no IPv6" instead of "the read is one byte
// short". Measured on a live k3s node: 294 IPv6 flows, 294 fully unspecified,
// while the node was serving IPv6 traffic.
//
// A source-level check because the defect is a macro-expansion detail that no
// unit test of the compiled object would catch: the object compiles, loads,
// attaches and runs, and simply returns the wrong address.
func TestNoBPF_CORE_READ_INTOOnByteArray(t *testing.T) {
	dir := bpfSourceDir(t)

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}

	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".h") {
			continue
		}
		// vmlinux.h is generated kernel BTF, not ours to constrain.
		if strings.HasPrefix(name, "vmlinux") {
			continue
		}

		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		body := stripBPFComments(string(src))

		for i, line := range strings.Split(body, "\n") {
			if !strings.Contains(line, "BPF_CORE_READ_INTO") {
				continue
			}
			// helpers.h documents the hazard in prose; that is not a call site.
			if name == "helpers.h" {
				continue
			}
			t.Errorf("%s:%d uses BPF_CORE_READ_INTO: %s\n"+
				"  it sizes the copy from the destination, so a __u8[16] destination "+
				"reads one byte.\n  use READ_IPV6 instead.", name, i+1, strings.TrimSpace(line))
		}
	}
}

// TestREAD_IPV6IsDefinedWhereUsed checks the replacement is actually reachable
// from every hook that needs it, so the fix cannot regress into a build error
// that someone "resolves" by restoring the broken macro.
func TestREAD_IPV6IsDefinedWhereUsed(t *testing.T) {
	dir := bpfSourceDir(t)

	helpers, err := os.ReadFile(filepath.Join(dir, "helpers.h"))
	if err != nil {
		t.Fatalf("read helpers.h: %v", err)
	}
	if !strings.Contains(stripBPFComments(string(helpers)), "#define READ_IPV6") {
		t.Fatal("READ_IPV6 is not defined in helpers.h")
	}

	// Every hook that includes helpers.h gets it. Verify the ones that use it.
	for _, name := range []string{"accept.h", "state.h", "connect.h", "udp.h"} {
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		body := string(src)
		if !strings.Contains(body, "READ_IPV6(") {
			continue
		}
		if !strings.Contains(body, `#include "helpers.h"`) {
			t.Errorf("%s uses READ_IPV6 but does not include helpers.h", name)
		}
	}
}

// bpfSourceDir locates the BPF sources relative to this package.
func bpfSourceDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "bpf")
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("BPF sources not present at %s: %v", dir, err)
	}
	return dir
}

// stripBPFComments removes C comments so a documented hazard is not mistaken
// for a call site.
func stripBPFComments(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		switch {
		case strings.HasPrefix(s[i:], "/*"):
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return out.String()
			}
			// Preserve line numbering so reported line numbers stay accurate.
			out.WriteString(strings.Repeat("\n", strings.Count(s[i:i+2+end+2], "\n")))
			i += 2 + end + 2
		case strings.HasPrefix(s[i:], "//"):
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				return out.String()
			}
			i += end
		default:
			out.WriteByte(s[i])
			i++
		}
	}
	return out.String()
}

// TestNetworkOrderPortsAreConverted pins the §2.2 byte-order table.
//
// The table is a set of empirically verified facts about the kernel, not
// something the compiler can check: skc_dport and sockaddr ports are network
// order, skc_num and tracepoint args are host order. Getting one wrong produces
// a plausible-looking port rather than an error — a byte-swapped 443 reads as
// 47873, which is a real registered port, so nothing downstream rejects it. The
// graph would simply show every service on the wrong port.
//
// The check is on the SOURCE because that is where the decision is made. A
// compiled-object test would see only a number, with no way to distinguish
// "converted correctly" from "was already host order and got swapped".
//
// The inverse is checked too: skc_num must NOT be converted. Applying ntohs to
// a host-order field is the same class of bug in the other direction, and it is
// the mistake someone makes when "fixing" the first one.
func TestNetworkOrderPortsAreConverted(t *testing.T) {
	dir := bpfSourceDir(t)

	// (file, needle) pairs that MUST be wrapped in bpf_ntohs.
	networkOrder := map[string][]string{
		"accept.h":  {"__sk_common.skc_dport"},
		"state.h":   {"__sk_common.skc_dport"},
		"connect.h": {"sin_port", "sin6_port"},
		"udp.h":     {"uli.ports.dport"},
	}

	for name, fields := range networkOrder {
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		body := stripBPFComments(string(src))
		lines := strings.Split(body, "\n")

		for _, field := range fields {
			found := false
			for _, line := range lines {
				if !strings.Contains(line, field) {
					continue
				}
				// A declaration or a mention in an assertion is not a read site.
				if !strings.Contains(line, "BPF_CORE_READ") {
					continue
				}
				found = true
				if !strings.Contains(line, "bpf_ntohs") {
					t.Errorf("%s reads %s without bpf_ntohs: %s\n"+
						"  it is NETWORK order (docs/IMPLEMENTATION_PLAN.md §2.2), so "+
						"the port would be byte-swapped.", name, field, strings.TrimSpace(line))
				}
			}
			if !found {
				t.Errorf("%s no longer reads %s; the byte-order table's coverage "+
					"has changed and this test needs updating.", name, field)
			}
		}
	}
}

// TestHostOrderPortsAreNotConverted is the other half of the table.
//
// skc_num (the source port) is already host order. Wrapping it in bpf_ntohs
// would byte-swap a correct value — and it is exactly what someone does when
// "fixing" a port that looks wrong, because the symptom is identical in both
// directions.
func TestHostOrderPortsAreNotConverted(t *testing.T) {
	dir := bpfSourceDir(t)

	for _, name := range []string{"accept.h", "state.h", "connect.h", "udp.h"} {
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		body := stripBPFComments(string(src))

		for i, line := range strings.Split(body, "\n") {
			if !strings.Contains(line, "skc_num") {
				continue
			}
			if !strings.Contains(line, "BPF_CORE_READ") {
				continue
			}
			if strings.Contains(line, "bpf_ntohs") || strings.Contains(line, "bpf_htons") {
				t.Errorf("%s:%d converts skc_num: %s\n"+
					"  it is already HOST order (docs/IMPLEMENTATION_PLAN.md §2.2); "+
					"converting it byte-swaps a correct port.", name, i+1, strings.TrimSpace(line))
			}
		}
	}
}
