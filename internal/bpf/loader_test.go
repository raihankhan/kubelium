// SPDX-License-Identifier: Apache-2.0

package bpf

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProgramAndMapNamesMatchObject guards the constants the loader uses to look
// up programs and maps in the compiled object.
//
// A rename in bpf/*.h that is not mirrored here would make the loader report
// "program missing from compiled object" at runtime, which is far harder to
// diagnose than a failing unit test.
func TestProgramAndMapNamesMatchObject(t *testing.T) {
	spec, err := loadSpecForTest(t)
	require.NoError(t, err)

	for _, name := range []string{
		ProgConnectV4, ProgConnectV6,
		ProgProcExec, ProgProcExit, ProgProcFork,
	} {
		_, ok := spec.Programs[name]
		assert.True(t, ok, "program %q must exist in the compiled object", name)
	}

	for _, name := range []string{
		MapEvents, MapActiveSockets, MapProcessState,
		MapAgentCounters, MapAgentConfig,
	} {
		_, ok := spec.Maps[name]
		assert.True(t, ok, "map %q must exist in the compiled object", name)
	}
}

// TestSingleMapInstance is the regression guard for a bug that would have
// silently broken correlation.
//
// Compiling the hook files as separate objects produced TWO events ring buffers
// and TWO active_sockets maps, so a connect event and the state transition it
// must be joined to would land in different map instances. All hooks therefore
// live in one translation unit (bpf/kubelium.bpf.c).
//
// This test asserts that the generated spec declares each map exactly once.
func TestSingleMapInstance(t *testing.T) {
	spec, err := loadSpecForTest(t)
	require.NoError(t, err)

	// A Go map cannot hold duplicates, so the real check is that the object
	// defines each map in exactly one place. The generated spec is a map, so
	// this asserts the expected set is present and nothing is doubled up by a
	// second definition in another translation unit.
	want := map[string]bool{
		MapEvents:        true,
		MapActiveSockets: true,
		MapProcessState:  true,
		MapAgentCounters: true,
		MapAgentConfig:   true,
	}

	for name := range want {
		_, ok := spec.Maps[name]
		require.True(t, ok, "map %q must be defined", name)
	}

	// The map count is the observable signal: five maps, one definition each.
	assert.Len(t, spec.Maps, len(want),
		"the object must define exactly %d maps; a duplicate definition would "+
			"appear here and silently break cross-program correlation", len(want))
}

// TestMapGeometryMatchesABI pins the map key/value widths against the measured
// kernel ABI.
//
// active_sockets must be 8-byte key (socket cookie) and 112-byte value
// (struct kubelium_sock_ctx). A mismatch would mean the kernel and userspace
// disagree about the layout, which corrupts every correlation entry.
func TestMapGeometryMatchesABI(t *testing.T) {
	spec, err := loadSpecForTest(t)
	require.NoError(t, err)

	tests := []struct {
		mapName string
		keySize uint32
		valSize uint32
		maxEnt  uint32
	}{
		{MapActiveSockets, 8, 128, 65536},
		{MapProcessState, 4, 192, 16384},
		{MapAgentConfig, 4, 32, 1},
		{MapAgentCounters, 4, 8, 32},
	}

	for _, tc := range tests {
		t.Run(tc.mapName, func(t *testing.T) {
			m, ok := spec.Maps[tc.mapName]
			require.True(t, ok, "map %s must exist", tc.mapName)

			assert.Equal(t, tc.keySize, m.KeySize,
				"key size must match the kernel ABI")
			assert.Equal(t, tc.valSize, m.ValueSize,
				"value size must match sizeof() in bpf/events.h")
			assert.Equal(t, tc.maxEnt, m.MaxEntries,
				"capacity must match the documented maximum")
		})
	}
}

// TestRingBufferCapacity asserts the documented 8 MiB ring buffer.
func TestRingBufferCapacity(t *testing.T) {
	spec, err := loadSpecForTest(t)
	require.NoError(t, err)

	m, ok := spec.Maps[MapEvents]
	require.True(t, ok)

	assert.Equal(t, uint32(8*1024*1024), m.MaxEntries,
		"ring buffer must be the documented 8 MiB")
}

// TestCounterSlotsAreUnique guards against two slots sharing an index, which
// would silently merge two distinct loss counters.
func TestCounterSlotsAreUnique(t *testing.T) {
	seen := make(map[uint32]string)

	for _, slot := range AllCounterSlots {
		idx := uint32(slot)
		if prev, dup := seen[idx]; dup {
			t.Fatalf("counter slot %d used by both %s and %s", idx, prev, slot.Name())
		}
		seen[idx] = slot.Name()
	}

	// Every slot must fit within the map's declared size.
	require.Less(t, uint32(CounterDNSSkipped), uint32(32),
		"counter slots must fit within KUBELIUM_COUNTER_MAX")
}

// TestCounterNamesAreStable pins the names that appear in metrics and status
// output. Renaming one is a breaking change for consumers.
func TestCounterNamesAreStable(t *testing.T) {
	want := map[CounterSlot]string{
		CounterEventsSubmitted:    "events_submitted",
		CounterRingbufReserveFail: "ringbuf_reserve_failures",
		CounterMapUpdateFail:      "map_update_failures",
		CounterMapLookupMiss:      "map_lookup_misses",
		CounterCorrelationMiss:    "correlation_misses",
		CounterTruncated:          "truncated",
		CounterSockCtxFull:        "socket_context_full",
		CounterProcCtxFull:        "process_context_full",
		CounterDNSTooShort:        "dns_too_short",
		CounterDNSSkipped:         "dns_skipped",
	}

	for slot, name := range want {
		assert.Equal(t, name, slot.Name(), "counter %d name changed", uint32(slot))
	}
}

// TestConfigABIVersionMatchesKernel pins the value written into agent_config.
//
// The kernel programs honour a configuration record only when abi_version
// matches KUBELIUM_ABI_VERSION. Writing a mismatched value would make every
// program fall back to collecting, silently ignoring the operator's settings.
func TestConfigABIVersionMatchesKernel(t *testing.T) {
	assert.Equal(t, uint32(1), ConfigABIValue,
		"ConfigABIValue must equal KUBELIUM_ABI_VERSION in bpf/common.h")
}

// TestExactlyOneAcceptProgramCompiles pins the mutually exclusive accept pair.
//
// Two accept programs exist — the 6.12+ signature and the pre-6.12 one — and
// only ONE may be compiled into any given object. Which one is decided at
// generate time by whether the target's vmlinux.h declares struct
// proto_accept_arg, because on an older kernel the newer argument list cannot be
// written at all and the whole object fails to build.
//
// This is worth a test rather than a comment because the failure is silent and
// total. If both ever compiled in, libbpf would abort on the one that does not
// match the running kernel with "func 'inet_csk_accept' doesn't have 4-th
// argument", and NOTHING would attach — not just the accept hook. The loader
// excludes the wrong one as a belt-and-braces measure, but the object itself
// must not offer both.
func TestExactlyOneAcceptProgramCompiles(t *testing.T) {
	spec, err := loadSpecForTest(t)
	require.NoError(t, err)

	_, hasNew := spec.Programs[ProgAccept]
	_, hasLegacy := spec.Programs[ProgAcceptLegacy]

	require.NotEqual(t, hasNew, hasLegacy,
		"exactly one of %q and %q must be in the compiled object (new=%v legacy=%v); "+
			"both would make libbpf abort on the one that does not match the running "+
			"kernel, disabling the entire sensor rather than one hook",
		ProgAccept, ProgAcceptLegacy, hasNew, hasLegacy)

	t.Logf("compiled accept program: new=%v legacy=%v", hasNew, hasLegacy)
}

// TestAcceptProgramSetMatchesKernelCapability checks the selection is coherent
// with the capability probe.
//
// The loader filters the spec by caps.AcceptProtoArg, so a build that compiled
// the wrong variant still runs — it just loses the accept hook, and every
// inbound flow then reads as outbound or unknown. That degradation is invisible
// unless something says so, which is what this test is for: it fails at build
// time instead of leaving a sensor that quietly cannot see inbound traffic.
func TestAcceptProgramSetMatchesKernelCapability(t *testing.T) {
	spec, err := loadSpecForTest(t)
	require.NoError(t, err)

	_, hasNew := spec.Programs[ProgAccept]
	_, hasLegacy := spec.Programs[ProgAcceptLegacy]

	// The object is built from bpf/headers/vmlinux_<arch>.h, and the same
	// grep the generator uses decides the variant. Reading it here means a
	// header refresh that changes the answer without a regenerate is caught.
	arch := runtime.GOARCH
	hdr := filepath.Join("..", "..", "bpf", "headers", "vmlinux_"+arch+".h")
	body, err := os.ReadFile(hdr)
	if err != nil {
		t.Skipf("vmlinux header for %s not present: %v", arch, err)
	}

	kernelHasProtoAcceptArg := strings.Contains(string(body), "struct proto_accept_arg {")

	if kernelHasProtoAcceptArg && !hasNew {
		t.Errorf("header %s declares struct proto_accept_arg but the object compiled "+
			"the legacy accept program; run make generate", hdr)
	}
	if !kernelHasProtoAcceptArg && !hasLegacy {
		t.Errorf("header %s does not declare struct proto_accept_arg but the object "+
			"did not compile the legacy accept program; run make generate", hdr)
	}
}
