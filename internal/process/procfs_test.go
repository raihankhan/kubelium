// SPDX-License-Identifier: Apache-2.0

package process

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseStatHandlesAdversarialComm pins the parsing rule that PLAN.md §8.1
// calls out: the comm field is parenthesized and may contain spaces AND
// parentheses, so a naive whitespace split is wrong. The correct approach is to
// find the LAST ")".
//
// Each case is a real shape that occurs on Linux: a comm containing a space, a
// comm containing parentheses, and a comm containing both.
func TestParseStatHandlesAdversarialComm(t *testing.T) {
	tests := []struct {
		name      string
		content   string
		wantPID   uint32
		wantComm  string
		wantPPID  uint32
		wantStart uint64
	}{
		{
			name:      "simple",
			content:   "18422 (python3) S 18400 18422 18422 0 -1 4194560 4904 37278 39 224 107 31 23 18 20 0 1 0 296083 28901376 3990 18446744073709551615 187650997551104 187650997670996 281474240034240 0 0 0 671173123 4096 1260 1 0 0 17 3 0 0 0 0 0 187650997742544 187650997747872 187651211898880 281474240036649 281474240036660 281474240036660 281474240036845 0",
			wantPID:   18422,
			wantComm:  "python3",
			wantPPID:  18400,
			wantStart: 296083,
		},
		{
			name:      "comm with space",
			content:   "42 (my program) S 1 42 42 0 -1 4194560 4904 37278 39 224 107 31 23 18 20 0 1 0 999 28901376 3990 18446744073709551615 187650997551104 187650997670996 281474240034240 0 0 0 671173123 4096 1260 1 0 0 17 3 0 0 0 0 0 187650997742544 187650997747872 187651211898880 281474240036649 281474240036660 281474240036660 281474240036845 0",
			wantPID:   42,
			wantComm:  "my program",
			wantPPID:  1,
			wantStart: 999,
		},
		{
			name:      "comm with parentheses",
			content:   "42 (a(b)c) S 1 42 42 0 -1 4194560 4904 37278 39 224 107 31 23 18 20 0 1 0 777 28901376 3990 18446744073709551615 187650997551104 187650997670996 281474240034240 0 0 0 671173123 4096 1260 1 0 0 17 3 0 0 0 0 0 187650997742544 187650997747872 187651211898880 281474240036649 281474240036660 281474240036660 281474240036845 0",
			wantPID:   42,
			wantComm:  "a(b)c",
			wantPPID:  1,
			wantStart: 777,
		},
		{
			name:      "comm with space and closing paren",
			content:   "7 (weird ) name) R 3 7 7 0 -1 4194560 4904 37278 39 224 107 31 23 18 20 0 1 0 555 28901376 3990 18446744073709551615 187650997551104 187650997670996 281474240034240 0 0 0 671173123 4096 1260 1 0 0 17 3 0 0 0 0 0 187650997742544 187650997747872 187651211898880 281474240036649 281474240036660 281474240036660 281474240036845 0",
			wantPID:   7,
			wantComm:  "weird ) name",
			wantPPID:  3,
			wantStart: 555,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := parseStat(tc.content)
			require.NoError(t, err)

			assert.Equal(t, tc.wantPID, st.PID)
			assert.Equal(t, tc.wantComm, st.Comm,
				"comm must be extracted by scanning for the LAST closing paren")
			assert.Equal(t, tc.wantPPID, st.PPID)
			assert.Equal(t, tc.wantStart, st.StartTimeTicks)
		})
	}
}

func TestParseStatRejectsMalformed(t *testing.T) {
	bad := []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"no open paren", "12345 S 1 1 1"},
		{"unbalanced", "123 (abc S 1 1 1"},
		{"bad pid", "notanumber (comm) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 999 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0"},
		{"too few fields", "1 (comm) S 1 1 1"},
	}

	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseStat(tc.content)
			require.Error(t, err, "malformed stat must be rejected, not guessed at")
		})
	}
}

// TestStartTimeConversion pins the verified relationship between procfs ticks
// and the kernel's nanosecond start_boottime.
//
// Verified: kernel group_leader->start_boottime = 2960837837556 ns corresponds
// to /proc/<pid>/stat field 22 = 296083 ticks at USER_HZ=100
// (docs/IMPLEMENTATION_PLAN.md §2.10).
func TestStartTimeConversion(t *testing.T) {
	st := &Stat{StartTimeTicks: 296083}

	got := st.StartTimeNS(100)
	require.Equal(t, uint64(2960830000000), got,
		"296083 ticks at 100 Hz must equal 2960.83 s in nanoseconds")

	// USER_HZ must never be assumed: a different value must produce a different
	// result, which is why it is read from auxv rather than hardcoded.
	assert.Equal(t, uint64(5921660000000), st.StartTimeNS(50))
	assert.Equal(t, uint64(0), st.StartTimeNS(0),
		"a zero USER_HZ must yield zero rather than divide by zero")
}

// TestStartTimeMatchesTolerance covers the tick-rounding tolerance.
func TestStartTimeMatchesTolerance(t *testing.T) {
	const hz = 100
	tickNS := uint64(1_000_000_000 / hz) // 10ms

	// Exact match.
	assert.True(t, startTimeMatches(1000*tickNS, 1000*tickNS, hz))

	// Within one tick: the tick conversion is integer division, so this must
	// still match or every PID-reuse check would false-positive.
	assert.True(t, startTimeMatches(1000*tickNS, 1000*tickNS+tickNS, hz))
	assert.True(t, startTimeMatches(1000*tickNS+tickNS, 1000*tickNS, hz))

	// A genuinely reused PID differs by far more than one tick.
	assert.False(t, startTimeMatches(1000*tickNS, 2000*tickNS, hz),
		"a large difference must be detected as PID reuse")

	// Zero USER_HZ must never match: it would make every check pass.
	assert.False(t, startTimeMatches(1, 1, 0))
}

// TestStartTimeMatchesRealValues uses the empirically verified pair.
func TestStartTimeMatchesRealValues(t *testing.T) {
	// kernel start_boottime = 2960837837556 ns
	// procfs field 22      = 296083 ticks @ 100 Hz -> 2960830000000 ns
	const kernelNS = uint64(2960837837556)
	const procfsNS = uint64(2960830000000)

	assert.True(t, startTimeMatches(procfsNS, kernelNS, 100),
		"the verified kernel/procfs pair must match: they describe one process")

	// A different process's start time must not match.
	assert.False(t, startTimeMatches(procfsNS+5_000_000_000, kernelNS, 100))
}
