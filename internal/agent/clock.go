// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// monotonicNow returns a monotonic reading comparable with bpf_ktime_get_ns().
//
// The kernel's bpf_ktime_get_ns() is CLOCK_MONOTONIC since boot. Reading the
// same clock in userspace lets an event's kernel timestamp be anchored to wall
// time, so exported timestamps are comparable across nodes.
func monotonicNow() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		// Falling back to zero makes every event timestamp equal to the boot
		// anchor, which is wrong but never crashes. The reader logs the
		// resulting skew through the exported monotonicNs field.
		return 0
	}
	return time.Duration(ts.Nano())
}

// readBootID returns the kernel's boot identifier.
//
// It is used to scope event IDs and flow correlation to a single boot: a socket
// cookie is only unique within a boot, so an ID that survived a reboot would be
// ambiguous (PLAN.md §13).
func readBootID() string {
	for _, p := range []string{
		"/proc/sys/kernel/random/boot_id",
		"/host/proc/sys/kernel/random/boot_id",
	} {
		b, err := os.ReadFile(p)
		if err == nil {
			if id := strings.TrimSpace(string(b)); id != "" {
				return id
			}
		}
	}

	// Without a boot ID, event IDs are scoped to process start instead. This is
	// weaker but still unique within a run.
	return "unknown-boot"
}
