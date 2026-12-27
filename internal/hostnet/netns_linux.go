// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostnet

import (
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// readHostNetnsFile reads a /proc/sys file as the HOST network namespace sees it.
//
// The path is relative to procRoot because the host procfs is mounted inside the
// container; only the namespace has to be switched. Returns nil on any failure,
// which callers treat as "unreadable" and handle by falling back.
//
// See ReadEphemeralRange for why this needs setns rather than a path.
func readHostNetnsFile(procRoot, rel string) []string {
	// A locked thread for the whole operation: setns is per-thread, and
	// unlocking between the switch and the restore would let the goroutine
	// migrate and leave this thread in the host namespace.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	selfNS, err := os.Open("/proc/self/ns/net")
	if err != nil {
		// No /proc/self/ns/net means no namespaces to switch between -- either
		// the kernel predates them or procfs is not mounted. A direct read is
		// correct when there is only one namespace.
		return readLines(filepath.Join(procRoot, rel))
	}
	defer func() { _ = selfNS.Close() }()

	hostNS, err := os.Open("/proc/1/ns/net")
	if err != nil {
		// No /proc/1 means hostPID is off, so there is no host namespace to
		// reach and the local read is the only value available.
		return readLines(filepath.Join(procRoot, rel))
	}
	defer func() { _ = hostNS.Close() }()

	if err := unix.Setns(int(hostNS.Fd()), unix.CLONE_NEWNET); err != nil {
		// Permission denied means the container lacks CAP_SYS_ADMIN. The local
		// read is wrong but is the previous behaviour, and failing the sensor
		// over a port-classification threshold would be worse.
		return readLines(filepath.Join(procRoot, rel))
	}

	lines := readLines(filepath.Join(procRoot, rel))

	// Restore BEFORE returning. A thread left in the host namespace would make
	// every later socket operation on it run against the wrong network.
	if err := unix.Setns(int(selfNS.Fd()), unix.CLONE_NEWNET); err != nil {
		// Cannot restore. The thread is locked and will be parked by the Go
		// runtime rather than reused; returning the correct value is still
		// better than discarding it.
		return lines
	}
	return lines
}
