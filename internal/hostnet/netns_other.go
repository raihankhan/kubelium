// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package hostnet

import "path/filepath"

// readHostNetnsFile reads a /proc/sys file directly.
//
// Non-Linux has no network namespaces to switch between, and unix.Setns does not
// exist there, so the portable build reads the path as-is. The sensor only runs
// on Linux; this exists so the package still builds and its tests still run on a
// developer machine.
func readHostNetnsFile(procRoot, rel string) []string {
	return readLines(filepath.Join(procRoot, rel))
}
