// SPDX-License-Identifier: Apache-2.0

// Package process resolves process identity from the host procfs.
//
// Two constraints shape this package, both verified empirically:
//
//  1. PID alone is not an identity. PIDs are reused, so every lookup is keyed by
//     (pid, start_boottime) where start_boottime matches /proc/<pid>/stat field
//     22 in clock ticks. See docs/IMPLEMENTATION_PLAN.md §2.10.
//
//  2. eBPF reports INIT-NAMESPACE PIDs. The sensor therefore reads the HOST
//     procfs (/host/proc) and must run with hostPID. See §2.11.
package process

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Errors returned by procfs reads.
var (
	// ErrProcessGone means the process exited before or during resolution.
	// This yields a PARTIAL identity, never an agent failure (PLAN.md §8.1).
	ErrProcessGone = errors.New("process no longer exists")

	// ErrStartTimeMismatch means the PID was reused: the start time observed
	// now differs from the one the kernel reported for the event.
	ErrStartTimeMismatch = errors.New("process start time mismatch: PID was reused")

	// ErrMalformedStat means /proc/<pid>/stat could not be parsed.
	ErrMalformedStat = errors.New("malformed /proc/<pid>/stat")
)

// ProcFS reads process metadata from a mounted procfs.
type ProcFS struct {
	// Root is the procfs mount point, normally /host/proc.
	Root string
	// ClockTicks is USER_HZ, read once at startup.
	//
	// It is NOT hardcoded to 100: some architectures differ, and getting it
	// wrong would silently break every PID-reuse check.
	ClockTicks uint64
}

// NewProcFS returns a ProcFS rooted at root, with USER_HZ detected.
func NewProcFS(root string) (*ProcFS, error) {
	ticks, err := clockTicks(root)
	if err != nil {
		return nil, fmt.Errorf("detect USER_HZ: %w", err)
	}
	return &ProcFS{Root: root, ClockTicks: ticks}, nil
}

// atClkTck is the AT_CLKTCK auxiliary-vector entry type, which carries USER_HZ.
//
// The kernel's auxiliary vector is the authoritative source. It is read from
// procfs rather than via CGO sysconf(), so the sensor stays a static binary and
// does not depend on a libc.
//
// Verified: AT_CLKTCK == sysconf(_SC_CLK_TCK) == 100 on both linux/arm64 and
// linux/amd64.
const atClkTck = 17

// auxvEntrySize is sizeof(auxv_t) on 64-bit Linux: two 8-byte words.
const auxvEntrySize = 16

// clockTicks returns USER_HZ.
//
// The value is read from the kernel rather than hardcoded. A wrong USER_HZ
// would make every PID-reuse check fail or, worse, silently always succeed, so
// it is never assumed to be 100 even though it is 100 on both supported
// architectures today.
//
// /proc/self/auxv describes THIS process, but USER_HZ is a system-wide
// constant, so the value is valid for every process on the node.
func clockTicks(procRoot string) (uint64, error) {
	// Prefer the host procfs so the value matches the kernel the sensor is
	// observing; fall back to the container's own.
	candidates := []string{
		filepath.Join(procRoot, "self", "auxv"),
		"/proc/self/auxv",
	}

	var lastErr error
	for _, path := range candidates {
		raw, err := os.ReadFile(path)
		if err != nil {
			lastErr = err
			continue
		}

		for off := 0; off+auxvEntrySize <= len(raw); off += auxvEntrySize {
			typ := binary.LittleEndian.Uint64(raw[off : off+8])
			val := binary.LittleEndian.Uint64(raw[off+8 : off+16])

			if typ == 0 { // AT_NULL terminates the vector
				break
			}
			if typ == atClkTck {
				if val == 0 {
					return 0, fmt.Errorf("AT_CLKTCK is zero in %s", path)
				}
				return val, nil
			}
		}

		lastErr = fmt.Errorf("AT_CLKTCK not found in %s", path)
	}

	if lastErr == nil {
		lastErr = errors.New("no auxv readable")
	}
	return 0, lastErr
}

// Stat is the parsed content of /proc/<pid>/stat.
type Stat struct {
	PID            uint32
	Comm           string
	State          byte
	PPID           uint32
	PGID           uint32
	SessionID      uint32
	TTY            int32
	StartTimeTicks uint64
	NumThreads     uint32
}

// StartTimeNS converts the tick-valued start time to nanoseconds, so it can be
// compared directly with the kernel's group_leader->start_boottime.
func (s Stat) StartTimeNS(clockTicks uint64) uint64 {
	if clockTicks == 0 {
		return 0
	}
	return s.StartTimeTicks * (1_000_000_000 / clockTicks)
}

// ReadStat parses /proc/<pid>/stat.
//
// The comm field is parenthesized and may itself contain spaces AND
// parentheses, so a naive whitespace split is wrong. The correct approach is to
// find the LAST ')' and split from there (PLAN.md §8.1).
func (p *ProcFS) ReadStat(pid uint32) (*Stat, error) {
	path := filepath.Join(p.Root, strconv.FormatUint(uint64(pid), 10), "stat")

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrProcessGone
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	return parseStat(string(raw))
}

// parseStat parses the content of a stat file.
//
// Layout: pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt
// majflt cmajflt utime stime cutime cstime priority nice num_threads
// itrealvalue starttime ...
//
// Field 22 (1-indexed) is starttime, which is field 20 after the comm is
// removed.
func parseStat(content string) (*Stat, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, ErrMalformedStat
	}

	open := strings.IndexByte(content, '(')
	if open < 0 {
		return nil, fmt.Errorf("%w: no '(' in comm field", ErrMalformedStat)
	}

	// The comm may contain ')' characters, so scan from the END.
	close := strings.LastIndexByte(content, ')')
	if close < 0 || close < open {
		return nil, fmt.Errorf("%w: unbalanced comm field", ErrMalformedStat)
	}

	pidStr := strings.TrimSpace(content[:open])
	comm := content[open+1 : close]
	rest := strings.Fields(content[close+1:])

	pid, err := strconv.ParseUint(pidStr, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: bad pid %q", ErrMalformedStat, pidStr)
	}

	// rest[0] is state, which is field 3. starttime is field 22, so its index
	// in rest is 22-3 = 19.
	const startTimeIdx = 19
	if len(rest) <= startTimeIdx {
		return nil, fmt.Errorf("%w: only %d fields after comm, need %d",
			ErrMalformedStat, len(rest), startTimeIdx+1)
	}

	st := &Stat{
		PID:  uint32(pid),
		Comm: comm,
	}

	if len(rest[0]) > 0 {
		st.State = rest[0][0]
	}

	if v, err := strconv.ParseUint(rest[1], 10, 32); err == nil {
		st.PPID = uint32(v)
	}
	if v, err := strconv.ParseUint(rest[2], 10, 32); err == nil {
		st.PGID = uint32(v)
	}
	if v, err := strconv.ParseUint(rest[3], 10, 32); err == nil {
		st.SessionID = uint32(v)
	}
	if v, err := strconv.ParseInt(rest[4], 10, 32); err == nil {
		st.TTY = int32(v)
	}
	if v, err := strconv.ParseUint(rest[17], 10, 32); err == nil {
		st.NumThreads = uint32(v)
	}

	v, err := strconv.ParseUint(rest[startTimeIdx], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: bad starttime %q", ErrMalformedStat, rest[startTimeIdx])
	}
	st.StartTimeTicks = v

	return st, nil
}

// ErrExeUnreadable means /proc/<pid>/exe could not be read because the sensor
// lacks CAP_SYS_PTRACE.
//
// This is a PRIVILEGE boundary, not a failure: reading another process's exe
// symlink requires CAP_SYS_PTRACE, while comm, cgroup and stat do not. The
// sensor therefore reports a PARTIAL identity rather than either requesting the
// capability or pretending the path is unknown.
//
// See docs/IMPLEMENTATION_PLAN.md §6.1 for why the capability set is kept
// minimal.
var ErrExeUnreadable = errors.New("exe symlink unreadable: CAP_SYS_PTRACE required")

// ReadExe returns the resolved executable path for a process.
//
// The symlink is read rather than the file, so the kernel's view of the path is
// used (which survives a deleted-on-disk binary and reports the real path).
//
// Reading /proc/<pid>/exe for a process owned by another user requires
// CAP_SYS_PTRACE. Verified on linuxkit 6.12/arm64: without it, comm, cgroup and
// stat are all readable but exe is not. Callers must treat ErrExeUnreadable as a
// partial identity, not an error.
func (p *ProcFS) ReadExe(pid uint32) (string, error) {
	path := filepath.Join(p.Root, strconv.FormatUint(uint64(pid), 10), "exe")

	target, err := os.Readlink(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrProcessGone
		}
		if errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EPERM) {
			return "", ErrExeUnreadable
		}
		return "", fmt.Errorf("readlink %s: %w", path, err)
	}

	return target, nil
}

// ReadCgroup returns the raw cgroup file content for a process.
func (p *ProcFS) ReadCgroup(pid uint32) (string, error) {
	path := filepath.Join(p.Root, strconv.FormatUint(uint64(pid), 10), "cgroup")

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrProcessGone
		}
		return "", fmt.Errorf("read %s: %w", path, err)
	}

	return string(raw), nil
}

// ReadNetnsInum returns the network namespace inode for a process.
//
// This is the join key used to distinguish two containers that happen to use
// the same address in different network namespaces.
func (p *ProcFS) ReadNetnsInum(pid uint32) (uint32, error) {
	path := filepath.Join(p.Root, strconv.FormatUint(uint64(pid), 10), "ns", "net")

	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, ErrProcessGone
		}
		return 0, fmt.Errorf("stat %s: %w", path, err)
	}

	return uint32(stat.Ino), nil
}

// ReadCmdline returns the process command line.
//
// This is deliberately NOT called by the resolver: process arguments are out of
// scope for this sensor (PLAN.md §8.2, §24). It exists so that the absence is
// an explicit, testable decision rather than an oversight.
func (p *ProcFS) ReadCmdline(pid uint32) ([]string, error) {
	path := filepath.Join(p.Root, strconv.FormatUint(uint64(pid), 10), "cmdline")

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrProcessGone
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	var args []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for sc.Scan() {
		for _, a := range strings.Split(sc.Text(), "\x00") {
			if a != "" {
				args = append(args, a)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan %s: %w", path, err)
	}

	return args, nil
}

// Exists reports whether a process is currently present in procfs.
func (p *ProcFS) Exists(pid uint32) bool {
	path := filepath.Join(p.Root, strconv.FormatUint(uint64(pid), 10))
	_, err := os.Stat(path)
	return err == nil
}
