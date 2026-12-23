// SPDX-License-Identifier: GPL-2.0
/*
 * KUBELIUM — the single kernel translation unit.
 *
 * This file defines every BPF map exactly once and then includes the hook
 * implementations. It is compiled into ONE ELF object, which is the only object
 * loaded.
 *
 * WHY ONE TRANSLATION UNIT (this is a correctness requirement, not a style
 * choice):
 *
 * bpf2go compiles a C translation unit, and each object that DEFINES a map gets
 * its OWN map instance at load time. Compiling connect and process as separate
 * objects was observed to produce TWO `events` ring buffers and TWO
 * `active_sockets` maps. That would silently break correlation: a connect event
 * and the state transition it must be joined to would land in different map
 * instances, and userspace would read only one of them.
 *
 * Keeping all hooks in this one unit guarantees exactly one instance of each
 * map, shared by every program.
 *
 * Every map has a documented maximum size (PLAN.md §7). LRU eviction is NOT a
 * harmless implementation detail: evicting a socket or process entry silently
 * drops attribution, turning a resolved identity into an unresolved one. The
 * agent counts insert/update failures and exposes map occupancy.
 *
 * Capacity rationale:
 *   events         8 MiB  — ring buffer; ~30k 272-byte events of headroom.
 *   active_sockets 65536  — 8B key + 112B value; must exceed concurrent sockets.
 *   process_state  16384  — process identity cache; bounded by process count.
 *   agent_counters 32     — fixed counter slots, per-CPU to avoid contention.
 *   agent_config   1      — single runtime configuration record.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "common.h"
#include "events.h"
#include "maps.h"

char LICENSE[] SEC("license") = "GPL";

/* --- Map definitions (the single instance of each) --- */

struct kubelium_map_events events SEC(".maps");
struct kubelium_map_active_sockets active_sockets SEC(".maps");
struct kubelium_map_process_state process_state SEC(".maps");
struct kubelium_map_agent_counters agent_counters SEC(".maps");
struct kubelium_map_agent_config agent_config SEC(".maps");

/*
 * Hook implementations.
 *
 * Each of these declares the maps above as `extern` (via maps.h) and provides
 * its own SEC() program entries. They are textually included so that the single
 * resulting object contains every program and every map exactly once.
 *
 * Shared helpers (counter_inc) live in helpers.h: a static function defined in
 * two included files is a redefinition error within one translation unit, even
 * with internal linkage.
 *
 * accept.h provides TWO accept programs (fexit and kretprobe). Only one is
 * loaded, selected by a BTF probe in userspace: loading a program whose
 * argument list does not match the running kernel fails the ENTIRE object load,
 * so nothing would attach. See internal/bpf/loader.go.
 */
#include "connect.h"
#include "process.h"
#include "accept.h"
#include "state.h"
#include "udp.h"
