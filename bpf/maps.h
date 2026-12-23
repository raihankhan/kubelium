/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUBELIUM — shared map declarations and helpers.
 *
 * Maps are DEFINED exactly once, in kubelium.bpf.c, and only REFERENCED here
 * via `extern`. This is load-bearing for correctness.
 *
 * bpf2go compiles a single C translation unit. If each hook file defined its
 * own copy of a map, every object would get its OWN map instance at load time.
 * That was observed directly: compiling connect and process as separate objects
 * produced TWO `events` ring buffers and TWO `active_sockets` maps, which would
 * silently break correlation — a connect event and the state transition it must
 * be joined to would land in different maps.
 *
 * So all hooks live in ONE translation unit (kubelium.bpf.c), which defines the
 * maps once and includes the hook implementations. Exactly one instance of each
 * map exists, and every program shares it.
 *
 * The map types are NAMED because C cannot apply `extern` to an anonymous
 * struct: the definition and the extern declaration must name the same type or
 * the compiler rejects it as a redefinition with a different type.
 */

#ifndef KUBELIUM_MAPS_H
#define KUBELIUM_MAPS_H

#include "common.h"
#include "events.h"

/*
 * Runtime configuration, written by userspace before attachment.
 *
 * GATING SEMANTICS — read this before touching a collect_* field.
 *
 * A freshly created map is all zeroes, so a naive `if (!cfg->collect_x) return 0`
 * disables every feature until userspace populates it. That is a SILENT no-op:
 * the sensor would report healthy while collecting nothing, which violates
 * PLAN.md §27.11 ("never silently downgrade collection capabilities").
 *
 * Therefore the programs gate on abi_version: a config is honoured only when
 * userspace has written a record whose ABI version matches the kernel side.
 * If abi_version does not match (including the zero value, meaning userspace
 * never wrote it), the programs fall back to the safe default of COLLECTING, and
 * userspace reports the missing configuration. For a read-only, bounded,
 * observation-only sensor, over-collecting is the safer failure mode than
 * silently dropping every event.
 */
struct kubelium_config {
	__u32 abi_version; /* must equal KUBELIUM_ABI_VERSION to be honoured */
	__u32 collect_tcp_connect;
	__u32 collect_tcp_accept;
	__u32 collect_tcp_state;
	__u32 collect_process;
	__u32 collect_udp;
	__u32 collect_dns;
	__u32 reserved;
};

/* Returns true when collection for this feature is disabled by an HONOURED
 * config. Returns false (i.e. collect) when the config is absent or was written
 * by a different ABI version. */
#define KUBELIUM_DISABLED(cfg, field)                                          \
	((cfg) && (cfg)->abi_version == KUBELIUM_ABI_VERSION && !(cfg)->field)

/* Counter slots for agent_counters. Bounded and fixed. */
#define KUBELIUM_COUNTER_EVENTS_SUBMITTED 0
#define KUBELIUM_COUNTER_RINGBUF_RESERVE_FAIL 1
#define KUBELIUM_COUNTER_MAP_UPDATE_FAIL 2
#define KUBELIUM_COUNTER_MAP_LOOKUP_MISS 3
#define KUBELIUM_COUNTER_CORRELATION_MISS 4
#define KUBELIUM_COUNTER_TRUNCATED 5
#define KUBELIUM_COUNTER_SOCK_CTX_FULL 6
#define KUBELIUM_COUNTER_PROC_CTX_FULL 7
#define KUBELIUM_COUNTER_DNS_TOO_SHORT 8
#define KUBELIUM_COUNTER_DNS_SKIPPED 9
#define KUBELIUM_COUNTER_MAX 32

/*
 * Named map types. Declared once here so that the extern declarations below and
 * the definitions in kubelium.bpf.c refer to the SAME type.
 *
 * Capacity rationale (PLAN.md §7):
 *   events         8 MiB  — ring buffer; ~30k 272-byte events of headroom.
 *   active_sockets 65536  — 8B key + 112B value; must exceed concurrent sockets.
 *   process_state  16384  — process identity cache; bounded by process count.
 *   agent_counters 32     — fixed counter slots, per-CPU to avoid contention.
 *   agent_config   1      — single runtime configuration record.
 */
struct kubelium_map_events {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024);
};

/* LRU so a socket that vanishes without a close observation cannot leak an entry
 * forever. Eviction is counted: see KUBELIUM_COUNTER_MAP_UPDATE_FAIL. */
struct kubelium_map_active_sockets {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64); /* socket cookie */
	__type(value, struct kubelium_sock_ctx);
};

/* Separate from active_sockets so a process exit does not destroy attribution
 * for sockets it still owns (PLAN.md §6.5). */
struct kubelium_map_process_state {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); /* init-namespace TGID */
	__type(value, struct kubelium_proc_ctx);
};

/* No PID/IP/container ID is ever a counter key or a metric label — that would
 * make cardinality unbounded (PLAN.md §19). */
struct kubelium_map_agent_counters {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, KUBELIUM_COUNTER_MAX);
	__type(key, __u32);
	__type(value, __u64);
};

struct kubelium_map_agent_config {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct kubelium_config);
};

/* References only. The definitions live in kubelium.bpf.c. */
extern struct kubelium_map_events events SEC(".maps");
extern struct kubelium_map_active_sockets active_sockets SEC(".maps");
extern struct kubelium_map_process_state process_state SEC(".maps");
extern struct kubelium_map_agent_counters agent_counters SEC(".maps");
extern struct kubelium_map_agent_config agent_config SEC(".maps");

#endif /* KUBELIUM_MAPS_H */
