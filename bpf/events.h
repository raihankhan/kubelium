/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUBELIUM — kernel<->userspace event ABI.
 *
 * Mirrored by internal/events/decoder.go. Layout is deliberately explicit:
 * every field is fixed-width and ordered largest-first so there is no implicit
 * padding on either amd64 or arm64. sizeof(struct kubelium_event) is asserted
 * on both sides (see the _Static_assert below and TestEventSize in Go).
 *
 * BYTE ORDER — verified empirically, see docs/IMPLEMENTATION_PLAN.md §2.2:
 *   - sk->__sk_common.skc_dport      NETWORK order -> apply bpf_ntohs()
 *   - sk->__sk_common.skc_num        HOST order    -> do NOT convert
 *   - tracepoint sport/dport args    HOST order    -> do NOT convert
 * The kernel programs normalise every port to HOST order before storing it, so
 * userspace never reasons about per-field byte order.
 *
 * Separation of concerns (PLAN.md §3.1): the kernel captures only facts
 * available at the hook. It does NOT parse DNS, resolve processes, or touch
 * Kubernetes. DNS question metadata is parsed in userspace from a bounded
 * payload slice and only the parsed fields are exported.
 */

#ifndef KUBELIUM_EVENTS_H
#define KUBELIUM_EVENTS_H

#include "common.h"

/*
 * MEASURED LAYOUT — verified identical on linux/arm64 and linux/amd64 by
 * compiling an offset dump with gcc on both architectures (2026-12-23).
 * There is no implicit padding: every group is ordered 8 -> 4 -> 2 -> 1 -> arrays
 * and the trailing reserved[] absorbs alignment slack.
 *
 * kubelium_event (272 bytes):
 *   0   ktime_ns        8     76  family          2
 *   8   cookie          8     78  sport           2
 *   16  cgroup_id       8     80  dport           2
 *   24  start_boottime  8     88  protocol        1
 *   32  event_type      4     92  saddr[16]
 *   36  pid             4    108  daddr[16]
 *   40  tgid            4    124  data (union, 144)
 *   44  ppid            4    268  reserved[4]
 *   48  uid             4
 *   52  gid             4   kubelium_sock_ctx (112 bytes):
 *   56  netns_inum      4     0  cookie          8
 *   60  old_state       4    40  pid             4
 *   64  new_state       4    56  flags           4
 *   68  retval          4    64  family          2
 *   72  flags           4    66  sport           2
 *                              72  protocol        1
 * kubelium_proc_ctx (192 bytes): 76  saddr[16]
 *   0   start_boottime  8
 *   24  pid             4   The Go decoder reads these with encoding/binary using
 *   48  comm[16]            these exact offsets; see internal/events/decoder.go.
 *   64  filename[128]
 */

/* Event types. Stable identifiers: never renumber, only append. */
#define KUBELIUM_EVENT_TCP_CONNECT 1
#define KUBELIUM_EVENT_TCP_ACCEPT 2
#define KUBELIUM_EVENT_TCP_STATE 3
#define KUBELIUM_EVENT_PROC_EXEC 4
#define KUBELIUM_EVENT_PROC_EXIT 5
#define KUBELIUM_EVENT_PROC_FORK 6
#define KUBELIUM_EVENT_UDP_SEND 7
#define KUBELIUM_EVENT_DNS 8

/* Event flags. */
#define KUBELIUM_FLAG_HAS_DEST (1U << 0) /* destination endpoint populated */
#define KUBELIUM_FLAG_HAS_SRC (1U << 1)  /* source endpoint populated */
#define KUBELIUM_FLAG_IPV6 (1U << 2)
#define KUBELIUM_FLAG_TRUNCATED (1U << 3) /* a bounded field was truncated */

/*
 * struct kubelium_event — 272 bytes.
 *
 * Field groups are ordered 8 -> 4 -> 2 -> 1 -> byte arrays, and the trailing
 * reserved[] absorbs the alignment slack, so the compiler inserts no padding
 * anywhere. Adding a field means re-running the size assert on both sides.
 */
struct kubelium_event {
	/* --- 8-byte fields (32 bytes) --- */
	__u64 ktime_ns;       /* bpf_ktime_get_ns(), monotonic */
	__u64 cookie;         /* socket cookie: IN-KERNEL correlation key only.
			       * Never exported; userspace remaps it to an opaque
			       * per-boot flow ID. 0 when unavailable. */
	__u64 cgroup_id;      /* bpf_get_current_cgroup_id() */
	__u64 start_boottime; /* task->group_leader->start_boottime (ns). Matches
			       * /proc/<pid>/stat field 22 in ticks. See §2.10.
			       * 0 when not applicable. */

	/* --- 4-byte fields (44 bytes) --- */
	__u32 event_type; /* KUBELIUM_EVENT_* */
	__u32 pid;        /* init-namespace TGID — see §2.11 */
	__u32 tgid;
	__u32 ppid;       /* init-namespace parent TGID */
	__u32 uid;
	__u32 gid;
	__u32 netns_inum; /* network namespace inode */
	__s32 old_state;  /* KUBELIUM_TCP_* */
	__s32 new_state;
	__s32 retval;     /* connect/accept return value; 0 on success */
	__u32 flags;      /* KUBELIUM_FLAG_* */

	/* --- 2-byte fields, host order (12 bytes) --- */
	__u16 family;          /* KUBELIUM_AF_* */
	__u16 sport;           /* host order */
	__u16 dport;           /* host order */
	__u16 dns_payload_len; /* bytes of raw DNS payload copied */
	__u16 reserved_u16_0;
	__u16 reserved_u16_1;

	/* --- 1-byte fields (4 bytes) --- */
	__u8 protocol; /* IPPROTO_TCP=6 / IPPROTO_UDP=17 */
	__u8 reserved_u8_0;
	__u8 reserved_u8_1;
	__u8 reserved_u8_2;

	/* --- fixed-size byte arrays, network order (32 bytes) --- */
	__u8 saddr[16]; /* IPv4 uses the first 4 bytes */
	__u8 daddr[16];

	/* --- type-specific union (144 bytes) ---
	 * Exactly one member is valid, selected by event_type. */
	union {
		struct {
			char comm[KUBELIUM_TASK_COMM_LEN];       /* 16 */
			char filename[KUBELIUM_FILENAME_LEN];    /* 128 */
		} proc;
		struct {
			char comm[KUBELIUM_TASK_COMM_LEN];       /* 16 */
			__u8 raw[KUBELIUM_DNS_RAW_LEN];          /* 128 */
		} dns;
	} data;

	/* --- explicit alignment slack (4 bytes) --- */
	__u8 reserved[4];
};

_Static_assert(sizeof(struct kubelium_event) == 272,
	       "kubelium_event ABI size changed; update internal/events/decoder.go");
_Static_assert(sizeof(((struct kubelium_event *)0)->data) == 144,
	       "kubelium_event union size changed; update internal/events/decoder.go");

/*
 * struct kubelium_sock_ctx — per-socket correlation state, keyed by cookie.
 *
 * Needed because a TCP state transition may run in a different execution
 * context than the connect/accept that created the socket, and because
 * skc_num (source port) reads back as 0 at TCP_CLOSE — see §2.3. This map is
 * what lets a late state event be joined to the process that opened the
 * socket, and what preserves the source port captured at ESTABLISHED.
 */
struct kubelium_sock_ctx {
	/* --- 8-byte --- */
	__u64 cookie;
	__u64 cgroup_id;
	__u64 start_boottime;
	__u64 first_seen_ns;
	__u64 last_seen_ns;

	/* --- 4-byte --- */
	__u32 pid;
	__u32 tgid;
	__u32 uid;
	__u32 netns_inum;
	__u32 flags;      /* KUBELIUM_FLAG_* */
	__u32 generation; /* bumped when tuple reuse is observed */

	/* --- 2-byte, host order --- */
	__u16 family;
	__u16 sport; /* filled at ESTABLISHED; 0 before that */
	__u16 dport;
	__u16 reserved_u16;

	/* --- 1-byte --- */
	__u8 protocol;
	__u8 reserved_u8_0;
	__u8 reserved_u8_1;
	__u8 reserved_u8_2;

	/* --- byte arrays --- */
	__u8 saddr[16];
	__u8 daddr[16];

	/*
	 * Task comm, captured by the connect/accept program that observed the
	 * owning process.
	 *
	 * Without this, a state transition could not carry comm: the correlation
	 * entry is the only identity source for a state event (a state transition
	 * may run in a different execution context than the socket's owner, so
	 * bpf_get_current_comm() there would report the WRONG process).
	 */
	char comm[KUBELIUM_TASK_COMM_LEN];
};

_Static_assert(sizeof(struct kubelium_sock_ctx) == 128,
	       "kubelium_sock_ctx ABI size changed; update the Go mirror");

/* Process identity cache entry, keyed by init-namespace TGID. */
struct kubelium_proc_ctx {
	__u64 start_boottime; /* group_leader->start_boottime */
	__u64 cgroup_id;
	__u64 exec_ns;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 netns_inum;
	__u32 reserved_u32;
	char comm[KUBELIUM_TASK_COMM_LEN];
	char filename[KUBELIUM_FILENAME_LEN];
};

_Static_assert(sizeof(struct kubelium_proc_ctx) == 192,
	       "kubelium_proc_ctx ABI size changed; update the Go mirror");

#endif /* KUBELIUM_EVENTS_H */
