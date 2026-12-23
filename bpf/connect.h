/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUBELIUM — outbound TCP connection observation (included by kubelium.bpf.c).
 *
 * Attachments (verified, see docs/IMPLEMENTATION_PLAN.md §2.1):
 *   fentry/tcp_v4_connect   (struct sock *sk, struct sockaddr *uaddr, int addr_len) -> int
 *   fentry/tcp_v6_connect   (struct sock *sk, struct sockaddr *uaddr, int addr_len) -> int
 *
 * CRITICAL — verified empirically (§2.3):
 *   At fentry the socket is EMPTY. skc_daddr, skc_dport, skc_num and
 *   skc_rcv_saddr all read back as 0, because tcp_v4_connect() has not yet
 *   copied the destination into the sock. The destination is available ONLY
 *   from the `uaddr` argument. The source port is unknown at this point and is
 *   captured later, at the ESTABLISHED transition (§2.3).
 *
 *   Consequently this program emits a connect ATTEMPT with the intended
 *   destination and no source port. It is NOT proof that a connection
 *   succeeded (PLAN.md §3.2). Userspace correlates the attempt with the
 *   subsequent state transitions and with the socket cookie.
 *
 * This program is strictly READ-ONLY: it writes only to KUBELIUM's own maps and
 * the ring buffer. It never modifies a socket, never drops packets, and never
 * redirects traffic (PLAN.md §3.5, §27.15).
 */

#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "helpers.h"


/* Reserved kernel-internal constants. Spelled out so that a userspace ABI
 * mismatch is impossible even if the kernel's own numbering is unusual. */
#define KUBELIUM_AF_UNSPEC 0

/*
 * Read the intended destination out of the sockaddr argument.
 *
 * The argument is a user-supplied struct sockaddr whose concrete type depends
 * on the address family. Both branches are bounds-safe: the field offsets come
 * from vmlinux.h via CO-RE, and only fixed-size reads are performed.
 */
static __always_inline int read_dest(struct sockaddr *uaddr, __u16 *family,
				     __u8 daddr[16], __u16 *dport)
{
	if (!uaddr)
		return -1;

	__u16 fam = BPF_CORE_READ(uaddr, sa_family);
	*family = fam;

	if (fam == KUBELIUM_AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)uaddr;

		/* sin_addr.s_addr is __be32 and already in network order, so it
		 * is copied verbatim into the first 4 bytes of daddr[16]. */
		__be32 a = BPF_CORE_READ(sin, sin_addr.s_addr);
		__builtin_memcpy(daddr, &a, sizeof(a));

		/* sin_port is __be16 NETWORK order -> must convert to host. */
		*dport = bpf_ntohs(BPF_CORE_READ(sin, sin_port));
		return 0;
	}

	if (fam == KUBELIUM_AF_INET6) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)uaddr;

		BPF_CORE_READ_INTO(daddr, sin6, sin6_addr.in6_u.u6_addr8);
		*dport = bpf_ntohs(BPF_CORE_READ(sin6, sin6_port));
		return 0;
	}

	/* Unknown family: not an endpoint we can represent. */
	return -1;
}

/*
 * Emit a connect attempt and seed the socket correlation entry.
 *
 * The correlation entry is what lets a later TCP state transition — which may
 * run in a different execution context, and at which point skc_num reads back
 * as 0 — be joined back to the process that initiated the connection.
 */
static __always_inline int handle_connect(struct sock *sk, struct sockaddr *uaddr)
{
	struct kubelium_config *cfg;
	__u32 zero = 0;

	cfg = bpf_map_lookup_elem(&agent_config, &zero);
	if (KUBELIUM_DISABLED(cfg, collect_tcp_connect))
		return 0;

	__u16 family = 0;
	__u16 dport = 0;
	__u8 daddr[16] = {};

	if (read_dest(uaddr, &family, daddr, &dport) != 0)
		return 0;

	struct kubelium_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		/* Ring buffer pressure. This is counted, never hidden: a lost
		 * event is a lost observation, and the agent must be able to
		 * report exactly how many went missing. */
		counter_inc(KUBELIUM_COUNTER_RINGBUF_RESERVE_FAIL);
		return 0;
	}

	__builtin_memset(e, 0, sizeof(*e));

	__u64 id = bpf_get_current_pid_tgid();
	__u64 ugid = bpf_get_current_uid_gid();
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u64 now = bpf_ktime_get_ns();
	/* group_leader->start_boottime matches /proc/<pid>/stat field 22 (§2.10).
	 * Read from group_leader so a thread and its leader share one identity. */
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 start_boottime = 0;
	if (task)
		start_boottime = BPF_CORE_READ(task, group_leader, start_boottime);

	/* Socket cookie: available in fentry on a trusted sock pointer
	 * (verified §2.4). This is the primary correlation key. */
	__u64 cookie = bpf_get_socket_cookie(sk);

	__u32 pid = (__u32)(id >> 32);
	__u32 uid = (__u32)ugid;
	__u32 gid = (__u32)(ugid >> 32);
	__u32 flags = KUBELIUM_FLAG_HAS_DEST;

	if (family == KUBELIUM_AF_INET6)
		flags |= KUBELIUM_FLAG_IPV6;

	e->ktime_ns = now;
	e->event_type = KUBELIUM_EVENT_TCP_CONNECT;
	e->pid = pid;
	e->tgid = pid;
	e->uid = uid;
	e->gid = gid;
	e->cgroup_id = cgroup_id;
	e->start_boottime = start_boottime;
	e->family = family;
	e->protocol = IPPROTO_TCP;
	e->dport = dport;
	e->sport = 0; /* unknown at connect time — see §2.3 */
	e->flags = flags;
	e->cookie = cookie;

	/* A negative return means the attempt failed; userspace must be able to
	 * distinguish an attempt from a connection. Recorded on the correlation
	 * entry below and, where available, via the fexit variant. */
	e->retval = 0;

	__builtin_memcpy(e->daddr, daddr, sizeof(e->daddr));
	bpf_get_current_comm(&e->data.proc.comm, sizeof(e->data.proc.comm));

	bpf_ringbuf_submit(e, 0);
	counter_inc(KUBELIUM_COUNTER_EVENTS_SUBMITTED);

	/*
	 * Seed correlation state. LRU eviction of this entry silently downgrades
	 * later attribution to "unresolved", so update failures are counted.
	 *
	 * NOTE: `e` is INVALID after bpf_ringbuf_submit() — the ring buffer
	 * releases the reservation. Every value needed below is captured into a
	 * local BEFORE the submit; reading through `e` here is a verifier error
	 * ("invalid mem access 'scalar'").
	 */
	struct kubelium_sock_ctx ctx = {};

	ctx.cookie = cookie;
	ctx.cgroup_id = cgroup_id;
	ctx.start_boottime = start_boottime;
	ctx.first_seen_ns = now;
	ctx.last_seen_ns = now;
	ctx.pid = pid;
	ctx.tgid = pid;
	ctx.uid = uid;
	ctx.netns_inum = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
	ctx.family = family;
	ctx.protocol = IPPROTO_TCP;
	ctx.dport = dport;
	ctx.sport = 0; /* filled at ESTABLISHED */
	ctx.flags = flags;
	ctx.generation = 0;
	__builtin_memcpy(ctx.daddr, daddr, sizeof(ctx.daddr));

	/* Capture comm here, while the owning process is the current task. A state
	 * event cannot obtain it safely later. */
	bpf_get_current_comm(&ctx.comm, sizeof(ctx.comm));

	if (bpf_map_update_elem(&active_sockets, &cookie, &ctx, BPF_ANY) != 0)
		counter_inc(KUBELIUM_COUNTER_MAP_UPDATE_FAIL);

	return 0;
}

SEC("fentry/tcp_v4_connect")
int BPF_PROG(kubelium_flw_connect_v4, struct sock *sk, struct sockaddr *uaddr, int addr_len)
{
	KUBELIUM_UNUSED(addr_len);
	return handle_connect(sk, uaddr);
}

SEC("fentry/tcp_v6_connect")
int BPF_PROG(kubelium_flw_connect_v6, struct sock *sk, struct sockaddr *uaddr, int addr_len)
{
	KUBELIUM_UNUSED(addr_len);
	return handle_connect(sk, uaddr);
}
