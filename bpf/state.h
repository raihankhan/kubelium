/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUBELIUM — TCP lifecycle observation.
 *
 * Included by kubelium.bpf.c (single translation unit).
 *
 * Attachment (verified, docs/IMPLEMENTATION_PLAN.md §2.1):
 *   tp_btf/inet_sock_set_state  (struct sock *sk, int oldstate, int newstate)
 *
 * tp_btf is used deliberately, NOT a perf-event tracepoint:
 *   - a perf-event tracepoint cannot attach when tracefs is unmounted (§2.5)
 *   - a perf-event tracepoint cannot call bpf_get_socket_cookie at all (§2.4)
 * tp_btf removes a host mount and a privilege from the DaemonSet.
 *
 * THREE RULES THIS PROGRAM MUST OBEY:
 *
 * 1. IT NEVER ATTRIBUTES AN EVENT TO THE CURRENT TASK.
 *    A state transition frequently runs in a different execution context than
 *    the process that created the socket: a timer, an incoming ACK, or a
 *    softirq can drive the transition. bpf_get_current_pid_tgid() here would
 *    report whatever process happened to be scheduled, which is a FABRICATED
 *    identity (PLAN.md §3.2, §6.3, §27.9).
 *
 *    Identity comes ONLY from the socket correlation map, keyed by cookie, and
 *    was recorded by the connect or accept program that actually observed the
 *    owning process. When there is no correlation entry, the event carries no
 *    identity at all and userspace reports it as unresolved.
 *
 * 2. THE SOURCE PORT IS CAPTURED AT ESTABLISHED, NOT AT CLOSE.
 *    skc_num reads back as 0 at TCP_CLOSE (verified, §2.3), so the local
 *    endpoint must be persisted while the socket is still established. This is
 *    why the correlation map is updated in place rather than rebuilt.
 *
 * 3. UNKNOWN TRANSITIONS ARE COUNTED, NOT TRUSTED.
 *    A state value outside the known enum is counted so it can be surfaced in
 *    diagnostics, and must never corrupt the flow table (PLAN.md §6.3).
 *
 * READ-ONLY: writes only to KUBELIUM's own maps and the ring buffer.
 */

#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "helpers.h"

/* KUBELIUM_TCP_* range from bpf/common.h. */
#define KUBELIUM_TCP_STATE_MIN KUBELIUM_TCP_ESTABLISHED
#define KUBELIUM_TCP_STATE_MAX KUBELIUM_TCP_NEW_SYN_RECV

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(kubelium_flw_state, struct sock *sk, int oldstate, int newstate)
{
	struct kubelium_config *cfg;
	__u32 zero = 0;

	cfg = bpf_map_lookup_elem(&agent_config, &zero);
	if (KUBELIUM_DISABLED(cfg, collect_tcp_state))
		return 0;

	if (!sk)
		return 0;

	/* Only TCP is handled. The tracepoint also fires for other protocols. */
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != KUBELIUM_AF_INET && family != KUBELIUM_AF_INET6)
		return 0;

	__u64 now = bpf_ktime_get_ns();

	/*
	 * Cookie: available in tp_btf on a trusted sock pointer (verified 43/43
	 * records, §2.4). This is the join key back to the owning process.
	 */
	__u64 cookie = bpf_get_socket_cookie(sk);

	/*
	 * CORRELATION LOOKUP — the ONLY source of process identity.
	 *
	 * A miss means the socket was created before the sensor started, or its
	 * correlation entry was evicted from the LRU. Either way, no identity is
	 * available and none is invented.
	 *
	 * The local is named `corr`, not `ctx`: BPF_PROG expands to a hidden
	 * `unsigned long long *ctx` parameter, so a local named `ctx` is a
	 * redefinition error.
	 */
	struct kubelium_sock_ctx *corr = bpf_map_lookup_elem(&active_sockets, &cookie);
	if (!corr) {
		counter_inc(KUBELIUM_COUNTER_CORRELATION_MISS);
		counter_inc(KUBELIUM_COUNTER_MAP_LOOKUP_MISS);
	}

	/* An unrecognised state must be counted and must not reach the flow table
	 * as a trusted transition. */
	if (newstate < KUBELIUM_TCP_STATE_MIN || newstate > KUBELIUM_TCP_STATE_MAX) {
		counter_inc(KUBELIUM_COUNTER_TRUNCATED);
		return 0;
	}

	/*
	 * The local endpoint is only reliable while the socket is established.
	 * Verified: skc_num is 0 at TCP_CLOSE (§2.3). So it is read here and
	 * written back into the correlation entry, which preserves it for the
	 * eventual close event.
	 */
	__u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	__u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

	__u8 saddr[16] = {};
	__u8 daddr[16] = {};

	if (family == KUBELIUM_AF_INET) {
		__be32 s = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__be32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(saddr, &s, sizeof(s));
		__builtin_memcpy(daddr, &d, sizeof(d));
	} else {
		BPF_CORE_READ_INTO(saddr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}

	/*
	 * Persist the observed endpoints into the correlation entry.
	 *
	 * Only non-zero values are written: a zero source port at CLOSE must not
	 * erase the port captured at ESTABLISHED, or the close event would lose
	 * the local endpoint that makes it identifiable.
	 */
	if (corr) {
		corr->last_seen_ns = now;

		if (sport != 0)
			corr->sport = sport;
		if (dport != 0)
			corr->dport = dport;

		corr->family = family;
		corr->protocol = IPPROTO_TCP;

		if (family == KUBELIUM_AF_INET6)
			corr->flags |= KUBELIUM_FLAG_IPV6;

		/* Addresses are stable for the socket's life; copy unconditionally so
		 * a family change cannot leave stale bytes. */
		__builtin_memcpy(corr->saddr, saddr, sizeof(corr->saddr));
		__builtin_memcpy(corr->daddr, daddr, sizeof(corr->daddr));
	}

	struct kubelium_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		counter_inc(KUBELIUM_COUNTER_RINGBUF_RESERVE_FAIL);
		return 0;
	}

	__builtin_memset(e, 0, sizeof(*e));

	e->ktime_ns = now;
	e->event_type = KUBELIUM_EVENT_TCP_STATE;
	e->cookie = cookie;
	e->family = family;
	e->protocol = IPPROTO_TCP;
	e->old_state = oldstate;
	e->new_state = newstate;
	e->sport = sport;
	e->dport = dport;

	/* The endpoint is only reported as present when it actually carries a
	 * port. A zero source port at CLOSE is reported as absent rather than as
	 * ":0", which would be misleading; the correlation entry still holds the
	 * value captured at ESTABLISHED. */
	__u32 flags = 0;
	if (sport != 0)
		flags |= KUBELIUM_FLAG_HAS_SRC;
	if (dport != 0)
		flags |= KUBELIUM_FLAG_HAS_DEST;
	if (family == KUBELIUM_AF_INET6)
		flags |= KUBELIUM_FLAG_IPV6;
	e->flags = flags;

	__builtin_memcpy(e->saddr, saddr, sizeof(e->saddr));
	__builtin_memcpy(e->daddr, daddr, sizeof(e->daddr));

	/*
	 * IDENTITY — copied from the correlation entry, NEVER from the current
	 * task. When corr is NULL every identity field stays zero, which userspace
	 * reports as "unresolved".
	 */
	if (corr) {
		e->pid = corr->pid;
		e->tgid = corr->tgid;
		e->uid = corr->uid;
		e->cgroup_id = corr->cgroup_id;
		e->start_boottime = corr->start_boottime;
		e->netns_inum = corr->netns_inum;
		__builtin_memcpy(e->data.proc.comm, corr->comm, sizeof(e->data.proc.comm));
	}

	bpf_ringbuf_submit(e, 0);
	counter_inc(KUBELIUM_COUNTER_EVENTS_SUBMITTED);

	return 0;
}
