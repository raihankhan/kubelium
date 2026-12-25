/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUBELIUM — inbound accepted TCP connection observation.
 *
 * Included by kubelium.bpf.c (single translation unit).
 *
 * TWO programs are provided, ONE PER BUILD — never both:
 *
 *   kubelium_flw_accept         fexit/inet_csk_accept, 6.12+ signature.
 *                               (struct sock *sk, struct proto_accept_arg *arg)
 *                               -> struct sock *
 *
 *   kubelium_flw_accept_legacy  fexit/inet_csk_accept, pre-6.12 signature.
 *                               (struct sock *sk, int flags, int *err, bool *kern)
 *                               -> struct sock *
 *
 * Which one compiles is decided by KUBELIUM_HAVE_PROTO_ACCEPT_ARG, set from the
 * target kernel's BTF at build time, so the two can never both attach.
 *
 * The accepted socket is the RETURN value in both. Verified: `ret` is either a
 * valid socket pointer (numerically > 4095) or NULL — there is no ERR_PTR range
 * in observed values.
 *
 * The accepting process is the CURRENT task at accept() time. It is NOT inferred
 * from an asynchronous state transition (PLAN.md §6.2).
 *
 * READ-ONLY: writes only to KUBELIUM's own maps and the ring buffer.
 */

#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "helpers.h"

/*
 * Declared as an INCOMPLETE type so the file compiles on kernels that do not
 * define it. vmlinux.h defines it fully on 6.12+; on older kernels this
 * declaration is all that exists, and the KUBELIUM_HAVE_PROTO_ACCEPT_ARG probe
 * below compiles the fexit program out.
 */
struct proto_accept_arg;

/*
 * Build and emit an accept observation for an accepted socket.
 *
 * `sk` is the ACCEPTED socket (the child), not the listening socket.
 */
static __always_inline void emit_accept(struct sock *sk, __s32 retval)
{
	struct kubelium_config *cfg;
	__u32 zero = 0;

	cfg = bpf_map_lookup_elem(&agent_config, &zero);
	if (KUBELIUM_DISABLED(cfg, collect_tcp_accept))
		return;

	if (!sk)
		return;

	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != KUBELIUM_AF_INET && family != KUBELIUM_AF_INET6)
		return;

	__u64 id = bpf_get_current_pid_tgid();
	__u64 ugid = bpf_get_current_uid_gid();
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u64 now = bpf_ktime_get_ns();

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 start_boottime = 0;
	if (task)
		start_boottime = BPF_CORE_READ(task, group_leader, start_boottime);

	__u64 cookie = bpf_get_socket_cookie(sk);

	__u32 pid = (__u32)(id >> 32);
	__u32 uid = (__u32)ugid;
	__u32 gid = (__u32)(ugid >> 32);

	/* skc_num (source port) is HOST order; skc_dport is NETWORK order.
	 * Verified — see docs/IMPLEMENTATION_PLAN.md §2.2. */
	__u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	__u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

	__u32 flags = KUBELIUM_FLAG_HAS_DEST | KUBELIUM_FLAG_HAS_SRC;
	if (family == KUBELIUM_AF_INET6)
		flags |= KUBELIUM_FLAG_IPV6;

	__u32 netns_inum = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);

	__u8 saddr[16] = {};
	__u8 daddr[16] = {};

	if (family == KUBELIUM_AF_INET) {
		__be32 s = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__be32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(saddr, &s, sizeof(s));
		__builtin_memcpy(daddr, &d, sizeof(d));
	} else {
		READ_IPV6(saddr, sk, __sk_common.skc_v6_rcv_saddr);
		READ_IPV6(daddr, sk, __sk_common.skc_v6_daddr);
	}

	struct kubelium_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		counter_inc(KUBELIUM_COUNTER_RINGBUF_RESERVE_FAIL);
		return;
	}

	__builtin_memset(e, 0, sizeof(*e));

	e->ktime_ns = now;
	e->event_type = KUBELIUM_EVENT_TCP_ACCEPT;
	e->pid = pid;
	e->tgid = pid;
	e->uid = uid;
	e->gid = gid;
	e->cgroup_id = cgroup_id;
	e->start_boottime = start_boottime;
	e->cookie = cookie;
	e->family = family;
	e->protocol = IPPROTO_TCP;
	e->sport = sport;
	e->dport = dport;
	e->flags = flags;
	e->retval = retval;
	e->netns_inum = netns_inum;

	__builtin_memcpy(e->saddr, saddr, sizeof(e->saddr));
	__builtin_memcpy(e->daddr, daddr, sizeof(e->daddr));
	bpf_get_current_comm(&e->data.proc.comm, sizeof(e->data.proc.comm));

	bpf_ringbuf_submit(e, 0);
	counter_inc(KUBELIUM_COUNTER_EVENTS_SUBMITTED);

	/*
	 * Seed correlation state so a later state transition for this accepted
	 * socket resolves to the accepting process. `e` is INVALID after submit,
	 * so every value used here was captured into a local above.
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
	ctx.netns_inum = netns_inum;
	ctx.family = family;
	ctx.protocol = IPPROTO_TCP;
	ctx.sport = sport;
	ctx.dport = dport;
	ctx.flags = flags;
	ctx.generation = 0;
	__builtin_memcpy(ctx.saddr, saddr, sizeof(ctx.saddr));
	__builtin_memcpy(ctx.daddr, daddr, sizeof(ctx.daddr));

	/* Capture comm here, while the accepting process is the current task. */
	bpf_get_current_comm(&ctx.comm, sizeof(ctx.comm));

	if (bpf_map_update_elem(&active_sockets, &cookie, &ctx, BPF_ANY) != 0)
		counter_inc(KUBELIUM_COUNTER_MAP_UPDATE_FAIL);
}

/*
 * Preferred attachment: fexit on the 6.12+ signature.
 *
 * THE RETURN VALUE IS THE ONLY SUCCESS SIGNAL.
 *
 * arg->err must NOT be used to filter: verified empirically, on a SUCCESSFUL
 * accept arg->err reads -22 (EINVAL, 4294967274 unsigned). It is a
 * pre-allocated error slot that accept() may leave untouched on the success
 * path, so filtering on `err != 0` rejected EVERY accept and produced zero
 * records while the hook was firing 79 times with 47 non-NULL returns.
 *
 * Verified return-value encoding: `ret` is either a valid socket pointer
 * (numerically > 4095) or NULL. There is no ERR_PTR range in the observed
 * values, so `ret != NULL` is the correct test.
 *
 * Because arg->err is not a reliable result code, it is NOT exported as the
 * event's retval: a wrong value would misrepresent every accept.
 */
/*
 * The fexit program is compiled only when the target kernel's BTF defines
 * struct proto_accept_arg (6.12+).
 *
 * On an older kernel the type does not exist, so the BPF_PROG argument list
 * cannot be written and the whole object fails to COMPILE (not merely fail to
 * load). The build therefore detects the type in the per-architecture
 * vmlinux.h and passes -DKUBELIUM_HAVE_PROTO_ACCEPT_ARG=0/1; see the Makefile.
 *
 * A preprocessor guard cannot use __builtin_preserve_type_info, which is a
 * clang builtin valid only in expressions, not in #if.
 *
 * The loader excludes this program on an older kernel as well (see
 * internal/bpf/loader.go), so the compiled-out body is never needed there.
 */
#ifndef KUBELIUM_HAVE_PROTO_ACCEPT_ARG
#error "KUBELIUM_HAVE_PROTO_ACCEPT_ARG must be set by the build"
#endif

#if KUBELIUM_HAVE_PROTO_ACCEPT_ARG

SEC("fexit/inet_csk_accept")
int BPF_PROG(kubelium_flw_accept, struct sock *sk, struct proto_accept_arg *arg,
	     struct sock *ret)
{
	KUBELIUM_UNUSED(sk);
	KUBELIUM_UNUSED(arg);

	if (!ret)
		return 0; /* accept failed: no accepted socket exists */

	emit_accept(ret, 0);
	return 0;
}

#else /* !KUBELIUM_HAVE_PROTO_ACCEPT_ARG */

/*
 * Pre-6.12 signature: (struct sock *sk, int flags, int *err, bool *kern)
 *                     -> struct sock *
 *
 * VERIFIED against a real kernel, not guessed. Read from the BTF of
 * 5.15.0-176-generic:
 *
 *   inet_csk_accept
 *     returns: Pointer[target=Struct:"sock"]
 *     [0] sk:    Pointer[target=Struct:"sock"]
 *     [1] flags: Int:"int"[signed size=4]
 *     [2] err:   Pointer[target=Int:"int"]
 *     [3] kern:  Typedef:"bool"
 *
 * This program was previously NOT shipped, with the reasoning recorded at the
 * end of this file: the older signature "could not be VERIFIED: only 6.12 was
 * testable here", and shipping an unverifiable signature risks failing the
 * WHOLE object load, which would leave nothing attached.
 *
 * That reasoning was sound and is now satisfied rather than overturned. A
 * pre-6.12 kernel is available, so the signature is read from BTF rather than
 * inferred. The risk the comment warned about -- a wrong guess taking down every
 * program -- is what makes verification mandatory, not what makes the program
 * impossible.
 *
 * The return value is the accepted socket, exactly as on 6.12, so the success
 * test is identical. `err` is deliberately NOT consulted: on 6.12 arg->err read
 * -22 on a SUCCESSFUL accept, so filtering on it rejected every accept. The same
 * slot exists here and the same caution applies.
 */
SEC("fexit/inet_csk_accept")
int BPF_PROG(kubelium_flw_accept_legacy, struct sock *sk, int flags, int *err,
	     bool *kern, struct sock *ret)
{
	KUBELIUM_UNUSED(sk);
	KUBELIUM_UNUSED(flags);
	KUBELIUM_UNUSED(err);
	KUBELIUM_UNUSED(kern);

	if (!ret)
		return 0; /* accept failed: no accepted socket exists */

	emit_accept(ret, 0);
	return 0;
}

#endif /* KUBELIUM_HAVE_PROTO_ACCEPT_ARG */

/*
 * WHY THE FALLBACK EXISTS NOW, AND WHY IT DID NOT BEFORE.
 *
 * The pre-6.12 variant was originally rejected for one reason: its signature
 * could not be VERIFIED, because only 6.12 was testable when this was written.
 * Shipping an unverifiable kernel signature would be inventing a capability
 * (PLAN.md §27.4), and a wrong guess is not a graceful degradation — it fails
 * the ENTIRE object load, so nothing attaches at all.
 *
 * That objection is now satisfied rather than argued away: the signature above
 * was read from the BTF of a running 5.15 kernel. The cost of getting it wrong
 * is unchanged and is precisely why it was verified first.
 *
 * What made the gap expensive is worth recording. Without an accept hook the
 * sensor cannot see an inbound connection AT ALL, so every direction field in
 * the graph reads "unknown" or "outbound" and an inbound connection from the
 * public internet — the single finding this surface exists to surface — is
 * indistinguishable from an outbound one. Measured on a live k3s node: 244
 * outbound flows, 0 inbound, while the node was serving SSH from the internet.
 *
 * Two alternatives remain rejected, for reasons that are unchanged:
 *
 * 1. kretprobe/inet_csk_accept. Reading the return value needs PT_REGS_RC, which
 *    expands to an architecture-specific pt_regs field (`ax` on x86,
 *    `regs[0]` on arm64). vmlinux.h is generated from a real kernel's BTF and
 *    is therefore architecture-specific, so a single header cannot satisfy both
 *    builds. Building for amd64 from an arm64-derived vmlinux.h fails with
 *    "no member named 'ax' in 'struct pt_regs'".
 *
 * 2. fexit/security_socket_accept, whose signature IS stable
 *    (struct socket *sock, struct socket *newsock, int ret). Rejected on
 *    evidence: it fired 120/120 times with a non-NULL newsock and ret == 0,
 *    but newsock->sk read back as NULL on every invocation, so no accepted
 *    socket is reachable at that point. Emitting an event without endpoints
 *    would be worse than not emitting one.
 *
 * The two programs are mutually exclusive by construction: one is compiled per
 * build via KUBELIUM_HAVE_PROTO_ACCEPT_ARG, so attaching both is impossible.
 */
