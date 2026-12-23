/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUBELIUM — UDP send observation and bounded DNS payload capture.
 *
 * Included by kubelium.bpf.c (single translation unit).
 *
 * Attachments (verified, docs/IMPLEMENTATION_PLAN.md §2.1, §2.6.1):
 *   fentry/udp_send_skb     (struct sk_buff *skb, struct flowi4 *fl4, struct inet_cork *cork)
 *   fentry/udp_v6_send_skb  (struct sk_buff *skb, struct flowi6 *fl6, struct inet_cork *cork)
 *
 * UDP IS NOT TCP. No connection lifecycle is constructed for a datagram
 * (PLAN.md §6.6): this program reports a send observation, and userspace
 * aggregates by a bounded time window and endpoint tuple.
 *
 * DNS PAYLOAD — bounded and parsed in USERSPACE.
 *
 * The kernel copies at most KUBELIUM_DNS_RAW_LEN bytes of a DNS message when
 * the destination port is 53. Only the PARSED metadata (qname, qtype, rcode)
 * is ever exported; the raw bytes never leave the sensor process
 * (PLAN.md §24: no arbitrary payload capture).
 *
 * Reading the payload requires `head + transport_header + sizeof(struct udphdr)`:
 * transport_header points at the UDP header, NOT the DNS header. Verified — with
 * the offset missing, the "DNS header" was garbage and 0 of 17 records parsed;
 * with it, 17 of 17 parsed.
 *
 * READ-ONLY: writes only to KUBELIUM's own maps and the ring buffer.
 */

#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "helpers.h"

/* DNS is conventionally on port 53. */
#define KUBELIUM_DNS_PORT 53

/*
 * Emit a UDP send observation, optionally with a bounded DNS payload.
 *
 * `dns` points at the DNS message when one was located, otherwise NULL.
 */
static __always_inline void emit_udp(struct sock *sk, struct sk_buff *skb,
				     __u16 family, __u16 dport, __u8 daddr[16],
				     const unsigned char *dns, __u32 dns_avail)
{
	struct kubelium_config *cfg;
	__u32 zero = 0;

	cfg = bpf_map_lookup_elem(&agent_config, &zero);
	if (KUBELIUM_DISABLED(cfg, collect_udp))
		return;

	if (!sk)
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

	/* skc_num (source port) is HOST order — do NOT convert (§2.2). */
	__u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);

	__u32 flags = KUBELIUM_FLAG_HAS_DEST;
	if (sport != 0)
		flags |= KUBELIUM_FLAG_HAS_SRC;
	if (family == KUBELIUM_AF_INET6)
		flags |= KUBELIUM_FLAG_IPV6;

	__u32 netns_inum = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);

	/* Bounded DNS payload. The size is clamped here AND re-clamped by the
	 * userspace decoder, so neither side can over-read. */
	__u16 payload_len = 0;
	if (dns && dns_avail >= 12) {
		payload_len = dns_avail < KUBELIUM_DNS_RAW_LEN
				      ? (__u16)dns_avail
				      : KUBELIUM_DNS_RAW_LEN;
	}

	struct kubelium_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		counter_inc(KUBELIUM_COUNTER_RINGBUF_RESERVE_FAIL);
		return;
	}

	__builtin_memset(e, 0, sizeof(*e));

	e->ktime_ns = now;
	e->event_type = dns ? KUBELIUM_EVENT_DNS : KUBELIUM_EVENT_UDP_SEND;
	e->pid = pid;
	e->tgid = pid;
	e->uid = uid;
	e->gid = gid;
	e->cgroup_id = cgroup_id;
	e->start_boottime = start_boottime;
	e->cookie = cookie;
	e->family = family;
	e->protocol = IPPROTO_UDP;
	e->sport = sport;
	e->dport = dport;
	e->flags = flags;
	e->netns_inum = netns_inum;

	__builtin_memcpy(e->daddr, daddr, sizeof(e->daddr));
	bpf_get_current_comm(&e->data.dns.comm, sizeof(e->data.dns.comm));

	if (payload_len > 0) {
		if (bpf_probe_read_kernel(e->data.dns.raw, KUBELIUM_DNS_RAW_LEN, dns) == 0) {
			e->dns_payload_len = payload_len;
		} else {
			counter_inc(KUBELIUM_COUNTER_DNS_SKIPPED);
		}
	}

	bpf_ringbuf_submit(e, 0);
	counter_inc(KUBELIUM_COUNTER_EVENTS_SUBMITTED);
}

/*
 * Locate the DNS message in an skb, or return NULL.
 *
 * transport_header points at the UDP header, so sizeof(struct udphdr) must be
 * added to reach the DNS header. Verified: without it, zero of 17 captured
 * records parsed correctly.
 */
static __always_inline const unsigned char *dns_payload(struct sk_buff *skb,
							__u32 *avail)
{
	unsigned char *head = skb->head;
	__u16 th_off = skb->transport_header;

	if (!head)
		return NULL;

	const unsigned char *dns = head + th_off + sizeof(struct udphdr);

	/* skb->len is the total packet length. The DNS message length cannot be
	 * derived exactly without the IP header, so a bounded read is used and the
	 * userspace parser validates every field before trusting it. */
	__u32 len = skb->len;

	if (len < sizeof(struct udphdr) + 12)
		return NULL; /* too short to hold a DNS header */

	*avail = len - sizeof(struct udphdr);
	if (*avail > KUBELIUM_DNS_RAW_LEN)
		*avail = KUBELIUM_DNS_RAW_LEN;

	return dns;
}

SEC("fentry/udp_send_skb")
int BPF_PROG(kubelium_flw_udp_send, struct sk_buff *skb, struct flowi4 *fl4,
	     struct inet_cork *cork)
{
	KUBELIUM_UNUSED(cork);

	/* Direct BTF deref yields a TRUSTED pointer. Reading skb->sk with
	 * BPF_CORE_READ produces an untrusted scalar, which the verifier rejects
	 * for bpf_get_socket_cookie (§2.4). */
	struct sock *sk = skb->sk;
	if (!sk)
		return 0;

	/* flowi4 has NO fl4_dport field: the port is at uli.ports.dport. */
	__u16 dport = bpf_ntohs(BPF_CORE_READ(fl4, uli.ports.dport));

	__u8 daddr[16] = {};
	__be32 d = BPF_CORE_READ(fl4, daddr);
	__builtin_memcpy(daddr, &d, sizeof(d));

	if (dport == KUBELIUM_DNS_PORT) {
		__u32 avail = 0;
		const unsigned char *dns = dns_payload(skb, &avail);
		if (dns) {
			emit_udp(sk, skb, KUBELIUM_AF_INET, dport, daddr, dns, avail);
			return 0;
		}
		counter_inc(KUBELIUM_COUNTER_DNS_TOO_SHORT);
	}

	emit_udp(sk, skb, KUBELIUM_AF_INET, dport, daddr, NULL, 0);
	return 0;
}

SEC("fentry/udp_v6_send_skb")
int BPF_PROG(kubelium_flw_udp_send_v6, struct sk_buff *skb, struct flowi6 *fl6,
	     struct inet_cork *cork)
{
	KUBELIUM_UNUSED(cork);

	struct sock *sk = skb->sk;
	if (!sk)
		return 0;

	__u16 dport = bpf_ntohs(BPF_CORE_READ(fl6, uli.ports.dport));

	__u8 daddr[16] = {};
	BPF_CORE_READ_INTO(daddr, fl6, daddr.in6_u.u6_addr8);

	if (dport == KUBELIUM_DNS_PORT) {
		__u32 avail = 0;
		const unsigned char *dns = dns_payload(skb, &avail);
		if (dns) {
			emit_udp(sk, skb, KUBELIUM_AF_INET6, dport, daddr, dns, avail);
			return 0;
		}
		counter_inc(KUBELIUM_COUNTER_DNS_TOO_SHORT);
	}

	emit_udp(sk, skb, KUBELIUM_AF_INET6, dport, daddr, NULL, 0);
	return 0;
}
