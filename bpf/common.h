/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUBELIUM — shared definitions for all kernel programs.
 *
 * This header and events.h together define the kernel<->userspace ABI.
 * Both sides must change in lockstep; the Go decoder in
 * internal/events/decoder.go mirrors these layouts exactly and is guarded by
 * tests that assert the struct sizes.
 *
 * Rules for this ABI:
 *   - fixed-width types only (__u8/__u16/__u32/__u64), no enum, no bool, no bitfields
 *   - no implicit padding: every field is explicitly sized and ordered so that
 *     the layout is identical on amd64 and arm64
 *   - all strings are fixed-size, NUL-padded, and never trusted by userspace
 *     without bounds checking
 */

#ifndef KUBELIUM_COMMON_H
#define KUBELIUM_COMMON_H

#define KUBELIUM_ABI_VERSION 1

/* Address families. Mirrors AF_INET/AF_INET6; userspace maps these to
 * net.IP. Values are part of the ABI, so they are spelled out rather than
 * pulled from the kernel enum, which could in principle be renumbered. */
#define KUBELIUM_AF_INET 2
#define KUBELIUM_AF_INET6 10

/* KUBELIUM_TCP_* mirror the kernel's enum tcp_state. They are duplicated here
 * (rather than using the kernel enum directly) so the userspace decoder does
 * not depend on kernel-internal numbering assumptions. */
#define KUBELIUM_TCP_ESTABLISHED 1
#define KUBELIUM_TCP_SYN_SENT 2
#define KUBELIUM_TCP_SYN_RECV 3
#define KUBELIUM_TCP_FIN_WAIT1 4
#define KUBELIUM_TCP_FIN_WAIT2 5
#define KUBELIUM_TCP_TIME_WAIT 6
#define KUBELIUM_TCP_CLOSE 7
#define KUBELIUM_TCP_CLOSE_WAIT 8
#define KUBELIUM_TCP_LAST_ACK 9
#define KUBELIUM_TCP_LISTEN 10
#define KUBELIUM_TCP_CLOSING 11
#define KUBELIUM_TCP_NEW_SYN_RECV 12

/* Size limits. These bound both kernel memory use and the blast radius of a
 * malformed record reaching userspace. */
#define KUBELIUM_TASK_COMM_LEN 16
#define KUBELIUM_FILENAME_LEN 128
#define KUBELIUM_DNS_QNAME_LEN 96
#define KUBELIUM_DNS_RAW_LEN 128

/* Kernel-side string compare helper for CO-RE. Not used for anything that
 * reaches userspace unvalidated. */
#define KUBELIUM_UNUSED(x) ((void)(x))

#endif /* KUBELIUM_COMMON_H */
