/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUBELIUM — helpers shared by the hook implementations.
 *
 * These live in a header rather than in each hook file because all hooks are
 * textually included into ONE translation unit (kubelium.bpf.c). A `static`
 * function defined in two included files is a redefinition error in a single
 * translation unit, even with internal linkage.
 */

#ifndef KUBELIUM_HELPERS_H
#define KUBELIUM_HELPERS_H

#include <bpf/bpf_helpers.h>

#include "common.h"
#include "maps.h"

/*
 * Increment a per-CPU counter slot.
 *
 * Every loss path must be counted: a ring-buffer reserve failure, a map update
 * failure and a correlation miss are all observations that went missing, and
 * PLAN.md §27.12 requires them to be exposed rather than hidden.
 *
 * A lookup failure (map absent or key out of range) is silently ignored: there
 * is no counter slot to record it in, and it cannot be surfaced without risking
 * recursion. The slot bounds make this unreachable in practice.
 */
static __always_inline void counter_inc(__u32 slot)
{
	__u64 *v = bpf_map_lookup_elem(&agent_counters, &slot);

	if (v)
		__sync_fetch_and_add(v, 1);
}

/*
 * READ_IPV6 — copy a 16-byte IPv6 address out of a kernel struct.
 *
 * This exists because BPF_CORE_READ_INTO cannot read an address into a byte
 * array. The macro sizes its copy from the destination:
 *
 *     read_fn((void *)(dst), sizeof(*(dst)), &((src_type)(src))->accessor)
 *
 * For `__u8 dst[16]`, `*(dst)` is the FIRST ELEMENT — a single byte — so
 * sizeof(*(dst)) is 1. The macro therefore copies ONE byte and leaves the other
 * fifteen as the caller initialised them.
 *
 * That is not a theoretical hazard; it was live in every IPv6 path. All four
 * call sites used BPF_CORE_READ_INTO with a `__u8[16]` destination, so every
 * IPv6 address the sensor emitted carried one real byte followed by fifteen
 * zeros and rendered as `[::]`. Measured on a live k3s node: 294 IPv6 flows,
 * 294 with a fully unspecified address, while the node was serving traffic over
 * IPv6 the whole time. Because `::` is a legitimate address, the decoder
 * correctly preserved it rather than dropping it — so the bug looked like "this
 * cluster has no IPv6 addresses" instead of "the read is one byte short".
 *
 * Reading the whole `struct in6_addr` by value is the fix: BPF_CORE_READ sizes
 * its copy from the FIELD's type rather than the destination's, so it reads all
 * 16 bytes. It is also CO-RE-correct, where reaching into `.in6_u.u6_addr8`
 * assumed the union's member name.
 *
 * The value is copied out with memcpy rather than cast in place. A `__u8[16]`
 * destination has no alignment guarantee, while struct in6_addr contains a
 * __be32 array and wants 4-byte alignment; an in-place cast would be a
 * strict-alignment fault waiting for the wrong architecture.
 *
 * The FIELD size is asserted at compile time, because that is what determines
 * how many bytes get copied. The destination is deliberately NOT asserted: a
 * caller may pass a real array (connect.h does not — there `daddr` is a function
 * parameter, which decays to a pointer, so `sizeof(dst)` is 8 and an assert on
 * it would fail while the copy is perfectly correct). The caller's contract is
 * that the destination has room for 16 bytes.
 */
#define READ_IPV6(dst, src, ...)                                               \
	do {                                                                    \
		struct in6_addr __kubelium_v6 =                                 \
			BPF_CORE_READ(src, __VA_ARGS__);                        \
		_Static_assert(sizeof(__kubelium_v6) == 16,                     \
			       "in6_addr must be 16 bytes");                   \
		__builtin_memcpy((dst), &__kubelium_v6, sizeof(__kubelium_v6)); \
	} while (0)

#endif /* KUBELIUM_HELPERS_H */
