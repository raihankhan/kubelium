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

#endif /* KUBELIUM_HELPERS_H */
