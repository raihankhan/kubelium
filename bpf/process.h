/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUBELIUM — process lifecycle observation (included by kubelium.bpf.c).
 *
 * Attachments (verified, see docs/IMPLEMENTATION_PLAN.md §2.1):
 *   tp_btf/sched_process_exec  (struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
 *   tp_btf/sched_process_exit  (struct task_struct *p)
 *   tp_btf/sched_process_fork  (struct task_struct *parent, struct task_struct *child)
 *
 * tp_btf is used deliberately instead of a perf-event tracepoint: a
 * `tracepoint/...` program cannot attach when tracefs is unmounted (§2.5), and
 * cannot call bpf_get_socket_cookie at all (§2.4). Using tp_btf removes a host
 * mount and a privilege from the DaemonSet.
 *
 * Fork and exec are modelled as DISTINCT lifecycle events (PLAN.md §6.5): a
 * fork does not necessarily create a new executable identity, so only exec is
 * treated as an identity refresh.
 *
 * PID identity: bpf_get_current_pid_tgid() returns INIT-NAMESPACE values, so
 * the sensor must run with hostPID and read /host/proc (§2.11).
 *
 * READ-ONLY: writes only to KUBELIUM's own maps and the ring buffer.
 */

#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "helpers.h"


/*
 * Copy a NUL-terminated kernel string into a fixed buffer.
 *
 * bpf_probe_read_kernel_str always NUL-terminates and never writes more than
 * `size` bytes, so the destination is always a valid C string for userspace.
 * The result is still treated as untrusted input by the decoder.
 */
static __always_inline void read_str(char *dst, __u32 size, const char *src)
{
	if (!src)
		return;
	bpf_probe_read_kernel_str(dst, size, src);
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(kubelium_flw_process_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	struct kubelium_config *cfg;
	__u32 zero = 0;

	cfg = bpf_map_lookup_elem(&agent_config, &zero);
	if (KUBELIUM_DISABLED(cfg, collect_process))
		return 0;

	KUBELIUM_UNUSED(old_pid);

	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(id >> 32);
	__u32 tid = (__u32)id;

	/* Only the process leader defines an identity. A thread execing would
	 * otherwise overwrite the leader's record with a thread PID. */
	if (tid != tgid)
		return 0;

	struct kubelium_proc_ctx pc = {};

	/* group_leader->start_boottime matches /proc/<pid>/stat field 22 in
	 * clock ticks (§2.10). This is the PID-reuse key: PID alone is not
	 * sufficient (PLAN.md §3.3). */
	pc.start_boottime = BPF_CORE_READ(p, group_leader, start_boottime);
	pc.cgroup_id = bpf_get_current_cgroup_id();
	pc.exec_ns = bpf_ktime_get_ns();
	pc.pid = tgid;
	pc.ppid = BPF_CORE_READ(p, real_parent, tgid);
	pc.uid = (__u32)bpf_get_current_uid_gid();
	pc.gid = (__u32)(bpf_get_current_uid_gid() >> 32);
	pc.netns_inum = BPF_CORE_READ(p, nsproxy, net_ns, ns.inum);

	bpf_get_current_comm(&pc.comm, sizeof(pc.comm));

	/* bprm->filename is the path as invoked. Process ARGUMENTS are
	 * deliberately NOT collected (PLAN.md §8.2, §24). */
	if (bprm)
		read_str(pc.filename, sizeof(pc.filename), BPF_CORE_READ(bprm, filename));

	if (bpf_map_update_elem(&process_state, &tgid, &pc, BPF_ANY) != 0)
		counter_inc(KUBELIUM_COUNTER_MAP_UPDATE_FAIL);

	struct kubelium_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		counter_inc(KUBELIUM_COUNTER_RINGBUF_RESERVE_FAIL);
		return 0;
	}

	__builtin_memset(e, 0, sizeof(*e));
	e->ktime_ns = pc.exec_ns;
	e->event_type = KUBELIUM_EVENT_PROC_EXEC;
	e->pid = tgid;
	e->tgid = tgid;
	e->ppid = pc.ppid;
	e->uid = pc.uid;
	e->gid = pc.gid;
	e->cgroup_id = pc.cgroup_id;
	e->start_boottime = pc.start_boottime;
	e->netns_inum = pc.netns_inum;
	__builtin_memcpy(e->data.proc.comm, pc.comm, sizeof(e->data.proc.comm));
	__builtin_memcpy(e->data.proc.filename, pc.filename, sizeof(e->data.proc.filename));

	bpf_ringbuf_submit(e, 0);
	counter_inc(KUBELIUM_COUNTER_EVENTS_SUBMITTED);

	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(kubelium_flw_process_exit, struct task_struct *p)
{
	struct kubelium_config *cfg;
	__u32 zero = 0;

	cfg = bpf_map_lookup_elem(&agent_config, &zero);
	if (KUBELIUM_DISABLED(cfg, collect_process))
		return 0;

	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(id >> 32);
	__u32 tid = (__u32)id;

	/* Emit only for the leader, matching the exec path. */
	if (tid != tgid)
		return 0;

	struct kubelium_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		counter_inc(KUBELIUM_COUNTER_RINGBUF_RESERVE_FAIL);
		return 0;
	}

	__builtin_memset(e, 0, sizeof(*e));
	e->ktime_ns = bpf_ktime_get_ns();
	e->event_type = KUBELIUM_EVENT_PROC_EXIT;
	e->pid = tgid;
	e->tgid = tgid;
	e->ppid = BPF_CORE_READ(p, real_parent, tgid);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->gid = (__u32)(bpf_get_current_uid_gid() >> 32);
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->start_boottime = BPF_CORE_READ(p, group_leader, start_boottime);
	e->netns_inum = BPF_CORE_READ(p, nsproxy, net_ns, ns.inum);
	bpf_get_current_comm(&e->data.proc.comm, sizeof(e->data.proc.comm));

	bpf_ringbuf_submit(e, 0);
	counter_inc(KUBELIUM_COUNTER_EVENTS_SUBMITTED);

	/*
	 * The process_state entry is deliberately NOT deleted here.
	 *
	 * Sockets opened by this process may still be mid-correlation, and a
	 * state transition can arrive after exit. Userspace decides when the
	 * identity may be expired, once pending correlation has completed or
	 * been safely transferred (PLAN.md §6.5). Deleting here would convert
	 * a resolvable late state event into a fabricated "unresolved" one.
	 */
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(kubelium_flw_process_fork, struct task_struct *parent, struct task_struct *child)
{
	struct kubelium_config *cfg;
	__u32 zero = 0;

	cfg = bpf_map_lookup_elem(&agent_config, &zero);
	if (KUBELIUM_DISABLED(cfg, collect_process))
		return 0;

	/* Only record forks that create a new process leader. A thread fork
	 * (CLONE_THREAD) keeps the parent's TGID and carries no new identity. */
	__u32 child_tgid = BPF_CORE_READ(child, tgid);
	__u32 child_pid = BPF_CORE_READ(child, pid);

	if (child_tgid != child_pid)
		return 0;

	struct kubelium_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		counter_inc(KUBELIUM_COUNTER_RINGBUF_RESERVE_FAIL);
		return 0;
	}

	__builtin_memset(e, 0, sizeof(*e));
	e->ktime_ns = bpf_ktime_get_ns();
	e->event_type = KUBELIUM_EVENT_PROC_FORK;
	e->pid = child_tgid;
	e->tgid = child_tgid;
	e->ppid = BPF_CORE_READ(parent, tgid);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->gid = (__u32)(bpf_get_current_uid_gid() >> 32);
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->start_boottime = BPF_CORE_READ(child, group_leader, start_boottime);
	e->netns_inum = BPF_CORE_READ(child, nsproxy, net_ns, ns.inum);
	bpf_get_current_comm(&e->data.proc.comm, sizeof(e->data.proc.comm));

	bpf_ringbuf_submit(e, 0);
	counter_inc(KUBELIUM_COUNTER_EVENTS_SUBMITTED);

	return 0;
}
