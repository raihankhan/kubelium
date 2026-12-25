# KUBELIUM Node Sensor — Implementation Plan

**Branch:** `worktree-node-sensor`
**Target:** `kind-production-lab` (3 nodes, kernel 6.12.76-linuxkit, arm64, containerd 2.3.1, k8s v1.36.1)
**Language:** Go 1.26.12 + C (CO-RE eBPF)
**Logger:** `github.com/rs/zerolog`
**Status:** Pre-implementation. All kernel assumptions empirically verified (see §2).

> **Deployment target is production cloud Kubernetes, not only the local kind cluster.**
> The local `kind-production-lab` (linuxkit 6.12, arm64) is a *development and CI* environment.
> Production targets are **amd64** nodes on older kernels. §2.10 records what this changes.
> Nothing may be designed around a single kernel or a single architecture.

This document supersedes `docs/PLAN.md` where the two disagree. `PLAN.md` was written before
verification; §2 records every place where verification contradicted it.

---

## 1. Goal

Deliver a production-grade, read-only eBPF node sensor, deployable as a Kubernetes DaemonSet, that
attributes network activity to processes, containers, and Kubernetes workloads, and emits normalized
JSON locally with no backend dependency.

Success criterion: **one sensor per eligible Linux node, reliably observing process-attributed
network activity, with all event loss measured and all degraded capabilities reported.**

---

## 2. Verified Kernel Findings (empirical, not assumed)

Every item below was proven by compiling a CO-RE object against the node's BTF, loading it into the
live kernel, attaching it, generating traffic, and reading the resulting maps.

### 2.1 Hook signatures — `PLAN.md` §6 is wrong for 6.12

| Hook | Verified signature | Note |
|---|---|---|
| `fentry/tcp_v4_connect` | `(struct sock *sk, struct sockaddr *uaddr, int addr_len) -> int` | as expected |
| `fentry/tcp_v6_connect` | `(struct sock *sk, struct sockaddr *uaddr, int addr_len) -> int` | as expected |
| `fexit/inet_csk_accept` | `(struct sock *sk, struct proto_accept_arg *arg) -> struct sock *` | **CHANGED in 6.12** |
| `tp_btf/inet_sock_set_state` | `(struct sock *sk, int oldstate, int newstate)` | **only 3 args after ctx** |
| `tp_btf/sched_process_exec` | `(struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)` | |
| `tp_btf/sched_process_exit` | `(struct task_struct *p)` | |
| `tp_btf/sched_process_fork` | `(struct task_struct *parent, struct task_struct *child)` | |
| `fentry/udp_send_skb` | `(struct sk_buff *skb, struct flowi4 *fl4, struct inet_cork *cork) -> int` | IPv4 UDP send |
| `fentry/udp_v6_send_skb` | `(struct sk_buff *skb, struct flowi6 *fl6, struct inet_cork *cork) -> int` | **IPv6 UDP send — verified** |
| `skb_consume_udp` | `(struct sock *sk, struct sk_buff *skb, int len)` | UDP receive side |
| `security_socket_connect` | `(struct socket *sock, struct sockaddr *address, int addrlen)` | LSM fallback |
| `udpv6_send_skb` | **NOT IN BTF** | superseded by `udp_v6_send_skb` |

`inet_csk_accept` on 6.12 takes `struct proto_accept_arg { int flags; int err; int is_empty; bool kern; }`.
The accepted socket is the **return value**. `PLAN.md` §6.2 assumed the older `(sk, int *err, bool *kern)`
form, which **fails verification**. Filter failed accepts with `arg->err != 0 || !ret`.

`tp_btf/inet_sock_set_state` exposes **4 BTF args** (leading `void *ctx` dropped by `BPF_PROG()`). Using
the 11-field raw-tracepoint field list as a `tp_btf` signature is rejected:
`func 'inet_sock_set_state' doesn't have 6-th argument`.

### 2.2 Byte-order traps (each cost real debugging time)

| Field | Order | Action |
|---|---|---|
| tracepoint `sport` / `dport` args | **host** | do **not** `bpf_ntohs()` |
| `sk->__sk_common.skc_dport` | **network** | **do** `bpf_ntohs()` |
| `sk->__sk_common.skc_num` (source port) | **host** | do **not** `bpf_ntohs()` |
| `skc_daddr` / `skc_rcv_saddr` | `__be32` | read as LE uint32 → `net.IP` |

Applying `bpf_ntohs()` to a tracepoint port produced `11033` instead of `6443`. Getting this wrong
silently corrupts every port in the output; there must be a unit test pinning each field's order.

### 2.3 Field availability — this dictates the event schema

- At `fentry/tcp_v4_connect` the sock is **empty**: `skc_daddr`, `skc_dport`, `skc_num`, `skc_rcv_saddr`
  are all `0`. The destination is available **only from the `uaddr` argument**. The source port is
  unknown. This confirms `PLAN.md` §6.1's warning and makes it mandatory, not advisory.
- At `tp_btf/inet_sock_set_state` the **full tuple** is available via CO-RE off `struct sock`:
  `skc_family`, `skc_num`, `skc_dport`, `skc_daddr`, `skc_rcv_saddr`, plus
  `skc_v6_daddr` / `skc_v6_rcv_saddr` (16 bytes) for IPv6.
- **`skc_num` (source port) is `0` at `TCP_CLOSE`.** It is only reliably non-zero around
  `SYN_RECV → ESTABLISHED`. **The source port must be captured at the ESTABLISHED transition, not at
  close.** This is the single most important correlation requirement in the design.
- IPv6: `BPF_CORE_READ_INTO(&buf, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8)`.

### 2.4 Verifier constraints

- `bpf_get_socket_cookie()` **requires a trusted `sock *`**. Reading `skb->sk` with `BPF_CORE_READ` /
  `bpf_probe_read_kernel` yields an untrusted **scalar** and is rejected:
  `R1 type=scalar expected=sock_common, sock, tcp_sock, xdp_sock, ptr_, trusted_ptr_`.
  **Fix: direct BTF deref `struct sock *sk = skb->sk;`** — accepted.
- `bpf_get_socket_cookie()` **works in `fentry`, `fexit`, and `tp_btf`** (43/43 records verified).
- `bpf_get_socket_cookie()` is **unavailable in a plain `tracepoint/...` (perf-event) program**:
  `program of this type cannot use helper bpf_get_socket_cookie#46`. `tp_btf` is required.
- `bpf_get_current_cgroup_id()` works in fentry / fexit / tp_btf.

### 2.5 `tp_btf` removes the tracefs dependency

A `tracepoint/...` (perf-event) program **fails to attach** when tracefs is unmounted:
`failed to determine tracepoint 'sock/inet_sock_set_state' perf event ID`.

`tp_btf/inet_sock_set_state` and `tp_btf/sched_process_*` attach with **no tracefs, no debugfs, no
bpffs, and no pinning**. This removes a host mount and a privilege from the DaemonSet. **Use only
`tp_btf` + `fentry`/`fexit` + `raw_tracepoint`. Do not use perf-event tracepoints.**

### 2.6 DNS payload extraction (17/17 records decoded correctly)

- `skb->transport_header` points at the **UDP header**, not the DNS header. **Add
  `sizeof(struct udphdr)`.** Without it the DNS header is garbage.
- CO-RE path, no hardcoded offsets:
  ```c
  unsigned char *head = skb->head;
  __u16 th = skb->transport_header;
  unsigned char *dns = head + th + sizeof(struct udphdr);
  bpf_probe_read_kernel(buf, 128, dns);
  ```
- Filter: `bpf_ntohs(BPF_CORE_READ(fl4, uli.ports.dport)) == 53`. **`flowi4` has no `fl4_dport`** —
  the port is at `uli.ports.dport`. For IPv6 the field is `fl6->uli.ports.dport`.
- Bound the read to ≤128 bytes to stay verifier-friendly.
- Verified against real cluster traffic: pod → `10.96.0.10:53`, qname `metadata.google.internal`.

### 2.6.1 IPv6 UDP — verified working

`udpv6_send_skb` is absent from BTF, but **`udp_v6_send_skb` is present, fentry-capable, and
symmetric with `udp_send_skb`**: `(sk_buff *skb, flowi6 *fl6, inet_cork *cork) -> int`.

Verified end-to-end with a purpose-built IPv6 UDP sender (`socket(AF_INET6, SOCK_DGRAM)` →
`sendto([::1]:19997)`): captured `family=10` (AF_INET6), `dport=19997`, `sport=61327`, correct PID and
cgroup. So **IPv6 UDP is fully supported** — no degraded capability, no extra hook path needed.

`flowi6` fields: `uli.ports.dport` (port, `__be16`), `daddr`/`saddr` are `struct in6_addr`
(read `.in6_u.u6_addr8`). For the socket side use
`sk->__sk_common.skc_v6_daddr` / `skc_v6_rcv_saddr`.

`udp_sendmsg` / `udpv6_sendmsg` `(struct sock *sk, struct msghdr *msg, size_t len)` are also
fentry-capable and give a **socket-first** entry point (no `skb->sk` indirection), useful as a
fallback if a kernel ever lacks `udp_send_skb`/`udp_v6_send_skb`.

### 2.7 Security context — measured minimum

| Capability set | Result |
|---|---|
| `BPF + PERFMON + SYS_RESOURCE` | load + attach **OK** |
| `BPF + PERFMON` | load + attach **OK** |
| `BPF` only | **FAILS** — `operation not permitted (MEMLOCK may be too low)` |

No `privileged`, no bpffs mount, no tracefs mount, no pinning required (cilium/ebpf holds fds).
`SYS_RESOURCE` is **not** needed on 6.12 (memcg accounting replaced `RLIMIT_MEMLOCK`) but **is** needed
on the 5.15 secondary target. Ship `BPF + PERFMON` and add `SYS_RESOURCE` conditionally, or ship all
three and document that `SYS_RESOURCE` exists only for pre-5.11 kernels.

### 2.8 Toolchain

- macOS Apple clang 21 has **no BPF target** → BPF must compile in a Linux container.
- Working recipe: `debian:trixie-slim` + `clang llvm libbpf-dev bpftool linux-libc-dev`
  → clang 19.1.7 (`bpf`/`bpfel`/`bpfeb`), bpftool v7.5.0, libbpf v1.5.
- `bpftool btf dump file vmlinux format c > vmlinux.h` for CO-RE headers.
- Node BTF at `/sys/kernel/btf/vmlinux` (~6.3 MB); read via `docker exec` (plain `docker cp` fails).
- Flags: `-target bpf -D__TARGET_ARCH_arm64` (arm64), `-D__TARGET_ARCH_x86` (amd64).
- All needed functions confirmed present in `available_filter_functions`: `tcp_v4_connect`,
  `tcp_v6_connect`, `inet_csk_accept`, `tcp_set_state`, `udp_send_skb`, `udp_queue_rcv_skb`,
  `skb_consume_udp`, `__udp_enqueue_schedule_skb`.

### 2.9 Verified cilium/ebpf v0.22.0 API surface

Compile-verified: `ebpf.Tracing`, `ebpf.RawTracepoint`, `ebpf.AttachTraceFEntry`,
`ebpf.AttachTraceFExit`, `ebpf.AttachTraceRawTp`, `ebpf.RingBuf`, `ebpf.LRUHash`,
`ebpf.PerCPUArray`, `ebpf.Array`, `ebpf.Hash`, `link.AttachTracing`, `link.AttachRawTracepoint`,
`link.Kprobe(symbol, prog, opts)`, `ringbuf.NewReader`, `btf.LoadKernelSpec`,
`features.HaveProgramType`, `features.HaveMapType`, `features.HaveBoundedLoops`,
`features.LinuxVersionCode`, `ebpf.ErrNotSupported`.

Note: there is **no `ebpf.HaveProgramType`** — capability probing lives in `features`.
Helper constants verified: `asm.FnGetSocketCookie`, `asm.FnGetCurrentCgroupId`,
`asm.FnGetCurrentPidTgid`, `asm.FnProbeReadKernel`, `asm.FnKtimeGetNs`, `asm.FnRingbufReserve`.

### 2.10 Process start identity — verified ABI

PID-reuse validation needs kernel and userspace to agree on process start time.

- `/proc/<pid>/stat` field 22 (`starttime`) is in **clock ticks** (`USER_HZ`, normally 100).
- It matches **`task_struct->group_leader->start_boottime`** (nanoseconds), **not** `start_time`.
  Verified: kernel `start_boottime = 2960837837556` ns ↔ `/proc/17/stat` field 22 = `296083` ticks
  (×10 ms = 2960.837 s). `start_time` differs by a few hundred ns (it excludes suspend time).
- Conversion: `procfs_ticks = start_boottime_ns / (1e9 / USER_HZ)`. Read `USER_HZ` at runtime via
  `sysconf(_SC_CLK_TCK)` — never hardcode 100, since some architectures differ.
- Must read **`group_leader->start_boottime`**, not `p->start_boottime`, so a thread and its process
  leader resolve to the same identity.

### 2.11 PID namespaces — `hostPID: true` is mandatory

Verified: a BPF program attached on the host reports **init-namespace PIDs** (`16647`), while a
process inside a container's PID namespace sees the same process as `17`.

- `bpf_get_current_pid_tgid()` always returns **init-namespace** values.
- The sensor therefore **must** run with `hostPID: true` and read `/host/proc`, so `/host/proc/<pid>`
  matches the PID the kernel reported. Without `hostPID`, every process lookup fails.
- Container-internal PIDs are not usable as a join key; use `(init_pid, start_boottime)`.
- For Pod attribution, join on **cgroup ID** and **container ID from the cgroup path**, never on PID.

### 2.12 Production cloud kernel portability

The local cluster is linuxkit 6.12 / arm64. Production cloud fleets are predominantly **amd64** and
older. All probe programs were verified to compile cleanly for `-D__TARGET_ARCH_x86` (0 errors), but
compile-time is not load-time — the following must be handled at **runtime**, per node.

Representative production kernels:

| Platform | Kernel | Notes |
|---|---|---|
| EKS AL2023 | 6.1 | primary target |
| EKS AL2 | 5.10 | `inet_csk_accept` has the **old** `(sk, int*, bool*)` signature |
| GKE COS | 5.15 / 6.1 | check `CONFIG_DEBUG_INFO_BTF` is enabled |
| AKS | 5.15 / 6.8 | Ubuntu-based |
| Bottlerocket | 6.1 | BTF present |

Consequences, all mandatory:

1. **`inet_csk_accept` signature changed in 6.12.** A single CO-RE program cannot satisfy both the
   5.10/5.15 form `(struct sock *sk, int *err, bool *kern)` and the 6.12 form
   `(struct sock *sk, struct proto_accept_arg *arg)` — `BPF_PROG` argument lists are fixed at compile
   time. **Ship two programs** — `kubelium_flw_accept_v5` and `kubelium_flw_accept_v6` — and select at
   runtime by probing BTF for `struct proto_accept_arg`, attaching exactly one. Never attach both.
2. **Every hook is probed, never assumed.** Use `features.HaveProgramType`, `features.HaveMapType`,
   `features.HaveProgramHelper` and `btf.LoadKernelSpec`. Probe specifically: `ebpf.Tracing`
   (fentry/fexit/tp_btf), `ebpf.RawTracepoint`, `ebpf.RingBuf`, `asm.FnGetSocketCookie` **per program
   type**, `asm.FnGetCurrentCgroupId`, `asm.FnRingbufReserve`, `features.HaveBoundedLoops`.
3. **Degrade explicitly, never silently** (`PLAN.md` §27.11). TCP connect fallback ladder:
   `fentry/tcp_v4_connect` → `kprobe/tcp_v4_connect` → `cgroup/connect4`. Each rung records the
   attribution or endpoint detail it loses, surfaced in `kubelium status` and metrics.
4. **`SYS_RESOURCE` is required on pre-5.11 kernels** (memcg accounting replaced `RLIMIT_MEMLOCK`).
   Ship it always (§11 decision 3).
5. **BTF is not universal.** If `/sys/kernel/btf/vmlinux` is absent (hardened or minimal images),
   CO-RE relocation fails. Detect at startup, report `BTFAvailable: false` with the reason, and fail
   closed for affected features rather than crashing or mis-attributing.
6. **arm64 and amd64 are tested independently** — different `__TARGET_ARCH`, instruction constraints
   and verifier behaviour. The 5.15 and 6.1 matrix rows are primary, not optional.
7. **§5.3 pins must be re-verified each release** — transitive CVEs differ by version.

**Per-node capability record.** At startup the sensor writes a machine-readable record (kernel
release, arch, BTF, each probe result, each chosen fallback rung) exposed via `kubelium capabilities`
and the metrics endpoint. This is what makes a heterogeneous fleet auditable: an operator must be able
to see, per node, exactly which hook and which fallback rung is in use.

---

## 3. Architecture

```text
                        KUBELIUM SENSOR (DaemonSet)
                                   |
                      Capability Probe (features.*)
                                   |
                             BPF Loader (cilium/ebpf)
                                   |
        +-------------+------------+-------------+---------------+
        |             |            |             |               |
   fentry/        fexit/       tp_btf/       tp_btf/        fentry/
 tcp_v4|v6_    inet_csk_    inet_sock_     sched_process_  udp_send_
  connect        accept      set_state     exec|exit|fork     skb
        |             |            |             |               |
        +-------------+------------+-------------+---------------+
                                   |
                     Kernel maps (LRU)  +  ring buffer
                                   |
                          Ring Buffer Reader
                                   |
                            Event Decoder
                                   |
                        Socket Correlator (cookie)
                                   |
             +---------------------+---------------------+
             |                     |                     |
      Process Resolver      Container Resolver    Network Enrichment
        (procfs)             (cgroup v2)          (tuple, DNS)
             |                     |                     |
             +---------------------+---------------------+
                                   |
                    Kubernetes Cache (node-scoped informer)
                                   |
                          Flow Aggregator (bounded)
                                   |
                    +--------------+--------------+
                    |                             |
            JSONL / stdout              Unix socket HTTP API
                                                  |
                                        `kubelium flows|status`
```

### 3.1 Correlation key

**Socket cookie** (`bpf_get_socket_cookie`) is available in all three TCP hooks (fentry connect, fexit
accept, tp_btf state) — verified. It is the primary correlation key.

Consequences to handle explicitly:
- Sockets created **before** the sensor started have no connect/accept record. State events for them
  resolve to `unresolved`, never to a fabricated identity.
- Cookie values are **never exported** as external identifiers (`PLAN.md` §6.4). They are kernel-side
  correlation keys only; userspace maps them to an opaque, per-boot, monotonic flow ID.
- Never use a 5-tuple as a globally unique key (`PLAN.md` §6.4).

### 3.2 Kernel maps

| Map | Type | Key | Value | Max entries | Purpose |
|---|---|---|---|---|---|
| `events` | ring buffer | — | `struct event` | 8 MiB | kernel → userspace |
| `active_sockets` | LRU hash | `u64` cookie | `struct sock_ctx` | 65536 | socket correlation |
| `process_state` | LRU hash | `u64` pid<<32\|start_time | `struct proc_ctx` | 16384 | process identity |
| `agent_counters` | per-CPU array | `u32` index | `u64` | 32 | loss + event counters |
| `agent_config` | array | `u32` | `struct config` | 1 | runtime collection flags |

Every map size is documented and surfaced via `kubelium status` (capacity, entries, insert/update
failures). **LRU eviction is a correctness event, not a detail** — it silently drops attribution, so
eviction and correlation-miss counters must be exported.

### 3.3 Kernel event types

Fixed-width, binary, no strings beyond bounded `comm`:

```c
enum event_type {
    EVENT_TCP_CONNECT = 1,   /* attempt, from fentry + uaddr */
    EVENT_TCP_ACCEPT  = 2,   /* accepted socket, from fexit ret */
    EVENT_TCP_STATE   = 3,   /* lifecycle transition */
    EVENT_PROC_EXEC   = 4,
    EVENT_PROC_EXIT   = 5,
    EVENT_PROC_FORK   = 6,
    EVENT_UDP_SEND    = 7,
    EVENT_DNS         = 8,
};
```

`struct event` carries: `type`, `ktime_ns`, `pid`, `tgid`, `uid`, `gid`, `cgroup_id`, `cookie`,
`netns_inum`, `af` (AF_INET/AF_INET6), `sport`, `dport`, `saddr[16]`, `daddr[16]`, `old_state`,
`new_state`, `ret` (connect/accept result), `comm[16]`, and a type-specific union (exec filename
`[64]`, DNS qname `[64]` + qtype + rcode).

All userspace decoding must be bounds-checked; a malformed record is counted and discarded, never
trusted.

---

## 4. Repository Layout

```text
kubelium/
+-- cmd/kubelium/            main.go root.go run.go flows.go status.go
|                            capabilities.go debug.go version.go
+-- internal/
|   +-- agent/               agent.go lifecycle.go
|   +-- bpf/                 loader.go attach.go capability.go maps.go
|   |   +-- gen/             bpf2go output (generated, committed)
|   +-- events/              types.go decoder.go normalize.go
|   +-- process/             tracker.go procfs.go identity.go
|   +-- container/           cgroup.go resolver.go
|   +-- kubernetes/          cache.go pod.go workload.go service.go
|   +-- network/             tuple.go tcp.go udp.go dns.go correlation.go
|   +-- flow/                aggregator.go table.go lifecycle.go
|   +-- exporter/            jsonl.go stdout.go socket.go
|   +-- health/              metrics.go status.go
|   +-- config/              config.go
+-- bpf/
|   +-- headers/vmlinux.h    (generated from node BTF)
|   +-- common.h events.h maps.h
|   +-- connect.bpf.c accept.bpf.c state.bpf.c
|   +-- process.bpf.c udp.bpf.c dns.bpf.c
+-- deploy/helm/kubelium-sensor/
|   +-- Chart.yaml values.yaml
|   +-- templates/  daemonset.yaml serviceaccount.yaml
|                   clusterrole.yaml clusterrolebinding.yaml
|                   configmap.yaml
+-- tests/{unit,integration,ebpf,fixtures}
+-- build/{Dockerfile,Dockerfile.bpf,Makefile}
+-- docs/  PLAN.md PRD.md IMPLEMENTATION_PLAN.md
|          architecture.md kernel-compatibility.md event-schema.md
|          security.md troubleshooting.md
+-- go.mod Makefile README.md
```

---

## 5. Dependencies (latest, with rationale)

| Module | Version | Why |
|---|---|---|
| **Go toolchain** | **go1.26.12** | see §5.3 — newest scannable toolchain |
| `github.com/cilium/ebpf` | v0.22.0 | sole eBPF library; `PLAN.md` §2 forbids adding libbpfgo |
| `github.com/rs/zerolog` | v1.35.1 | required logger; zero-alloc, no reflection |
| `k8s.io/client-go` | **v0.31.14** | see §5.1 — floor of the 1.31–1.38 range |
| `k8s.io/api` / `apimachinery` | v0.31.x | matched to client-go |
| `github.com/spf13/cobra` | v1.10.2 | CLI |
| `github.com/prometheus/client_golang` | v1.25.0 | metrics |
| `golang.org/x/sys` | v0.51.0 | syscall/unix |
| `golang.org/x/net` | **v0.65.0** | **must be pinned explicitly** — see §5.3 |
| `github.com/stretchr/testify` | v1.12.1 | tests |
| `sigs.k8s.io/yaml` | v1.6.0 | config parsing |

### 5.3 Verified vulnerability-clean dependency set

`govulncheck` reports **"No vulnerabilities found."** for exactly the pins above, verified
2026-12-23 against a build that imports every dependency. This is the concrete evidence behind the
"no critical/high/exploitable vulnerabilities" requirement.

Two non-obvious constraints:

- **`golang.org/x/net` must be pinned to v0.65.0.** `client-go v0.31.14` and
  `prometheus/client_golang v1.25.0` transitively pull `x/net v0.59.0`, which carries
  GO-2026-6603/6608/6611/6612/6617/7052. An explicit `go get golang.org/x/net@v0.65.0` clears all of
  them. Without the pin the scan reports 10 vulnerabilities.
- **Go toolchain is go1.26.12, not go1.27.x.** go1.27.x exists, but `govulncheck`'s type-checker
  cannot parse the go1.27 standard library — it fails with `generic method requires go1.27 or later`
  and `new("NewConnContextKey") requires go1.26 or later`. This is a tooling limitation, not a code
  problem. go1.26.12 is the newest toolchain that both has all stdlib CVEs fixed **and** can actually
  be scanned. Revisit when govulncheck gains 1.27 support. (Scanning a 1.27 build is impossible today,
  so "latest Go" would mean shipping unscannable code.)

Known trap: a bare `go mod tidy` silently upgrades `client-go` to v0.38.0, which requires
go >= 1.27.0 and breaks the go1.26.12 build. Always pin `client-go` explicitly and verify with
`go list -m` after `tidy`.

### 5.1 Kubernetes client — interface-based, supports 1.31–1.38

**Requirement:** the sensor must work against cluster versions **1.31 through 1.38**.

Design: **all Kubernetes access goes through a narrow internal interface** that the rest of the sensor
depends on. No `client-go` type leaks past `internal/kubernetes`. This makes the supported range a
deliberate contract rather than an accident of a dependency version.

```go
// internal/kubernetes/client.go
type Client interface {
    Pods(ctx context.Context, nodeName string) (PodWatcher, error)   // node-scoped informer
    Services(ctx context.Context) (ServiceWatcher, error)
    EndpointSlices(ctx context.Context) (EndpointSliceWatcher, error)
    Workloads(ctx context.Context) (WorkloadWatcher, error)
    ServerVersion(ctx context.Context) (string, error)
}
```

Implementation: one `client-go` version compiled in, pinned to the **floor** of the supported range
(**v0.31.14**, i.e. k8s 1.31). Rationale: a newer client against an older server is the failure
direction that matters (the new client may request APIs/fields the old server lacks), whereas an older
client against a newer server is the direction Kubernetes explicitly supports for reads. Pinning at the
floor means the 1.31 server is fully supported and 1.32–1.38 are read-compatible by construction.

`client-go` maps 1:1 to Kubernetes minors:
1.31→v0.31.14, 1.32→v0.32.13, 1.33→v0.33.13, 1.34→v0.34.13, 1.35→v0.35.12, 1.36→v0.36.8,
1.37→v0.37.4, 1.38→v0.38.0. Note v0.38.0 requires go >= 1.27.0, so it is incompatible with the
go1.26.12 toolchain chosen in §5.3 — another reason to pin at the floor.

Range-safety rules that keep 1.31→1.38 green:
- Read only **stable, long-lived APIs**: core `v1` Pods/Services, `discovery.k8s.io/v1`
  EndpointSlices, `apps/v1`, `batch/v1`. No alpha/beta groups, no version-dependent field selection.
- Tolerate **absent fields**: every accessor treats a missing field as empty, never as an error.
  (`PodStatus.ContainerStatuses` may lack `ImageID` on some runtimes; `EndpointSlice` may be
  `IPv6`/`IPv4`/`DualStack`.)
- No `WatchList` / streaming-list features introduced after 1.31; plain list+watch with
  `fieldSelector` on `spec.nodeName`.
- On startup, `ServerVersion()` is recorded and logged; an out-of-range version is a **warning**, not
  a failure — the sensor still collects from the kernel.
- A fake/in-memory `Client` implementation exists for unit tests, so no test requires a live API.

This satisfies the user's requirement directly: **interface-based client, 1.31–1.38 supported.**

### 5.2 No containerd client dependency

`PLAN.md` §9 explicitly permits deriving container ID from cgroup metadata without a runtime socket.
Container name/image/digest are available from the Pod's `status.containerStatuses` in the
node-scoped Pod informer — **no containerd gRPC client, no runtime socket mount, no extra privilege.**
This removes a large dependency tree and an attack surface. A `ContainerResolver` interface stays in
place so a runtime-backed implementation can be added later behind a build tag.

---

## 6. Security Boundaries

This is a security sensor on a multi-tenant node. Boundaries are explicit.

### 6.1 Privilege boundary

- **No `privileged`.** `capabilities.drop: [ALL]`, `add: [BPF, PERFMON, SYS_RESOURCE]`.
- `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `runAsUser: 0` (required for
  BPF load on the tested kernel; validated in §2.7).
- **No bpffs mount. No tracefs/debugfs mount.** Achieved by using `tp_btf` (§2.5) and cilium/ebpf
  fd-based program lifetime.
- Host mounts, all `readOnly: true`: `/proc` → `/host/proc`, `/sys/fs/cgroup`, `/sys/kernel/btf`.
- `hostPID: true` — required to read every process's `/host/proc/<pid>`.
- Writable `emptyDir` only at `/var/run/kubelium` (unix socket). Nothing else writable.

### 6.2 Data boundary — what is never collected

- **No packet payloads.** The only bytes read from a packet are a bounded DNS header (≤128 bytes) for
  qname/qtype/rcode parsing. Nothing else.
- **No process arguments** by default (`process.arguments: false`).
- **No TLS keys, no HTTP bodies, no arbitrary strings.**
- DNS qnames are attacker-influenced data: bound length, validate label structure, reject compression
  loops, and never emit unvalidated bytes to logs.
- Kernel pointers are **never** exported. `cookie` is remapped to an opaque per-boot flow ID.
- PIDs, Pod UIDs, IPs, container IDs are **never** Prometheus labels (unbounded cardinality).

### 6.3 Trust boundary

- Everything from the kernel is treated as untrusted input: fixed-size structs, bounds-checked
  decoding, malformed records counted and dropped.
- Everything from procfs is validated: `/proc/<pid>/stat` parsed with a **right-to-left** scan for the
  closing paren of `comm` (it can contain spaces and parens — `PLAN.md` §8.1). Start time is read
  **before and after** metadata collection to detect PID reuse.
- Kubernetes API objects are untrusted: no label/annotation value is used as a code path, a metric
  label, or an unbounded field.
- RBAC is **read-only**, `get/list/watch` only. No write verbs, no secrets, no `pods/exec`.
- The unix socket is `0600`, container-local, and exposes read-only endpoints only.

### 6.4 Supply chain

- BPF objects compiled in a pinned toolchain image; `vmlinux.h` generated from a pinned BTF.
- Signed images, SBOM, vulnerability scan in CI (`PLAN.md` §25).
- `govulncheck` in CI; no dependency added without a documented purpose (`PLAN.md` §27.17).

---

## 7. Implementation Phases

Each phase is independently verifiable and ends with a working artifact.

### Phase 1 — Foundation + TCP connect (M1 + minimal M2)

Deliver: Go module, BPF build container, `bpf2go` wiring, capability probe, config, zerolog setup,
CLI skeleton, `connect.bpf.c` + `process.bpf.c`, ring buffer, decoder, JSONL stdout.

Acceptance:
- `make generate && make build` succeed for `linux/arm64` and `linux/amd64`.
- `kubelium capabilities` reports BTF, ring buffer, fentry, tp_btf, kernel release, arch.
- `kubelium run` attaches `kubelium_flw_connect` and `kubelium_flw_process` and prints the
  `PLAN.md` §28 banner.
- Outbound connects appear with destination from `uaddr`, PID, and executable.
- Ring-buffer loss counters increment and are visible.
- Unit tests pin the byte-order table from §2.2.

### Phase 2 — Accept + lifecycle + correlation (M3)

Deliver: `accept.bpf.c` with **both** `kubelium_flw_accept_v5` and `kubelium_flw_accept_v6`
(runtime-selected by BTF probe, §2.12.1), `state.bpf.c` (`tp_btf`), `active_sockets` map,
socket correlator, flow table keyed on `(boot_id, cookie, generation)`.

Acceptance:
- Inbound accepted connections observed with correct local/remote endpoints.
- Exactly one accept program attached; selection logic covered by a test.
- **Source port captured at ESTABLISHED**, not at close (§2.3) — explicit test.
- State events for unknown sockets resolve to `unresolved`, never a fabricated process.
- Reused 5-tuples do not corrupt prior flow records.
- Failed connects are distinguishable from established ones.

### Phase 3 — Process + container attribution (M4 + M5)

Deliver: procfs resolver with start-time validation against
`group_leader->start_boottime` (§2.10), cgroup v2 parser, container ID extraction,
Kubernetes-sourced container name/image.

Acceptance:
- PID reuse handled via `(init_pid, start_boottime)`; `USER_HZ` read at runtime, not hardcoded.
- `hostPID: true` join correctness asserted (§2.11) — `/host/proc/<pid>` matches the kernel PID.
- Process exit does not destroy live socket attribution.
- Host vs container processes distinguished.
- Unsupported cgroup layouts yield `partial`, never wrong attribution.

### Phase 4 — Kubernetes attribution (M6)

Deliver: node-scoped Pod informer (`fieldSelector: spec.nodeName=<node>`), Pod UID index, container
status index, owner-chain resolution (Pod → ReplicaSet → Deployment; StatefulSet; DaemonSet;
Job → CronJob), Service/EndpointSlice maps with historical retention.

Acceptance:
- No full-cluster Pod watch (node-scoped, asserted in a test).
- IP reuse does not misattribute.
- Original socket destination preserved separately from inferred Service identity.
- Collection continues during API server outage from cache.

### Phase 5 — UDP + DNS (M7)

Deliver: `udp.bpf.c` (`fentry/udp_send_skb` + `fentry/udp_v6_send_skb`), `dns.bpf.c` with the verified
`transport_header + sizeof(struct udphdr)` path, bounded parser, windowed UDP aggregation.

Acceptance:
- UDP is not modelled as TCP connections.
- **Both IPv4 and IPv6 UDP** observed (`family=2` and `family=10`), verified against real traffic.
- DNS qname/qtype/rcode parsed; 17/17-style validation suite passes.
- Truncated/malformed/compression-loop packets handled safely and counted.

### Phase 6 — DaemonSet, metrics, hardening (M8)

Deliver: Helm chart, image, RBAC, security context, Prometheus metrics, health probes,
`kubelium flows|status|capabilities|debug`, docs.

Acceptance:
- 3/3 `kind-production-lab` nodes Running, no restarts.
- New node receives a sensor automatically.
- Sensor restart recovers cleanly; loss counters reset and are reported.
- Degraded capability is visible in `kubelium status` and in metrics.
- `trivy`/`govulncheck` report no critical/high/exploitable findings.

---

## 8. CLI Contract

```bash
kubelium run --config=/etc/kubelium/config.yaml   # daemon
kubelium flows            [--json] [--watch]      # via unix socket
kubelium status
kubelium capabilities
kubelium version
kubelium debug ebpf | identity | maps
```

`flows`/`status`/`capabilities`/`debug` read from the daemon over a `0600` unix socket at
`/var/run/kubelium/kubelium.sock` (read-only HTTP). They degrade with a clear message when the daemon
is absent.

---

## 9. Testing Strategy

**Unit** (no kernel): byte-order table (§2.2), tuple decode v4/v6, TCP state map, `/proc/stat`
parsing with adversarial `comm`, cgroup v2 parsing, container ID extraction, DNS parser
(valid/truncated/compression-loop/oversized), flow expiry, PID-reuse, event bounds checks.

**eBPF** (privileged container against the live kernel — the method used in §2): each program loads,
attaches, and produces correct records for generated traffic. This is the gate that catches verifier
and byte-order regressions.

**Integration** (`kind-production-lab`): the 10 required traffic patterns from `PLAN.md` §21 —
Pod→Pod, Pod→Service, Pod→external, external→Pod, host→Pod, host→external, Pod→DNS,
Pod→database Service, cross-namespace, UDP.

**Reliability**: sensor restart under traffic, process restart, Pod delete/recreate, Pod IP reuse,
containerd restart, API outage, ring-buffer saturation, userspace cache exhaustion, exporter failure.

**Kernel matrix** — each row must be exercised on **real nodes**, not only kind (`PLAN.md` §21,
§2.12). The local cluster covers only linuxkit 6.12/arm64, so it is **insufficient** to establish
portability:

| Kernel | Arch | Priority |
|---|---|---|
| 5.10 (EKS AL2) | amd64 | secondary — old `inet_csk_accept` signature |
| 5.15 | amd64 | **primary** |
| 6.1 | amd64 + arm64 | **primary** |
| 6.6 | amd64 | primary |
| 6.8 (AKS) | amd64 | primary |
| 6.12 (linuxkit) | arm64 | CI / regression (local kind) |

**Performance**: CPU < 5% of one core at 1,000 new TCP conn/s; memory < 150 MB; no unbounded map or
cache growth.

---

## 10. Known Limitations (documented, not hidden)

1. **TCP DNS** is out of scope for the initial DNS program (UDP DNS only); UDP DNS is verified.
2. **Pre-existing sockets** (created before sensor start) have no connect/accept record → `unresolved`.
3. **Source port at close** is unavailable (§2.3); captured at ESTABLISHED.
4. `SYS_RESOURCE` is unnecessary on 6.12 but shipped for pre-5.11 kernels.
5. Kernel support is decided by **runtime feature probes**, never by version-string comparison.
6. cgroup v1 is not supported (cgroup v2 only).
7. `govulncheck` cannot currently scan a go1.27 build (tooling limitation, §5.3); the project is
   pinned to go1.26.12 so it can be scanned.
8. IPv6 UDP **is** supported via `fentry/udp_v6_send_skb` (§2.6.1) — not a limitation.
9. **`inet_csk_accept` has NO fallback for pre-6.12 kernels.** Three options were tested and
   rejected on evidence: a pre-6.12 fexit variant (signature unverifiable here, and a wrong guess
   fails the *entire* object load), kretprobe (needs `PT_REGS_RC`, an architecture-specific
   `pt_regs` field that a single `vmlinux.h` cannot satisfy), and `security_socket_accept`
   (signature-stable, but `newsock->sk` reads back NULL). On a pre-6.12 kernel `tcp.accept` is
   reported **unavailable with a reason** and the rest of the sensor runs. See `bpf/accept.h`.
10. **amd64 is UNVERIFIED and cannot be verified on this machine.** The local environment is
    linuxkit 6.12 / arm64. Containers share the host kernel, so an `--platform linux/amd64`
    container still runs on the arm64 kernel — verified: `uname -r` reports
    `6.12.76-linuxkit` and its BTF has the arm64 `pt_regs` shape. Real amd64 testing requires
    QEMU, a cloud node, or an amd64 host. **No production-readiness claim may be made for amd64
    until it runs on a real amd64 kernel** (`PLAN.md` §27.18).
11. **`vmlinux.h` is architecture-specific.** It is generated from a real kernel's BTF, so an
    arm64-derived header cannot build for amd64 (`no member named 'ax' in 'struct pt_regs'`).
    A per-architecture header is required before amd64 support can be claimed. The current
    `bpf/headers/vmlinux.h` is arm64-derived.
12. **No BTF ⇒ no CO-RE.** Nodes without `/sys/kernel/btf/vmlinux` cannot run the sensor's kernel
    programs; this is reported, not worked around.
13. Kernel **5.10 (EKS AL2)** is a secondary target and may lose `tp_btf`-dependent features if
    tracepoint BTF is absent.

---

## 11. Resolved Decisions

All four open decisions were confirmed by the user:

| # | Decision | Choice |
|---|---|---|
| 1 | Kubernetes client | **Interface-based, supporting 1.31–1.38.** Pinned at floor `client-go v0.31.14`; all access behind an internal `Client` interface (§5.1) |
| 2 | Container identity | **No containerd client.** Cgroup + Pod `containerStatuses`; `ContainerResolver` interface retained for a future runtime-backed impl (§5.2) |
| 3 | `SYS_RESOURCE` | **Always include.** `BPF` + `PERFMON` + `SYS_RESOURCE`; needed for the 5.15 secondary target even though 6.12 does not require it |
| 4 | IPv6 UDP | **Add extra hook path.** `fentry/udp_v6_send_skb` — **verified working** (§2.6.1), so IPv6 UDP is fully supported, not degraded |
| 5 | Go version | **Latest scannable: go1.26.12.** go1.27.x cannot be scanned by govulncheck today (§5.3) |

---

## 12. Definition of Done

All 15 acceptance criteria from `PLAN.md` §26, plus:

- 3/3 nodes running in `kind-production-lab` with no restarts.
- Every hook signature matches §2.1; every byte-order rule matches §2.2.
- No `privileged`, no bpffs, no tracefs; `drop: [ALL]` + `BPF`,`PERFMON`,`SYS_RESOURCE`.
- All event loss measurable and exported.
- No critical/high/exploitable vulnerabilities.
- Docs updated for every material architectural change.
