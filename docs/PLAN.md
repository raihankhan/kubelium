

# KUBELIUM
## Node Sensor Implementation Plan

**Document:** PLAN.md  
**Component:** KUBELIUM Node Sensor  
**Version:** 1.0  
**Status:** Implementation specification  
**Language:** Go + C  
**eBPF library:** cilium/ebpf  
**Deployment:** Kubernetes DaemonSet  
**Initial operating mode:** Read-only network observation

---

# 1. Objective

Build a production-grade Linux node sensor capable of collecting network communication information directly from kernel eBPF programs.

The sensor must run on every eligible Kubernetes worker node and identify:

- Outbound TCP connection attempts.
- Inbound accepted TCP connections.
- TCP socket lifecycle.
- UDP communication observations.
- Process identity.
- Executable paths.
- Cgroup information.
- Container identity.
- Kubernetes Pod identity.
- Source and destination endpoints.

The initial release must work without any backend dependency.

The sensor must provide local machine-readable output:

```bash
kubelium flows
kubelium flows --json
kubelium status
kubelium capabilities
kubelium version
```

The first success criterion is:

**Deploy KUBELIUM as a DaemonSet and reliably observe process-attributed network activity from every eligible Kubernetes worker node.**

# 2. Technical Decisions

| Area | Decision |
|---|---|
| Main language | Go |
| Kernel programs | C |
| eBPF library | github.com/cilium/ebpf |
| BPF compilation | bpf2go |
| Kernel portability | BTF + CO-RE |
| Event transport | BPF ring buffer |
| Process tracking | Tracepoints |
| TCP connect | fentry with fallback |
| TCP accept | fexit with fallback |
| TCP lifecycle | inet_sock_set_state tracepoint |
| UDP | Socket and syscall observation |
| Identity | procfs + cgroup + CRI metadata |
| Container runtime | containerd initially |
| Kubernetes metadata | Shared informer controller |
| Output | JSONL and structured logs |
| Deployment | DaemonSet |
| Architecture | amd64 and arm64 |

Use one eBPF library throughout the project. Do not introduce libbpfgo alongside cilium/ebpf.

# 3. Critical Design Principles

## 3.1 Collection and enrichment are separate

The kernel is responsible for capturing facts available at the hook.

Go userspace is responsible for:

- Process lookup.
- Executable resolution.
- Container identification.
- Pod identification.
- Workload enrichment.
- Event normalization.
- Aggregation.
- Output.

Never perform Kubernetes API operations from eBPF.

## 3.2 Kernel events are not complete flows

A connect event is not proof that a connection succeeded.

An accepted connection is not the same event as an outbound connection.

A TCP state transition may occur in a different execution context from the process that created the socket.

The implementation must correlate observations rather than assume one event contains all the required information.

## 3.3 Process identity must survive PID reuse

Use:

```text
host_id
pid_namespace_id
tgid
process_start_time
```

PID alone is not sufficient.

## 3.4 Identity must be confidence-aware

Support:

```text
resolved
partial
unresolved
ambiguous
```

Never assign a Pod to an event solely because an IP address matches if multiple historical candidates exist.

## 3.5 Initial release is observation-only

No:

- Packet dropping.
- Socket destruction.
- Firewall modification.
- Traffic redirection.
- Network policy enforcement.

All initial BPF programs must be read-only.

# 4. Repository Structure

Create the following structure.

```text
kubelium/
|
+-- cmd/
|   |
|   +-- kubelium/
|       +-- main.go
|       +-- root.go
|       +-- flows.go
|       +-- status.go
|       +-- capabilities.go
|
+-- internal/
|   |
|   +-- agent/
|   |   +-- agent.go
|   |   +-- lifecycle.go
|   |
|   +-- ebpf/
|   |   +-- loader/
|   |   +-- programs/
|   |   +-- maps/
|   |   +-- capability/
|   |   +-- attachments/
|   |
|   +-- events/
|   |   +-- types.go
|   |   +-- decoder.go
|   |   +-- normalize.go
|   |
|   +-- process/
|   |   +-- tracker.go
|   |   +-- procfs.go
|   |   +-- identity.go
|   |
|   +-- container/
|   |   +-- resolver.go
|   |   +-- cgroup.go
|   |   +-- containerd.go
|   |
|   +-- kubernetes/
|   |   +-- metadata.go
|   |   +-- pod.go
|   |   +-- workload.go
|   |   +-- service.go
|   |   +-- endpoints.go
|   |
|   +-- network/
|   |   +-- socket.go
|   |   +-- tcp.go
|   |   +-- udp.go
|   |   +-- dns.go
|   |   +-- correlation.go
|   |
|   +-- flow/
|   |   +-- aggregator.go
|   |   +-- lifecycle.go
|   |   +-- table.go
|   |
|   +-- exporter/
|   |   +-- jsonl.go
|   |   +-- stdout.go
|   |
|   +-- health/
|   |   +-- metrics.go
|   |   +-- status.go
|   |
|   +-- config/
|       +-- config.go
|
+-- bpf/
|   |
|   +-- headers/
|   |
|   +-- connect.bpf.c
|   +-- accept.bpf.c
|   +-- tcp_state.bpf.c
|   +-- process.bpf.c
|   +-- udp.bpf.c
|   +-- dns.bpf.c
|   |
|   +-- common.h
|   +-- events.h
|   +-- maps.h
|
+-- deploy/
|   +-- helm/
|       +-- kubelium-sensor/
|           +-- Chart.yaml
|           +-- values.yaml
|           +-- templates/
|               +-- daemonset.yaml
|               +-- serviceaccount.yaml
|               +-- clusterrole.yaml
|               +-- clusterrolebinding.yaml
|               +-- configmap.yaml
|
+-- tests/
|   +-- unit/
|   +-- integration/
|   +-- ebpf/
|   +-- kubernetes/
|   +-- performance/
|   +-- fixtures/
|
+-- build/
|   +-- Dockerfile
|   +-- Dockerfile.bpf
|   +-- Makefile
|
+-- docs/
|   +-- architecture.md
|   +-- kernel-compatibility.md
|   +-- event-schema.md
|   +-- troubleshooting.md
|
+-- go.mod
+-- Makefile
+-- README.md
```

# 5. Sensor Execution Architecture

```text
               KUBELIUM SENSOR
                      |
                      v
                Capability Probe
                      |
                      v
                 BPF Loader
                      |
          +-----------+-----------+
          |           |           |
          v           v           v
       Connect     Accept     TCP State
          |           |           |
          +-----------+-----------+
                      |
                      v
                  BPF Maps
                      |
                      v
                 Ring Buffer
                      |
                      v
                Event Decoder
                      |
                      v
               Socket Correlator
                      |
          +-----------+-----------+
          |           |           |
          v           v           v
       Process    Container   Network
       Resolver   Resolver    Enrichment
          |           |           |
          +-----------+-----------+
                      |
                      v
               Kubernetes Cache
                      |
                      v
                Flow Aggregator
                      |
                      v
                Local Flow Table
                      |
                      v
                JSONL / Stdout
```

# 6. eBPF Implementation

## 6.1 Program 1: Outbound connection observation

Name:

```text
kubelium_flw_connect
```

Primary objective:

Capture outbound socket connection attempts.

### Preferred attachment

Use:

```text
fentry/tcp_v4_connect
fentry/tcp_v6_connect
```

Where the required BTF and kernel function attachment are available.

Capture:

- Current PID/TGID.
- Current UID.
- Current cgroup ID.
- Address family.
- Destination address.
- Destination port.
- Source address.
- Source port.
- Socket identity.
- Monotonic timestamp.

### Important implementation detail

At the entry of the TCP connect function, the socket's final local source port may not yet be assigned.

Therefore:

1. Capture the initial socket identity and intended destination.
2. Correlate the return path.
3. Observe subsequent TCP state transitions.
4. Update the connection record with the selected local endpoint when available.

### Fallback

If fentry is unavailable:

- Probe the appropriate kernel TCP connect function using a tested kprobe strategy.
- Otherwise attach a supported cgroup connect hook.
- Report reduced attribution or endpoint capability when using the fallback.

Do not silently substitute an implementation with different semantics.

### Output event

```json
{
  "event_type": "tcp.connect",
  "pid": 18422,
  "tgid": 18422,
  "uid": 1000,
  "cgroup_id": 12345,
  "destination_ip": "10.244.2.20",
  "destination_port": 5432,
  "protocol": "tcp",
  "timestamp_ns": 123456789
}
```

The actual event structure should use fixed-width integer fields and binary IPv4/IPv6 addresses.

## 6.2 Program 2: Inbound accepted connections

Name:

```text
kubelium_flw_accept
```

Primary objective:

Identify the process accepting incoming TCP connections and capture the accepted socket endpoints.

### Preferred attachment

Use an appropriate fexit attachment for:

```text
inet_csk_accept
```

The implementation must verify that the function and BTF signature are available.

Capture:

- PID/TGID of the accepting process.
- Cgroup ID.
- Socket identity.
- Local IP.
- Local port.
- Remote IP.
- Remote port.
- Address family.
- Timestamp.

The accepted socket returned from the function is the relevant object.

Do not infer the accepting process from an asynchronous TCP state-transition callback.

### Fallback

Use a tested syscall-level accept/accept4 entry/exit correlation implementation if the preferred attachment is unavailable.

A syscall-only fallback must explicitly report any endpoint information it cannot reliably capture.

## 6.3 Program 3: TCP lifecycle

Name:

```text
kubelium_flw_state
```

Hook:

```text
tracepoint/sock/inet_sock_set_state
```

Capture:

- Socket reference or correlation key.
- Address family.
- Source endpoint.
- Destination endpoint.
- Previous TCP state.
- New TCP state.
- Monotonic timestamp.

Relevant transitions:

```text
TCP_SYN_SENT
TCP_SYN_RECV
TCP_ESTABLISHED
TCP_FIN_WAIT1
TCP_FIN_WAIT2
TCP_CLOSE_WAIT
TCP_LAST_ACK
TCP_TIME_WAIT
TCP_CLOSE
```

Use the state tracepoint as a lifecycle observation, not as a source of process identity.

Correlate it with the original connect or accept event.

Unknown transitions must be recorded in diagnostics but must not corrupt the flow table.

## 6.4 Socket identity

Prefer a kernel socket cookie when available through a supported hook/helper combination.

Do not assume `bpf_get_socket_cookie()` is available in every BPF program type.

Fallback:

```text
network_namespace
address_family
protocol
local_ip
local_port
remote_ip
remote_port
generation
```

Use bounded correlation state and expiration.

Never use a five-tuple alone as a globally unique connection identifier.

Never export raw kernel pointers as external identifiers.

## 6.5 Program 4: Process lifecycle

Name:

```text
kubelium_flw_process
```

Tracepoints:

```text
sched/sched_process_fork
sched/sched_process_exec
sched/sched_process_exit
```

Capture:

- PID.
- TGID.
- Parent PID.
- UID/GID.
- Cgroup ID.
- Process command name.
- Process start identity.
- Execution timestamp.

Use process execution as an important identity refresh event.

A fork does not necessarily create a new executable identity, so model fork and exec as distinct lifecycle events.

On exit:

- Expire process-cache entries after pending socket correlation has been completed or safely transferred.
- Preserve historical process identity in userspace.
- Avoid premature deletion of active socket ownership mappings.

## 6.6 Program 5: UDP observation

Name:

```text
kubelium_flw_udp
```

UDP is not TCP.

Do not attempt to construct a TCP-like connection lifecycle for every UDP datagram.

The initial implementation should support:

- UDP socket creation.
- UDP connect.
- Send operation.
- Receive operation where reliably attributable.
- Local endpoint.
- Remote endpoint.
- Owning process.
- Cgroup.
- Network namespace.

Use tested socket/syscall or cgroup instrumentation.

Aggregate unconnected UDP observations by a bounded time window and endpoint tuple.

Do not introduce full packet capture merely to support UDP visibility.

## 6.7 Program 6: DNS observation

Name:

```text
kubelium_flw_dns
```

Initial scope:

- Plaintext UDP DNS.
- TCP DNS.
- Query name.
- Query type.
- Response code.
- Resolved addresses when response parsing is available.
- TTL where available.
- Source process and workload when attribution is possible.

Implement bounded protocol parsing.

Validate packet length, compression pointers, labels and record counts.

Do not assume all DNS traffic is visible. DNS over HTTPS and DNS over TLS require different visibility mechanisms and are outside the initial sensor scope.

Avoid exporting arbitrary payloads.

# 7. BPF Map Design

Initial maps:

| Map | Type | Purpose |
|---|---|---|
| `events` | Ring buffer | Kernel-to-userspace events |
| `socket_owners` | LRU hash | Socket ownership |
| `active_tcp` | LRU hash | TCP correlation |
| `process_state` | LRU hash | Process identity |
| `agent_counters` | Per-CPU array | Loss and event counters |
| `agent_config` | Array | Collection configuration |

Every map must have a documented maximum size.

The agent must expose:

- Map capacity.
- Current entries.
- Insert failures.
- Update failures.
- Evictions where measurable.
- Correlation misses.

LRU eviction is not a harmless implementation detail. It can result in incomplete attribution.

# 8. Process Resolution

## 8.1 Procfs

The sensor should mount host procfs.

Expected path:

```text
/host/proc
```

Resolve:

```text
/host/proc/{pid}/exe
/host/proc/{pid}/status
/host/proc/{pid}/stat
/host/proc/{pid}/cgroup
/host/proc/{pid}/ns/net
/host/proc/{pid}/mountinfo
```

Use `/proc/{pid}/stat` carefully. The command name field is parenthesized and can contain spaces and parentheses. Do not parse it using a naive whitespace split.

Validate process start time before and after collecting process metadata to reduce PID reuse races.

If procfs access fails because a process exits, return partial identity instead of treating it as an agent failure.

## 8.2 Executable identity

Capture:

```text
executable_path
device/inode where available
process_start_time
pid
tgid
uid
gid
```

Do not store complete process command arguments by default.

## 8.3 Systemd identity

For host processes, identify the systemd unit through the cgroup hierarchy where possible.

Support cgroup v2 first.

Example:

```text
/system.slice/nginx.service
```

Container processes commonly appear under Kubernetes/containerd cgroup paths.

Do not hardcode one distribution's cgroup naming scheme.

# 9. Container Resolution

Initial runtime support:

```text
containerd
```

Parse container identity from cgroup metadata and correlate it with the container runtime.

Support common cgroup v2 patterns:

```text
kubepods.slice/
kubepods-burstable.slice/
kubepods-besteffort.slice/
cri-containerd-<id>.scope
```

Treat these as examples, not universal formats.

Build a resolver interface:

```go
type ContainerResolver interface {
    ResolveByID(
        ctx context.Context,
        containerID string,
    ) (*ContainerIdentity, error)

    ResolveByCgroup(
        ctx context.Context,
        cgroupPath string,
    ) (*ContainerIdentity, error)
}
```

Return:

- Container ID.
- Container name.
- Image.
- Image digest.
- Runtime.
- Pod UID when available.

Do not make a containerd socket connection mandatory for basic operation if the container ID can already be derived reliably from cgroup metadata and enriched by Kubernetes metadata.

Runtime socket access should be optional and read-only.

# 10. Kubernetes Identity

## 10.1 Metadata collection

The sensor must support Kubernetes identity resolution.

Two implementation approaches are acceptable:

**Initial standalone sensor mode**

Use a shared Kubernetes client/informer inside the sensor, with node-scoped filtering where possible.

**Production deployment mode**

Use a dedicated metadata controller or shared metadata service.

For the first DaemonSet milestone, choose the simplest architecture that provides correct Pod identity without creating one full-cluster watch per node.

Do not make every DaemonSet replica watch every Pod unless testing demonstrates the API server load is acceptable.

## 10.2 Metadata cache

Cache:

```go
type PodIdentity struct {
    UID       string
    Name      string
    Namespace string
    NodeName  string
    PodIP     string
    Labels    map[string]string
    Owners    []OwnerReference
    Containers []ContainerIdentity
}
```

Use Pod UID as the stable identity.

Maintain indexes by:

- Pod UID.
- Node name.
- Pod IP.
- Container ID.
- Namespace/name.

IP indexes must support multiple candidates and time-aware resolution.

## 10.3 Owner hierarchy

Resolve:

```text
Pod
  -> ReplicaSet
      -> Deployment
```

Also support:

```text
Pod -> StatefulSet
Pod -> DaemonSet
Pod -> Job -> CronJob
```

Do not assume every Pod has a controller owner.

## 10.4 Service resolution

Watch:

- Services.
- EndpointSlices.

Maintain:

```text
ClusterIP
  -> Service
      -> EndpointSlice
          -> Pod UID
```

Maintain historical mappings.

The node sensor should preserve the original socket destination separately from any inferred Service identity.

# 11. Go Interfaces

Implement clear internal interfaces.

```go
type EBPFLoader interface {
    Load(ctx context.Context) error
    Attach(ctx context.Context) error
    Close() error
    Capabilities() Capabilities
}

type EventReader interface {
    Read(ctx context.Context) (*KernelEvent, error)
    Close() error
}

type ProcessResolver interface {
    Resolve(pid uint32, startTime uint64) (
        *ProcessIdentity,
        error,
    )
}

type IdentityResolver interface {
    Resolve(event *NetworkEvent) (
        *ResolvedIdentity,
        error,
    )
}

type FlowAggregator interface {
    Consume(event *NetworkEvent) error
    Snapshot() []Flow
}

type EventExporter interface {
    Export(ctx context.Context, events []NetworkEvent) error
}
```

Use dependency injection so kernel instrumentation, identity resolution and export can be tested independently.

# 12. Normalized Event Model

Use a typed internal event structure.

```go
type NetworkEvent struct {
    EventID      string
    EventType    string
    BootID       string
    AgentSequence uint64

    Timestamp   time.Time
    MonotonicNS uint64

    HostID string
    NodeName string

    Process ProcessIdentity
    Container ContainerIdentity
    Kubernetes KubernetesIdentity

    Network NetworkTuple

    Direction string
    State string

    IdentityStatus string
    IdentityConfidence string
    ResolutionMethod string
}
```

The final implementation should define concrete types and avoid untyped maps for core event fields.

Use separate event types for:

- Connect attempt.
- Connect result.
- Accept.
- TCP state.
- Process lifecycle.
- UDP observation.
- DNS observation.

# 13. Flow Aggregation

Maintain an in-memory bounded flow table.

Key:

```text
boot_id
socket_identity
connection_generation
```

Fields:

```text
first_seen
last_seen
source_endpoint
destination_endpoint
protocol
direction
process_identity
container_identity
kubernetes_identity
tcp_state
observation_count
```

Aggregation behavior:

- Connect attempt creates a pending flow.
- Successful establishment updates its state.
- Failed connection records a failed attempt.
- Accept creates an inbound flow.
- TCP state events update lifecycle.
- Close finalizes the flow.
- Timeout expires stale correlation entries.

Export both connection-level facts and aggregated summaries.

Never interpret an expired correlation as a confirmed successful connection.

# 14. Local CLI

Provide the following commands.

## Live flows

```bash
kubelium flows
```

## JSON

```bash
kubelium flows --json
```

## Watch

```bash
kubelium flows --watch
```

## Status

```bash
kubelium status
```

## Capabilities

```bash
kubelium capabilities
```

## Debug

```bash
kubelium debug ebpf
kubelium debug identity
kubelium debug maps
```

The CLI must report:

- Attached programs.
- Kernel compatibility.
- Map status.
- Ring-buffer drops.
- Process attribution.
- Unknown identities.
- Container resolver health.
- Kubernetes cache freshness.

# 15. Configuration

Initial configuration:

```yaml
agent:
  nodeName: ""
  clusterID: ""
  hostID: ""

ebpf:
  enabled: true

  tcp:
    connect: true
    accept: true
    lifecycle: true

  udp:
    enabled: true

  dns:
    enabled: true

process:
  enabled: true
  executable: true
  systemd: true
  arguments: false

container:
  runtime: containerd
  enabled: true

kubernetes:
  enabled: true
  nodeScoped: true

flow:
  aggregationWindow: 5s
  idleTimeout: 60s
  maximumEntries: 100000

export:
  mode: stdout
  format: jsonl

buffer:
  maximumMemoryMB: 64
  maximumDiskMB: 256

logging:
  level: info
  format: json
```

The exact defaults must be benchmarked.

The sensor should validate configuration before attaching any BPF programs.

# 16. Kernel Compatibility

Primary target:

```text
Linux 6.1+
amd64
arm64
BTF available
```

Secondary target:

```text
Linux 5.15+
```

Support must be based on actual runtime feature probes, not kernel version string comparisons alone.

At startup:

1. Read kernel release.
2. Detect architecture.
3. Check BTF availability.
4. Probe ring-buffer support.
5. Probe fentry/fexit support.
6. Check required tracepoints.
7. Validate required helpers for each program type.
8. Attempt supported attachments.
9. Record successful capabilities.
10. Start in degraded mode if optional capabilities are unavailable.

Do not load a partial set of programs and report full sensor health.

## Capability model

```go
type Capabilities struct {
    BTFAvailable bool
    RingBuffer bool

    TCPConnect bool
    TCPAccept bool
    TCPState bool

    ProcessLifecycle bool
    UDP bool
    DNS bool

    KernelRelease string
    Architecture string

    DegradedReasons []string
}
```

Keep the capability model extensible.

# 17. DaemonSet Deployment

The Helm chart must deploy one sensor per eligible Linux node.

## 17.1 Required host mounts

```text
/host/proc
/sys/fs/cgroup
/sys/kernel/btf
/sys/fs/bpf
```

Mount paths must be configured read-only unless a specific kernel operation requires write access.

The BPF filesystem mount may be managed by the host or by a carefully scoped initialization process. Do not assume every cluster permits mounting bpffs from an unprivileged container.

## 17.2 DaemonSet requirements

- Host PID visibility.
- Linux node selector.
- Appropriate tolerations.
- Host procfs mount.
- Cgroup v2 access.
- BTF access.
- BPF loading privileges.
- Read-only root filesystem.
- Non-root execution where supported.
- Explicit resource limits.
- Graceful termination.
- Rolling upgrade strategy.

## 17.3 Security context

Start with the minimum required privileges.

Candidate capabilities:

```yaml
capabilities:
  drop:
    - ALL
  add:
    - BPF
    - PERFMON
    - SYS_RESOURCE
```

Depending on the attachment and kernel configuration, other privileges may be necessary.

The team must validate the actual required privilege set on the supported kernels.

Do not default to unrestricted privileged mode.

## 17.4 Example DaemonSet skeleton

```yaml
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: kubelium-sensor
  namespace: kubelium
spec:
  selector:
    matchLabels:
      app: kubelium-sensor

  updateStrategy:
    type: RollingUpdate

  template:
    metadata:
      labels:
        app: kubelium-sensor

    spec:
      serviceAccountName: kubelium-sensor

      hostPID: true

      nodeSelector:
        kubernetes.io/os: linux

      containers:
        - name: sensor
          image: kubelium/sensor:0.1.0

          args:
            - run
            - --config=/etc/kubelium/config.yaml

          securityContext:
            runAsUser: 0
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
              add:
                - BPF
                - PERFMON
                - SYS_RESOURCE

          volumeMounts:
            - name: host-proc
              mountPath: /host/proc
              readOnly: true

            - name: cgroup
              mountPath: /sys/fs/cgroup
              readOnly: true

            - name: btf
              mountPath: /sys/kernel/btf
              readOnly: true

            - name: config
              mountPath: /etc/kubelium
              readOnly: true

      volumes:
        - name: host-proc
          hostPath:
            path: /proc
            type: Directory

        - name: cgroup
          hostPath:
            path: /sys/fs/cgroup
            type: Directory

        - name: btf
          hostPath:
            path: /sys/kernel/btf
            type: Directory

        - name: config
          configMap:
            name: kubelium-sensor
```

This is a starting manifest, not a universally deployable security context.

The implementation must also account for BPF filesystem access, kernel capability differences, cgroup mount layouts and host architecture. Validate the final security profile before production rollout.

# 18. Kubernetes RBAC

If the sensor performs Kubernetes metadata collection directly, its initial ClusterRole should be read-only.

Resources:

```yaml
rules:
  - apiGroups: [""]
    resources:
      - nodes
      - namespaces
      - pods
      - services
    verbs:
      - get
      - list
      - watch

  - apiGroups: ["discovery.k8s.io"]
    resources:
      - endpointslices
    verbs:
      - get
      - list
      - watch

  - apiGroups: ["apps"]
    resources:
      - deployments
      - replicasets
      - statefulsets
      - daemonsets
    verbs:
      - get
      - list
      - watch

  - apiGroups: ["batch"]
    resources:
      - jobs
      - cronjobs
    verbs:
      - get
      - list
      - watch
```

Generate the final permissions based on actual implementation needs.

A later metadata-controller architecture should reduce the permissions and API watch responsibilities of individual node sensors.

# 19. Metrics

Expose Prometheus metrics.

```text
kubelium_agent_up
kubelium_ebpf_program_loaded
kubelium_events_total
kubelium_events_dropped_total
kubelium_ringbuf_reserve_failures_total
kubelium_process_resolution_total
kubelium_container_resolution_total
kubelium_kubernetes_resolution_total
kubelium_socket_cache_entries
kubelium_process_cache_entries
kubelium_flow_table_entries
kubelium_export_failures_total
kubelium_kernel_capability
```

Use bounded label sets.

Never use PID, Pod UID, IP address, connection ID or container ID as Prometheus labels.

# 20. Engineering Milestones

## M1: Development Foundation

Deliverables:

- Go project.
- C eBPF build environment.
- bpf2go integration.
- Basic CLI.
- Unit test infrastructure.
- Linux development VM.
- Kernel capability probe.

Acceptance:

- Go application builds.
- BPF objects compile.
- Sensor can load a basic BPF program.
- Capability output is available.

## M2: TCP Connect

Deliverables:

- TCP connect instrumentation.
- IPv4 and IPv6.
- Ring buffer.
- Go event decoder.
- Local JSON output.

Acceptance:

- Outbound connection attempts are visible.
- Failed attempts are distinguishable.
- Source and destination endpoints are correctly decoded where available.
- Ring-buffer loss is measured.

## M3: TCP Accept and Lifecycle

Deliverables:

- Accept instrumentation.
- TCP state tracking.
- Socket correlation.
- Connection generation handling.

Acceptance:

- Inbound accepted connections are visible.
- Connection lifecycle is represented correctly.
- Asynchronous state events do not receive fabricated process identities.
- Reused tuples do not corrupt old flow records.

## M4: Process Attribution

Deliverables:

- Process execution.
- Process exit.
- PID/TGID.
- Executable path.
- UID/GID.
- Process start identity.
- Cgroup identity.

Acceptance:

- Process-to-socket association works.
- PID reuse is handled.
- Process exit does not immediately destroy active socket attribution.
- Unresolved processes are explicitly identified.

## M5: Container Attribution

Deliverables:

- Cgroup v2 parser.
- Container ID extraction.
- Containerd resolver.
- Image and container name enrichment.

Acceptance:

- Container identity is resolved for representative Kubernetes Pods.
- Host processes are distinguished from container processes.
- Unsupported runtime layouts produce partial identity, not incorrect attribution.

## M6: Kubernetes Attribution

Deliverables:

- Pod metadata cache.
- Pod UID mapping.
- Workload owner resolution.
- Namespace identity.
- Service mapping.
- EndpointSlice mapping.

Acceptance:

- Pod rescheduling preserves logical workload relationships.
- IP reuse does not cause incorrect identity attribution.
- Historical endpoint mappings are retained for relevant flows.

## M7: UDP and DNS

Deliverables:

- UDP socket observations.
- DNS parser.
- TCP DNS support.
- Bounded aggregation.

Acceptance:

- UDP is not misrepresented as TCP-style connections.
- DNS query metadata is correctly parsed.
- Invalid and truncated DNS packets are handled safely.

## M8: Production DaemonSet

Deliverables:

- Helm chart.
- Container image.
- RBAC.
- Security context.
- Node scheduling.
- Metrics.
- Health checks.
- Upgrade and rollback documentation.

Acceptance:

- One sensor runs on every eligible node.
- New nodes receive sensors automatically.
- Sensor restarts recover correctly.
- Kernel capability degradation is visible.
- Collection continues during temporary Kubernetes API outages.

# 21. Testing Strategy

## Unit tests

- Process identity parsing.
- Cgroup parsing.
- IPv4 and IPv6 decoding.
- TCP state transitions.
- Socket key generation.
- PID reuse handling.
- DNS parsing.
- Container ID parsing.
- Kubernetes owner resolution.
- Flow expiration.

## Integration tests

Use:

- Linux VMs.
- kind.
- containerd.
- Multiple Pods.
- Multiple namespaces.
- Services.
- EndpointSlices.
- Host networking.
- Dual-stack where supported.

## Required traffic tests

Generate traffic between:

1. Pod A to Pod B.
2. Pod A to a Kubernetes Service.
3. Pod A to external IP.
4. External client to a Pod.
5. Host process to Pod.
6. Host process to external IP.
7. Pod to DNS server.
8. Pod to database Service.
9. Pod to a different namespace.
10. UDP application traffic.

## Reliability tests

- Restart sensor during traffic.
- Restart a monitored process.
- Delete and recreate Pods.
- Reuse Pod IP.
- Restart container runtime.
- Restart Kubernetes API connectivity.
- Fill ring buffer under load.
- Exhaust userspace correlation capacity.
- Simulate exporter failure.

## Kernel matrix

Initial test targets:

| Kernel | Priority |
|---|---|
| 5.15 | Secondary |
| 6.1 | Primary |
| 6.6 | Primary |
| Newer supported LTS | Regression |

Test amd64 and arm64 independently.

# 22. Performance Requirements

Initial benchmark targets:

- CPU under 5% of one core at a defined 1,000 new TCP connections/sec workload.
- Memory under 150 MB under representative workload.
- No unbounded map growth.
- Bounded userspace caches.
- Explicit ring-buffer loss accounting.
- No excessive Kubernetes API requests.

These are engineering targets, not proven properties.

Benchmark:

- Low connection rate.
- High connection churn.
- Long-lived connections.
- High Pod count.
- High process count.
- Large DNS volume.
- Multiple CPUs.
- IPv6.
- High event-buffer pressure.

# 23. Failure Handling

| Failure | Expected behavior |
|---|---|
| BTF unavailable | Degraded startup with clear reason |
| fentry unavailable | Try supported fallback |
| Required tracepoint unavailable | Mark affected feature unavailable |
| Ring buffer full | Increment loss counters |
| Process exits before resolution | Partial identity |
| Kubernetes API unavailable | Continue collection with cached metadata |
| Container runtime unavailable | Preserve raw cgroup identity |
| Event decode failure | Count and discard malformed record |
| Agent restart | Reload programs and rebuild ephemeral state |
| Disk spool full | Apply documented bounded-loss policy |

The sensor must never crash repeatedly because a nonessential enrichment source is temporarily unavailable.

# 24. Security Requirements

- No arbitrary payload capture.
- No process arguments by default.
- No enforcement.
- Read-only host proc access.
- Read-only cgroup access.
- Restricted container filesystem.
- Signed release images.
- SBOM.
- Minimal Linux capabilities.
- No unnecessary runtime socket access.
- No Kubernetes write permissions.
- No hardcoded credentials.

# 25. Build and CI/CD

Required commands:

```bash
make generate
make build
make test
make lint
make bpf
make docker
make helm-lint
make integration-test
make test-kernel
```

Pipeline:

```text
Pull Request
    |
    v
Go Tests
    |
    v
C Static Analysis
    |
    v
BPF Compilation
    |
    v
BPF Object Verification
    |
    v
Unit Tests
    |
    v
Linux Kernel Integration Tests
    |
    v
Container Build
    |
    v
SBOM
    |
    v
Image Scan
    |
    v
Image Signing
    |
    v
Helm Validation
    |
    v
Release
```

Use dedicated Linux runners for kernel tests. kind alone is insufficient to establish kernel portability.

# 26. Initial Implementation Acceptance Criteria

The first usable KUBELIUM sensor release is complete when:

1. The binary runs on a supported Linux node.
2. eBPF programs load successfully.
3. TCP outbound connections are observed.
4. TCP inbound accepted connections are observed.
5. TCP lifecycle transitions are tracked.
6. Process identity is resolved.
7. Executable paths are available.
8. Cgroup paths are available.
9. Container identity is resolved where supported.
10. Kubernetes Pod identity is resolved.
11. Events are emitted as JSON.
12. Sensor health is observable.
13. Event loss is measurable.
14. A Helm chart deploys the sensor as a DaemonSet.
15. New eligible Kubernetes nodes automatically receive the sensor.

# 27. Development Rules for Coding Agents

These rules apply to all autonomous coding agents implementing KUBELIUM.

1. Read PRD.md and PLAN.md before implementation.
2. Implement one milestone at a time.
3. Do not skip acceptance criteria.
4. Do not invent kernel capabilities.
5. Do not hardcode kernel structure offsets.
6. Use CO-RE and BTF where applicable.
7. Do not trust PID without process start identity.
8. Do not trust IP as stable workload identity.
9. Do not attribute asynchronous TCP state events to the current process.
10. Do not assume socket-cookie helpers are available in every hook.
11. Never silently downgrade collection capabilities.
12. Expose all event-loss counters.
13. Write unit and integration tests alongside implementation.
14. Keep BPF programs small and verifier-friendly.
15. Keep kernel programs read-only.
16. Do not introduce packet dropping or enforcement.
17. Do not add dependencies without documenting their purpose.
18. Do not claim production readiness without benchmark and compatibility evidence.
19. Preserve backward compatibility of event schemas.
20. Update documentation with every material architectural change.

For each milestone, agents must produce:

- Implementation.
- Unit tests.
- Integration tests where applicable.
- Updated documentation.
- Build verification.
- Acceptance criteria results.
- Known limitations.

# 28. First Engineering Task

The first coding task should be:

**Implement M1 and a minimal M2 TCP connect prototype.**

Do not implement the entire sensor immediately.

Expected first demonstration:

```text
KUBELIUM SENSOR STARTING

Kernel: Linux 6.1
Architecture: amd64
BTF: available
Ring buffer: available

Loading BPF programs...

[OK] kubelium_flw_connect
[OK] kubelium_flw_process
[OK] event ring buffer

Waiting for network activity...

TCP CONNECT
PID: 18422
Executable: /usr/bin/python3
Source: 10.244.1.10:42100
Destination: 10.244.2.20:5432
Protocol: TCP
Direction: outbound
Identity: partial
```

Then:

```bash
kubelium flows --json
```

Should return structured JSON for the observed connection.

Only after this works reliably should the team implement accept tracking, lifecycle correlation, container attribution and Kubernetes enrichment.

---

# 29. Reference Documentation

## eBPF implementation

- cilium/ebpf: https://github.com/cilium/ebpf
- bpf2go: https://github.com/cilium/ebpf/tree/main/cmd/bpf2go
- Ring buffer example: https://github.com/cilium/ebpf/tree/main/examples/ringbuffer
- Fentry example: https://github.com/cilium/ebpf/tree/main/examples/fentry
- eBPF getting started: https://github.com/cilium/ebpf/blob/main/docs/ebpf/guides/getting-started.md

## Reference implementations

- Tetragon: https://github.com/cilium/tetragon
- Tetragon event architecture: https://github.com/cilium/tetragon/tree/main/docs
- Hubble: https://github.com/cilium/hubble

## Kubernetes

- DaemonSet: https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/
- EndpointSlices: https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/
- Security contexts: https://kubernetes.io/docs/tasks/configure-pod-container/security-context/

## Product reference

- Helix topology: https://helix.ml/docs/cyber-defence-topology

---

**End of PLAN.md**

