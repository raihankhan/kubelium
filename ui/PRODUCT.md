# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Next.js App Router with `@xyflow/react` 13.1.0 (MIT) for the topology canvas, GraphQL over WebSocket for the live stream. Chosen by the user; recorded as confirmed, not delegated.

## Users

A **security engineer hunting egress** in a single internal Kubernetes cluster. Their job is finding outbound connections that should not exist: a workload calling an unexpected external host, a namespace reaching out where it has no business reaching, a service whose egress changed after a deploy.

Their situation is investigative, not operational. They are not paged; they are looking for something. They arrive with a question ("what is this pod talking to outside the cluster?") and need the graph to answer it or prove it cannot.

The job is **not** general observability, dependency mapping, or incident triage. Those are adjacent and may be served later, but they are not what this surface is tuned for.

## Product Purpose

Show every network connection a cluster actually makes, derived from the kernel, and make the outbound ones legible.

Success is a security engineer finding an egress connection they did not expect — or confirming with evidence that none exists. The graph exists to make an anomaly visible, not to summarise healthy traffic.

## Positioning

**Zero instrumentation, kernel truth.** The sensor reads the kernel directly (eBPF on socket and process lifecycle hooks). No sidecars, no application changes, no code instrumentation, no service-mesh proxy.

This is the claim a mesh or tracing tool cannot truthfully copy: it sees traffic those tools structurally cannot see — host processes, pods outside the mesh, connections that bypass a proxy, and traffic from a process that never opted in. A service mesh reports what it was configured to mediate; this reports what the kernel observed.

The UI must make this explicit rather than implied. "Observed at the kernel" is the product's authority, and the surface should say so where it matters — especially when a flow is one that a mesh would not have reported.

## Operating Context

- Single internal cluster. No cluster selector, no cross-cluster edges.
- Live window only: 15 minutes, in memory. No historical query, no incident replay. An investigation covers "what is happening now," not "what happened last Tuesday."
- The pipeline is sensor (DaemonSet, per node) → trace-ingest → identity service → graph-api → UI. Identity resolution is a separate cluster-wide service, so a pod name may lag a pod start by seconds.
- Degradation is real and must be visible: a sensor may be missing, identity may be unsynced, a record may be truncated because the flow table evicted it. A security engineer acting on a clean-looking graph must be able to trust that it is complete.

## Capabilities and Constraints

**Capabilities**
- Per-connection flow records with PID-reuse-safe process identity (`pid` + `startBoottime`), container ID, pod UID, and QoS — derived from the cgroup path with no API call.
- Identity resolution to pod name, namespace, workload (owner chain), labels, and service.
- External endpoints identified by IP and, where observed, by DNS qname.
- TCP lifecycle state per flow; UDP and DNS observation.
- Live aggregation into a topology edge table.

**Constraints**
- **No byte volume.** Flow records carry no byte count. Traffic must be described in connections, never in bytes. A byte counter requires new BPF programs.
- **No per-connection drill-down in v1.** Records are aggregated into edges; the individual connection is gone. The surface answers "who talks to whom, how much, when (bucketed)."
- **Inbound accept is unavailable on kernels before 6.12.** On older kernels inbound flows are observed from state transitions only, so destination attribution is weaker.
- Identity can be `partial`, `unresolved`, or ambiguous. Ambiguity is never guessed (PLAN.md §3.4).
- A flow evicted from a sensor's table is exported as `truncated`, meaning its lifecycle is incomplete.

**Explicitly undecided**
- Whether to retain any history beyond the live window. v1 does not.
- Whether to alert on egress changes, or only display them.

## Brand Commitments

None stated. The product name is `kubelium`; no voice, palette, or identity constraint was made binding.

## Evidence on Hand

Real, and the UI must not fabricate beyond it:
- Verified against a live 3-node kind cluster (arm64, kernel 6.12) and an amd64 k3s host (kernel 5.15).
- Measured at 1000 conn/s: ~5,900 records/s, ~790 B each; 36 distinct edges over 3 minutes on one node.
- Identity resolution verified live: pod UID → namespace, node, workload chain, labels.
- The ClusterIP → Service → EndpointSlice → Pod UID chain is verified working.

Absences that must not be invented: no customer names, no benchmarks beyond those measured here, no byte throughput, no historical data, no claim of production readiness (PLAN.md §27.18 forbids it without benchmark evidence, and the CPU target is currently missed by ~4.7x).

## Product Principles

1. **Observed, not reported.** The graph shows what the kernel saw. Where that differs from what an application or proxy would report, the kernel's view is the product.
2. **Anomaly is the subject.** Healthy traffic is context; unexpected egress is the finding. The surface should make the unusual thing easier to see than the usual thing, without hiding either.
3. **Incompleteness is stated, never implied.** A missing sensor, an unsynced identity cache, or a truncated record must be visible on the surface. A security engineer must never conclude "no egress exists" from a graph that simply did not see it.
4. **Say connections, not bytes.** The data has no byte count. Never render a quantity the pipeline does not measure.
5. **Freshness is the point.** A live window that lags is worse than no window, because it looks current. Staleness must be visible.

## Accessibility & Inclusion

No product-specific requirement was established. Colour must not be the sole carrier of meaning for egress classification — a security finding that depends on hue alone is unreadable to a colour-blind engineer and fails them.
