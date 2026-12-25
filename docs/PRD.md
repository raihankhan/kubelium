

# KUBELIUM
## Product Requirements Document (PRD)

**Document:** PRD.md  
**Product:** KUBELIUM  
**Category:** Kubernetes Network Intelligence and Security Observability  
**Version:** 1.0  
**Status:** Engineering specification  
**Initial implementation:** Node Sensor  
**Deployment:** SaaS and Self-hosted  
**Operating mode:** Security-first, read-only observation

---

# 1. Product Vision

KUBELIUM is a Kubernetes-native network intelligence platform that discovers, monitors, and visualizes real network communication across Kubernetes workloads, containers, host processes, and external destinations.

It uses Linux eBPF instrumentation to observe network activity directly from the kernel without requiring application instrumentation, service mesh proxies, or packet capture agents.

KUBELIUM translates low-level socket activity into meaningful security intelligence.

The product should answer:

- Which application is communicating with which other application?
- Which process initiated the connection?
- Which Kubernetes workload owns that process?
- Which Service was the application trying to access?
- Which actual Pod received the connection?
- Which external IPs and domains are being contacted?
- Which communication relationships are new or unusual?
- Which workloads are communicating outside their expected boundaries?
- Which workloads have unexpectedly exposed listening ports?

The initial product will focus on network visibility and security investigation. Enforcement is explicitly outside the initial release.

# 2. Product Scope

## 2.1 In scope

1. Linux kernel network activity collection using eBPF.
2. Process-level network attribution.
3. Container and Kubernetes identity resolution.
4. TCP and UDP communication visibility.
5. DNS activity visibility.
6. Kubernetes Service and EndpointSlice resolution.
7. Live network topology.
8. Historical communication analysis.
9. External IP and domain enrichment.
10. Behavioral communication baselines.
11. Security anomaly detection.
12. Investigation and evidence management.
13. Multi-cluster management.
14. SaaS and self-hosted deployment.

## 2.2 Out of scope for initial release

- Network packet payload inspection.
- TLS decryption.
- Application-layer HTTP inspection.
- Firewall enforcement.
- eBPF packet dropping.
- Automatic NetworkPolicy creation.
- TCP connection termination.
- Host intrusion prevention.
- Malware execution prevention.
- Windows node support.

# 3. Reference Product

Primary reference:

https://helix.ml/docs/cyber-defence-topology

KUBELIUM should reproduce the underlying observable behavior and topology capabilities, not copy proprietary implementation details or assume access to Helix's internal code.

The target functional behavior includes:

- Outbound socket connection observation.
- Inbound accepted connection observation.
- TCP socket lifecycle tracking.
- Kernel-map-based correlation and aggregation.
- Process executable and PID attribution.
- Container identity resolution.
- Kubernetes workload attribution.
- Service ClusterIP translation.
- External peer discovery.
- Host service discovery.
- Live graph visualization.
- Threat overlays.

# 4. Product Architecture

## 4.1 Logical architecture

```text
                  KUBELIUM
                      |
       +--------------+--------------+
       |                             |
  PRESENTATION                  CONTROL PLANE
       |                             |
  Network Graph                 Cluster Manager
  Security Dashboard            Identity Service
  Workload Explorer             Configuration
  Flow Explorer                 Authentication
  Investigation                 Tenant Management
       |                             |
       +--------------+--------------+
                      |
               INTELLIGENCE PLANE
                      |
             Event Processing
                      |
             Identity Correlation
                      |
                Graph Engine
                      |
              Baseline Engine
                      |
              Detection Engine
                      |
               Finding Engine
                      |
                DATA PLANE
                      |
              Ingestion Gateway
                      |
                Message Bus
                      |
           +----------+----------+
           |                     |
       PostgreSQL            ClickHouse
           |
       Redis / Cache
                      |
              KUBERNETES CLUSTERS
                      |
             KUBELIUM NODE SENSOR
                      |
                   eBPF
                      |
             Linux Kernel Events
```

## 4.2 Architecture principles

- Kernel collection must be independent of the backend.
- The sensor must operate without a mandatory control-plane connection.
- The same sensor binary must support SaaS and self-hosted deployments.
- Event schemas must be versioned.
- Identity resolution must be time-aware.
- Every event must retain its collection provenance.
- Security findings must be explainable.
- Collection completeness must be visible.
- The platform must never silently represent missing telemetry as zero traffic.

# 5. Node Sensor

The node sensor is the first implementation milestone.

It runs as a Kubernetes DaemonSet with one instance per eligible Linux worker node.

## 5.1 Responsibilities

- Load eBPF programs.
- Observe outbound socket connections.
- Observe inbound accepted connections.
- Observe socket lifecycle transitions.
- Track process lifecycle.
- Associate sockets with processes.
- Resolve container and Pod identity.
- Collect host and cgroup metadata.
- Aggregate network activity.
- Export normalized events.
- Maintain bounded local buffering.
- Report sensor health.

## 5.2 Initial kernel instrumentation

| Program | Responsibility |
|---|---|
| `kubelium_flw_connect` | Outbound TCP connection attempts |
| `kubelium_flw_accept` | Inbound TCP accepted connections |
| `kubelium_flw_state` | TCP lifecycle transitions |
| `kubelium_flw_process` | Process execution and exit |
| `kubelium_flw_udp` | UDP socket activity |
| `kubelium_flw_dns` | DNS metadata observation |

The exact hooks and fallback attachment mechanisms are specified in PLAN.md.

## 5.3 Sensor output

Every normalized network observation should support:

- Event ID.
- Event type.
- Host identity.
- Node name.
- Boot ID.
- Process PID and start identity.
- Executable path.
- Cgroup path.
- Container ID.
- Pod UID.
- Namespace.
- Workload owner.
- Source IP and port.
- Destination IP and port.
- Protocol.
- Direction.
- Socket lifecycle state.
- Monotonic and wall-clock timestamps.
- Attribution confidence.
- Collection source.

Unknown identity values must remain explicitly unknown.

# 6. Kubernetes Identity Intelligence

## 6.1 Entity hierarchy

```text
Cluster
  |
  +-- Node
       |
       +-- Namespace
       |    |
       |    +-- Deployment
       |    |    |
       |    |    +-- ReplicaSet
       |    |         |
       |    |         +-- Pod
       |    |              |
       |    |              +-- Container
       |    |                   |
       |    |                   +-- Process
       |    |
       |    +-- StatefulSet
       |    +-- DaemonSet
       |    +-- Job
       |
       +-- Host Process

Service
  |
  +-- EndpointSlice
       |
       +-- Pod Endpoint
```

## 6.2 Required Kubernetes metadata

- Cluster identity.
- Node identity.
- Namespace.
- Pod name and UID.
- Pod IP.
- Pod labels.
- Pod annotations where explicitly configured.
- Container name.
- Container ID.
- Container image.
- Image digest.
- Owner workload.
- Service name.
- Service ClusterIP.
- Service port.
- EndpointSlice endpoints.
- Endpoint readiness.
- Host-network configuration.

## 6.3 Identity rules

Pod IP is not a stable identity.

Use:

- Cluster ID + Pod UID for Pod identity.
- Container runtime ID for container identity.
- Process start identity for process identity.
- Kubernetes UID and owner references for workload hierarchy.
- Time-aware Service and EndpointSlice mappings.

Never merge different Pods merely because they reused an IP.

## 6.4 Service translation

Maintain both:

1. Logical destination: the Service IP or destination the application intended to contact.
2. Actual destination: the endpoint observed at the socket layer.

The platform must not assume that every CNI performs Service translation at the same hook or networking layer.

When the original destination cannot be reliably reconstructed, preserve the actual endpoint and mark the logical Service attribution as unresolved.

# 7. Frontend Requirements

The frontend is a security investigation interface, not merely a network visualization dashboard.

Recommended stack:

- Next.js.
- React.
- TypeScript.
- Tailwind CSS.
- shadcn/ui.
- A graph rendering library supporting large interactive graphs.
- WebSocket for live graph updates.

## 7.1 Main navigation

```text
KUBELIUM
|
+-- Overview
|
+-- Network Intelligence
|    |
|    +-- Live Topology
|    +-- Historical Topology
|    +-- Network Flows
|    +-- External Peers
|    +-- Host Services
|
+-- Security
|    |
|    +-- Findings
|    +-- Anomalies
|    +-- Threat Overlays
|    +-- Behavioral Baselines
|
+-- Kubernetes
|    |
|    +-- Clusters
|    +-- Nodes
|    +-- Namespaces
|    +-- Workloads
|    +-- Services
|    +-- Containers
|    +-- Processes
|
+-- Investigation
|
+-- Agent Management
|
+-- Administration
```

## 7.2 Overview dashboard

Display:

- Enrolled clusters.
- Total monitored nodes.
- Online sensor count.
- Monitored workloads.
- Active communication relationships.
- External destinations.
- New communication relationships.
- Open security findings.
- Critical findings.
- Sensor coverage percentage.
- Event collection health.

Every aggregate must indicate its time range and data completeness.

## 7.3 Live Network Topology

This is the primary product feature.

The topology should visualize:

- Kubernetes workloads.
- Pods.
- Services.
- Host processes.
- External destinations.
- Private network peers.
- Inbound external clients.

### Node categories

| Category | Description |
|---|---|
| `workload` | Kubernetes workload |
| `host_service` | Host-level process or service |
| `lan_peer` | Private network peer |
| `external` | Public destination |
| `external_clients` | External inbound client |

### Edge attributes

- Source.
- Destination.
- Protocol.
- Source port.
- Destination port.
- Connection count.
- First seen.
- Last seen.
- Direction.
- State.
- Identity confidence.
- Baseline status.
- Bytes sent/received, when measured.

### Graph interactions

- Zoom and pan.
- Search workloads.
- Filter namespaces.
- Filter protocols.
- Filter destination ports.
- Filter external traffic.
- Filter new relationships.
- Expand workload neighborhoods.
- Open node details.
- Open edge details.
- Jump to security findings.
- Select historical time ranges.

### Graph rendering strategy

Do not render every connection as an independent visual edge.

Aggregate edges using a bounded time window and stable entity identity.

Support graph levels:

1. Cluster.
2. Namespace.
3. Workload.
4. Pod.
5. Process.

Use neighborhood expansion for large graphs rather than rendering all entities simultaneously.

## 7.4 Workload detail

Display:

- Workload metadata.
- Current Pods.
- Containers.
- Process inventory.
- Inbound communication.
- Outbound communication.
- External peers.
- Historical communication.
- Listening ports.
- Behavioral baseline.
- Related findings.

## 7.5 Flow Explorer

Provide searchable network flow records.

Filters:

- Time range.
- Cluster.
- Node.
- Namespace.
- Pod.
- Workload.
- Process.
- Source IP.
- Destination IP.
- Destination port.
- Protocol.
- Direction.
- Identity confidence.

## 7.6 Security Dashboard

Display:

- New external destinations.
- Unexpected workload communication.
- Cross-namespace communication.
- Unexpected database access.
- Suspicious DNS patterns.
- Unusual listening ports.
- Process-to-network anomalies.
- Threat intelligence matches.
- Potential lateral movement.

## 7.7 Investigation interface

Each finding should provide:

- Affected entity.
- Related processes.
- Source and destination.
- First and last observation.
- Evidence timeline.
- Related graph edges.
- Historical baseline.
- Detection explanation.
- Confidence.
- Analyst status.
- Investigation notes.

# 8. Security Intelligence

## 8.1 Detection categories

| Rule | Description |
|---|---|
| NET-001 | New external destination |
| NET-002 | Unexpected cross-namespace communication |
| NET-003 | Unexpected database access |
| NET-004 | Unusual outbound port |
| NET-005 | New listening socket |
| NET-006 | DNS anomaly |
| NET-007 | Suspicious DNS tunneling indicators |
| NET-008 | Unexpected process network activity |
| NET-009 | Known malicious destination |
| NET-010 | Unusual lateral communication |

## 8.2 Baseline engine

Learn communication patterns over configurable observation periods.

Track:

- Source workload.
- Destination workload.
- Destination service.
- External destination.
- Protocol.
- Port.
- Time window.
- Observation frequency.
- First and last seen.

A baseline must not automatically classify all previously unseen communication as malicious.

## 8.3 Threat intelligence

Future integration points:

- IP reputation.
- ASN intelligence.
- GeoIP.
- Domain reputation.
- Threat feeds.
- Known malicious infrastructure.
- Cloud metadata endpoint detection.

External enrichment must be performed outside the kernel.

## 8.4 Detection explainability

Every finding must contain the observations and rules that generated it.

LLMs may assist investigation summaries but must not replace deterministic evidence collection or detection logic.

# 9. Backend Architecture

## 9.1 Logical services

| Component | Responsibility |
|---|---|
| API Gateway | Authentication and API routing |
| Cluster Manager | Cluster enrollment |
| Agent Manager | Agent configuration and lifecycle |
| Ingestion Gateway | Receive sensor events |
| Flow Processor | Normalize and correlate events |
| Identity Service | Kubernetes identity |
| Graph Engine | Relationship construction |
| Baseline Engine | Behavioral learning |
| Detection Engine | Security detection |
| Finding Service | Findings and investigation |
| Notification Service | Alert delivery |

Begin with a modular backend. Split deployment units according to scaling and isolation requirements.

## 9.2 Technology decisions

| Component | Technology |
|---|---|
| Backend | Go |
| API | REST + gRPC |
| Live updates | WebSocket |
| Message bus | NATS JetStream |
| Relational DB | PostgreSQL |
| Analytics DB | ClickHouse |
| Cache | Redis |
| Object storage | S3-compatible |
| Frontend | Next.js + React |
| Deployment | Helm |
| Monitoring | Prometheus + OpenTelemetry |

# 10. Event Architecture

Use a versioned event contract.

Every event should include:

```json
{
  "schema_version": "1.0",
  "event_id": "uuid",
  "event_type": "tcp.connect",
  "tenant_id": null,
  "cluster_id": "cluster-id",
  "node_name": "worker-01",
  "agent_id": "agent-id",
  "boot_id": "boot-id",
  "sequence": 123,
  "timestamp": "2026-12-23T04:00:00Z",
  "monotonic_timestamp_ns": 123456789,
  "process": {
    "pid": 1234,
    "tgid": 1234,
    "start_time_ns": 123456,
    "executable": "/usr/bin/python3",
    "cgroup_path": "/kubepods.slice/..."
  },
  "container": {
    "container_id": "containerd://...",
    "name": "application"
  },
  "kubernetes": {
    "namespace": "payments",
    "pod": "payments-api-abc",
    "pod_uid": "pod-uid",
    "workload_kind": "Deployment",
    "workload_name": "payments-api"
  },
  "network": {
    "protocol": "tcp",
    "direction": "outbound",
    "source_ip": "10.244.1.10",
    "source_port": 42100,
    "destination_ip": "10.244.2.20",
    "destination_port": 5432
  },
  "identity": {
    "status": "resolved",
    "confidence": "strong",
    "method": "cgroup"
  }
}
```

The above is a logical contract. Kernel events should initially carry only fields actually observable at the hook. Userspace enrichment populates Kubernetes and process metadata.

# 11. API Requirements

Version all external APIs.

Initial endpoints:

```text
POST   /api/v1/clusters/enroll
GET    /api/v1/clusters
GET    /api/v1/clusters/{id}
GET    /api/v1/clusters/{id}/agents

GET    /api/v1/clusters/{id}/topology
GET    /api/v1/clusters/{id}/topology/stream

GET    /api/v1/clusters/{id}/flows
GET    /api/v1/clusters/{id}/workloads
GET    /api/v1/clusters/{id}/services

GET    /api/v1/findings
GET    /api/v1/findings/{id}
PATCH  /api/v1/findings/{id}

GET    /api/v1/investigations/{id}
POST   /api/v1/investigations
```

Agent ingestion uses gRPC and mutual TLS.

# 12. Database Architecture

## PostgreSQL

Stores:

- Tenants.
- Users.
- Roles.
- Clusters.
- Nodes.
- Agents.
- Certificates.
- Kubernetes identities.
- Workloads.
- Pods.
- Containers.
- Services.
- Identity history.
- Graph metadata.
- Detection rules.
- Findings.
- Investigations.
- Audit events.

## ClickHouse

Stores:

- Raw network observations.
- Normalized network events.
- Aggregated flows.
- Historical communication.
- DNS metadata.
- Connection statistics.

## Redis

Stores:

- Live graph cache.
- Short-lived agent state.
- WebSocket subscription state.
- Temporary correlation cache.

# 13. Deployment Architecture

## 13.1 SaaS

```text
KUBELIUM SaaS
  |
  +-- API Gateway
  +-- Cluster Manager
  +-- Ingestion
  +-- Graph Engine
  +-- Security Engine
  +-- Frontend
  +-- PostgreSQL
  +-- ClickHouse
  +-- NATS
  |
  +-- Customer Kubernetes Clusters
       |
       +-- Node Sensor DaemonSet
       +-- Metadata Controller
```

## 13.2 Self-hosted

All control-plane and data infrastructure runs within customer-controlled infrastructure.

Requirements:

- Private image registry.
- Offline installation.
- Customer-managed TLS.
- Customer-managed encryption.
- No mandatory telemetry export.
- Configurable data retention.
- Backup and restore.
- Air-gapped upgrade support.

## 13.3 Sensor deployment

- Kubernetes DaemonSet.
- Linux nodes only.
- One instance per eligible node.
- Host PID visibility where needed.
- Read-only host proc and cgroup mounts.
- BPF filesystem access.
- Minimal capabilities.
- Explicit resource limits.
- Rolling upgrades.
- Node-level health reporting.

# 14. Security Requirements

- Per-agent certificate identity.
- mTLS.
- Short-lived enrollment tokens.
- Automatic certificate rotation.
- Least-privilege RBAC.
- Tenant isolation.
- Database encryption.
- Audit logging.
- Signed container images.
- SBOM.
- Vulnerability scanning.
- No arbitrary packet payload collection.
- No default process argument collection.
- Configurable DNS metadata retention.

# 15. Non-functional Requirements

Initial targets requiring benchmark validation:

| Area | Target |
|---|---|
| Sensor memory | Under 150 MB baseline |
| Sensor CPU | Under 5% of one core at defined reference load |
| Event delivery | p95 under 1 second |
| Graph freshness | p95 under 2 seconds |
| Agent recovery | Automatic |
| Event loss | Measured and exposed |
| Availability | 99.9% control-plane target |
| Retention | Configurable |
| Architecture | amd64 and arm64 |

# 16. Product Roadmap

## Phase 1: Node Sensor

- eBPF TCP collection.
- Process attribution.
- Container attribution.
- Kubernetes DaemonSet.
- Local JSON output.
- UDP and DNS collection.

## Phase 2: Backend

- Agent enrollment.
- Secure ingestion.
- Event processing.
- Identity synchronization.
- Historical storage.

## Phase 3: Network Intelligence

- Graph construction.
- Service mapping.
- Live topology.
- Historical flow explorer.

## Phase 4: Security Intelligence

- Behavioral baseline.
- Detection rules.
- Security findings.
- Threat enrichment.

## Phase 5: Production Platform

- SaaS multi-tenancy.
- Self-hosted installation.
- High availability.
- Operational dashboards.
- Security hardening.

# 17. Acceptance Criteria

The initial complete platform is considered successful when:

1. A Kubernetes cluster can enroll with KUBELIUM.
2. Every eligible worker node runs a healthy sensor.
3. TCP and UDP activity is observed.
4. Process identity is correctly associated with socket observations.
5. Container identity is resolved.
6. Kubernetes Pod identity is resolved.
7. Service destinations can be mapped when sufficient evidence exists.
8. External communication is visible.
9. The frontend renders live network topology.
10. Analysts can inspect individual communication edges.
11. Historical communication is searchable.
12. Unexpected communication produces explainable findings.
13. Missing telemetry is clearly indicated.
14. Both SaaS and self-hosted deployments use the same sensor implementation.

# 18. Engineering Principles

- Prefer correctness over event volume.
- Never invent identity relationships.
- Preserve raw observations.
- Keep identity history.
- Make event loss measurable.
- Separate collection from detection.
- Keep enforcement outside the initial release.
- Treat unknown attribution as a valid result.
- Design for kernel compatibility.
- Build for operational reliability.

---

**End of PRD.md**

