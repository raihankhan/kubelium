// SPDX-License-Identifier: Apache-2.0

/**
 * Types mirroring the GraphQL schema exactly.
 *
 * They are hand-written rather than generated because the schema is small and
 * committed on the server side; a mismatch is caught by the query in
 * `lib/queries.ts`, which is written against these names.
 */

export type Level = "NAMESPACE" | "WORKLOAD" | "POD";

export type NodeKind =
  | "NAMESPACE"
  | "WORKLOAD"
  | "POD"
  | "SERVICE"
  | "HOST"
  | "EXTERNAL"
  | "UNKNOWN"
  /**
   * A private-network address that resolved to neither a pod nor a Service,
   * including RFC 6598 CGNAT.
   *
   * Distinct from UNKNOWN because the two answer different questions: an unknown
   * node is a gap in attribution, while a LAN peer is a positive statement that
   * a reachable machine exists on your network.
   */
  | "LAN_PEER"
  /**
   * A cloud instance metadata service endpoint.
   *
   * Its own kind rather than a LAN peer with a badge, because the finding is
   * categorically different: IMDS hands out cloud credentials to whoever asks, so
   * a pod that can reach it can often read the node's IAM role.
   */
  | "IMDS";

export type DegradationCode =
  | "IDENTITY_UNSYNCED"
  | "NO_SENSORS"
  | "TRUNCATED_FLOWS"
  | "EDGES_DROPPED"
  | "UNKNOWN_NODES"
  | "INGEST_STALE";

export interface Degradation {
  code: DegradationCode;
  detail: string;
}

export interface TopologyNode {
  key: string;
  kind: NodeKind;
  label: string;
  namespace: string | null;
  name: string | null;
  podUID: string | null;
  clusterNode: string | null;
  /**
   * The controller that owns this pod ("Deployment"), resolved by the identity
   * service walking the owner chain to its top.
   *
   * null means the owner chain is not known, which is NOT the same as a pod with
   * no controller: it can also mean identity has not resolved this pod yet. Do
   * not render null as "bare Pod".
   */
  workloadKind: string | null;
  /** The controller's name ("coredns"), without the replica hash. */
  workloadName: string | null;
  /**
   * Offline MaxMind enrichment for an external peer.
   *
   * null means NOT ENRICHED, which is the default and is not an error: the
   * database is optional and is mounted rather than baked into the image. Render
   * null as "not enriched", never as a location with empty fields.
   */
  geo: Geo | null;
  /**
   * The executables seen opening sockets from this node.
   *
   * Empty when the sensor resolved none — a listening socket with no accepted
   * connection carries pid 0 and no comm. At NAMESPACE level this is a union
   * across the namespace's pods, so show a count rather than implying one
   * process.
   */
  processes: Process[];
  /**
   * The Kubernetes labels on this node's pod.
   *
   * At a ROLLED-UP level these are the INTERSECTION across the group's members,
   * not a union: a namespace holding `app=coredns` and `app=metrics-server` has
   * no single `app`, and a union would let a filter match pods that do not carry
   * the label. A match at namespace level therefore means every pod in it
   * matches.
   *
   * Empty means "no label is common to every member", which is
   * indistinguishable from a pod with no labels — and both render honestly as no
   * labels. Drill to pod level to see what individual pods carry.
   */
  labels: Label[];
  /**
   * The container images running on this node's pod.
   *
   * At a ROLLED-UP level this is a UNION across members, deduplicated by image —
   * deliberately unlike labels. A namespace running six images genuinely runs
   * six images, and an image in the list really is in the group, so a union
   * cannot produce a false positive the way a label union can.
   *
   * Empty for a node that is not a pod, and for a pod whose status the identity
   * service has not reported yet — which is a real state, not an error.
   */
  containers: Container[];
  deleted: boolean;
}

/** A Kubernetes label on a pod. */
export interface Label {
  key: string;
  value: string;
}

/** One container in a pod. */
export interface Container {
  /** The container name within the pod ("nginx", "istio-proxy"). */
  name: string | null;
  /** The image reference ("docker.io/library/nginx:1.27"). */
  image: string | null;
  /** The resolved image digest, which identifies an image when a tag is re-pushed. */
  imageID: string | null;
  /**
   * Whether the container is currently running.
   *
   * Carried because a terminated init container still appears in a pod's status,
   * and drawing it the same as a running one would claim something is executing
   * that is not.
   */
  running: boolean;
}

/** The executable behind a socket. */
export interface Process {
  /** Process ID. 0 when the sensor could not attribute one. */
  pid: number;
  /** The kernel's 15-character task name ("coredns", "k3s-server"). */
  comm: string | null;
  /** Resolved executable path. */
  exePath: string | null;
  /** Systemd unit for a host process, parsed from the cgroup path. */
  systemdUnit: string | null;
}

/**
 * What an offline MaxMind database says about an external peer.
 *
 * Coordinates are deliberately absent: MaxMind warns they must not be used to
 * identify a particular address or household, and a security surface that
 * renders a map pin invites exactly that use.
 */
export interface Geo {
  asn: number | null;
  asOrg: string | null;
  country: string | null;
  countryName: string | null;
  city: string | null;
  region: string | null;
}

/**
 * One executable seen opening flows on an edge.
 *
 * Separate from Process because it carries the image and a flow count, neither
 * of which a node-level process has.
 */
export interface EdgeProcess {
  pid: number;
  comm: string | null;
  exePath: string | null;
  /**
   * Container image the process ran in.
   *
   * A hint, not a claim: the sensor resolves a container ID, not a
   * process-to-container mapping, so on a multi-container pod this is the pod's
   * first image. The container list in the node drawer is authoritative.
   */
  image: string | null;
  /**
   * Records this executable contributed to the edge.
   *
   * NOT a flow count. A flow emits several kernel events, so this over-counts by
   * that factor — but it can also under-count, because `connections` counts
   * every flow while this counts only records that carried a process. Measured
   * live: 119 connections against 8 records on one edge. Different denominators,
   * so a ratio between them is meaningless rather than merely inflated.
   *
   * Useful for ranking: an executable contributing far more records opened far
   * more connections.
   */
  records: number;
  lastSeen: string;
}

export interface TopologyEdge {
  id: string;
  src: string;
  dst: string;
  protocol: string | null;
  portClass: string | null;
  connections: number;
  newFlows: number;
  closedFlows: number;
  truncated: number;
  errors: number;
  /**
   * Flows the local side ACCEPTED.
   *
   * This is the field that answers "who is connecting TO us". The arrow on the
   * edge cannot: it shows the graph's endpoint order, not which side initiated
   * the TCP connection.
   */
  inbound: number;
  /** Flows the local side initiated. */
  outbound: number;
  /**
   * Flows whose direction the sensor never observed.
   *
   * Usually the largest of the three on a live cluster, because direction is
   * set only by a connect or accept event: a socket already open when the
   * sensor started, or one whose correlation entry was evicted, never gets one.
   *
   * The three sum to `connections`. Show it rather than folding it into
   * `outbound` — an inbound connection from the public internet is precisely the
   * finding this graph exists to surface, so a fabricated one is worse than a
   * missing one.
   */
  unknownDirection: number;
  lastSeen: string;
  /**
   * The executables seen opening flows on this edge.
   *
   * This is what distinguishes an attacker from the legitimate client. A
   * node-level process list cannot: a pod running a sidecar, an init container
   * and a shell shows all three on the NODE, so an edge to an external address
   * would say only that the pod talked to it.
   */
  processes: EdgeProcess[];
}

export interface Topology {
  level: Level;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  /** Always "connections". The sensor emits no byte counts. */
  unit: string;
  generatedAt: string;
  /** Empty means complete. Never null. */
  degraded: Degradation[];
  /**
   * Findings from the overlays, computed over this view's nodes and edges.
   *
   * Each is a pure function of the topology — no extra state, no history, no
   * second data source — which is deliberate: a finding can never disagree with
   * the graph it is drawn over. It is also the limitation, stated per overlay
   * rather than hidden. A graph-computed overlay can only find what the topology
   * shows.
   *
   * Empty means the overlays found nothing, which is NOT the same as "nothing is
   * wrong": read `degraded` alongside it.
   */
  findings: Finding[];
}

/** One overlay hit. */
export interface Finding {
  /** Which overlay produced this. */
  overlay: Overlay;
  /**
   * A coarse triage hint, not a score.
   *
   * Three levels rather than a number, because a number implies a precision
   * these heuristics do not have.
   */
  severity: Severity;
  /** Node keys involved, actor first. The UI highlights exactly these. */
  nodes: string[];
  /** Edge ids that constitute the finding. */
  edges: string[];
  /**
   * A one-line explanation that states WHY this matched, including the
   * threshold, so a reader can disagree with it without reading the source.
   */
  detail: string;
}

/**
 * The overlays.
 *
 * `imds_access` is the highest-signal: a pod reaching the metadata service can
 * often read the node's IAM role. `fleet_sweep` is breadth — one external source
 * reaching many internal hosts. `lateral_movement` is a sensitive port crossing a
 * namespace boundary. `suspicious_egress` is the weakest and says so: it reports
 * the SHAPE exfiltration takes, not a verdict on the destination.
 */
export type Overlay =
  | "imds_access"
  | "fleet_sweep"
  | "lateral_movement"
  | "suspicious_egress";

/** A coarse triage hint. */
export type Severity = "high" | "medium" | "low";

export interface SeriesPoint {
  at: string;
  connections: number;
  newFlows: number;
}

/** SNAPSHOT, DELTA or RESYNC. */
export interface TopologyEvent {
  kind: "SNAPSHOT" | "DELTA" | "RESYNC" | string;
  sequence: number;
  topology: Topology | null;
  reason: string | null;
}

/** The whole cluster. Every other scope names a namespace. */
export const SCOPE_CLUSTER = "*";

const NODE_KINDS = new Set<string>([
  "NAMESPACE",
  "WORKLOAD",
  "POD",
  "SERVICE",
  "HOST",
  "EXTERNAL",
  "UNKNOWN",
  "LAN_PEER",
  "IMDS",
]);

const DEGRADATION_CODES = new Set<string>([
  "IDENTITY_UNSYNCED",
  "NO_SENSORS",
  "TRUNCATED_FLOWS",
  "EDGES_DROPPED",
  "UNKNOWN_NODES",
  "INGEST_STALE",
]);

/**
 * normalizeTopology canonicalises enum values at the data boundary.
 *
 * The server USED to serialise enums in lowercase (`"kind":"external"`) while
 * the schema declared them uppercase, and every lookup downstream missed: nodes
 * fell into the "unknown" layout column, glyphs and badges rendered empty, and
 * egress detection returned false for every edge — with no error anywhere,
 * because a map miss is not a crash.
 *
 * The server now emits the value the schema declares, so the uppercasing here
 * is a tolerance rather than a requirement. It stays because the cost is one
 * string call and it keeps a mixed-version deployment working during a roll-out,
 * where an old graph-api pod and a new UI can briefly coexist.
 *
 * An unrecognised value maps to UNKNOWN rather than throwing. A server that
 * adds a node kind must not blank the whole view; an unknown node is visible
 * and honest, a crashed UI is neither.
 */
export function normalizeTopology(t: Topology): Topology {
  return {
    ...t,
    nodes: t.nodes.map((n) => ({
      ...n,
      kind: NODE_KINDS.has(n.kind.toUpperCase())
        ? (n.kind.toUpperCase() as NodeKind)
        : "UNKNOWN",
    })),
    degraded: t.degraded.map((d) => ({
      ...d,
      code: DEGRADATION_CODES.has(d.code.toUpperCase())
        ? (d.code.toUpperCase() as DegradationCode)
        : "UNKNOWN_NODES",
    })),
    // Defaulted rather than passed through, for the same mixed-version reason
    // the uppercasing above is kept: during a roll-out an older graph-api pod
    // can serve a topology with no `findings` field at all, and a consumer
    // calling .map() on undefined would blank the whole view rather than show
    // the graph it was given.
    findings: t.findings ?? [],
  };
}
