// SPDX-License-Identifier: Apache-2.0

import { MarkerType, type Edge, type Node } from "@xyflow/react";

import { buildObstacles, routeAll, type Route } from "./route";

import type { Topology, TopologyEdge, TopologyNode } from "./types";

/**
 * Deterministic layered layout.
 *
 * A live topology must not reshuffle every time the data ticks. Force-directed
 * layout re-settles on every change, and that reads as the graph being broken
 * rather than as it being live -- the single biggest UX risk in a live graph
 * view. Positions here are a pure function of the node SET, so a node that
 * exists keeps its place across ticks; only a node that appears or disappears
 * changes anything.
 *
 * Columns come from the node's ROLE in the graph, not from its kind alone:
 *
 *   0  pure source      - originates edges, receives none
 *   1  internal         - both, and inside the cluster
 *   2  internal sink    - receives, originates nothing
 *   3  host / external  - outside the cluster: the egress side
 *
 * Ranking by role rather than by kind is what keeps edges pointing one way. A
 * fixed kind-to-column map put an unattributed SOURCE to the right of its own
 * destination, so its edge doubled back across the canvas and ran off-screen.
 * Mutual pairs (A talks to B and B talks to A) hit the same thing.
 *
 * Egress -- the thing a security engineer hunts -- therefore always flows left
 * to right, so a scan reads the same direction as the traffic.
 */

/** Node kinds that represent something inside the cluster. */
const INTERNAL_KINDS = new Set(["NAMESPACE", "WORKLOAD", "POD", "SERVICE"]);

/**
 * Horizontal distance between two column origins.
 *
 * The gap is what a same-column arc has to route through. Nodes are up to 280px
 * wide, so at a 340px gap only 60px of corridor remained — and twenty pod-to-pod
 * arcs sharing 60px spread at 1.9px each, which is sub-pixel at fit zoom and
 * draws as one thick bundle. That is the whole reason same-column edges read as
 * a smear rather than as separate connections.
 *
 * 440 leaves 160px of corridor, enough for a visible fan. It also has to fit:
 * five columns at this pitch span 1840px, which a fit-to-screen view still
 * shows, and the minimap exists for when it does not.
 */
const COLUMN_GAP = 440;
const ROW_GAP = 92;
const ORIGIN_X = 80;
const ORIGIN_Y = 80;

/** What a rendered node carries. */
export interface NodeData extends Record<string, unknown> {
  node: TopologyNode;
  dimmed: boolean;
  isEgressTarget: boolean;
  /**
   * The level this node was rendered at.
   *
   * The card needs it to decide whether a field is redundant: at namespace level
   * the label IS the namespace, so drawing it again as a sub-line would be
   * noise, while at pod level it is the first thing a reader needs.
   */
  level: Topology["level"];
}

/** What a rendered edge carries. */
export interface EdgeData extends Record<string, unknown> {
  edge: TopologyEdge;
  dimmed: boolean;
  egress: boolean;
  live: boolean;
  label: string;

  /**
   * Where this edge's bend falls along its span, and its ordinal among edges
   * that leave the same node.
   *
   * Every smooth-step path between two columns bends at the midpoint by
   * default, so a node with ten outgoing edges drew all ten down ONE vertical
   * line — indistinguishable from each other, with their labels stacked on top
   * of each other. On a live cluster 28 of 68 labels were overlapping.
   *
   * Staggering the bend by ordinal separates the vertical runs into lanes.
   */
  /**
   * Whether to draw a label at all.
   *
   * Labelling every edge produced 22 overlapping pairs out of 62 labels. The
   * overlaps were 4-21px near-misses, so spacing alone could not fix them: the
   * density was the problem. A label that cannot be read is worse than no
   * label, because it looks like information.
   */
  showLabel: boolean;
  /** The collision-aware path, precomputed by the layout. */
  route: Route | null;
}

/**
 * isEgress reports whether an edge leaves the cluster.
 *
 * It is a property of the DESTINATION: traffic leaves the cluster when the
 * thing it reaches is outside it. The source only has to be inside, which
 * includes a host process — on a real node most egress originates from the host
 * (a daemon, a kubelet probe, an operator's shell), not from a pod.
 *
 * The original rule required the source to be strictly INTERNAL (namespace,
 * workload, pod or service) and excluded HOST as a source. On a live cluster
 * that marked 0 of 34 edges that actually left the cluster, so the single
 * highlight a security engineer hunts for never fired at all.
 *
 * A cluster node (HOST) as the DESTINATION is not egress: node-to-node traffic
 * stays inside the cluster. An EXTERNAL destination always is, whatever
 * originated it. An UNKNOWN destination is NOT egress — it may well be an
 * internal address identity has not resolved yet, and colouring it as leaving
 * the cluster would be a guess presented as a finding. A LAN_PEER destination
 * is not egress either, and for a stronger reason: it is definitionally on the
 * operator's own network, so the traffic did not leave it.
 *
 * A LAN_PEER as the SOURCE is deliberately NOT counted as inside. It is outside
 * the cluster by definition, so an edge from a LAN peer to an internet endpoint
 * is not the cluster's egress — and marking it as such would be a guess
 * presented as a finding. (The sensor cannot in practice observe a connection
 * between two remote endpoints, so this case should not arise; not claiming it
 * is the answer that costs nothing if it does.)
 */
export function isEgress(src: TopologyNode, dst: TopologyNode): boolean {
  const srcInside = INTERNAL_KINDS.has(src.kind) || src.kind === "HOST";
  return srcInside && dst.kind === "EXTERNAL";
}

/**
 * The column a node belongs to, by KIND.
 *
 * One column per kind, so "all pods" and "all services" are each a single
 * readable column:
 *
 *   0  HOST       the cluster node itself
 *   1  POD/WORKLOAD/NAMESPACE  compute
 *   2  SERVICE    the stable named thing
 *   3  LAN_PEER   a reachable machine on the operator's own network
 *   4  IMDS       cloud instance metadata — credential exposure, never routine
 *   5  EXTERNAL   the egress target
 *   6  UNKNOWN    unattributed endpoints, ALWAYS LAST
 *
 * UNKNOWN IS LAST, AND ALWAYS WILL BE.
 *
 * Every other column's position says something about the reading order —
 * inside to outside, cluster to network to internet. An unattributed endpoint
 * says the opposite: it is the one thing the system could not place, so putting
 * it anywhere in that sequence makes a claim the data does not support.
 *
 * The consequence is that an unattributed node sits to the RIGHT of the egress
 * column, past the internet, where nothing else is. That is the point: a reader
 * scanning left to right ends on what could not be attributed, which is also
 * where they should look last. It also means the column is a stable landmark —
 * it does not move when other kinds are added, because it is defined as the end
 * rather than as a position in the middle.
 *
 * The one thing that would break this is a kind added later and given a number
 * past UNKNOWN's. That is why the order lives in the COLUMN_ORDER table below
 * rather than in a switch of literals: a switch cannot express ordering, so the
 * invariant would be a comment, whereas a table makes it a property of the data.
 * Adding a kind means adding a row, and the row's position is visible.
 *
 * WHY KIND AND NOT EDGE DIRECTION.
 *
 * This used to rank by which direction a node's edges travel — originates,
 * receives, or both — on the reasoning that a column should say which way
 * traffic flows. That split a single kind across several columns: at pod level
 * the pods landed in three different columns, because a StatefulSet happened to
 * only receive, the Deployments both originated and received, and the DaemonSets
 * only originated. Measured on a live cluster: StatefulSet at one x, twelve
 * Deployments at another, two DaemonSets at a third.
 *
 * The cost was not aesthetic. A pod talking to a service in a different column
 * has to cross every column between them, and the router has to route around
 * the nodes in those columns — which is precisely the "edges going over the
 * nodes" report. Column membership is a property of what a thing IS; edge
 * direction is a property of one moment's traffic. Using the second to decide
 * the first makes the layout reshuffle when traffic changes and guarantees
 * avoidable crossings.
 *
 * The direction information is not lost — it is on the edge, as an arrowhead and
 * as the inbound/outbound split in the detail panel. It was never a good fit
 * for deciding which column a node sits in.
 *
 * KIND, NOT CONTROLLER KIND: a pod's owning controller must not move it. A
 * DaemonSet pod and a Deployment pod are both pods and belong in one column;
 * splitting them by controller is what produced three pod columns. The
 * controller is shown as the node's icon and badge instead.
 */
/**
 * Every kind's column, in reading order.
 *
 * A table rather than a switch so that "UNKNOWN is last" is a PROPERTY OF THE
 * DATA rather than a comment promising it. A switch returning literals cannot
 * express ordering, so a kind added later and given a number past UNKNOWN's
 * would silently break the one rule that must hold — and nothing would catch it,
 * because the switch still compiles and still returns a number.
 *
 * Reading this array top to bottom IS the left-to-right order on screen.
 */
const COLUMN_ORDER = [
  "HOST",
  "NAMESPACE",
  "WORKLOAD",
  "POD",
  "SERVICE",
  "LAN_PEER",
  "IMDS",
  "EXTERNAL",
  "UNKNOWN",
] as const;

/**
 * columnFor returns a kind's column index.
 *
 * UNKNOWN is last by construction: it is the final entry of COLUMN_ORDER, so
 * there is no number to keep in sync and no way for a newly added kind to land
 * past it without being added to this table in the right place.
 *
 * An unrecognised kind from a newer server goes with the compute column rather
 * than being dropped or given a column of its own, which would silently add a
 * column and push everything else sideways. It deliberately does NOT fall into
 * UNKNOWN's column: "we do not know what this kind is" is a different statement
 * from "we could not attribute this endpoint", and merging them would bury the
 * second in the first.
 */
function columnFor(kind: string): number {
  const i = (COLUMN_ORDER as readonly string[]).indexOf(kind);
  return i >= 0 ? i : COLUMN_ORDER.indexOf("POD");
}

/**
 * UNKNOWN's column, exported so a consumer can assert the invariant rather than
 * hardcode a literal that a future edit could invalidate.
 */
export const COLUMN_UNKNOWN = COLUMN_ORDER.indexOf("UNKNOWN");

/**
 * matchesLabels reports whether any of a node's labels matches the query.
 *
 * Labels are what make the graph filterable the way an operator already thinks:
 * "everything with app=coredns", "everything in the payments team". A node can
 * otherwise only be found by its name, and a pod name is a ReplicaSet hash
 * nobody can type from memory.
 *
 * The match is on `key=value` and on the key or value alone, so both
 * `app=coredns` and `coredns` find the pod. Matching the key alone would make
 * `app` return every pod in the cluster, which is not a filter.
 *
 * At a rolled-up level the server sends an INTERSECTION across the group's
 * members, so a match here means every pod in the group matches — the filter
 * cannot silently return pods that do not carry the label.
 */
function matchesLabels(n: TopologyNode, q: string): boolean {
  for (const l of n.labels) {
    if (
      l.key.toLowerCase().includes(q) ||
      l.value.toLowerCase().includes(q) ||
      `${l.key}=${l.value}`.toLowerCase().includes(q)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * matchesContainers reports whether any of a node's container images matches.
 *
 * Filtering on an image answers "which pods are running the affected version",
 * which is the question a CVE advisory actually asks and which a pod name
 * cannot answer. A tag is matched as a substring, so `nginx:1.27` finds it and
 * so does `1.27`.
 */
function matchesContainers(n: TopologyNode, q: string): boolean {
  for (const c of n.containers) {
    if ((c.image ?? "").toLowerCase().includes(q)) {
      return true;
    }
  }
  return false;
}

/**
 * layout turns a topology into positioned xyflow nodes and edges.
 *
 * `previous` is the last layout, used to keep a node where it was when its
 * column and row have not changed. Passing it makes a tick that changes only
 * counts cost zero movement.
 */
export function layout(
  topology: Topology,
  previous: Map<string, { x: number; y: number }> | null,
  filter: string,
  selectedEdge: string | null,
  /**
   * Real rendered node sizes, from React Flow's `measured`.
   *
   * A node is 168-280px wide depending on its label, so a fixed width for
   * obstacle boxes let every long-label node extend past its assumed box and
   * edges routed straight through it. Measured sizes are the only accurate
   * source: routing happens before the first measure, so the first pass uses a
   * conservative maximum and the next tick corrects it.
   */
  measured?: Map<string, { width: number; height: number }>,
  /**
   * A finding's nodes and edges, to focus.
   *
   * Selecting a finding is the same interaction as selecting an edge: the
   * involved nodes stay lit and everything else dims. Reusing the focus path
   * rather than adding a parallel one means a finding and an edge can never
   * disagree about what "highlighted" means.
   */
  highlight?: { nodes: Set<string>; edges: Set<string> },
): { nodes: Node<NodeData>[]; edges: Edge<EdgeData>[]; positions: Map<string, { x: number; y: number }> } {
  const byKey = new Map<string, TopologyNode>();
  for (const n of topology.nodes) {
    byKey.set(n.key, n);
  }

  // A node is "involved" in egress if any edge it participates in is egress, so
  // the target side of an egress edge can be marked even when it also appears
  // in internal edges.
  const egressTargets = new Set<string>();
  const egressEdges = new Set<string>();
  for (const e of topology.edges) {
    const src = byKey.get(e.src);
    const dst = byKey.get(e.dst);
    if (src && dst && isEgress(src, dst)) {
      egressTargets.add(dst.key);
      egressEdges.add(e.id);
    }
  }

  // Which nodes survive the search filter.
  const visible = new Set<string>();
  if (filter.trim() === "") {
    for (const n of topology.nodes) {
      visible.add(n.key);
    }
  } else {
    const q = filter.trim().toLowerCase();
    for (const n of topology.nodes) {
      if (
        n.label.toLowerCase().includes(q) ||
        (n.namespace ?? "").toLowerCase().includes(q) ||
        n.kind.toLowerCase().includes(q) ||
        matchesLabels(n, q) ||
        matchesContainers(n, q)
      ) {
        visible.add(n.key);
      }
    }
    // An edge survives when both endpoints do; a surviving edge therefore drags
    // its endpoints into view, so a filter on `prod` still shows what prod talks
    // to rather than a set of disconnected nodes.
    for (const e of topology.edges) {
      if (visible.has(e.src) || visible.has(e.dst)) {
        visible.add(e.src);
        visible.add(e.dst);
      }
    }
  }

  // An edge with a selected counterpart keeps that counterpart visible.
  const focused = new Set<string>();
  if (selectedEdge !== null) {
    for (const e of topology.edges) {
      if (e.id === selectedEdge) {
        focused.add(e.src);
        focused.add(e.dst);
      }
    }
  }

  // A selected finding focuses its own nodes. A finding's edges are already
  // listed in it, so the nodes are what need collecting from the topology.
  if (highlight) {
    for (const n of topology.nodes) {
      if (highlight.nodes.has(n.key)) {
        focused.add(n.key);
      }
    }
  }

  const keptNodes = topology.nodes.filter((n) => visible.has(n.key));
  const keptEdges = topology.edges.filter(
    (e) => visible.has(e.src) && visible.has(e.dst),
  );

  // Group into columns, then order each column so two renders of the same set
  // produce the same order.
  const columns = new Map<number, TopologyNode[]>();
  for (const n of keptNodes) {
    const col = columnFor(n.kind);
    const list = columns.get(col);
    if (list) {
      list.push(n);
    } else {
      columns.set(col, [n]);
    }
  }

  const colIndices = [...columns.keys()].sort((a, b) => a - b);

  // Seed each column alphabetically, which is the order a reader can verify by
  // eye and which carries no dependency on traffic at all.
  for (const list of columns.values()) {
    list.sort((a, b) => (a.label < b.label ? -1 : a.label > b.label ? 1 : 0));
  }

  // Then reorder by BARYCENTER: each node moves toward the mean row of the
  // nodes it is connected to.
  //
  // WHY. Sorting by label alone is deterministic but produces crossings for free:
  // a node near the top of its column whose only neighbour sits near the bottom
  // of the next one draws a line straight across every row between them, and so
  // does every other such pair. Measured on the reference cluster with label
  // order alone: 1367 edge crossings over 145 edges.
  //
  // WHAT THIS COSTS, STATED PLAINLY. Order is now a function of the EDGE set as
  // well as the node set, so a node can move when traffic changes. That is in
  // direct tension with the stability property this layout was built around, and
  // it is why this is a bounded number of sweeps over a seeded order rather than
  // an iteration to a fixed point: the sweeps move nodes only as far as one
  // pass of evidence justifies, and the label order remains the tie-break, so a
  // node with no edges never moves at all.
  //
  // A column with no cross-column neighbours keeps its label order exactly, so
  // an isolated column is unaffected.
  if (keptEdges.length > 0) {
    // Row index of every node under the CURRENT order.
    const rowOf = new Map<string, number>();
    const recomputeRows = () => {
      rowOf.clear();
      for (const list of columns.values()) {
        list.forEach((n, i) => rowOf.set(n.key, i));
      }
    };

    // Neighbours across columns only. A same-column edge says nothing about
    // where a node should sit relative to its own column, and including it
    // would let two nodes pull each other into a cycle.
    const neighbours = new Map<string, string[]>();
    for (const e of keptEdges) {
      if (columnFor(byKey.get(e.src)?.kind ?? "UNKNOWN") === columnFor(byKey.get(e.dst)?.kind ?? "UNKNOWN")) {
        continue;
      }
      for (const [a, b] of [[e.src, e.dst], [e.dst, e.src]] as const) {
        const list = neighbours.get(a);
        if (list) {
          list.push(b);
        } else {
          neighbours.set(a, [b]);
        }
      }
    }

    // The mean row of a node's neighbours.
    //
    // RAW ROW, NOT A FRACTION. A fraction looks more principled — row 3 of a
    // 7-node column is the middle, row 3 of a 45-node column is the top — and it
    // measured far worse: 1369 crossings against 494. Normalising discarded the
    // magnitude that makes the ordering work, because an edge from the middle of
    // a tall column to a 7-node column genuinely wants the middle of the short
    // one, and a fraction expresses that while a raw row cannot.
    const bary = new Map<string, number>();
    const recomputeBary = () => {
      bary.clear();
      for (const [key, list] of neighbours) {
        let sum = 0;
        let seen = 0;
        for (const other of list) {
          const r = rowOf.get(other);
          if (r === undefined) {
            continue;
          }
          sum += r;
          seen++;
        }
        if (seen > 0) {
          bary.set(key, sum / seen);
        }
      }
    };

    recomputeRows();
    // ONE pass, deliberately, over the label order.
    //
    // Measured on the reference cluster: 1 sweep 494 crossings, 2 sweeps 633,
    // 4 and 8 sweeps 619 — iterating converges to a WORSE local optimum than a
    // single pass, and it costs stability for the privilege. A fixed-point loop
    // would be unbounded work on every render for a measured loss.
    recomputeBary();
    for (const list of columns.values()) {
      // A node with no cross-column neighbour takes its LABEL RANK as its
      // barycenter.
      //
      // A sentinel that sorted unanchored nodes first looked reasonable and was
      // badly behaved: the moment such a node acquired one edge it jumped from
      // the front of the column to wherever its neighbour put it. Its label rank
      // is the honest prior — where the node sat before any traffic evidence
      // existed — and both are row indices, so they are directly comparable.
      const rankOf = new Map<string, number>();
      [...list]
        .sort((a, b) => (a.label < b.label ? -1 : a.label > b.label ? 1 : 0))
        .forEach((node, i) => rankOf.set(node.key, i));

      list.sort((a, b) => {
        const ba = bary.get(a.key) ?? rankOf.get(a.key) ?? 0;
        const bb = bary.get(b.key) ?? rankOf.get(b.key) ?? 0;
        return ba !== bb ? ba - bb : a.label < b.label ? -1 : a.label > b.label ? 1 : 0;
      });
    }
  }

  const positions = new Map<string, { x: number; y: number }>();

  // A tall column WRAPS into sub-columns instead of growing into one long pole.
  //
  // WHY. Canvas height is set by the tallest column, and the tallest column on
  // the reference cluster is EXTERNAL at 45 nodes: 45 rows at a 92px pitch is
  // 4100px tall. That one number is what fit-to-screen must shrink to fit a
  // ~900px viewport, so it drives zoom to ~0.4 and every badge below 8px — the
  // whole graph becomes unreadable because of ONE column's length while the other
  // five sit mostly empty.
  //
  // So a column longer than MAX_ROWS_PER_COLUMN folds into sub-columns beside
  // itself: 45 external nodes become 3 sub-columns of 15. That trades height,
  // which is scarce, for width, which is not.
  //
  // THE NEXT COLUMN IS PUSHED RIGHT BY THE WRAP, NOT OVERLAPPED.
  //
  // A fixed COLUMN_GAP between columns is wrong once a column has wrapped: its
  // sub-columns extend past its own slot and land ON the next column. Nodes are
  // up to 280px wide, so a 300px sub-column pitch left only 20px of corridor and
  // the router's obstacles — which are built from these positions — had edges
  // passing straight through nodes. Measured with a naive offset: 79 edges
  // through nodes, 13 of them through their own endpoint.
  //
  // So x is computed CUMULATIVELY: each column starts after the previous one has
  // fully laid out, with COLUMN_GAP of corridor to the right of its last
  // sub-column.
  //
  // THE WRAP IS DETERMINISTIC AND POSITIONAL. A node's slot is a function of its
  // rank in the column, so an unchanged set produces zero movement, exactly as
  // before.
  const MAX_ROWS_PER_COLUMN = 15;
  const SUB_COLUMN_GAP = 320;

  let cursorX = ORIGIN_X;
  colIndices.forEach((col) => {
    const list = columns.get(col) ?? [];
    const subCols = Math.max(1, Math.ceil(list.length / MAX_ROWS_PER_COLUMN));

    list.forEach((n, i) => {
      const sub = Math.floor(i / MAX_ROWS_PER_COLUMN);
      const row = i % MAX_ROWS_PER_COLUMN;
      const next = {
        x: cursorX + sub * SUB_COLUMN_GAP,
        y: ORIGIN_Y + row * ROW_GAP,
      };
      // A previously positioned node in the same column and row keeps its exact
      // position, so an unchanged set produces zero movement.
      const prior = previous?.get(n.key);
      if (prior && prior.x === next.x && prior.y === next.y) {
        positions.set(n.key, prior);
      } else {
        positions.set(n.key, next);
      }
    });

    cursorX += (subCols - 1) * SUB_COLUMN_GAP + COLUMN_GAP;
  });

  const nodes: Node<NodeData>[] = keptNodes.map((n) => ({
    id: n.key,
    type: "topology",
    position: positions.get(n.key) ?? { x: ORIGIN_X, y: ORIGIN_Y },
    data: {
      node: n,
      dimmed: focused.size > 0 && !focused.has(n.key),
      isEgressTarget: egressTargets.has(n.key),
      level: topology.level,
    },
    // A stable node is not draggable into a layout that would be recomputed on
    // the next tick and throw the drag away.
    draggable: false,
  }));

  // Which edges get a label at all.
  //
  // Labelling every edge produced 22 overlapping pairs out of 62 labels: the
  // overlaps were 4-21px near-misses, which no amount of spacing fixes when the
  // density is the problem. A label that cannot be read is worse than no label,
  // because it looks like information.
  //
  // So a label is drawn only when it says something the line does not already
  // say: an error, egress, or a volume large enough to matter. Everything else
  // is reachable by hovering or selecting the edge, which is a deliberate
  // action rather than a permanently cluttered canvas.
  const maxConn = keptEdges.reduce((m, e) => Math.max(m, e.connections), 0);
  const busiest = new Set(
    keptEdges
      .filter((e) => e.connections === maxConn && maxConn > 0)
      .map((e) => e.id),
  );

  // Then the survivors are thinned per DESTINATION until they fit.
  //
  // Errors and egress are the two things an operator hunts, and they can
  // coincide: a node with six failing egress edges produced twelve labels
  // stacked in one 40px column, still unreadable after the filter above. So a
  // per-destination cap keeps the worst offenders and drops the rest, which
  // hover still reveals. Ranking by failures first means the cap never hides
  // the edge that is failing most.
  const LABEL_BUDGET_PER_TARGET = 2;
  const ranked = [...keptEdges].sort((a, b) => {
    if (b.errors !== a.errors) return b.errors - a.errors;
    return b.connections - a.connections;
  });
  const perTarget = new Map<string, number>();
  const labelBudget = new Set<string>();
  for (const e of ranked) {
    const wants = e.errors > 0 || egressEdges.has(e.id) || busiest.has(e.id);
    if (!wants && selectedEdge !== e.id) {
      continue;
    }
    const used = perTarget.get(e.dst) ?? 0;
    if (used >= LABEL_BUDGET_PER_TARGET && selectedEdge !== e.id) {
      continue;
    }
    perTarget.set(e.dst, used + 1);
    labelBudget.add(e.id);
  }

  // Obstacles for collision-aware routing, built from the positions just
  // computed so the route and the layout can never disagree about where a node
  // is.
  const obstacles = buildObstacles(keptNodes, positions, measured);

  // Routes are computed HERE, for every edge at once, not per edge in the
  // component.
  //
  // Per-edge routing could not avoid a thick bundle: each edge independently
  // chose the corridor nearest its own path, so twenty edges from different
  // sources landed in one lane. Allocating lanes globally is what separates
  // them, and it needs the whole edge set.
  const routes = routeAll(
    keptEdges.map((e) => ({ id: e.id, src: e.src, dst: e.dst })),
    positions,
    obstacles,
  );

  const edges: Edge<EdgeData>[] = keptEdges.map((e) => {
    const src = byKey.get(e.src);
    const dst = byKey.get(e.dst);
    const egress = egressEdges.has(e.id);

    const showLabel = labelBudget.has(e.id) || selectedEdge === e.id;

    return {
      id: e.id,
      source: e.src,
      target: e.dst,
      type: "topology",
      // An arrowhead at the target. Direction is the first thing a reader needs
      // and the graph had no arrows at all, so "who talks to whom" was only
      // inferable from column order -- which is a convention, not a signal.
      markerEnd: egress
        ? { type: MarkerType.ArrowClosed, width: 18, height: 18, color: "var(--egress)" }
        : { type: MarkerType.ArrowClosed, width: 16, height: 16, color: "var(--edge-arrow)" },
      // Draw the edges that matter ON TOP.
      //
      // In a dense fan, an error edge buried under twenty quiet ones is
      // invisible. React Flow honours zIndex per edge, so failures and egress
      // are painted last and cannot be covered.
      zIndex: selectedEdge === e.id ? 30 : e.errors > 0 ? 20 : egress ? 10 : 0,
      data: {
        edge: e,
        dimmed: selectedEdge !== null && e.id !== selectedEdge,
        egress,
        // An edge with new flows in the current bucket animates. One with none
        // is quiet: animation would imply traffic that is not happening.
        live: e.newFlows > 0,
        label: `${e.connections}`,
        showLabel,
        // The finished, collision-aware path. The edge component draws this
        // rather than deriving its own, so routing stays globally coordinated.
        route: routes.get(e.id) ?? null,
      },
      // Focusable and selectable, so the detail panel is reachable by keyboard.
      focusable: true,
      selectable: true,
      // xyflow's own invisible hit target. A 1.5px line is otherwise almost
      // impossible to hover, which made the label reveal unreachable.
      interactionWidth: 20,
      ariaLabel: `${src?.label ?? e.src} to ${dst?.label ?? e.dst}, ${e.connections} connections${
        e.errors > 0 ? `, ${e.errors} failed` : ""
      }`,
    };
  });

  return { nodes, edges, positions };
}

/** An empty result, used before the first snapshot arrives. */
export const EMPTY_LAYOUT: {
  nodes: Node<NodeData>[];
  edges: Edge<EdgeData>[];
  positions: Map<string, { x: number; y: number }>;
} = { nodes: [], edges: [], positions: new Map() };
