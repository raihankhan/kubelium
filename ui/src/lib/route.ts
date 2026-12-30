// SPDX-License-Identifier: Apache-2.0

import type { TopologyNode } from "./types";

/**
 * Obstacle-aware curved routing.
 *
 * Why this exists: the layered layout puts every node in a column, and an edge
 * spanning two or more columns has to pass the ones in between. With
 * right-angle smooth-step paths it drove straight through them — measured on a
 * live cluster, one edge crossed three service nodes at once. No amount of
 * staggering fixes that, because the problem is the corridor, not the spacing.
 *
 * The model is deliberately simple and predictable rather than a general router:
 *
 *   1. An edge leaves its source at the source's right edge and arrives at its
 *      target's left edge.
 *   2. Between those two points the path is a sequence of FLAT RUNS joined by
 *      curves. A flat run spans one COLUMN BAND — the full horizontal extent of
 *      a column's nodes plus clearance — at a height chosen from the free
 *      vertical space of that band.
 *   3. Lanes are allocated globally: every edge crossing a band is ordered by
 *      where its straight line would run, then spread across the interval.
 *
 * The flat run is the whole point. An earlier version placed a single waypoint
 * at each column's CENTRE x and curved between centres, which verifies clearance
 * at exactly one x per column while a node is up to 279px wide: the curve was
 * legal at the centre and cut straight through the node's left or right third.
 * Measured on a live cluster, 23 of 61 edges crossed a node that was neither of
 * their endpoints. Requiring the path to be FLAT across the whole band makes the
 * clearance hold at every x inside it, not just one.
 *
 * Because the layout is deterministic and nodes are sorted by label, the same
 * topology always produces the same routes — a live graph must not reshuffle on
 * every tick.
 */

/** A box an edge must not pass through. */
export interface Obstacle {
  x: number;
  y: number;
  w: number;
  h: number;
  /** The node's key, so an edge may ignore its own endpoints. */
  key: string;
}

/** A route: a bezier path plus where its label belongs. */
export interface Route {
  path: string;
  labelX: number;
  labelY: number;
  /**
   * Approximate arc length in flow units.
   *
   * A travelling particle needs a DURATION, and a fixed duration makes a long
   * edge's particles crawl while a short edge's race. Measuring the curve lets
   * the animation pick a speed in pixels per second instead, so every particle
   * on the canvas moves at a comparable rate and the only difference between
   * two edges is how many particles there are and how fast they travel -- both
   * of which are properties of the traffic, not of the geometry.
   */
  length: number;
}

/**
 * Node box dimensions, matching the `.tnode` CSS.
 *
 * NODE_MAX_W is what an obstacle box assumes before React Flow has measured
 * anything. It is the CSS MAXIMUM, not the minimum, and not an average:
 * over-estimating costs a slightly wider detour, while under-estimating lets an
 * edge pass straight through a node. Once measured, the real size replaces it.
 */
export const NODE_MAX_W = 280;
export const NODE_H = 52;

/**
 * Clearance kept between a route and a node box.
 *
 * Kept small on purpose: nodes are laid out at ROW_GAP 92 with height 52, so
 * only 40px separates adjacent boxes. A larger pad consumed the whole gap and
 * left no corridor at all, which is what made the first version route straight
 * through nodes instead of around them.
 */
const PAD = 8;

/** A gap too small for a line is skipped: threading a 2px gap looks like a bug. */
const MIN_GAP = 12;

/**
 * How far apart two same-column arcs are spread, and how far a sweep may reach
 * before giving up.
 *
 * A column is separated from the next by COLUMN_GAP 440 with nodes up to 280
 * wide, so ~160px of clear corridor exists — enough for eleven distinct lanes at
 * this pitch. The per-band clamp in `routeAll` divides the corridor by the edge
 * count, so a column with more arcs than fit gets a proportionally tighter fan
 * rather than pushing arcs into the next column.
 */
const ARC_LANE_PITCH = 14;
const ARC_MAX_REACH = 260;
const ARC_REACH_STEP = 12;

/**
 * The corner radius of the rounded fallback detour.
 *
 * Rounding CUTS a corner, moving the path inward by up to r·(1 − 1/√2) ≈ 0.29r,
 * and the legs sit at the corridor's edge with only PAD of slack. Twelve pixels
 * costs about 3px, which the padding absorbs; a radius of 40 would eat the
 * clearance the shape exists to provide.
 */
const ARC_CORNER_R = 12;

/**
 * How far a self-loop's control points rise above and below the row.
 *
 * ROW_GAP is 92 with a 52px node, so only 40px separates adjacent cards. The
 * drawn extent of this cubic is about 0.29 × the offset — the control points
 * overshoot, the curve does not — so 48px of control-point rise draws as a loop
 * roughly 28px tall, which clears the 40px gap on both sides.
 */
const SELF_LOOP_RISE = 48;

/**
 * Samples taken along a sweep when checking it against the column.
 *
 * Thirty-two over a path spanning several 92px rows cannot step over a 52px
 * node. The result is a clearance test, not a rendering, so a few percent of
 * error only costs a slightly wider sweep on the next candidate.
 */
const ARC_SAMPLES = 32;

/**
 * Space above the topmost and below the bottommost node in a band.
 *
 * Kept equal to the gap between adjacent nodes rather than an arbitrary large
 * value: a large margin let a lane be allocated far outside the node band, which
 * sent edges off the top of the canvas entirely — visible as curves leaving the
 * viewport with no way to tell where they went.
 */
const MARGIN = 40;

/** An interval of free vertical space inside a band. */
interface Interval {
  top: number;
  bottom: number;
}

/**
 * buildObstacles turns positioned nodes into boxes.
 *
 * Width and height come from React Flow's measurements when they exist, and
 * from the CSS otherwise: routing runs before anything has been measured, so on
 * the first pass it cannot read rendered geometry. If the CSS changes, these
 * constants must change with them — which is why they are exported rather than
 * inlined.
 */
export function buildObstacles(
  nodes: TopologyNode[],
  positions: Map<string, { x: number; y: number }>,
  measured?: Map<string, { width: number; height: number }>,
): Obstacle[] {
  const out: Obstacle[] = [];
  for (const n of nodes) {
    const p = positions.get(n.key);
    if (!p) {
      continue;
    }
    // Prefer the REAL rendered size. A node is 168-280px wide depending on its
    // label, so a fixed width let every long-label node extend past its box and
    // edges routed straight through it -- the exact failure this module exists
    // to prevent.
    //
    // Before the first measure, the CSS maximum is used rather than the minimum:
    // over-estimating an obstacle costs a slightly wider detour, while
    // under-estimating one lets an edge pass through a node.
    const m = measured?.get(n.key);
    out.push({
      x: p.x,
      y: p.y,
      w: m?.width ?? NODE_MAX_W,
      h: m?.height ?? NODE_H,
      key: n.key,
    });
  }
  return out;
}

/**
 * A band: the horizontal extent a column's nodes occupy, plus clearance.
 *
 * Bands are derived from the obstacle boxes rather than from the layout's
 * COLUMN_GAP, because the boxes are the only thing the router can see. Two
 * boxes belong to the same band when their padded extents overlap; the layout
 * separates columns by more than a node's width, so in practice one band is one
 * column.
 */
interface Band {
  left: number;
  right: number;
  /** The nodes inside it, so an endpoint can be mapped back to its band. */
  keys: Set<string>;
}

function bandsOf(obstacles: Obstacle[]): Band[] {
  if (obstacles.length === 0) {
    return [];
  }

  const sorted = [...obstacles].sort((a, b) => a.x - b.x);
  const out: Band[] = [];
  let cur: Band = {
    left: sorted[0]!.x - PAD,
    right: sorted[0]!.x + sorted[0]!.w + PAD,
    keys: new Set([sorted[0]!.key]),
  };

  for (let i = 1; i < sorted.length; i++) {
    const o = sorted[i]!;
    const left = o.x - PAD;
    const right = o.x + o.w + PAD;
    if (left <= cur.right) {
      cur.right = Math.max(cur.right, right);
      cur.keys.add(o.key);
    } else {
      out.push(cur);
      cur = { left, right, keys: new Set([o.key]) };
    }
  }
  out.push(cur);
  return out;
}

/**
 * rowClear reports whether a horizontal line at `y` is free of every node in the
 * band except the ignored endpoints.
 *
 * The endpoint runs rely on this: an edge leaves its source at the source's own
 * centre height and holds that height until it clears the band, which is only
 * safe because rows in a column do not overlap vertically. That is a property of
 * the layout's ROW_GAP, not something the router can assume — so it is checked
 * rather than trusted, and a failure falls back to a plain curve instead of
 * silently drawing through a node.
 */
function rowClear(
  y: number,
  band: Band,
  obstacles: Obstacle[],
  ignore: Set<string>,
): boolean {
  for (const o of obstacles) {
    if (ignore.has(o.key)) {
      continue;
    }
    if (band.right < o.x || band.left > o.x + o.w) {
      continue;
    }
    if (y > o.y - PAD && y < o.y + o.h + PAD) {
      return false;
    }
  }
  return true;
}

/**
 * freeIntervals returns the vertical space available inside a band.
 *
 * Every box in the band blocks its own padded extent, so a lane chosen from the
 * result clears every node in that band at EVERY x in the band — which is the
 * property a single per-column waypoint could not provide.
 *
 * The space ABOVE the topmost node and BELOW the bottommost node is included.
 * Omitting those was a real bug: a column containing a single node has no gap
 * *between* nodes, so the router found no corridor and drew straight through
 * the node it was supposed to avoid.
 */
function freeIntervals(band: Band, obstacles: Obstacle[], ignore: Set<string>): Interval[] {
  const blocked: Interval[] = [];
  for (const o of obstacles) {
    if (ignore.has(o.key)) {
      continue;
    }
    if (band.right < o.x || band.left > o.x + o.w) {
      continue;
    }
    blocked.push({ top: o.y - PAD, bottom: o.y + o.h + PAD });
  }

  if (blocked.length === 0) {
    return [];
  }

  blocked.sort((a, b) => a.top - b.top);

  // Merge overlapping blocks so adjacent nodes do not produce a sliver gap.
  const merged: Interval[] = [blocked[0]!];
  for (let i = 1; i < blocked.length; i++) {
    const cur = blocked[i]!;
    const last = merged[merged.length - 1]!;
    if (cur.top <= last.bottom) {
      last.bottom = Math.max(last.bottom, cur.bottom);
    } else {
      merged.push(cur);
    }
  }

  const free: Interval[] = [];
  free.push({ top: merged[0]!.top - MARGIN, bottom: merged[0]!.top });

  for (let i = 0; i + 1 < merged.length; i++) {
    const a = merged[i]!;
    const b = merged[i + 1]!;
    if (b.top - a.bottom >= MIN_GAP) {
      free.push({ top: a.bottom, bottom: b.top });
    }
  }

  const lastBlock = merged[merged.length - 1]!;
  free.push({ top: lastBlock.bottom, bottom: lastBlock.bottom + MARGIN });

  return free;
}

/** Distance from y to the interval, 0 when inside it. */
function nearest(iv: Interval, y: number): number {
  if (y < iv.top) return iv.top - y;
  if (y > iv.bottom) return y - iv.bottom;
  return 0;
}

/** A point on a cubic bezier at parameter t. */
function bezierAt(
  t: number,
  ax: number,
  ay: number,
  c1x: number,
  c1y: number,
  c2x: number,
  c2y: number,
  bx: number,
  by: number,
): { x: number; y: number } {
  const u = 1 - t;
  const a = u * u * u;
  const b = 3 * u * u * t;
  const c = 3 * u * t * t;
  const d = t * t * t;
  return {
    x: a * ax + b * c1x + c * c2x + d * bx,
    y: a * ay + b * c1y + c * c2y + d * by,
  };
}

/**
 * arcLength approximates one cubic span by flattening it.
 *
 * Eight chords is plenty: the spans here are near-flat S-curves, and the result
 * is only used to pick an animation duration, where a few percent is
 * indistinguishable. The alternative -- `SVGPathElement.getTotalLength` -- needs
 * a DOM node, and routing runs in the layout where there is none.
 */
function arcLength(
  ax: number,
  ay: number,
  c1x: number,
  c1y: number,
  c2x: number,
  c2y: number,
  bx: number,
  by: number,
): number {
  const STEPS = 8;
  let total = 0;
  let prev = { x: ax, y: ay };
  for (let i = 1; i <= STEPS; i++) {
    const p = bezierAt(i / STEPS, ax, ay, c1x, c1y, c2x, c2y, bx, by);
    total += Math.hypot(p.x - prev.x, p.y - prev.y);
    prev = p;
  }
  return total;
}

/**
 * A plain horizontal S-curve, for edges whose endpoints are in different
 * columns but that cross no band between them.
 */
function curve(sx: number, sy: number, tx: number, ty: number): Route {
  const dx = tx - sx;
  // Control points pulled toward the middle horizontally, so the line leaves
  // and arrives perpendicular to the node edges.
  const c1x = sx + dx * 0.5;
  const c2x = tx - dx * 0.5;

  const path = `M ${sx} ${sy} C ${c1x} ${sy}, ${c2x} ${ty}, ${tx} ${ty}`;

  // Midpoint of a cubic bezier at t=0.5.
  const mx = 0.125 * sx + 0.375 * c1x + 0.375 * c2x + 0.125 * tx;
  const my = 0.125 * sy + 0.375 * sy + 0.375 * ty + 0.125 * ty;

  return {
    path,
    labelX: mx,
    labelY: my,
    length: arcLength(sx, sy, c1x, sy, c2x, ty, tx, ty),
  };
}

/**
 * A same-column detour: out past the band's right edge, along it, and back in
 * to the destination's RIGHT edge.
 *
 * This exists because the naive curve is geometrically wrong for these edges.
 * Both endpoints sit in one column, so the source's right edge is to the RIGHT
 * of the destination's left edge — the destination is "behind" the source. A
 * cubic between them therefore travels BACKWARDS through the column it just
 * left, and every node stacked between the two rows is in the way.
 *
 * That was measured, not reasoned about: 10 of 11 same-column edges crossed a
 * non-endpoint node at workload level, and every one was a plain curve of this
 * shape. They are common rather than exotic — a service that calls a peer it
 * also serves produces one, and at pod level a mesh of mutual peers produces
 * many.
 *
 * It lands on the destination's RIGHT edge. The node does not need a second
 * handle for that: the path is precomputed and drawn directly by the edge
 * component, so React Flow's handle geometry is not consulted. The node's right
 * side already carries the source handle, so the arc visually terminates on the
 * same side it left from.
 *
 * The shape is a C-SWEEP, not a rectangular detour. Three straight legs put two
 * hard right angles on screen and read as a bracket rather than as a
 * connection, and every arc in a column put its vertical leg on the SAME x, so
 * five pod-to-pod edges drew as one line. The sweep takes a per-edge lane
 * instead — see the lane allocation in `routeAll` — and its reach is searched
 * for one that clears the column.
 *
 * The straight legs remain as the fallback, and they are clear for a reason
 * rather than by tuning:
 *   1. horizontal on the SOURCE's row — no other node shares that row
 *   2. vertical OUTSIDE the band — between this column and the next
 *   3. horizontal on the DESTINATION's row — likewise
 *
 * That fallback's corners are ROUNDED rather than hard. A sweep cannot always
 * be used — a span of many rows needs a reach no corridor can give — and 10 of
 * 17 same-column edges fell back on a live cluster, drawing two right angles
 * that read as a bracket rather than a connection. Rounding keeps the proven
 * geometry and removes the corners.
 */
function sameColumnArc(
  sx: number,
  sy: number,
  tx: number,
  ty: number,
  outward: number,
  limit: number,
  obstacles: Obstacle[],
  ignore: Set<string>,
  isSelf: boolean,
): Route {
  // `isSelf` rather than `sy === ty`.
  //
  // The height test used to be sufficient because every edge attached at its
  // node's vertical centre, so a zero span meant one node. With ports, two
  // DIFFERENT nodes can be handed the same attachment height by coincidence —
  // both are 52px tall and a port offset can put them level — and a span test
  // would then draw a self-loop between two distinct nodes, which is a false
  // statement about the topology. The identity is the node, so the caller
  // decides.
  if (isSelf) {
    // A SELF-edge: both endpoints are the same node, so there is no span to
    // sweep and a curve would be a spike out and back along one row. That is
    // what it used to draw — `M 958 107.5 L 996 107.5 L 958 107.5`, which
    // overlaps itself completely and tells a reader nothing, least of all that
    // the node is talking to itself.
    //
    // A loop is the shape that says so. It leaves the node's right edge and
    // returns to it, so it is drawn as two curves above and below the row
    // rather than as one line on it.
    return selfLoop(sx, sy, tx, ty, outward);
  }

  // The reach has to grow with the span. The curve escapes the band
  // horizontally at a rate set by its control-point reach, but descends at a
  // rate set by the span — so a long edge is still inside the column when it
  // reaches the next row unless the reach grows with it. Searching beats
  // solving: the requirement is "outside every padded box at every point", and a
  // cubic's exact intersection with an axis-aligned box is a quartic.
  //
  // The bound is on the curve's APEX, not its control point. A cubic never
  // reaches its control points — the outermost point is 0.75·reach + 0.125(sx+tx)
  // — so clamping `reach` to the corridor capped the apex at roughly three
  // quarters of the available width and failed clearance on every long span,
  // which is why most edges fell back. `limit` is where the path must stay; the
  // control point may sit beyond it as long as the drawn curve does not.
  const reachMax = Math.max(outward, (limit - 0.125 * (sx + tx)) / 0.75);
  for (let reach = outward; reach <= reachMax + 0.5; reach += ARC_REACH_STEP) {
    const samples: { x: number; y: number }[] = [];
    for (let i = 0; i <= ARC_SAMPLES; i++) {
      samples.push(bezierAt(i / ARC_SAMPLES, sx, sy, reach, sy, reach, ty, tx, ty));
    }
    if (pathClear(samples, obstacles, ignore)) {
      return cCurve(sx, sy, tx, ty, reach);
    }
  }

  // No reach cleared the column. The detour keeps the proven-clear legs and says
  // nothing false about the conflict.
  return roundedDetour(sx, sy, tx, ty, outward);
}

/**
 * selfLoop draws a node's traffic to ITSELF as a loop on its right edge.
 *
 * Both endpoints are the same node, so there is no span and nothing to route
 * between. It used to draw as a spike out and back along one row — a line that
 * overlaps itself and reads as a rendering glitch. Six of ten same-column edges
 * at namespace level were exactly this: intra-namespace traffic, invisible.
 *
 * A loop is the shape that says "this talks to itself". It is a single cubic
 * that starts and ends at the same point with both control points out to the
 * right, which traces a teardrop whose apex sits straight out from the node.
 *
 * The height is deliberately modest. A loop must not reach the row above or
 * below — ROW_GAP is 92 with a 52px node, leaving 40px, and the drawn extent is
 * only about 0.29 × the control-point offset, so the control points sit well
 * outside the corridor while the curve stays inside it.
 */
function selfLoop(sx: number, sy: number, tx: number, ty: number, outward: number): Route {
  const reach = Math.max(outward - sx, 16);

  // The apex of this cubic is at 0.25·sx + 0.375·(c1x + c2x), so the drawn
  // extent is three quarters of the control-point offset. The control points
  // are therefore placed a third further out than the space available, which
  // keeps the loop inside the corridor.
  const c1x = sx + reach * (4 / 3);
  const c2x = sx + reach * (4 / 3);
  const c1y = sy - SELF_LOOP_RISE;
  const c2y = sy + SELF_LOOP_RISE;

  const path = `M ${sx} ${sy} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${tx} ${ty}`;

  // The apex: straight out from the node, where the loop is widest and has room
  // for a label.
  const labelX = 0.25 * sx + 0.375 * (c1x + c2x);
  const labelY = (sy + ty) / 2;

  return { path, labelX, labelY, length: arcLength(sx, sy, c1x, c1y, c2x, c2y, tx, ty) };
}

/**
 * roundedDetour is the fallback shape: the three clear legs of the rectangular
 * detour, with both corners rounded.
 *
 * The radius is small because rounding CUTS a corner, moving the path inward by
 * up to r·(1 − 1/√2) ≈ 0.29r. The legs sit at the corridor's edge with only
 * PAD of slack, so a large radius would eat the clearance the shape exists to
 * provide. Twelve pixels costs about 3px, which the padding absorbs.
 */
function roundedDetour(sx: number, sy: number, tx: number, ty: number, outward: number): Route {
  const span = Math.abs(ty - sy);
  const down = ty >= sy;

  // A radius has to fit inside both horizontal legs and the vertical one.
  const r = Math.min(
    ARC_CORNER_R,
    Math.abs(outward - sx) / 2,
    Math.abs(outward - tx) / 2,
    span / 2,
  );

  if (r < 1) {
    // Too tight to round: a degenerate curve would be worse than a hard corner.
    const pts: Waypoint[] = [
      { x: sx, y: sy, flat: true },
      { x: outward, y: sy, flat: true },
      { x: outward, y: ty, flat: true },
      { x: tx, y: ty, flat: true },
    ];
    return { ...throughWaypoints(pts), labelX: outward, labelY: (sy + ty) / 2 };
  }

  const dir = down ? 1 : -1;
  const p1x = outward - r;
  const p1y = sy + dir * r;
  const p2x = outward - r;
  const p2y = ty - dir * r;

  const path = [
    `M ${sx} ${sy}`,
    `L ${p1x} ${sy}`,
    `Q ${outward} ${sy}, ${outward} ${p1y}`,
    `L ${outward} ${p2y}`,
    `Q ${outward} ${ty}, ${p2x} ${ty}`,
    `L ${tx} ${ty}`,
  ].join(" ");

  const straight = Math.abs(p1x - sx) + Math.abs(p2y - p1y) + Math.abs(tx - p2x);
  // Each rounded corner is a quarter-arc; its chord understates the arc by a few
  // percent, and the result only picks an animation duration.
  const corners = 2 * Math.hypot(r, r) * 1.06;

  // The label goes on the vertical leg, which is the only part with room: the
  // horizontal legs are a single row tall and would overlap the node's card.
  return { path, labelX: outward, labelY: (sy + ty) / 2, length: straight + corners };
}

/**
 * cCurve is a C-shaped cubic between two points on the same side of a column.
 *
 * Both control points share one x, beyond the column, so the path leaves its
 * source flat, sweeps out past every node in the column, and arrives at its
 * destination flat from the same side — the shape a same-column edge needs,
 * since both endpoints face right and anything straight between them travels
 * backwards through the column it just left.
 */
function cCurve(sx: number, sy: number, tx: number, ty: number, reach: number): Route {
  const path = `M ${sx} ${sy} C ${reach} ${sy}, ${reach} ${ty}, ${tx} ${ty}`;

  // The apex, at t = 0.5: the outermost point of the sweep and the only place
  // with room for a label.
  const labelX = 0.125 * sx + 0.75 * reach + 0.125 * tx;
  const labelY = (sy + ty) / 2;

  return {
    path,
    labelX,
    labelY,
    length: arcLength(sx, sy, reach, sy, reach, ty, tx, ty),
  };
}

/**
 * pathClear reports whether a sampled path stays out of every node it is not an
 * endpoint of.
 *
 * Sampling rather than solving is deliberate. Thirty-two samples over a path
 * spanning several rows cannot miss a 52px node, and a miss would only cost a
 * slightly wider sweep on the next candidate — whereas an analytic solution for
 * a cubic against an axis-aligned box is a quartic nobody can check by reading.
 */
function pathClear(
  pts: { x: number; y: number }[],
  obstacles: Obstacle[],
  ignore: Set<string>,
): boolean {
  for (const p of pts) {
    for (const o of obstacles) {
      if (ignore.has(o.key)) {
        continue;
      }
      if (
        p.x > o.x - PAD &&
        p.x < o.x + o.w + PAD &&
        p.y > o.y - PAD &&
        p.y < o.y + o.h + PAD
      ) {
        return false;
      }
    }
  }
  return true;
}

/** One flat run: the path holds `y` from `x0` to `x1`. */
interface Run {
  x0: number;
  x1: number;
  y: number;
}

/** A waypoint with a tangency direction, which the joins below must respect. */
interface Waypoint {
  x: number;
  y: number;
  /** Horizontal tangent: the path arrives and leaves flat. */
  flat: boolean;
}

/**
 * throughWaypoints builds a path through an ordered waypoint list.
 *
 * Consecutive waypoints that are flat and share a height become one exact
 * straight `L` segment — that is what makes a run flat for its whole length
 * rather than only at its endpoints. Everything else becomes a cubic whose
 * control points are placed along the tangents at both ends, so the curve leaves
 * one run and arrives at the next without a kink and, more importantly, without
 * overshooting a lane vertically.
 *
 * The join between a flat run and a diagonal move is where an earlier version
 * went wrong in the reverse direction: normalising everything to left-to-right
 * made a right-to-left edge visit its bands back and forth, drawing a zigzag
 * that cut through three nodes. Waypoints are therefore taken in TRAVEL order
 * and never re-sorted.
 */
function throughWaypoints(pts: Waypoint[]): Route {
  let d = `M ${pts[0]!.x} ${pts[0]!.y}`;
  let length = 0;

  for (let i = 0; i + 1 < pts.length; i++) {
    const a = pts[i]!;
    const b = pts[i + 1]!;

    if (a.x === b.x && a.y === b.y) {
      continue;
    }

    // Exact flat segment.
    if (a.y === b.y) {
      d += ` L ${b.x} ${b.y}`;
      length += Math.abs(b.x - a.x);
      continue;
    }

    // Control points along the tangents at each end.
    const span = Math.abs(b.x - a.x);
    const reach = span * 0.5;
    const dir = Math.sign(b.x - a.x) || 1;
    const c1x = a.x + (a.flat ? reach * dir : 0);
    const c2x = b.x - (b.flat ? reach * dir : 0);

    d += ` C ${c1x} ${a.y}, ${c2x} ${b.y}, ${b.x} ${b.y}`;
    length += arcLength(a.x, a.y, c1x, a.y, c2x, b.y, b.x, b.y);
  }

  // The label sits at the middle of the longest flat stretch, where there is
  // room for it and where the eye expects it.
  let labelX = (pts[0]!.x + pts[pts.length - 1]!.x) / 2;
  let labelY = (pts[0]!.y + pts[pts.length - 1]!.y) / 2;
  let bestLen = -1;
  for (let i = 0; i + 1 < pts.length; i++) {
    const a = pts[i]!;
    const b = pts[i + 1]!;
    if (a.y !== b.y) {
      continue;
    }
    const len = Math.abs(b.x - a.x);
    if (len > bestLen) {
      bestLen = len;
      labelX = (a.x + b.x) / 2;
      labelY = a.y;
    }
  }

  return { path: d, labelX, labelY, length };
}

/**
 * PORT_INSET keeps a port off the node's corner.
 *
 * A port at the very top or bottom of a card reads as the edge leaving from the
 * border rather than from the card, and two such ports on adjacent rows can
 * visually merge into the row gap. Insetting leaves the corner as a corner.
 */
const PORT_INSET = 8;

/**
 * allocatePorts assigns each edge a distinct attachment height on its endpoints.
 *
 * WHY THIS EXISTS
 *
 * Every edge used to leave its source at the source's right-edge CENTRE and
 * arrive at its target's left-edge CENTRE. With 35 edges leaving one namespace
 * and 19 arriving at one host, every edge in a direction converged on a single
 * point: the fan read as one thick bundle, and because the divergence order at
 * that point was arbitrary, the edges crossed each other immediately on leaving.
 *
 * ORDER IS THE POINT, NOT SPACING
 *
 * Each node's ports are ordered by the OTHER endpoint's height: an edge going up
 * takes the top port, an edge going down takes the bottom. That is what removes
 * crossings — two edges leaving one node for targets at different heights no
 * longer have to cross to swap order, because the port order already matches the
 * target order. Spacing alone, with an arbitrary order, would still cross; and
 * order alone, with no spacing, would still bundle. Both are needed.
 *
 * THE SAME-COLUMN SHARING
 *
 * A same-column edge lands on its destination's RIGHT edge, which is the side
 * that node's own outgoing edges leave from. So a node's right edge hosts both
 * its outgoing ports and its incoming same-column ports. They are allocated as
 * ONE group — otherwise two edges would be handed the same height and overlap.
 *
 * A self-edge keeps the node's centre on both ends: `sameColumnArc` draws a
 * self-edge as a loop, and a loop that starts and ends at different heights on
 * one card reads as a connection to something else.
 */
function allocatePorts(
  edges: { id: string; src: string; dst: string }[],
  positions: Map<string, { x: number; y: number }>,
  widthOf: Map<string, number>,
  heightOf: Map<string, number>,
): Map<string, { sy: number; ty: number }> {
  // Group each node's attachments by the SIDE they are on.
  //
  // `left` holds incoming ports from a different column. `right` holds outgoing
  // ports plus incoming ports from the same column, because those two share a
  // side and must not be given the same height.
  interface Attach {
    edgeId: string;
    /** The other endpoint's height, which sets this port's order. */
    order: number;
    /** Which end of the edge this attachment is: the one that orders it. */
    end: "src" | "dst";
  }
  const sides = new Map<string, { left: Attach[]; right: Attach[] }>();
  const sideOf = (key: string) => {
    let s = sides.get(key);
    if (!s) {
      s = { left: [], right: [] };
      sides.set(key, s);
    }
    return s;
  };

  for (const e of edges) {
    const sp = positions.get(e.src);
    const tp = positions.get(e.dst);
    if (!sp || !tp) {
      continue;
    }
    const sh = heightOf.get(e.src) ?? NODE_H;
    const th = heightOf.get(e.dst) ?? NODE_H;
    const srcCentre = sp.y + sh / 2;
    const dstCentre = tp.y + th / 2;

    // A self-edge attaches at the centre on both ends, and must not compete for
    // a port: its own loop is drawn from that point.
    if (e.src === e.dst) {
      continue;
    }

    const sw = widthOf.get(e.src) ?? NODE_MAX_W;
    const sameColumn = Math.abs(tp.x - sp.x) < Math.max(sw, 1);

    sideOf(e.src).right.push({ edgeId: e.id, order: dstCentre, end: "src" });
    if (sameColumn) {
      sideOf(e.dst).right.push({ edgeId: e.id, order: srcCentre, end: "dst" });
    } else {
      sideOf(e.dst).left.push({ edgeId: e.id, order: srcCentre, end: "dst" });
    }
  }

  const out = new Map<string, { sy: number; ty: number }>();
  const place = (key: string, list: Attach[]) => {
    if (list.length === 0) {
      return;
    }
    const p = positions.get(key);
    if (!p) {
      return;
    }
    const h = heightOf.get(key) ?? NODE_H;
    const top = p.y + PORT_INSET;
    const bottom = p.y + h - PORT_INSET;
    const usable = Math.max(bottom - top, 0);

    // Ordered by the far endpoint, so the fan preserves the vertical order the
    // reader already sees. Ties broken by edge id so two renders of the same
    // topology agree — a live graph must not reshuffle on a tick.
    list.sort((a, b) =>
      a.order !== b.order ? a.order - b.order : a.edgeId < b.edgeId ? -1 : 1,
    );

    // One attachment keeps the centre, so a quiet node looks as it did before
    // ports existed. Several spread across the card at whatever pitch the card
    // affords, so a node with more edges than fit legibly simply gets a tighter
    // fan rather than ports outside the card.
    const n = list.length;
    const pitch = n > 1 ? usable / (n - 1) : 0;

    list.forEach((a, i) => {
      const y = n === 1 ? p.y + h / 2 : top + pitch * i;
      const cur = out.get(a.edgeId) ?? { sy: 0, ty: 0 };
      if (a.end === "src") {
        cur.sy = y;
      } else {
        cur.ty = y;
      }
      out.set(a.edgeId, cur);
    });
  };

  for (const [key, s] of sides) {
    place(key, s.left);
    place(key, s.right);
  }

  // Every edge that was not allocated — a self-edge, or one whose endpoint had
  // no position — falls back to the centre, which is what it had before ports
  // existed.
  for (const e of edges) {
    if (out.has(e.id)) {
      continue;
    }
    const sp = positions.get(e.src);
    const tp = positions.get(e.dst);
    if (!sp || !tp) {
      continue;
    }
    out.set(e.id, {
      sy: sp.y + (heightOf.get(e.src) ?? NODE_H) / 2,
      ty: tp.y + (heightOf.get(e.dst) ?? NODE_H) / 2,
    });
  }

  return out;
}

/**
 * routeAll routes every edge with GLOBAL lane allocation.
 *
 * Routing edges one at a time produced a thick grey bundle: each edge
 * independently picked the corridor nearest its own straight-line path, so
 * twenty edges from different sources all landed in the same lane and drew as
 * one fat band. Per-edge sibling spreading cannot fix that, because the problem
 * is between edges that share nothing but a corridor.
 *
 * So lanes are allocated across ALL edges crossing a band: they are ordered by
 * where their ideal path would run, then spread across the interval in that
 * order. Preserving the order is what keeps the fan from turning into a
 * crossing tangle, and spreading is what stops it collapsing into a bundle.
 *
 * Deterministic, so a live graph does not reshuffle on every tick.
 */
export function routeAll(
  edges: { id: string; src: string; dst: string }[],
  positions: Map<string, { x: number; y: number }>,
  obstacles: Obstacle[],
): Map<string, Route> {
  const out = new Map<string, Route>();
  const bands = bandsOf(obstacles);

  // A stable id per band, assigned once from the band list.
  //
  // Lanes are keyed by edge AND band, and the two places that build and read
  // those keys iterate differently — one over every band with claims, the other
  // over one edge's own bands. Keying by iteration position would silently
  // mismatch them and hand an edge another edge's lane.
  const bandId = new Map<Band, number>();
  bands.forEach((b, i) => bandId.set(b, i));

  // Endpoint geometry. Handles sit at the right edge of the source and the left
  // edge of the target, matching the Handle positions in TopologyNode.
  //
  // The source width comes from the obstacle box, not a constant: a node is
  // 168-280px wide depending on its label, and a fixed width would start the
  // edge up to 112px away from the node it belongs to.
  const widthOf = new Map<string, number>();
  const heightOf = new Map<string, number>();
  for (const o of obstacles) {
    widthOf.set(o.key, o.w);
    heightOf.set(o.key, o.h);
  }

  // Attachment heights. Every edge used to attach at its node's vertical centre,
  // so all edges on one side converged on a single point and the fan crossed
  // itself on the way out. `allocatePorts` spreads them, ordered by the far
  // endpoint, which is what removes the crossings.
  const ports = allocatePorts(edges, positions, widthOf, heightOf);

  const geom = new Map<string, { sx: number; sy: number; tx: number; ty: number }>();
  for (const e of edges) {
    const sp = positions.get(e.src);
    const tp = positions.get(e.dst);
    if (!sp || !tp) {
      continue;
    }
    const sw = widthOf.get(e.src) ?? NODE_MAX_W;
    const sh = heightOf.get(e.src) ?? NODE_H;
    const th = heightOf.get(e.dst) ?? NODE_H;
    const port = ports.get(e.id);
    geom.set(e.id, {
      sx: sp.x + sw,
      sy: port?.sy ?? sp.y + sh / 2,
      tx: tp.x,
      ty: port?.ty ?? tp.y + th / 2,
    });
  }

  // Which bands each edge is flat across, and which bands are its endpoints.
  //
  // An edge is flat across its own endpoint bands too: a node can be up to 279px
  // wide while an edge leaves its source at the source's own right edge, so a
  // wider node in the same column extends past that point and the edge would cut
  // through it. Holding the endpoint's height until the band is cleared is what
  // makes that safe; see `rowClear`.
  const bandsBetween = new Map<string, Band[]>();
  const endBands = new Map<string, { src: Band | undefined; dst: Band | undefined }>();
  for (const e of edges) {
    const g = geom.get(e.id);
    if (!g) {
      continue;
    }
    const forward = g.tx >= g.sx;
    const srcBand = bands.find((b) => b.keys.has(e.src));
    const dstBand = bands.find((b) => b.keys.has(e.dst));
    endBands.set(e.id, { src: srcBand, dst: dstBand });

    // A band is crossed if it lies between the endpoints' columns. An endpoint
    // band is crossed too — it just does not get a lane, because the path has
    // to stay on the endpoint's own row there.
    const lo = Math.min(g.sx, g.tx);
    const hi = Math.max(g.sx, g.tx);
    const list = bands.filter((b) => b.right > lo && b.left < hi);
    list.sort((a, b) => (forward ? a.left - b.left : b.left - a.left));
    bandsBetween.set(e.id, list);
  }

  // Each edge claims the interval nearest its straight-line path in each band.
  interface Claim {
    edgeId: string;
    idealY: number;
    interval: Interval;
  }
  const claimsByBand = new Map<Band, Claim[]>();

  for (const e of edges) {
    const g = geom.get(e.id);
    const list = bandsBetween.get(e.id);
    const ends = endBands.get(e.id);
    if (!g || !list || !ends) {
      continue;
    }
    const ignore = new Set([e.src, e.dst]);

    for (const band of list) {
      // Endpoint bands are handled by holding the endpoint's row, so they are
      // not part of the lane competition.
      if (band === ends.src || band === ends.dst) {
        continue;
      }
      const free = freeIntervals(band, obstacles, ignore);
      if (free.length === 0) {
        // No space in this band at all. Falling through is deliberate: a route
        // that visibly crosses a node is honest about being unable to route
        // around it, whereas a path that detours into empty space would hide
        // the problem.
        continue;
      }
      const mid = (band.left + band.right) / 2;
      const t = (mid - g.sx) / (g.tx - g.sx || 1);
      const idealY = g.sy + (g.ty - g.sy) * t;

      free.sort((a, b) => nearest(a, idealY) - nearest(b, idealY));
      const claims = claimsByBand.get(band);
      const claim: Claim = { edgeId: e.id, idealY, interval: free[0]! };
      if (claims) {
        claims.push(claim);
      } else {
        claimsByBand.set(band, [claim]);
      }
    }
  }

  // Allocate a lane per claim, grouped by interval so edges in different
  // corridors never compete for the same space.
  const lane = new Map<string, number>();
  for (const [band, claims] of claimsByBand) {
    const key = bandId.get(band);
    if (key === undefined) {
      continue;
    }
    const byInterval = new Map<Interval, Claim[]>();
    for (const c of claims) {
      const list = byInterval.get(c.interval);
      if (list) {
        list.push(c);
      } else {
        byInterval.set(c.interval, [c]);
      }
    }

    for (const [iv, group] of byInterval) {
      // Stable order by ideal path, so the fan preserves the vertical order the
      // reader already sees and does not introduce crossings.
      group.sort((a, b) =>
        a.idealY !== b.idealY ? a.idealY - b.idealY : a.edgeId < b.edgeId ? -1 : 1,
      );

      const span = iv.bottom - iv.top;
      const usable = Math.max(span - 2 * PAD, 1);
      group.forEach((c, i) => {
        const slot = group.length <= 1 ? 0.5 : i / (group.length - 1);
        // Keyed by edge AND band: an edge may occupy different lanes in
        // different bands, which is what lets a long edge weave.
        lane.set(`${c.edgeId}@${key}`, iv.top + PAD + usable * slot);
      });
    }
  }

  // Same-column edges, grouped by band and ordered so each takes a distinct
  // lane outside it.
  //
  // Every arc in a column shares one corridor, and a shared x draws them as one
  // line: five pod-to-pod edges became a single stroke with no way to tell how
  // many there were or where each ended. Ordering by span and handing out lanes
  // is what makes them readable as five.
  //
  // Short spans take the inner lanes. A short arc is a tight hook that would
  // cross a longer arc's sweep if it sat outside it, so nesting by span keeps the
  // fan from crossing itself.
  //
  // Grouped per BAND, not globally: arcs in different columns share nothing, and
  // a global slot counter would push the last column's arcs further out than the
  // first's for no reason.
  const arcSlot = new Map<string, number>();
  const arcCount = new Map<Band, number>();
  {
    const byBand = new Map<Band, { id: string; span: number }[]>();
    for (const e of edges) {
      const ends = endBands.get(e.id);
      const g = geom.get(e.id);
      if (!g || ends?.src === undefined || ends.src !== ends.dst) {
        continue;
      }
      const list = byBand.get(ends.src) ?? [];
      list.push({ id: e.id, span: Math.abs(g.ty - g.sy) });
      byBand.set(ends.src, list);
    }
    for (const [band, list] of byBand) {
      list.sort((a, b) => (a.span !== b.span ? a.span - b.span : a.id < b.id ? -1 : 1));
      list.forEach((item, i) => arcSlot.set(item.id, i));
      arcCount.set(band, list.length);
    }
  }

  // Assemble each path from its allocated lanes.
  for (const e of edges) {
    const g = geom.get(e.id);
    const ends = endBands.get(e.id);
    if (!g || !ends) {
      continue;
    }
    const list = bandsBetween.get(e.id) ?? [];

    if (ends.src !== undefined && ends.src === ends.dst) {
      // Both endpoints are in ONE column, so the destination sits "behind" the
      // source: its left edge is to the left of the source's right edge. A
      // plain curve between those two points therefore travels BACKWARDS
      // through the column, straight over every node stacked between the rows.
      //
      // Measured on a live cluster: 10 of 11 same-column edges crossed a
      // non-endpoint node, and every one was this shape. These are common — a
      // service that calls a peer it also serves produces one, and a mesh of
      // mutual peers produces many.
      //
      // So the detour runs OUTSIDE the band and lands on the destination's
      // RIGHT edge, which is the side the source handle is on. That is what the
      // extra target handle on TopologyNode exists for.
      const dstRightX =
        (positions.get(e.dst)?.x ?? g.tx) + (widthOf.get(e.dst) ?? NODE_MAX_W);

      // The corridor is the space between this band's right edge and the NEXT
      // band's left edge. Both the lane spread and the sweep's reach are clamped
      // to it, because a fixed pitch does not fit every column — 25 same-column
      // edges at 14px each asked for 336px and drove every arc through the
      // service column, which measured 25 crossings at pod level.
      const inner = Math.max(ends.src.right, g.sx, dstRightX) + PAD;
      const idx = bandId.get(ends.src);
      const nextBand = idx !== undefined ? bands[idx + 1] : undefined;
      const limit = nextBand
        ? Math.max(nextBand.left - PAD, inner)
        : inner + ARC_MAX_REACH;

      const n = arcCount.get(ends.src) ?? 1;
      const pitch = n > 1 ? Math.min(ARC_LANE_PITCH, (limit - inner) / (n - 1)) : 0;
      const outward = inner + (arcSlot.get(e.id) ?? 0) * pitch;

      out.set(
        e.id,
        sameColumnArc(g.sx, g.sy, dstRightX, g.ty, outward, limit, obstacles, new Set([e.src, e.dst]), e.src === e.dst),
      );
      continue;
    }

    if (list.length === 0) {
      // Endpoints in different columns with nothing between them: a plain curve
      // is both correct and the cleanest shape.
      out.set(e.id, curve(g.sx, g.sy, g.tx, g.ty));
      continue;
    }

    const ignore = new Set([e.src, e.dst]);
    const forward = g.tx >= g.sx;

    // Holding the endpoint's height until the band is cleared is what stops a
    // wider node in the same column from being cut through, and it is only safe
    // while the row really is clear — so it is checked rather than assumed. A
    // failure drops that run and lets the path curve out of the node instead,
    // which is honest about the conflict rather than hiding it.
    const srcHold = ends.src !== undefined && rowClear(g.sy, ends.src, obstacles, ignore);
    const dstHold = ends.dst !== undefined && rowClear(g.ty, ends.dst, obstacles, ignore);

    // Start on the source's row and hold it to the far edge of its band.
    const pts: Waypoint[] = [{ x: g.sx, y: g.sy, flat: true }];

    if (srcHold && ends.src) {
      const exit = forward ? ends.src.right : ends.src.left;
      // Only worth adding when the band extends past the handle, which is
      // exactly when a neighbour can be in the way.
      if (forward ? exit > g.sx : exit < g.sx) {
        pts.push({ x: exit, y: g.sy, flat: true });
      }
    }

    for (const band of list) {
      if (band === ends.src || band === ends.dst) {
        continue;
      }
      const key = bandId.get(band);
      const y = key === undefined ? undefined : lane.get(`${e.id}@${key}`);
      if (y === undefined) {
        continue;
      }
      // A flat run spanning the WHOLE band. This is the property a single
      // per-column waypoint could not give: clearance holds at every x inside
      // the band, not just at its centre.
      if (forward) {
        pts.push({ x: band.left, y, flat: true });
        pts.push({ x: band.right, y, flat: true });
      } else {
        pts.push({ x: band.right, y, flat: true });
        pts.push({ x: band.left, y, flat: true });
      }
    }

    if (dstHold && ends.dst) {
      const entry = forward ? ends.dst.left : ends.dst.right;
      if (forward ? entry < g.tx : entry > g.tx) {
        pts.push({ x: entry, y: g.ty, flat: true });
      }
    }

    pts.push({ x: g.tx, y: g.ty, flat: true });

    out.set(e.id, throughWaypoints(pts));
  }

  return out;
}
