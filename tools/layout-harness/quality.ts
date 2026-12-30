// Headless layout-quality measurement. Not shipped; a dev tool.
import { readFileSync } from "node:fs";
import { layout } from "../../ui/src/lib/layout.ts";
import { NODE_MAX_W, NODE_H } from "../../ui/src/lib/route.ts";
import type { Topology } from "../../ui/src/lib/types.ts";

const raw = JSON.parse(readFileSync(new URL("./snap-ns.json", import.meta.url), "utf8"));
const topo = raw.data.topology as Topology;

const { nodes, edges, positions } = layout(topo, null, "", null);

// Node boxes as the router sees them (CSS max, since nothing is measured).
const box = new Map<string, { x: number; y: number; w: number; h: number }>();
for (const n of nodes) {
  const p = positions.get(n.id)!;
  box.set(n.id, { x: p.x, y: p.y, w: NODE_MAX_W, h: NODE_H });
}

// --- 1. Edge geometry: sample each routed path into a polyline.
function samplePath(d: string, n = 48): { x: number; y: number }[] {
  const pts: { x: number; y: number }[] = [];
  const tok = d.match(/[MLC]|-?[\d.]+/g) ?? [];
  let i = 0;
  let cur = { x: 0, y: 0 };
  const num = () => parseFloat(tok[i++]!);
  while (i < tok.length) {
    const c = tok[i++];
    if (c === "M") { cur = { x: num(), y: num() }; pts.push(cur); }
    else if (c === "L") { cur = { x: num(), y: num() }; pts.push(cur); }
    else if (c === "C") {
      const c1 = { x: num(), y: num() }, c2 = { x: num(), y: num() }, b = { x: num(), y: num() };
      for (let k = 1; k <= n; k++) {
        const t = k / n, u = 1 - t;
        pts.push({
          x: u*u*u*cur.x + 3*u*u*t*c1.x + 3*u*t*t*c2.x + t*t*t*b.x,
          y: u*u*u*cur.y + 3*u*u*t*c1.y + 3*u*t*t*c2.y + t*t*t*b.y,
        });
      }
      cur = b;
    }
  }
  return pts;
}

const polys = new Map<string, { x: number; y: number }[]>();
for (const e of edges) {
  const r = e.data?.route;
  if (r?.path) polys.set(e.id, samplePath(r.path));
}

// --- 2. Edge-through-node crossings (excluding an edge's own endpoints).
let throughNode = 0;
const throughDetail: string[] = [];
for (const e of edges) {
  const poly = polys.get(e.id);
  if (!poly) continue;
  for (const [key, b] of box) {
    if (key === e.source || key === e.target) continue;
    let hit = false;
    for (const p of poly) {
      if (p.x > b.x + 1 && p.x < b.x + b.w - 1 && p.y > b.y + 1 && p.y < b.y + b.h - 1) { hit = true; break; }
    }
    if (hit) { throughNode++; throughDetail.push(`${e.source} -> ${e.target} through ${key}`); }
  }
}

// --- 2b. An edge passing through its OWN endpoint box. A backward edge leaves
// its source's RIGHT edge and travels left to its target's LEFT edge, which
// means it re-enters the box it just left. Endpoints are excluded above, so this
// defect is invisible to `throughNode`.
let ownEndpoint = 0;
const ownDetail: string[] = [];
for (const e of edges) {
  const poly = polys.get(e.id);
  if (!poly) continue;
  for (const key of [e.source, e.target]) {
    const b = box.get(key);
    if (!b) continue;
    for (const p of poly) {
      if (p.x > b.x + 1 && p.x < b.x + b.w - 1 && p.y > b.y + 1 && p.y < b.y + b.h - 1) {
        ownEndpoint++;
        ownDetail.push(`${e.source} -> ${e.target} re-enters ${key}`);
        break;
      }
    }
  }
}

// --- 3. Edge-edge crossings.
function seg(a: any, b: any, c: any, d: any) {
  const d1 = (d.x-c.x)*(a.y-c.y) - (d.y-c.y)*(a.x-c.x);
  const d2 = (d.x-c.x)*(b.y-c.y) - (d.y-c.y)*(b.x-c.x);
  const d3 = (b.x-a.x)*(c.y-a.y) - (b.y-a.y)*(c.x-a.x);
  const d4 = (b.x-a.x)*(d.y-a.y) - (b.y-a.y)*(d.x-a.x);
  return d1*d2 < 0 && d3*d4 < 0;
}
let crossings = 0;
const ids = [...polys.keys()];
for (let i = 0; i < ids.length; i++) for (let j = i+1; j < ids.length; j++) {
  const A = polys.get(ids[i]!)!, B = polys.get(ids[j]!)!;
  let c = false;
  for (let a = 0; a + 1 < A.length && !c; a++)
    for (let b = 0; b + 1 < B.length && !c; b++)
      if (seg(A[a], A[a+1], B[b], B[b+1])) c = true;
  if (c) crossings++;
}

// --- 3b. Edge OVERLAP: sample points from two edges within ~2px of each other.
//
// Distinct from crossings. Two edges that run along the same line for a stretch
// never cross, so `crossings` scores them zero while the reader sees ONE stroke
// and cannot tell how many edges it is or where they end -- which is the exact
// failure the same-column arc lanes were added to fix.
let overlapPairs = 0;
let overlapSamples = 0;
for (let i = 0; i < ids.length; i++) for (let j = i+1; j < ids.length; j++) {
  const A = polys.get(ids[i]!)!, B = polys.get(ids[j]!)!;
  let n = 0;
  for (const a of A) for (const b of B) {
    if (Math.abs(a.x-b.x) < 2 && Math.abs(a.y-b.y) < 2) { n++; break; }
  }
  if (n > 0) { overlapPairs++; overlapSamples += n; }
}

// --- 4. Port congestion: how many edges share one attach point.
const outDeg = new Map<string, number>(), inDeg = new Map<string, number>();
for (const e of edges) {
  outDeg.set(e.source, (outDeg.get(e.source) ?? 0) + 1);
  inDeg.set(e.target, (inDeg.get(e.target) ?? 0) + 1);
}
const top = (m: Map<string, number>) => [...m.entries()].sort((a,b)=>b[1]-a[1]).slice(0,5);

// --- 5. Column heights and canvas extent (drives fitView zoom).
const byCol = new Map<number, number>();
for (const n of nodes) {
  const p = positions.get(n.id)!;
  byCol.set(p.x, (byCol.get(p.x) ?? 0) + 1);
}
let minX=Infinity,maxX=-Infinity,minY=Infinity,maxY=-Infinity;
for (const b of box.values()) {
  minX=Math.min(minX,b.x); maxX=Math.max(maxX,b.x+b.w);
  minY=Math.min(minY,b.y); maxY=Math.max(maxY,b.y+b.h);
}

// --- 6. Edge length distribution.
const lens = edges.map(e => e.data?.route?.length ?? 0).filter(l=>l>0).sort((a,b)=>a-b);
const pct = (p:number) => lens[Math.min(lens.length-1, Math.floor(lens.length*p))] ?? 0;

console.log(JSON.stringify({
  nodes: nodes.length, edges: edges.length,
  throughNode, ownEndpoint, crossings, overlapPairs, overlapSamples,
  columns: [...byCol.entries()].sort((a,b)=>a[0]-b[0]).map(([x,c])=>({x,count:c})),
  canvas: { w: Math.round(maxX-minX), h: Math.round(maxY-minY) },
  maxOutDegree: Math.max(0, ...outDeg.values()),
  maxInDegree: Math.max(0, ...inDeg.values()),
  topOut: top(outDeg), topIn: top(inDeg),
  edgeLen: { p50: Math.round(pct(0.5)), p90: Math.round(pct(0.9)), max: Math.round(lens[lens.length-1] ?? 0) },
  throughSample: throughDetail.slice(0, 8),
  ownSample: ownDetail.slice(0, 10),
}, null, 1));
