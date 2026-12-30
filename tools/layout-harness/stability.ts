// How much does the order move when the edge set changes but the node set does
// not? Barycenter trades stability for crossings, so the cost must be measured
// rather than assumed.
import { readFileSync } from "node:fs";
import { layout } from "../../ui/src/lib/layout.ts";
import type { Topology } from "../../ui/src/lib/types.ts";

const topo = JSON.parse(readFileSync(new URL("./snap-ns.json", import.meta.url), "utf8"))
  .data.topology as Topology;

function rowsOf(t: Topology): Map<string, number> {
  const { positions } = layout(t, null, "", null);
  const out = new Map<string, number>();
  for (const [k, p] of positions) out.set(k, p.y);
  return out;
}

const base = rowsOf(topo);

// Perturbation 1: drop ONE low-volume edge.
const sorted = [...topo.edges].sort((a, b) => a.connections - b.connections);
const t1 = { ...topo, edges: topo.edges.filter(e => e.id !== sorted[0]!.id) };
// Perturbation 2: drop 10% of edges at random (seeded).
let seed = 12345;
const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
const t2 = { ...topo, edges: topo.edges.filter(() => rnd() > 0.1) };
// Perturbation 3: add a brand-new connection to a quiet node.
const quiet = topo.nodes.reduce((m, n) => (n.kind === "EXTERNAL" ? n : m), topo.nodes[0]!);
const busy = topo.nodes.find(n => n.kind === "NAMESPACE")!;
const t3 = { ...topo, edges: [...topo.edges, {
  id: "synthetic-edge", src: busy.key, dst: quiet.key,
  protocol: "tcp", portClass: "ephemeral", connections: 1,
  inbound: 0, outbound: 1, unknownDirection: 0,
  newFlows: 1, closedFlows: 0, errors: 0, truncated: 0,
  lastSeen: new Date().toISOString(), processes: [],
} as any] };

function moved(t: Topology, label: string) {
  const r = rowsOf(t);
  let n = 0, sum = 0, max = 0;
  for (const [k, y] of base) {
    const d = Math.abs((r.get(k) ?? y) - y);
    if (d > 0) { n++; sum += d; max = Math.max(max, d); }
  }
  const total = base.size;
  console.log(`${label.padEnd(34)} moved ${String(n).padStart(3)}/${total} nodes  ` +
    `mean=${(sum / total).toFixed(1)}px  max=${max}px`);
}

moved(t1, "drop 1 edge");
moved(t2, "drop ~10% of edges");
moved(t3, "add 1 edge to a quiet node");
