// Does an edge between two nodes of the SAME kind, now split across different
// sub-columns by the wrap, still route correctly?
//
// sameColumnArc assumes both endpoints share an x. The wrap breaks that for a
// tall column: two EXTERNAL nodes can sit 320px apart. Such an edge is no
// longer "same column", so it becomes a forward edge into a node that is
// visually inside the previous sub-column's territory.
import { readFileSync } from "node:fs";
import { layout } from "../../ui/src/lib/layout.ts";
import type { Topology } from "../../ui/src/lib/types.ts";

const topo = JSON.parse(readFileSync(new URL("./snap-ns.json", import.meta.url), "utf8"))
  .data.topology as Topology;
const { nodes, positions, edges } = layout(topo, null, "", null);

const kindOf = new Map(nodes.map(n => [n.id, (n.data as any)?.node?.kind ?? "?"]));

const sameKind = edges.filter(e => kindOf.get(e.source) === kindOf.get(e.target));
const split: string[] = [];
for (const e of sameKind) {
  const sp = positions.get(e.source), tp = positions.get(e.target);
  if (!sp || !tp) continue;
  if (sp.x !== tp.x) {
    split.push(`${e.source} x=${sp.x} -> ${e.target} x=${tp.x}  sameCol=${Math.abs(sp.x - tp.x) < 280}`);
  }
}
console.log(JSON.stringify({
  totalEdges: edges.length,
  sameKindEdges: sameKind.length,
  splitAcrossSubColumns: split.length,
  examples: split.slice(0, 10),
}, null, 1));
