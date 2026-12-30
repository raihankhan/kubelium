# Layout quality harness

Measures the topology layout headlessly against a real cluster snapshot, so
changes to ranking, routing or spacing can be judged by number rather than by
eye.

    node --experimental-strip-types --import ./tools/layout-harness/resolve.mjs \
      tools/layout-harness/quality.ts

`resolve.mjs` registers a hook that resolves the extensionless relative imports
the Next build uses, so `ui/src/lib/{layout,route}.ts` can be loaded directly.

## What each file measures

- `quality.ts` — edge crossings, edge-overlap pairs, edges passing through node
  boxes (including an edge's OWN endpoints, which is a defect the obvious
  metric excludes), canvas extent, per-column node counts, degree, edge length.
- `stability.ts` — how far nodes move when the EDGE set changes but the node set
  does not. Barycenter ranking trades stability for fewer crossings; this is the
  cost side of that trade, and it must be re-measured whenever ranking changes.
- `wrapcheck2.ts` — whether the tall-column wrap splits an edge whose endpoints
  share a kind across sub-columns, which would break same-column routing.

## Metrics that needed adding, and why

`crossings` alone is not enough. Two edges that run along the same line for a
stretch never cross, so crossings scores them zero while the reader sees ONE
stroke and cannot tell how many edges it is — which is exactly what the
same-column arc lanes exist to prevent. Hence `overlapPairs`.

Snapshot is NAMESPACE level, 73 nodes / 145 edges, captured from the reference
cluster.
