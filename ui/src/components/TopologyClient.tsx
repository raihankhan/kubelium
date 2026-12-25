// SPDX-License-Identifier: Apache-2.0

"use client";

import dynamic from "next/dynamic";

/**
 * The canvas is client-only.
 *
 * @xyflow/react measures the DOM to place edges, so it cannot render on the
 * server: a server pass would produce markup with no measured positions and then
 * reflow on hydration. `ssr: false` skips that pass entirely rather than
 * rendering something wrong and correcting it.
 *
 * The dynamic import lives in a Client Component because Next.js rejects
 * `ssr: false` inside a Server Component -- the flag has to be declared where
 * the module is actually loaded.
 */
const Topology = dynamic(
  () => import("@/components/Topology").then((m) => m.Topology),
  {
    ssr: false,
    loading: () => (
      <div className="state">
        <div className="state__inner">
          <p className="state__title">Loading the topology view…</p>
          <p className="state__body">Starting the graph renderer.</p>
        </div>
      </div>
    ),
  },
);

export function TopologyClient() {
  return <Topology />;
}
