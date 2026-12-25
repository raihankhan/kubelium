// SPDX-License-Identifier: Apache-2.0

"use client";

import type { Degradation, DegradationCode } from "@/lib/types";

const LABEL: Record<DegradationCode, string> = {
  IDENTITY_UNSYNCED: "Identity not synced",
  NO_SENSORS: "No sensors reporting",
  TRUNCATED_FLOWS: "Flows truncated",
  EDGES_DROPPED: "Edges dropped",
  UNKNOWN_NODES: "Unattributed endpoints",
  INGEST_STALE: "Data is stale",
};

/**
 * DegradationBanner states every reason a view is incomplete.
 *
 * It is not dismissible. The whole point is that a security engineer must never
 * conclude "no egress exists" from a graph that simply did not see it, and a
 * banner a user can hide has stopped protecting them without their noticing.
 */
export function DegradationBanner({ degraded }: { degraded: Degradation[] }) {
  if (degraded.length === 0) {
    return null;
  }

  return (
    <div className="degraded" role="status">
      {degraded.map((d) => (
        <div className="degraded__row" key={`${d.code}-${d.detail}`}>
          <span className="degraded__code">{LABEL[d.code] ?? d.code}</span>
          <span className="degraded__detail">{d.detail}</span>
        </div>
      ))}
    </div>
  );
}
