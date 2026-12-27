// SPDX-License-Identifier: Apache-2.0

"use client";

import type {
  EdgeProcess,
  SeriesPoint,
  TopologyEdge,
  TopologyNode,
} from "@/lib/types";

interface EdgeDetailProps {
  edge: TopologyEdge;
  src: TopologyNode | null;
  dst: TopologyNode | null;
  series: SeriesPoint[];
  seriesLoading: boolean;
  onClose: () => void;
  /**
   * Opens a node's drawer.
   *
   * The edge drawer shows both endpoints, and a reader looking at "web → db"
   * almost always wants one of them next — going back to the canvas to find it
   * is the friction this removes.
   */
  onOpenNode: (nodeKey: string) => void;
}

/**
 * EdgeDetail shows one edge's numbers.
 *
 * Every figure is labelled with what it counts. `connections` is DISTINCT
 * flows, not kernel observations, and conflating them inflates a number by
 * about 11x -- so the label says "distinct flows" and the panel never implies
 * volume, because the sensor emits no byte counts at all.
 */
export function EdgeDetail({
  edge,
  src,
  dst,
  series,
  seriesLoading,
  onClose,
  onOpenNode,
}: EdgeDetailProps) {
  const title =
    src && dst ? `${src.label} → ${dst.label}` : `${edge.src} → ${edge.dst}`;

  return (
    <aside className="panel" aria-label="Edge detail">
      <div
        style={{
          display: "flex",
          alignItems: "flex-start",
          gap: 8,
          marginBottom: 4,
        }}
      >
        <h2 className="panel__title" style={{ flex: 1 }}>
          {title}
        </h2>
        <button
          type="button"
          className="segmented__btn"
          onClick={onClose}
          aria-label="Close edge detail"
        >
          ✕
        </button>
      </div>

      <p className="panel__sub">
        {edge.protocol ?? "unknown protocol"}
        {edge.portClass ? `:${edge.portClass}` : ""}
        {src && dst ? ` · ${src.kind.toLowerCase()} to ${dst.kind.toLowerCase()}` : ""}
      </p>

      <Sparkline points={series} loading={seriesLoading} />

      <dl className="panel__dl">
        <dt className="panel__dt">Distinct flows</dt>
        <dd className="panel__dd">{edge.connections.toLocaleString()}</dd>

        <dt className="panel__dt">New this bucket</dt>
        <dd className="panel__dd">{edge.newFlows.toLocaleString()}</dd>

        <dt className="panel__dt">Closed</dt>
        <dd className="panel__dd">{edge.closedFlows.toLocaleString()}</dd>

        <dt className="panel__dt">Truncated</dt>
        <dd className="panel__dd">{edge.truncated.toLocaleString()}</dd>

        <dt className="panel__dt">Errors</dt>
        <dd className="panel__dd">{edge.errors.toLocaleString()}</dd>

        <dt className="panel__dt">Last seen</dt>
        <dd className="panel__dd">{formatAge(edge.lastSeen)}</dd>
      </dl>

      {/*
        Direction is shown separately rather than as one signed number.

        A single edge can carry both directions -- a service that calls out to a
        peer it also serves -- and a signed sum would hide whichever direction
        happened to be smaller. That is the direction a reader most wants: the
        inbound connection from the public internet is the finding, and it is
        usually the smaller number.
      */}
      <div className="panel__section">
        <h3 className="panel__heading">Initiated by</h3>
        <dl className="panel__dl">
          <dt className="panel__dt">Inbound (accepted here)</dt>
          <dd className="panel__dd">{edge.inbound.toLocaleString()}</dd>

          <dt className="panel__dt">Outbound (opened here)</dt>
          <dd className="panel__dd">{edge.outbound.toLocaleString()}</dd>

          <dt className="panel__dt">Not observed</dt>
          <dd className="panel__dd">{edge.unknownDirection.toLocaleString()}</dd>
        </dl>
        <p className="panel__note">
          {edge.unknownDirection > 0
            ? "Direction is set only by a connect or accept event, so a socket already open when the sensor started — or one whose correlation entry was evicted — has none. These are reported as not observed rather than assumed outbound: an inbound connection from the public internet is what this graph exists to surface, so a fabricated one is worse than a missing one."
            : "Every flow on this edge had its direction observed."}
        </p>
      </div>

      {/*
        Which binary opened these flows.

        This is the section that answers "is this an attacker or the legitimate
        client?". Everything above it says an edge exists and how much crossed
        it; nothing says WHO. A node's own process list cannot answer it either
        -- a pod running a sidecar, an init container and a shell shows all three
        on the node, so the edge would say only that the pod talked to the
        address. Naming the executable on the edge that carries it is the
        difference between "this pod talks to 203.0.113.5" and "curl in the
        debug sidecar talks to 203.0.113.5".

        Sorted by flow count, because the executable that opened four thousand
        flows and the one that opened a single connection are both "present" and
        the difference is the whole question.
      */}
      <div className="panel__section">
        <h3 className="panel__heading">Opened by</h3>
        {edge.processes.length > 0 ? (
          <>
            <ul className="panel__list">
              {sortedProcesses(edge.processes).map((p) => (
                <li key={p.comm ?? `pid-${p.pid}`} className="panel__endpoint">
                  <span className="panel__endpoint-name">
                    {p.comm ?? "(unresolved)"}
                  </span>
                  <span className="panel__endpoint-meta">
                    {p.flows.toLocaleString()}{" "}
                    {p.flows === 1 ? "flow" : "flows"}
                    {p.exePath ? ` · ${p.exePath}` : ""}
                    {p.image ? ` · ${p.image}` : ""}
                  </span>
                </li>
              ))}
            </ul>
            <p className="panel__note">
              Counts are records, not distinct flows: a flow emits several kernel
              events, so this over-counts by roughly the same factor{" "}
              <code>connections</code> documents. The image is the pod&apos;s
              first container rather than the one this process ran in — the sensor
              resolves a container ID, not a process-to-container mapping — so
              treat it as a hint and read the container list in the node drawer
              for certainty.
            </p>
          </>
        ) : (
          <p className="panel__note">
            No process was attributed to this edge. That is a real state rather
            than a gap: a listening socket that never accepted a connection
            carries no pid, and a flow whose correlation entry was evicted from
            the sensor&apos;s table before a process could be resolved carries
            none either.
          </p>
        )}
      </div>

      {/*
        Both endpoints, with what identifies them.

        An edge's title names its endpoints, but a name alone is not enough to
        judge a connection: "web → db" means something different when db is a
        Postgres pod in another namespace than when it is a Redis sidecar in the
        same one, and the drawer previously showed neither. The rows are links
        so the reader can go straight to either node rather than having to find
        it on the canvas.
      */}
      <div className="panel__section">
        <h3 className="panel__heading">Endpoints</h3>
        <ul className="panel__list">
          {src ? (
            <li className="panel__endpoint">
              <button
                type="button"
                className="panel__endpoint-btn"
                onClick={() => onOpenNode(src.key)}
              >
                <span className="panel__endpoint-role">from</span>
                <span className="panel__endpoint-name">{src.label}</span>
                <span className="panel__endpoint-meta">{endpointMeta(src)}</span>
              </button>
            </li>
          ) : null}
          {dst ? (
            <li className="panel__endpoint">
              <button
                type="button"
                className="panel__endpoint-btn"
                onClick={() => onOpenNode(dst.key)}
              >
                <span className="panel__endpoint-role">to</span>
                <span className="panel__endpoint-name">{dst.label}</span>
                <span className="panel__endpoint-meta">{endpointMeta(dst)}</span>
              </button>
            </li>
          ) : null}
        </ul>
        {!src || !dst ? (
          <p className="panel__note">
            One endpoint is no longer in this view, so its metadata cannot be
            shown. That is a roll-up or a filter, not a missing record.
          </p>
        ) : null}
      </div>

      <p className="panel__note">
        Counts are distinct flows, not kernel observations. The sensor emits no
        byte counts, so this surface never shows volume.
        {edge.truncated > 0
          ? " Some flows were evicted from a sensor's table before their lifecycle completed, so their close was never observed."
          : ""}
      </p>
    </aside>
  );
}

/**
 * endpointMeta is the one line identifying an endpoint beyond its name.
 *
 * It answers what a name cannot: what kind of thing it is, which namespace it is
 * in, and — for an external peer — who owns the address. Those are the three
 * things that change what a connection means, and all three are already in the
 * data the drawer receives.
 */
function endpointMeta(n: TopologyNode): string {
  const parts: string[] = [n.kind.toLowerCase()];
  if (n.namespace) {
    parts.push(n.namespace);
  }
  if (n.workloadName) {
    parts.push(`${n.workloadKind ? n.workloadKind.toLowerCase() + "/" : ""}${n.workloadName}`);
  }
  if (n.geo?.asOrg) {
    parts.push(n.geo.asOrg);
  }
  return parts.join(" · ");
}

function Sparkline({
  points,
  loading,
}: {
  points: SeriesPoint[];
  loading: boolean;
}) {
  if (loading) {
    return <p className="spark__empty">Loading history…</p>;
  }

  if (points.length < 2) {
    // Saying so is honest. Drawing a flat line would imply measured zero
    // traffic over a window that was never observed.
    return (
      <p className="spark__empty">
        No history for this edge yet. The series fills as buckets elapse.
      </p>
    );
  }

  const w = 288;
  const h = 44;
  const max = Math.max(1, ...points.map((p) => p.connections));

  const coords = points.map((p, i) => {
    const x = (i / (points.length - 1)) * w;
    const y = h - (p.connections / max) * (h - 4) - 2;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const line = `M${coords.join(" L")}`;
  const area = `${line} L${w},${h} L0,${h} Z`;

  return (
    <svg
      className="spark"
      viewBox={`0 0 ${w} ${h}`}
      preserveAspectRatio="none"
      role="img"
      aria-label={`Distinct flows over ${points.length} buckets, peak ${max}`}
    >
      <path className="spark__area" d={area} />
      <path className="spark__line" d={line} />
    </svg>
  );
}

/**
 * sortedProcesses orders by flow count, descending.
 *
 * A copy rather than an in-place sort: the array comes from the GraphQL
 * response, and mutating it would reorder the caller's data on every render.
 */
function sortedProcesses(ps: EdgeProcess[]): EdgeProcess[] {
  return [...ps].sort((a, b) => b.flows - a.flows);
}

function formatAge(iso: string): string {
  const then = Date.parse(iso);
  if (Number.isNaN(then)) {
    return iso;
  }
  const secs = Math.max(0, Math.round((Date.now() - then) / 1000));
  if (secs < 60) {
    return `${secs}s ago`;
  }
  if (secs < 3600) {
    return `${Math.round(secs / 60)}m ago`;
  }
  return `${Math.round(secs / 3600)}h ago`;
}
