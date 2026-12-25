// SPDX-License-Identifier: Apache-2.0

"use client";

import { useMemo, useState } from "react";

import type { Topology, TopologyEdge, TopologyNode } from "@/lib/types";

interface ErrorsPanelProps {
  topology: Topology;
  onSelectEdge: (edgeId: string) => void;
}

/** An edge that failed to establish, with the endpoints resolved to labels. */
interface FailingEdge {
  edge: TopologyEdge;
  src: TopologyNode | null;
  dst: TopologyNode | null;
}

/**
 * ErrorsPanel lists every edge with failed connections, worst first.
 *
 * The graph showed an error COUNT on an edge but nothing enumerated what the
 * errors were, so an operator could see that something was failing and had no
 * way to find out what. A count without a list is not actionable.
 *
 * What "error" means here, stated because it is easy to misread: a flow the
 * sensor observed attempting to connect that never reached ESTABLISHED. It is
 * a failed CONNECTION, not an application error, and the sensor cannot see
 * anything past the TCP handshake.
 */
export function ErrorsPanel({ topology, onSelectEdge }: ErrorsPanelProps) {
  const [open, setOpen] = useState(false);

  const byKey = useMemo(() => {
    const m = new Map<string, TopologyNode>();
    for (const n of topology.nodes) {
      m.set(n.key, n);
    }
    return m;
  }, [topology.nodes]);

  const failing = useMemo<FailingEdge[]>(() => {
    return topology.edges
      .filter((e) => e.errors > 0)
      .sort((a, b) => b.errors - a.errors)
      .map((edge) => ({
        edge,
        src: byKey.get(edge.src) ?? null,
        dst: byKey.get(edge.dst) ?? null,
      }));
  }, [topology.edges, byKey]);

  const total = useMemo(
    () => failing.reduce((sum, f) => sum + f.edge.errors, 0),
    [failing],
  );

  if (failing.length === 0) {
    return null;
  }

  return (
    <section className="errors" aria-label="Failed connections">
      <button
        type="button"
        className="errors__toggle"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        <span className="errors__count">{total.toLocaleString()}</span>
        <span className="errors__label">
          failed {total === 1 ? "connection" : "connections"} on{" "}
          {failing.length} {failing.length === 1 ? "edge" : "edges"}
        </span>
        <span className="errors__chevron" aria-hidden="true">
          {open ? "−" : "+"}
        </span>
      </button>

      {open ? (
        <>
          <p className="errors__note">
            A flow that attempted to connect and never reached ESTABLISHED. This
            is a failed TCP connection, not an application error: the sensor sees
            the handshake and nothing past it.
          </p>
          <ul className="errors__list">
            {failing.map(({ edge, src, dst }) => (
              <li key={edge.id}>
                <button
                  type="button"
                  className="errors__row"
                  onClick={() => onSelectEdge(edge.id)}
                >
                  <span className="errors__pair">
                    {src?.label ?? edge.src}
                    <span className="errors__arrow" aria-hidden="true">
                      →
                    </span>
                    {dst?.label ?? edge.dst}
                  </span>
                  <span className="errors__meta">
                    {edge.protocol ?? "?"}
                    {edge.portClass ? `:${edge.portClass}` : ""}
                  </span>
                  <span className="errors__num">
                    {edge.errors.toLocaleString()}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </section>
  );
}
