// SPDX-License-Identifier: Apache-2.0

"use client";

import { useState } from "react";

import type { Finding, Overlay, Severity } from "@/lib/types";

const OVERLAY_LABEL: Record<Overlay, string> = {
  imds_access: "Cloud metadata access",
  fleet_sweep: "Fleet sweep",
  lateral_movement: "Lateral movement",
  suspicious_egress: "Suspicious egress",
};

const OVERLAY_HINT: Record<Overlay, string> = {
  imds_access:
    "A workload reached the instance metadata service, which can often hand out the node's cloud credentials.",
  fleet_sweep:
    "One external source reached many internal endpoints — the fan-out shape of a scan.",
  lateral_movement:
    "A sensitive service port was reached across a namespace boundary — the shape of a pivot.",
  suspicious_egress:
    "Outbound traffic that does not look like ordinary client traffic. A shape, not a verdict.",
};

/** Severity order for triage: what an operator should open first. */
const SEVERITY_RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2 };

interface FindingsPanelProps {
  findings: Finding[];
  /** Highlights a finding's nodes and edges on the canvas. */
  onSelect: (finding: Finding | null) => void;
  selected: Finding | null;
}

/**
 * FindingsPanel lists what the overlays found.
 *
 * It states the limitation rather than implying more than the overlays can
 * deliver: every finding is a pure function of the topology, so it can only
 * report what the graph shows. An empty list means the overlays found nothing,
 * which is not the same as "nothing is wrong" — the degradation banner is where
 * that distinction lives, and the panel says so when it is empty.
 *
 * The list is sorted by severity rather than by overlay, because an operator
 * opening this panel has one question: what should I look at first.
 */
export function FindingsPanel({ findings, onSelect, selected }: FindingsPanelProps) {
  const [expanded, setExpanded] = useState(true);

  if (findings.length === 0) {
    return (
      <section className="findings findings--empty" aria-label="Findings">
        <h3 className="findings__title">Findings</h3>
        <p className="findings__none">
          No overlay matched. That is not the same as nothing being wrong: the
          overlays see only what this view shows, so read the degradation banner
          above before concluding anything.
        </p>
      </section>
    );
  }

  const sorted = [...findings].sort((a, b) => {
    const bySeverity = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (bySeverity !== 0) {
      return bySeverity;
    }
    return a.overlay < b.overlay ? -1 : a.overlay > b.overlay ? 1 : 0;
  });

  return (
    <section className="findings" aria-label="Findings">
      <button
        type="button"
        className="findings__header"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
      >
        <span className="findings__title">Findings</span>
        <span className="findings__count">{findings.length}</span>
        <span className="findings__chevron" aria-hidden="true">
          {expanded ? "▾" : "▸"}
        </span>
      </button>

      {expanded ? (
        <ul className="findings__list">
          {sorted.map((f, i) => {
            const isSelected =
              selected !== null &&
              selected.overlay === f.overlay &&
              selected.detail === f.detail;
            return (
              <li key={`${f.overlay}-${f.nodes.join(",")}-${i}`}>
                <button
                  type="button"
                  className="findings__item"
                  data-severity={f.severity}
                  data-selected={isSelected ? "true" : "false"}
                  onClick={() => onSelect(isSelected ? null : f)}
                  title={OVERLAY_HINT[f.overlay]}
                >
                  <span className="findings__severity">{f.severity}</span>
                  <span className="findings__body">
                    <span className="findings__overlay">
                      {OVERLAY_LABEL[f.overlay] ?? f.overlay}
                    </span>
                    {/*
                      The detail states WHY this matched, including the
                      threshold. Showing it rather than a summary is what lets a
                      reader disagree with a finding without reading the source —
                      which is the difference between a finding and an assertion.
                    */}
                    <span className="findings__detail">{f.detail}</span>
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      ) : null}
    </section>
  );
}
