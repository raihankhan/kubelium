// SPDX-License-Identifier: Apache-2.0

"use client";

/**
 * Legend explains every visual encoding on the canvas.
 *
 * Without it, the glyphs, the moving dots and the egress hue are unexplained
 * conventions, and an operator would have to guess what a moving dot means --
 * which is exactly the kind of guess a security conclusion should never rest
 * on.
 */
export function Legend() {
  const kinds: { label: string; color: string }[] = [
    { label: "Namespace", color: "var(--kind-namespace)" },
    { label: "Workload", color: "var(--kind-workload)" },
    { label: "Pod", color: "var(--kind-pod)" },
    { label: "Service", color: "var(--kind-service)" },
    { label: "Cluster node", color: "var(--kind-host)" },
    { label: "External", color: "var(--kind-external)" },
    { label: "LAN peer", color: "var(--kind-lan-peer)" },
    { label: "Cloud metadata", color: "var(--kind-imds)" },
    { label: "Unattributed", color: "var(--kind-unknown)" },
  ];

  return (
    <div className="legend" aria-label="Legend">
      {kinds.map((k) => (
        <span className="legend__item" key={k.label}>
          <span
            className="legend__swatch"
            style={{ background: k.color }}
            aria-hidden="true"
          />
          {k.label}
        </span>
      ))}
      <span className="legend__item">
        <span className="legend__dot" aria-hidden="true" />
        New flows (more dots = more traffic)
      </span>
      <span className="legend__item">
        <span
          className="legend__dash"
          style={{ borderTopColor: "var(--egress)", borderTopWidth: 2 }}
          aria-hidden="true"
        />
        Egress (leaves the cluster)
      </span>
    </div>
  );
}
