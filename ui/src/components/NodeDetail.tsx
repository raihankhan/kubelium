// SPDX-License-Identifier: Apache-2.0

"use client";

import type { Level, TopologyNode } from "@/lib/types";

interface NodeDetailProps {
  node: TopologyNode;
  level: Level;
  onClose: () => void;
}

/**
 * splitLabelKey separates a Kubernetes label key's domain prefix from its name.
 *
 * A key is `prefix/name`, and the prefix is almost always a domain —
 * `app.kubernetes.io/component`, `pod-template-hash`. Rendered whole in a
 * two-column row it wraps mid-token, which is how the first version drew it and
 * why it was unreadable: the reader sees `app.kubernetes.io/c` on one line and
 * `omponent` on the next, and cannot tell whether that is one key or two.
 *
 * Splitting lets the prefix dim and the name stay whole, so the part an operator
 * actually matches on is the part that reads cleanly.
 */
function splitLabelKey(key: string): { prefix: string; name: string } {
  const slash = key.indexOf("/");
  if (slash < 0) {
    return { prefix: "", name: key };
  }
  return { prefix: key.slice(0, slash), name: key.slice(slash + 1) };
}

/**
 * NodeDetail shows what a node IS, rather than what it talks to.
 *
 * The card on the canvas has room for a name and a badge, so everything here is
 * what the card cannot fit: which images are running, which labels identify the
 * pod, which executables opened the sockets.
 *
 * The labels and containers are the fields this panel exists for. A pod name
 * carries a ReplicaSet hash ("metrics-server-7b9c8d4f5-2xk9v") which tells an
 * operator nothing, and neither does a process name: `python3` could be any of
 * forty images. The image reference is what makes "is this the CVE-affected
 * version" answerable, and the labels are what make the graph filterable the way
 * an operator already thinks.
 */
export function NodeDetail({ node, level, onClose }: NodeDetailProps) {
  return (
    <aside className="panel" aria-label="Node detail">
      <div
        style={{
          display: "flex",
          alignItems: "flex-start",
          gap: 8,
          marginBottom: 4,
        }}
      >
        <h2 className="panel__title" style={{ flex: 1 }}>
          {node.label}
        </h2>
        <button
          type="button"
          className="segmented__btn"
          onClick={onClose}
          aria-label="Close node detail"
        >
          ✕
        </button>
      </div>

      <p className="panel__sub">
        {node.kind.toLowerCase()}
        {node.namespace ? ` · ${node.namespace}` : ""}
        {node.clusterNode ? ` · on ${node.clusterNode}` : ""}
        {node.deleted ? " · deleted" : ""}
      </p>

      <div className="panel__section">
        <h3 className="panel__heading">Identity</h3>
        <dl className="panel__dl">
          {node.workloadName ? (
            <>
              <dt className="panel__dt">Controller</dt>
              <dd className="panel__dd">
                {node.workloadKind ? `${node.workloadKind}/` : ""}
                {node.workloadName}
              </dd>
            </>
          ) : null}

          {node.podUID ? (
            <>
              <dt className="panel__dt">Pod UID</dt>
              <dd className="panel__dd panel__dd--mono">{node.podUID}</dd>
            </>
          ) : null}

          {node.clusterNode ? (
            <>
              <dt className="panel__dt">Cluster node</dt>
              <dd className="panel__dd">{node.clusterNode}</dd>
            </>
          ) : null}
        </dl>
      </div>

      {/*
        Where an external peer is, and who owns it.

        This section did not exist, which is why enrichment looked broken from
        the UI even though it worked: the server was resolving ASN, organisation
        and country for every external address, and the canvas card drew them as
        badges, but a reader who clicked a node to find out more got a panel with
        Identity, Containers, Labels and Processes and no location anywhere in
        it. The card badge is 10px type truncated to the card's width, so the
        one field it cannot fit -- city and region -- was reachable only by
        hovering a badge, which is not discoverable.

        So this is where the full answer lives. The badge stays the at-a-glance
        signal; this is the detail.

        Absent geo renders an explicit "not enriched" note rather than nothing.
        On the canvas, nothing is right -- a placeholder chip would imply a
        missing value for every node, and most deployments have no database. In
        a panel the reader opened on purpose, silence reads as a bug, and the
        note also says which backend is answering so an operator can tell a
        lookup failure from an unconfigured one.
      */}
      {node.kind === "EXTERNAL" ? (
        <div className="panel__section">
          <h3 className="panel__heading">Location and network</h3>
          {node.geo &&
          (node.geo.asn ||
            node.geo.asOrg ||
            node.geo.country ||
            node.geo.city) ? (
            <>
              <dl className="panel__dl">
                {node.geo.asOrg ? (
                  <>
                    <dt className="panel__dt">Organisation</dt>
                    <dd className="panel__dd">{node.geo.asOrg}</dd>
                  </>
                ) : null}

                {node.geo.asn ? (
                  <>
                    <dt className="panel__dt">ASN</dt>
                    <dd className="panel__dd panel__dd--mono">
                      AS{node.geo.asn}
                    </dd>
                  </>
                ) : null}

                {node.geo.country || node.geo.countryName ? (
                  <>
                    <dt className="panel__dt">Country</dt>
                    <dd className="panel__dd">
                      {node.geo.countryName ?? node.geo.country}
                      {node.geo.countryName && node.geo.country
                        ? ` (${node.geo.country})`
                        : ""}
                    </dd>
                  </>
                ) : null}

                {node.geo.region ? (
                  <>
                    <dt className="panel__dt">Region</dt>
                    <dd className="panel__dd">{node.geo.region}</dd>
                  </>
                ) : null}

                {node.geo.city ? (
                  <>
                    <dt className="panel__dt">City</dt>
                    <dd className="panel__dd">{node.geo.city}</dd>
                  </>
                ) : null}
              </dl>
              {/*
                Coordinates are deliberately never shown, even if a future
                server sent them: MaxMind warns against using them to identify
                an address, and a security surface that renders a map pin
                invites exactly that.
              */}
              <p className="panel__note">
                {node.geo.city
                  ? "City and region come from an ip-api.com lookup; ASN, organisation and country come from Team Cymru's DNS service."
                  : "ASN, organisation and country come from Team Cymru's DNS service. City and region need the ip-api.com lookup, which is off unless it is enabled."}
              </p>
            </>
          ) : (
            <p className="panel__note">
              Not enriched. ASN and country resolve over Team Cymru DNS and
              appear once a worker has answered; a lookup that fails or is
              rate-limited is cached as a miss, so this is not permanent.
            </p>
          )}
        </div>
      ) : null}

      {/*
        Containers.

        The image is the answer to "what is actually running", which a process
        name does not give. A terminated container is drawn differently from a
        running one: a pod's status still lists an init container that finished,
        and showing it identically would claim something is executing that is
        not.
      */}
      <div className="panel__section">
        <h3 className="panel__heading">Containers</h3>
        {node.containers.length === 0 ? (
          <p className="panel__note">
            {node.kind === "POD"
              ? "No container status reported for this pod yet."
              : "Not a pod."}
          </p>
        ) : (
          <ul className="panel__list">
            {node.containers.map((c, i) => (
              <li className="panel__item" key={`${c.name ?? "container"}-${i}`}>
                <span className="panel__item-name">
                  {c.name ?? "unnamed"}
                  {c.running ? "" : " (not running)"}
                </span>
                <span className="panel__item-value" title={c.imageID ?? undefined}>
                  {c.image ?? "no image"}
                </span>
              </li>
            ))}
          </ul>
        )}
        {level !== "POD" && node.containers.length > 0 ? (
          <p className="panel__note">
            A union across this group&rsquo;s pods, deduplicated by image. Every
            image listed really does run here.
          </p>
        ) : null}
      </div>

      {/*
        Labels.

        At a rolled-up level these are an INTERSECTION, and saying so is not
        pedantry: it is what makes a match trustworthy. A namespace reporting
        `app=coredns` means EVERY pod in it carries that label, so a filter
        cannot silently return pods that do not.
      */}
      <div className="panel__section">
        <h3 className="panel__heading">Labels</h3>
        {node.labels.length === 0 ? (
          <p className="panel__note">
            {level === "POD"
              ? "This pod carries no labels."
              : "No label is common to every member of this group. Drill to pod level to see what individual pods carry."}
          </p>
        ) : (
          <ul className="panel__list">
            {node.labels.map((l) => (
              <li className="panel__label" key={l.key}>
                <span className="panel__label-key">
                  {/*
                    A Kubernetes label key is `prefix/name`, and the prefix is
                    almost always a domain — `app.kubernetes.io/component`. In a
                    two-column row that wraps mid-token and becomes unreadable,
                    which is how the first version rendered it.
                  */}
                  {splitLabelKey(l.key).prefix ? (
                    <span className="panel__label-prefix">
                      {splitLabelKey(l.key).prefix}/
                    </span>
                  ) : null}
                  {splitLabelKey(l.key).name}
                </span>
                <span className="panel__label-value">{l.value}</span>
              </li>
            ))}
          </ul>
        )}
        {level !== "POD" && node.labels.length > 0 ? (
          <p className="panel__note">
            An intersection across this group&rsquo;s members, not a union: every
            label here is carried by every pod in the group.
          </p>
        ) : null}
      </div>

      <div className="panel__section">
        <h3 className="panel__heading">Processes</h3>
        {node.processes.length === 0 ? (
          <p className="panel__note">
            No executable was resolved for this node. A listening socket with no
            accepted connection carries pid 0 and no comm, which is a real state.
          </p>
        ) : (
          <ul className="panel__list">
            {node.processes.map((p, i) => (
              <li className="panel__item" key={`${p.comm ?? p.exePath ?? "proc"}-${i}`}>
                <span className="panel__item-name">
                  {p.comm ?? p.exePath ?? p.systemdUnit ?? "unnamed"}
                </span>
                <span className="panel__item-value">
                  {p.pid ? `pid ${p.pid}` : "pid not observed"}
                  {p.exePath && p.exePath !== p.comm ? ` · ${p.exePath}` : ""}
                </span>
              </li>
            ))}
          </ul>
        )}
        {level !== "POD" && node.processes.length > 0 ? (
          <p className="panel__note">
            A union across this group&rsquo;s members, deduplicated by executable.
            Pids are omitted because a pid belongs to one process in one pod.
          </p>
        ) : null}
      </div>
    </aside>
  );
}
