// SPDX-License-Identifier: Apache-2.0

"use client";

import { Handle, Position, type NodeProps, type Node } from "@xyflow/react";

import type { NodeKind, Process, TopologyNode } from "@/lib/types";
import type { NodeData } from "@/lib/layout";

/**
 * A text glyph per node kind, used where there is no official icon.
 *
 * Kind is never carried by colour alone: each kind has a distinct mark as well
 * as a distinct hue, so the graph survives greyscale and a colour-blind
 * engineer can still read it.
 *
 * EXTERNAL and UNKNOWN keep a glyph because the official Kubernetes icon set has
 * no icon for either — they are not Kubernetes objects, and inventing one would
 * imply a kind of thing that does not exist upstream. UNKNOWN's "?" is the
 * important one: it has to read as "we could not attribute this", never as a
 * real kind.
 */
const GLYPH: Record<NodeKind, string> = {
  NAMESPACE: "NS",
  WORKLOAD: "WL",
  POD: "PD",
  SERVICE: "SV",
  HOST: "HT",
  EXTERNAL: "EX",
  UNKNOWN: "?",
  LAN_PEER: "LAN",
  IMDS: "!!",
};

/**
 * The official Kubernetes icon for each node kind, where one exists.
 *
 * Sourced from kubernetes/community `icons/svg`, Apache-2.0, vendored
 * unmodified under `public/icons/k8s` — see the README there. The `unlabeled`
 * variants are used because the card draws the name as text beside the icon, so
 * a labeled icon would repeat it at a size too small to read.
 */
const KIND_ICON: Partial<Record<NodeKind, string>> = {
  NAMESPACE: "/icons/k8s/ns.svg",
  SERVICE: "/icons/k8s/svc.svg",
  HOST: "/icons/k8s/node.svg",
};

/**
 * Controller kind to official icon.
 *
 * The Kubernetes API spells these out; the icon filenames are the upstream
 * abbreviations, which are NOT the API's names. Mapping them explicitly rather
 * than lowercasing the kind avoids a silent miss — "DaemonSet" lowercases to
 * "daemonset", which is not "ds", and the node would quietly fall back to a
 * letter glyph that looks like every other fallback.
 */
const WORKLOAD_ICON: Record<string, string> = {
  Deployment: "/icons/k8s/deploy.svg",
  StatefulSet: "/icons/k8s/sts.svg",
  DaemonSet: "/icons/k8s/ds.svg",
  Job: "/icons/k8s/job.svg",
  CronJob: "/icons/k8s/cronjob.svg",
  ReplicaSet: "/icons/k8s/rs.svg",
};

/**
 * The icon for a node, and whether one exists at all.
 *
 * A POD node shows its OWNING CONTROLLER's icon rather than the pod icon, which
 * is the mapping the workload badge already computes. The reason is legibility
 * at a glance: a namespace of thirty replicas of one Deployment should read as
 * thirty of the same thing, and a pod icon would make it thirty identical pods
 * whose relationship to each other is invisible. The pod icon is used only when
 * the owner chain is unknown, which is a real and common state.
 *
 * A WORKLOAD node's own `workloadKind` is authoritative; a POD node's is the
 * resolved owner. Both arrive from the identity service.
 */
function iconFor(n: TopologyNode): { src: string; alt: string } | null {
  if (n.kind === "WORKLOAD" || n.kind === "POD") {
    const controller = n.workloadKind ? WORKLOAD_ICON[n.workloadKind] : undefined;
    if (controller) {
      return { src: controller, alt: n.workloadKind as string };
    }
    // A pod with no known controller is honestly a pod; a workload node with no
    // kind cannot happen at this level, but if it does it must not borrow the
    // pod icon and imply something the data does not say.
    return n.kind === "POD" ? { src: "/icons/k8s/pod.svg", alt: "Pod" } : null;
  }

  const byKind = KIND_ICON[n.kind];
  return byKind ? { src: byKind, alt: KIND_LABEL[n.kind] } : null;
}

const KIND_LABEL: Record<NodeKind, string> = {
  NAMESPACE: "Namespace",
  WORKLOAD: "Workload",
  POD: "Pod",
  SERVICE: "Service",
  // "Host process", not "Cluster node". A HOST node is a systemd unit running
  // ON a node — k3s.service, consul.service — and labelling it "Cluster node"
  // made a single-node cluster look like it had thirteen nodes, each named after
  // a unit. The node it runs on is drawn as the sub-line above.
  HOST: "Host process",
  EXTERNAL: "External address",
  UNKNOWN: "Unattributed",
  // "LAN peer" rather than "Private address": the point is that this is a
  // reachable machine on the operator's own network, which is what makes it
  // worth looking at. "Private address" describes the address, not the finding.
  LAN_PEER: "LAN peer",
  // Deliberately not "Metadata service": the finding is that something can read
  // cloud credentials, and the label should say so rather than name a component.
  IMDS: "Cloud metadata",
};

/** The CSS custom property carrying each kind's hue. */
const KIND_VAR: Record<NodeKind, string> = {
  NAMESPACE: "var(--kind-namespace)",
  WORKLOAD: "var(--kind-workload)",
  POD: "var(--kind-pod)",
  SERVICE: "var(--kind-service)",
  HOST: "var(--kind-host)",
  EXTERNAL: "var(--kind-external)",
  UNKNOWN: "var(--kind-unknown)",
  LAN_PEER: "var(--kind-lan-peer)",
  IMDS: "var(--kind-imds)",
};

/**
 * shortImage reduces an image reference to what identifies it at a glance.
 *
 * A reference is `registry/namespace/name:tag`, and the registry is almost always
 * the same for every image in a cluster — `docker.io/library/nginx:1.27`. Drawing
 * it whole spends the card's width on the part that carries no information, and
 * the part that matters — which image, which tag — gets truncated away instead.
 *
 * The tag is kept because it is how an operator decides whether a CVE applies,
 * and it is the first thing to drop when the name alone is already long.
 */
function shortImage(image: string): string {
  // Strip the registry: everything before the first slash, when that part looks
  // like a host (it has a dot or a colon, or is "localhost").
  let rest = image;
  const slash = image.indexOf("/");
  if (slash > 0) {
    const first = image.slice(0, slash);
    if (first.includes(".") || first.includes(":") || first === "localhost") {
      rest = image.slice(slash + 1);
    }
  }

  // Drop a `library/` namespace: it is Docker Hub's default and says nothing.
  if (rest.startsWith("library/")) {
    rest = rest.slice("library/".length);
  }

  // Trim the namespace too when the whole thing would not fit.
  if (rest.length > 24) {
    const lastSlash = rest.lastIndexOf("/");
    if (lastSlash > 0) {
      rest = rest.slice(lastSlash + 1);
    }
  }
  return rest;
}

/**
 * containerSummary is the one line of container detail a card can afford.
 *
 * Container-level visibility on the canvas rather than only in the drawer: a pod
 * running three containers is three different things, and "which image is this"
 * is the question a reader asks before they know to click. The drawer carries the
 * full list with digests; this is the short form.
 *
 * Returns null when there is nothing to show, so nothing is drawn rather than
 * drawn empty — an empty row reads as "containers exist and have no names".
 */
function containerSummary(
  n: TopologyNode,
): { text: string; more: number; title: string } | null {
  const cs = n.containers;
  if (!cs || cs.length === 0) {
    return null;
  }

  // A terminated container is never the one shown: an init container that
  // finished still appears in a pod's status, and leading with it would claim
  // something is running that is not. If every container has terminated there is
  // nothing honest to lead with, so the card draws nothing rather than a name
  // with no process behind it.
  const running = cs.filter((c) => c.running);
  const first = (running.length > 0 ? running : cs)[0];
  if (!first) {
    return null;
  }
  const label = first.name || (first.image ? shortImage(first.image) : null);
  if (!label) {
    return null;
  }

  // The count is returned separately rather than appended to the text.
  //
  // A badge truncates with an ellipsis, and "next-server (v1" was what the
  // append produced: the "+1" that says how many more containers there are
  // was the part that got cut, which is the one part that must survive. Drawing
  // it as its own element means the name can truncate and the count cannot.
  const more = cs.length > 1 ? cs.length - 1 : 0;
  const title = cs
    .map((c) => {
      const state = c.running ? "" : " (not running)";
      return `${c.name ?? "unnamed"}: ${c.image ?? "no image"}${state}`;
    })
    .join("\n");

  return { text: label, more, title };
}

export function TopologyNodeView({ data, selected }: NodeProps<Node<NodeData>>) {
  const n: TopologyNode = data.node;
  const icon = iconFor(n);
  const level = data.level;
  const containers = containerSummary(n);

  return (
    <div
      className="tnode"
      data-selected={selected ? "true" : "false"}
      data-dimmed={data.dimmed ? "true" : "false"}
      data-deleted={n.deleted ? "true" : "false"}
      data-egress-target={data.isEgressTarget ? "true" : "false"}
      style={{ ["--kind" as string]: KIND_VAR[n.kind] }}
      // The full identity is available to assistive technology, not just the
      // truncated label the card has room to draw.
      aria-label={`${KIND_LABEL[n.kind]} ${n.label}${n.deleted ? ", deleted" : ""}`}
    >
      <Handle type="target" position={Position.Left} />

      {/*
        The mark is decorative: the card's aria-label already names the kind and
        the object, so an image alt here would announce the same thing twice.
        The letter glyph stays for kinds the official set does not cover.
      */}
      {icon ? (
        <img
          className="tnode__icon"
          src={icon.src}
          alt=""
          aria-hidden="true"
          width={20}
          height={20}
          draggable={false}
        />
      ) : (
        <span className="tnode__glyph" aria-hidden="true">
          {GLYPH[n.kind]}
        </span>
      )}

      <span className="tnode__body">
        <div className="tnode__label" title={n.label}>
          {n.label}
        </div>
        {/*
          The namespace, on a node whose own label does not already say it.

          At namespace level the label IS the namespace. At pod and workload
          level the label is a pod name or a controller, and which namespace it
          lives in is the first thing a reader needs — a pod named "web" in
          "prod" and one in "staging" are different things, and the card could
          not previously tell them apart.
        */}
        {level !== "NAMESPACE" && n.namespace ? (
          <div className="tnode__sub" title={`Namespace ${n.namespace}`}>
            {n.namespace}
          </div>
        ) : null}
        {/*
          The cluster node, on a HOST node.

          A HOST node's label is a systemd unit — k3s.service, consul.service,
          session-8453.scope — and the card drew only that, so a single-node
          cluster appeared to have thirteen cluster nodes. Measured on the
          reference cluster: one node (bm-54-39), thirteen HOST entries, all
          keyed host:bm-54-39/<unit>. "k3s.service" reading as a second machine
          is the worst version of that, because it is the most plausible-looking
          wrong answer.

          The node name is what makes the relationship legible, so it belongs on
          the card rather than only in the drawer.
        */}
        {n.kind === "HOST" && n.clusterNode ? (
          <div className="tnode__sub" title={`Cluster node ${n.clusterNode}`}>
            {n.clusterNode}
          </div>
        ) : null}
        <div className="tnode__meta">
          <span className="tnode__badge">{KIND_LABEL[n.kind]}</span>
          {/*
            The container image, on a node that has containers.

            Container-level visibility on the canvas rather than only in the
            drawer: a pod running three containers is three different things, and
            "which image is this" is a question a reader asks before they know to
            click. The drawer carries the full list with digests.

            A terminated container is never the one shown — an init container that
            finished still appears in a pod's status, and leading with it would
            claim something is running that is not.
          */}
          {containers ? (
            <span className="tnode__badge" title={containers.title}>
              <span className="tnode__badge-text">{containers.text}</span>
              {containers.more > 0 ? (
                <span className="tnode__badge-more">+{containers.more}</span>
              ) : null}
            </span>
          ) : null}
          {/*
            The owning controller, on a POD node.

            It answers the question a pod name cannot: which Deployment is this
            a replica of, and how many siblings does it have? A pod name carries
            a ReplicaSet hash ("metrics-server-7b9c8d4f5-2xk9v") which tells an
            operator nothing without the mapping.

            Only on POD nodes: at WORKLOAD level the label already IS the
            controller, and repeating it as a badge would be noise.
          */}
          {n.kind === "POD" && n.workloadName ? (
            <span
              className="tnode__badge"
              title={`Owned by ${n.workloadKind ?? "controller"} ${n.workloadName}`}
            >
              <span className="tnode__badge-text">
                {n.workloadKind ? `${n.workloadKind.toLowerCase()}/` : ""}
                {n.workloadName}
              </span>
            </span>
          ) : null}
          {/*
            Offline GeoIP, on an EXTERNAL node.

            The organisation is the field that earns its place: it turns a bare
            address into "Merit Network Inc." or "Bredband2 AB", which is the
            difference between a recognisable provider and unfamiliar
            infrastructure. The country code follows it because a reader scanning
            a column of addresses wants both, and a two-letter code costs no
            width.

            Absent geo renders NOTHING rather than an empty chip. The database
            is optional and mounted rather than baked in, so "not enriched" is
            the normal case for most deployments — drawing a placeholder for it
            would imply a missing value where none is expected.

            Coordinates are deliberately not shown even if a future server sent
            them: MaxMind warns against using them to identify an address, and a
            security surface that renders a map pin invites exactly that.
          */}
          {n.geo && n.geo.asOrg ? (
            <span
              className="tnode__badge"
              title={geoTitle(n.geo)}
            >
              {n.geo.asOrg}
            </span>
          ) : null}
          {n.geo && n.geo.country ? (
            <span
              className="tnode__badge tnode__badge--code"
              title={n.geo.countryName ?? n.geo.country}
            >
              {n.geo.country}
            </span>
          ) : null}
          {/*
            The executable, on a node whose process the sensor resolved.

            This answers what a pod name cannot: which binary inside the pod
            opened the socket. A pod running three containers has three possible
            answers, and "the pod talks to X" is not actionable when the finding
            is that one specific process does.

            One comm is shown, not a list: the card has room for a word, and a
            count of everything else. The tooltip carries the rest, and a node
            with several processes must not imply a single one — which is why the
            "+N" is drawn rather than silently truncating.

            The "+N" is its own element, for the same reason the container count
            is: a badge truncates with an ellipsis, and "next-server (v1" was what
            appending produced — the count that says how many more there are was
            the part that got cut, which is the one part that must survive.
          */}
          {primaryProcess(n.processes) ? (
            <span
              className="tnode__badge"
              title={processTitle(n.processes)}
            >
              <span className="tnode__badge-text">{primaryProcess(n.processes)}</span>
              {n.processes.length > 1 ? (
                <span className="tnode__badge-more">+{n.processes.length - 1}</span>
              ) : null}
            </span>
          ) : null}
          {data.isEgressTarget ? (
            <span className="tnode__badge">egress target</span>
          ) : null}
          {n.deleted ? <span className="tnode__badge">deleted</span> : null}
        </div>
      </span>

      <Handle type="source" position={Position.Right} />
    </div>
  );
}

/**
 * The tooltip for a geo badge: everything the card has no room to draw.
 *
 * Ordered by what an operator asks first — who owns the address, then where it
 * is, then the AS number for anyone who wants to look it up.
 */
function geoTitle(g: NonNullable<TopologyNode["geo"]>): string {
  const parts = [
    g.asOrg,
    [g.city, g.region, g.countryName].filter(Boolean).join(", "),
    g.asn ? `AS${g.asn}` : null,
  ].filter((p): p is string => Boolean(p));
  return parts.join(" · ");
}

/**
 * The one process name worth drawing on the card.
 *
 * comm is preferred over exePath because it is the short kernel name the
 * operator recognises ("coredns"), while exePath is long and often identical
 * across containers. exePath is the fallback for the rare record with a path
 * and no comm.
 *
 * Returns null when there is nothing to show, so the badge is not drawn at all
 * rather than drawn empty — an empty chip reads as "a process was found and has
 * no name", which is a different and wrong claim.
 */
function primaryProcess(ps: Process[]): string | null {
  if (!ps || ps.length === 0) {
    return null;
  }
  for (const p of ps) {
    if (p.comm) {
      return p.comm;
    }
  }
  for (const p of ps) {
    if (p.exePath) {
      return p.exePath;
    }
  }
  for (const p of ps) {
    if (p.systemdUnit) {
      return p.systemdUnit;
    }
  }
  return null;
}

/**
 * The tooltip: every process, so nothing is hidden behind the "+N".
 *
 * Ordered as comm, then path, then pid — the fields an operator reads in that
 * order when asking "what is this and can I find it".
 */
function processTitle(ps: Process[]): string {
  return ps
    .map((p) => {
      const parts = [p.comm ?? p.exePath ?? p.systemdUnit ?? "unnamed"];
      if (p.pid) {
        parts.push(`pid ${p.pid}`);
      }
      if (p.exePath && p.exePath !== p.comm) {
        parts.push(p.exePath);
      }
      return parts.join(" · ");
    })
    .join("\n");
}
