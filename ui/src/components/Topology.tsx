// SPDX-License-Identifier: Apache-2.0

"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  EdgeChangeset,
  MiniMap,
  NodeChangeset,
  Panel,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesInitialized,
  useNodesState,
  useReactFlow,
  type Edge,
  type Node,
  type OnEdgesChange,
  type OnNodesChange,
} from "@xyflow/react";
import "@xyflow/react/dist/base.css";

import { DegradationBanner } from "./DegradationBanner";
import { EdgeDetail } from "./EdgeDetail";
import { FindingsPanel } from "./FindingsPanel";
import { ErrorsPanel } from "./ErrorsPanel";
import { Legend } from "./Legend";
import { NodeDetail } from "./NodeDetail";
import { TopologyEdgeView } from "./TopologyEdge";
import { TopologyNodeView } from "./TopologyNode";
import { fetchConfig } from "@/lib/config";
import { layout, type EdgeData, type NodeData } from "@/lib/layout";
import { useTopology, type ConnectionState } from "@/lib/useTopology";
import {
  SCOPE_CLUSTER,
  type Finding,
  type Level,
  type Topology,
  type TopologyNode,
} from "@/lib/types";

const nodeTypes = { topology: TopologyNodeView };
const edgeTypes = { topology: TopologyEdgeView };

const LEVELS: { value: Level; label: string }[] = [
  { value: "NAMESPACE", label: "Namespaces" },
  { value: "WORKLOAD", label: "Workloads" },
  { value: "POD", label: "Pods" },
];

export function TopologyShell() {
  const [graphqlUrl, setGraphqlUrl] = useState<string | null>(null);
  const [level, setLevel] = useState<Level>("NAMESPACE");
  const [scope, setScope] = useState<string>(SCOPE_CLUSTER);
  const [filter, setFilter] = useState("");
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [selectedNodeKey, setSelectedNodeKey] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  useEffect(() => {
    let cancelled = false;
    void fetchConfig().then((cfg) => {
      if (!cancelled) {
        setGraphqlUrl(cfg.graphqlUrl);
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const {
    topology,
    error,
    connection,
    ready,
    series,
    seriesLoading,
    selectEdge,
    namespaces,
  } = useTopology(graphqlUrl, scope, level);

  const onSelectEdge = useCallback(
    (edgeId: string | null) => {
      setSelectedEdgeId(edgeId);
      selectEdge(edgeId);
    },
    [selectEdge],
  );

  // Only one panel is open at a time: a node and an edge cannot both be
  // inspected, and two docked panels would leave no canvas.
  const onSelectNode = useCallback(
    (nodeKey: string | null) => {
      setSelectedNodeKey(nodeKey);
      if (nodeKey !== null) {
        setSelectedEdgeId(null);
        setSelectedFinding(null);
        selectEdge(null);
      }
    },
    [selectEdge],
  );

  // A finding and a node/edge selection are mutually exclusive: each dims
  // everything outside itself, so two active at once would leave nothing lit.
  const onSelectFinding = useCallback(
    (finding: Finding | null) => {
      setSelectedFinding(finding);
      if (finding !== null) {
        setSelectedEdgeId(null);
        setSelectedNodeKey(null);
        selectEdge(null);
      }
    },
    [selectEdge],
  );

  // A scope or level change invalidates the selection: the edge it named may not
  // exist in the new view, and keeping it selected would leave the panel showing
  // an edge that is no longer on screen.
  useEffect(() => {
    onSelectEdge(null);
    setSelectedNodeKey(null);
    setSelectedFinding(null);
  }, [scope, level, onSelectEdge]);

  // The namespace list comes from the unscoped `namespaces` query, NOT from the
  // topology in view.
  //
  // Deriving it from the topology made the dropdown collapse to a single entry
  // the moment a namespace was selected: a scoped view contains only the
  // selected namespace, so `collectNamespaces(topology)` returned exactly one
  // option and the reader had to return to "Whole cluster" before they could
  // pick a different one. Measured live: scope=vault offered only ['vault'],
  // scope=kubelium offered ['kube-system','kubelium'].
  //
  // The scoped view's own namespaces are unioned in as a fallback, so a failed
  // namespace query degrades to the old behaviour rather than an empty selector.
  const scopeNamespaces = useMemo(() => collectNamespaces(topology), [topology]);
  const namespaceOptions = useMemo(() => {
    const set = new Set<string>(namespaces);
    for (const ns of scopeNamespaces) {
      set.add(ns);
    }
    return [...set].sort();
  }, [namespaces, scopeNamespaces]);

  // Positions persist across ticks so a node that still exists does not move.
  const positionsRef = useRef<Map<string, { x: number; y: number }>>(new Map());

  // xyflow owns per-node UI state -- measured dimensions and selection -- and
  // reports it through `onNodesChange`. Swallowing those changes is what broke
  // fitting: a node whose dimensions are never applied is never "initialized",
  // so `useNodesInitialized` stayed false forever and `fitView` had nothing to
  // fit.
  //
  // The changeset is rebuilt with only the types this surface owns. Position is
  // deliberately excluded: it belongs to the layout, and letting xyflow apply a
  // position change would let a drag move a node that the next tick puts back.
  const [nodes, setNodes] = useNodesState<Node<NodeData>>([]);
  const [edges, setEdges] = useEdgesState<Edge<EdgeData>>([]);

  // Real rendered node sizes, fed back into routing.
  //
  // A node is 168-280px wide depending on its label, so the fixed width the
  // router assumed let every long-label node extend past its obstacle box and
  // edges routed straight through it -- the exact failure obstacle routing
  // exists to prevent. xyflow measures every node after mount, and those sizes
  // are the only accurate source.
  //
  // The MAP lives in a ref because it is rebuilt on every tick and must not be
  // a dependency; the string KEY is state, because a ref cannot trigger the
  // re-render the corrected routes need.
  const measuredRef = useRef<Map<string, { width: number; height: number }>>(new Map());
  const [measuredKey, setMeasuredKey] = useState("");

  const laidOut = useMemo(() => {
    if (!topology) {
      return { nodes: [] as Node<NodeData>[], edges: [] as Edge<EdgeData>[] };
    }
    const result = layout(
      topology,
      positionsRef.current,
      filter,
      selectedEdgeId,
      measuredRef.current.size > 0 ? measuredRef.current : undefined,
      selectedFinding
        ? {
            nodes: new Set(selectedFinding.nodes),
            edges: new Set(selectedFinding.edges),
          }
        : undefined,
    );
    positionsRef.current = result.positions;
    return { nodes: result.nodes, edges: result.edges };
  }, [topology, filter, selectedEdgeId, measuredKey, selectedFinding]);

  // Apply the measurements, and re-route only when one of them actually moved.
  //
  // Without the "actually moved" test this would loop: measuring changes the
  // routes, which changes the nodes array, which re-runs the effect. Sizes do
  // not depend on routes, so the second pass finds nothing changed and stops.
  //
  // It runs here rather than inside `onNodesChange` because xyflow dispatches
  // dimension changes during its own commit, and setState from there is a
  // render inside a render.
  useEffect(() => {
    const next = new Map<string, { width: number; height: number }>();
    let changed = false;
    for (const n of nodes) {
      const w = n.measured?.width;
      const h = n.measured?.height;
      if (w === undefined || h === undefined) {
        continue;
      }
      next.set(n.id, { width: w, height: h });
      const prior = measuredRef.current.get(n.id);
      if (!prior || prior.width !== w || prior.height !== h) {
        changed = true;
      }
    }
    measuredRef.current = next;
    if (changed) {
      setMeasuredKey(
        [...next]
          .map(([k, v]) => `${k}=${v.width}x${v.height}`)
          .sort()
          .join(","),
      );
    }
  }, [nodes]);

  // A tick must NOT discard what xyflow measured.
  //
  // Replacing the array wholesale threw away every node's dimensions, so
  // `nodesInitialized` flipped false and back on each tick, re-running the fit
  // every 5 seconds and undoing the user's pan and zoom. Instead each laid-out
  // node is merged over the existing one, preserving `measured` and `selected`.
  //
  // Merging also keeps object identity for a node whose rendered output is
  // unchanged, which is what lets xyflow skip re-measuring it.
  useEffect(() => {
    setNodes((prev) => {
      const byId = new Map(prev.map((n) => [n.id, n]));
      return laidOut.nodes.map((next) => {
        const old = byId.get(next.id);
        return old ? { ...old, ...next } : next;
      });
    });
  }, [laidOut.nodes, setNodes]);

  useEffect(() => {
    setEdges((prev) => {
      const byId = new Map(prev.map((e) => [e.id, e]));
      return laidOut.edges.map((next) => {
        const old = byId.get(next.id);
        return old ? { ...old, ...next } : next;
      });
    });
  }, [laidOut.edges, setEdges]);

  const onNodesChange: OnNodesChange<Node<NodeData>> = useCallback(
    (changes) => {
      const kept = changes.toArray().filter(
        (c) => c.type === "dimensions" || c.type === "select",
      );
      if (kept.length === 0) {
        return;
      }
      const rebuilt = new NodeChangeset<Node<NodeData>>(kept);
      setNodes((nds) => rebuilt.applyTo(nds));
    },
    [setNodes],
  );

  const onEdgesChange: OnEdgesChange<Edge<EdgeData>> = useCallback(
    (changes) => {
      const kept = changes.toArray().filter((c) => c.type === "select");
      if (kept.length === 0) {
        return;
      }
      const rebuilt = new EdgeChangeset<Edge<EdgeData>>(kept);
      setEdges((eds) => rebuilt.applyTo(eds));
    },
    [setEdges],
  );

  const byKey = useMemo(() => {
    const m = new Map<string, TopologyNode>();
    for (const n of topology?.nodes ?? []) {
      m.set(n.key, n);
    }
    return m;
  }, [topology]);

  const selectedEdge = useMemo(
    () => topology?.edges.find((e) => e.id === selectedEdgeId) ?? null,
    [topology, selectedEdgeId],
  );

  // Resolved through byKey rather than held as an object: the topology ticks
  // every few seconds, and holding a snapshot would leave the panel showing a
  // node whose labels or containers had since changed.
  const selectedNode = useMemo(
    () => (selectedNodeKey ? byKey.get(selectedNodeKey) ?? null : null),
    [byKey, selectedNodeKey],
  );

  const { fitView } = useReactFlow();

  // Refit when the VIEW changes, not when the data ticks.
  //
  // `fitView` as a prop only runs at mount, which is before the first snapshot
  // arrives, so the initial graph overflowed the viewport. A requestAnimationFrame
  // is not enough either: xyflow measures nodes asynchronously, and fitting
  // against unmeasured nodes computes the bounds of zero-size boxes. So the fit
  // waits for `useNodesInitialized`, which is true only once every node has a
  // measured size.
  //
  // Refitting on every tick would be worse than not fitting at all -- it would
  // undo the user's pan and zoom every 5 seconds. So it runs when the node SET
  // changes shape (a different scope or level, a node appearing or
  // disappearing) and never on a count change.
  //
  // It also runs when the detail panel opens or closes, because that changes
  // the canvas WIDTH. Without it the docked panel pushed the egress targets off
  // the right edge -- the exact nodes the reader selected the edge to examine.
  // `panelOpen` is a boolean, not the edge id, so switching between two
  // selected edges does not refit.
  const nodesInitialized = useNodesInitialized();
  const panelOpen = selectedEdge !== null || selectedNode !== null;

  const nodeSignature = useMemo(
    () => laidOut.nodes.map((n) => n.id).sort().join("\u0000"),
    [laidOut.nodes],
  );
  const firstFit = useRef(true);

  useEffect(() => {
    if (nodes.length === 0 || !nodesInitialized) {
      return;
    }
    // The canvas resize reaches xyflow through a ResizeObserver, which fires
    // after layout. Fitting in the same commit measures the OLD width.
    const raf = requestAnimationFrame(() => {
      void fitView({
        // A percentage STRING, not a bare number. A number is parsed as PIXELS
        // and floored, so `0.16` meant 0px of padding and the graph sat flush
        // against both edges with no room to read the outer node labels.
        padding: "8%",
        maxZoom: 1,
        duration: firstFit.current ? 0 : 250,
      });
      firstFit.current = false;
    });
    return () => cancelAnimationFrame(raf);
    // nodeSignature stands in for the node SET; `nodes` itself changes identity
    // on every tick, which is exactly what must not refit.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodeSignature, nodesInitialized, panelOpen, fitView]);

  const degraded = topology?.degraded ?? [];

  return (
    <div className="shell">
      <header className="masthead">
        <div className="masthead__brand">
          KUBELIUM
          <span className="masthead__claim">
            network topology, measured at the kernel
          </span>
        </div>

        <div className="masthead__spacer" />

        <div className="masthead__group">
          <label className="sr-only" htmlFor="scope">
            Scope
          </label>
          <select
            id="scope"
            className="select"
            value={scope}
            onChange={(e) => setScope(e.target.value)}
          >
            <option value={SCOPE_CLUSTER}>Whole cluster</option>
            {namespaceOptions.map((ns) => (
              <option key={ns} value={ns}>
                {ns}
              </option>
            ))}
          </select>

          <div className="segmented" role="group" aria-label="Granularity">
            {LEVELS.map((l) => (
              <button
                key={l.value}
                type="button"
                className="segmented__btn"
                aria-pressed={level === l.value}
                onClick={() => setLevel(l.value)}
              >
                {l.label}
              </button>
            ))}
          </div>

          <label className="sr-only" htmlFor="filter">
            Filter nodes by name, namespace, kind, label or image
          </label>
          <input
            id="filter"
            className="search"
            type="search"
            placeholder="Filter name, label, image…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />

          <ConnectionPill state={connection} />
        </div>
      </header>

      <DegradationBanner degraded={degraded} />

      {topology ? (
        <ErrorsPanel topology={topology} onSelectEdge={onSelectEdge} />
      ) : null}

      <div className="workspace">
        <div className="canvas">
        {error ? (
          <div className="state" role="alert">
            <div className="state__inner">
              <p className="state__title">The graph is not current</p>
              <p className="state__body state__body--error">{error}</p>
              <p className="state__body">
                {topology
                  ? "What is shown is the last view the server sent. Do not read it as the current state."
                  : "No view has been received yet."}
              </p>
            </div>
          </div>
        ) : !ready ? (
          <div className="state">
            <div className="state__inner">
              <p className="state__title">Connecting…</p>
              <p className="state__body">
                Waiting for the first topology snapshot.
              </p>
            </div>
          </div>
        ) : nodes.length === 0 ? (
          <div className="state">
            <div className="state__inner">
              <p className="state__title">No traffic in this view</p>
              <p className="state__body">
                {filter.trim() !== ""
                  ? "No node matches the filter. Clear it to see the whole scope."
                  : "The window is empty. This is not the same as no egress existing: check the banner above for any reason the view is incomplete."}
              </p>
            </div>
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            edgeTypes={edgeTypes}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onEdgeClick={(_, edge) => onSelectEdge(edge.id)}
            // A node click opens the node panel and closes the edge one. Only
            // one panel fits beside the canvas, and a node's images and labels
            // are what the reader is asking for when they click a node.
            onNodeClick={(_, node) => onSelectNode(node.id)}
            onPaneClick={() => {
              onSelectEdge(null);
              onSelectNode(null);
              onSelectFinding(null);
            }}
            // Fitting is driven by the effect above, which reacts to the node
            // SET rather than to every tick.
            minZoom={0.1}
            maxZoom={2}
            proOptions={{ hideAttribution: true }}
            // A keyboard user must be able to reach an edge to read its detail.
            elementsSelectable
            edgesFocusable
            nodesFocusable
            deleteKeyCode={null}
            // Defaults for every edge, applied by React Flow itself. Per-edge
            // settings still win, so the explicit zIndex and markerEnd in the
            // layout take precedence where they matter; this is what guarantees
            // no edge is ever rendered with a hit target too small to hover.
            defaultEdgeOptions={{
              interactionWidth: 20,
              focusable: true,
              selectable: true,
            }}
            // Raising the selected edge is what makes "which line is this?" a
            // readable question in a fan of twenty. Without it the selection is
            // only a colour change, invisible when the line is already coloured.
            elevateEdgesOnSelect
            // Only paint what is on screen. It costs an extra bounds check per
            // element, which is why it is off by default, but at this node count
            // the check is cheaper than the SVG it saves.
            onlyRenderVisibleElements
            // Dragging on empty canvas pans; a modifier-free marquee would make
            // navigating a dense graph harder, not easier.
            selectionOnDrag={false}
            panOnDrag
            zoomOnDoubleClick={false}
            preventScrolling={false}
          >
            <Background
              variant={BackgroundVariant.Dots}
              gap={24}
              size={1}
              color="var(--border-subtle)"
            />
            <Controls showInteractive={false} />
            <MiniMap
              pannable
              zoomable
              // Without an explicit mask the minimap draws a pale rectangle
              // over the canvas, which is the brightest thing on a dark
              // surface and pulls the eye away from the graph.
              maskColor="var(--minimap-mask)"
              nodeColor={(n) => {
                const kind = (n.data as NodeData | undefined)?.node.kind;
                switch (kind) {
                  case "NAMESPACE":
                    return "var(--kind-namespace)";
                  case "WORKLOAD":
                    return "var(--kind-workload)";
                  case "POD":
                    return "var(--kind-pod)";
                  case "SERVICE":
                    return "var(--kind-service)";
                  case "HOST":
                    return "var(--kind-host)";
                  case "EXTERNAL":
                    return "var(--kind-external)";
                  default:
                    return "var(--kind-unknown)";
                }
              }}
            />

            <Panel position="bottom-left">
              <div className="canvas-stack">
                <FindingsPanel
                  findings={topology?.findings ?? []}
                  selected={selectedFinding}
                  onSelect={onSelectFinding}
                />
                <Legend />
              </div>
            </Panel>
          </ReactFlow>
        )}
        </div>

        {/*
          The detail panel is DOCKED beside the canvas, not floated over it.

          As an overlay it covered whichever node happened to be in the top-right
          corner -- which is where the egress targets sit, the exact nodes the
          reader selected the edge to examine. Docking costs canvas width, which
          is recoverable by panning; hiding the thing being inspected is not.
        */}
        {selectedEdge ? (
          <EdgeDetail
            edge={selectedEdge}
            src={byKey.get(selectedEdge.src) ?? null}
            dst={byKey.get(selectedEdge.dst) ?? null}
            series={series}
            seriesLoading={seriesLoading}
            onClose={() => onSelectEdge(null)}
            onOpenNode={onSelectNode}
          />
        ) : selectedNode ? (
          <NodeDetail
            node={selectedNode}
            level={level}
            onClose={() => onSelectNode(null)}
          />
        ) : null}
      </div>
    </div>
  );
}

/**
 * ConnectionPill states whether the view is live.
 *
 * The distinction matters: a stale graph and a live graph look identical
 * otherwise, and reading a stale graph as current is the exact failure this
 * whole surface exists to avoid.
 */
function ConnectionPill({ state }: { state: ConnectionState }) {
  const text =
    state === "live" ? "Live" : state === "reconnecting" ? "Reconnecting" : "Connecting";

  return (
    <span
      className="tnode__badge"
      style={{
        padding: "5px 8px",
        color: state === "live" ? "var(--text-secondary)" : "var(--warn)",
      }}
      role="status"
    >
      {text}
    </span>
  );
}

function collectNamespaces(topology: Topology | null): string[] {
  if (!topology) {
    return [];
  }
  const set = new Set<string>();
  for (const n of topology.nodes) {
    if (n.namespace) {
      set.add(n.namespace);
    }
  }
  return [...set].sort();
}

export function Topology() {
  return (
    <ReactFlowProvider>
      <TopologyShell />
    </ReactFlowProvider>
  );
}
