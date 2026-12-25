// SPDX-License-Identifier: Apache-2.0

"use client";

import { useState } from "react";
import {
  BaseEdge,
  EdgeLabelRenderer,
  useViewportStore,
  type EdgeProps,
  type Edge,
} from "@xyflow/react";

import type { EdgeData } from "@/lib/layout";

/**
 * One edge.
 *
 * Five properties are encoded, and none of them by colour alone:
 *   direction - an arrowhead at the target, so flow direction is readable
 *   live      - new flows this bucket, drawn as particles travelling source→target
 *   egress    - leaves the cluster, drawn thicker AND in the egress hue
 *   errors    - a count badge on the label
 *   volume    - distinct flows, as a number
 *
 * A quiet edge is deliberately NOT animated. Animating every edge would imply
 * traffic where there is none, and the animation would then carry no
 * information at all.
 */

/**
 * Particle speed in flow units per second, for a rate of one new flow per
 * bucket.
 *
 * Speed is expressed in DISTANCE, not in duration. A fixed duration makes a
 * 1700px edge's particles crawl while a 190px edge's race, so two edges with
 * identical traffic would read as completely different volumes. Dividing the
 * arc length by a speed makes every particle on the canvas move at a comparable
 * rate, and the only differences left are the ones the data justifies.
 */
const BASE_SPEED = 170;

/**
 * How much faster a busy edge moves, per decade of new flows.
 *
 * A decade (10x) of traffic is a real, legible difference; a linear scale is
 * not, because the real distribution spans four orders of magnitude -- 1 to
 * 2007 new flows in the same view. A log scale keeps the quiet edges visible
 * instead of flattening them to a standstill.
 */
const SPEED_PER_DECADE = 0.42;

/** Bounds on the speed multiplier, so no edge is unreadably fast or still. */
const MIN_SPEEDUP = 0.75;
const MAX_SPEEDUP = 2.6;

/** Longest and shortest traversal, in seconds. */
const MIN_DURATION = 1.1;
const MAX_DURATION = 9;

/** On-screen particle radius in CSS pixels, independent of zoom. */
const PARTICLE_RADIUS = 2.6;

/** Particle count by volume. Capped hard: 44 edges x 3 is already 132 moving dots. */
const MAX_PARTICLES = 3;

/**
 * particleCount maps a flow rate to a number of dots.
 *
 * The thresholds are absolute rather than relative to the busiest edge in view.
 * Relative thresholds would make the quietest edge's rendering change whenever
 * an unrelated edge got busier, so the graph would reshuffle on every tick for
 * reasons the reader cannot see.
 */
function particleCount(newFlows: number): number {
  if (newFlows <= 0) return 0;
  if (newFlows < 25) return 1;
  if (newFlows < 250) return 2;
  return MAX_PARTICLES;
}

export function TopologyEdgeView({
  id,
  data,
}: EdgeProps<Edge<EdgeData>>) {
  // Hover reveals the label for an edge that is not labelled by default.
  const [hovered, setHovered] = useState(false);

  // Zoom is read so a particle keeps a constant ON-SCREEN size.
  //
  // A radius in flow units shrinks with the canvas: at the zoom a 44-edge graph
  // fits into, a 2.6-unit dot is well under a pixel and the whole effect
  // disappears. Dividing by zoom makes the dot a fixed 2.6 CSS pixels whether
  // the view is fitted or zoomed in on one namespace.
  //
  // Subscribing to a single number keeps this cheap: React Flow re-renders only
  // this edge during a zoom, not the canvas.
  const zoom = useViewportStore((s) => s.transform[2]);

  if (!data || !data.route) {
    return null;
  }

  // The path is precomputed by the layout, which routes every edge together so
  // lanes are allocated globally. Deriving it here would give each edge its own
  // corridor and collapse a fan into one fat bundle.
  const { path, labelX, labelY, length } = data.route;

  const e = data.edge;

  const classes = [
    "edge",
    data.live ? "edge--live" : "",
    data.egress ? "edge--egress" : "",
    data.dimmed ? "edge--dimmed" : "",
    e.errors > 0 ? "edge--errors" : "",
    hovered ? "edge--hovered" : "",
  ]
    .filter(Boolean)
    .join(" ");

  const port = e.portClass ? `:${e.portClass}` : "";
  const title = [
    `${e.connections} ${e.connections === 1 ? "connection" : "connections"}`,
    `${e.newFlows} new`,
    `${e.closedFlows} closed`,
    e.truncated > 0 ? `${e.truncated} truncated` : "",
    e.errors > 0 ? `${e.errors} failed to establish` : "",
    e.protocol ? `${e.protocol}${port}` : "",
  ]
    .filter(Boolean)
    .join(" · ");

  const showLabel = data.showLabel || hovered;

  // Particles only where traffic is actually arriving.
  const count = data.live ? particleCount(e.newFlows) : 0;

  // Constant-ish speed with a log-scaled boost for busy edges.
  const decades = Math.log10(Math.max(e.newFlows, 1));
  const speedup = Math.min(
    MAX_SPEEDUP,
    Math.max(MIN_SPEEDUP, 1 + decades * SPEED_PER_DECADE),
  );
  const speed = BASE_SPEED * speedup;
  const duration =
    length > 0
      ? Math.min(MAX_DURATION, Math.max(MIN_DURATION, length / speed))
      : MAX_DURATION;

  // Radius compensates for zoom so the dot stays a constant size on screen.
  const r = PARTICLE_RADIUS / Math.max(zoom, 0.05);

  return (
    <>
      {/*
        `interactionWidth` is xyflow's own hit target: it renders an invisible
        path around each edge to make them easier to click or hover. The first
        version of this component hand-rolled a transparent stroke, which
        duplicated a feature the library already provides and put the handlers
        somewhere React Flow does not expect them.
      */}
      <BaseEdge
        id={id}
        path={path}
        className={classes}
        interactionWidth={20}
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => setHovered(false)}
      />

      {/*
        Motion lives in a separate overlay rather than on the base path.

        The base path is the WIRE: a solid line that says "these two things are
        connected", which is true whether or not anything is flowing. The
        overlay says "and traffic is moving right now". Keeping them separate
        means a quiet edge still draws as a solid connection instead of a
        dashed line that has to be interpreted as "connected but idle".

        The whole group is pointer-events:none so it never steals the hover from
        the interaction path underneath -- a moving dot under the cursor would
        otherwise make the edge flicker in and out of hover state.
      */}
      {count > 0 ? (
        <g
          className={`edge__flow${data.egress ? " edge__flow--egress" : ""}${
            data.dimmed ? " edge__flow--dimmed" : ""
          }`}
          aria-hidden="true"
        >
          {/*
            A static dashed twin, drawn ONLY under prefers-reduced-motion.

            SMIL motion cannot be stopped by the stylesheet, so the particles
            are removed outright for a reader who has asked for stillness. That
            would otherwise erase the "this edge is live" signal entirely, so
            the dash pattern takes its place: same fact, no movement.
          */}
          <path className="edge__flow-rest" d={path} fill="none" />

          {Array.from({ length: count }, (_, i) => (
            <circle key={i} r={r} className="edge__particle">
              {/*
                Negative `begin` staggers the particles along the path without
                waiting for them to appear one by one: at t=0 the first is at
                the source, the second a third of the way along, the third two
                thirds. Without it a busy edge would visibly "start" every time
                it re-mounted, which on a live graph is every few seconds.

                animateMotion follows the path from source to target, so the
                direction of travel is the direction of the connection -- the
                same fact the arrowhead states, reinforced rather than repeated.
              */}
              <animateMotion
                dur={`${duration.toFixed(2)}s`}
                begin={`-${((duration * i) / count).toFixed(2)}s`}
                repeatCount="indefinite"
                path={path}
              />
            </circle>
          ))}
        </g>
      ) : null}

      {showLabel ? (
        <EdgeLabelRenderer>
          <div
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              pointerEvents: "none",
            }}
            className={`edge-label${data.egress ? " edge-label--egress" : ""}${
              e.errors > 0 ? " edge-label--errors" : ""
            }`}
            title={title}
            data-dimmed={data.dimmed ? "true" : "false"}
          >
            {e.connections}
            {e.errors > 0 ? (
              <span className="edge-label__err" title={`${e.errors} failed to establish`}>
                {e.errors} err
              </span>
            ) : null}
            {data.egress ? <span className="edge-label__tag">egress</span> : null}
          </div>
        </EdgeLabelRenderer>
      ) : null}
    </>
  );
}
