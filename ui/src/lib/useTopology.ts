// SPDX-License-Identifier: Apache-2.0

"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { createClient, type Client } from "graphql-ws";

import {
  NAMESPACES_QUERY,
  SERIES_QUERY,
  TOPOLOGY_EVENTS,
  type NamespacesQueryData,
  type SeriesQueryData,
  type SeriesVars,
  type TopologyEventsData,
  type TopologyEventsVars,
} from "./queries";
import { toWebSocketUrl } from "./config";
import { normalizeTopology, type Level, type SeriesPoint, type Topology, type TopologyEvent } from "./types";

/** Reconnect backoff: first wait, then doubling, capped. */
const RECONNECT_MIN_MS = 1_000;
const RECONNECT_MAX_MS = 30_000;

/**
 * How often a burst of frames is coalesced into one render.
 *
 * The server ticks every 5s, but a reconnect or a level change can deliver
 * several frames at once. Rendering each is wasted work on a canvas that
 * repaints anyway; 10 Hz keeps animation smooth without making React do more
 * than a person can perceive.
 */
const RENDER_INTERVAL_MS = 100;

export type ConnectionState = "connecting" | "live" | "reconnecting";

export interface UseTopologyResult {
  topology: Topology | null;
  /** The most recent RESYNC or transport failure, for display. */
  error: string | null;
  connection: ConnectionState;
  /** True once a snapshot has been applied, so an empty graph means "no traffic". */
  ready: boolean;
  series: SeriesPoint[];
  seriesLoading: boolean;
  selectEdge: (edgeId: string | null) => void;
  /**
   * Every namespace in the window, from the unscoped `namespaces` query.
   *
   * Not derived from `topology`: a scoped view contains only the selected
   * namespace, so deriving the selector's options from it would collapse the
   * dropdown to one entry.
   */
  namespaces: string[];
}

/**
 * useTopology subscribes to live topology and keeps it in state.
 *
 * It handles the three frame kinds the server sends:
 *   SNAPSHOT - replace. Sent first on every connection.
 *   DELTA    - replace. The server sends whole views, not diffs, so nothing is
 *              merged and no client-side state can drift from the server's.
 *   RESYNC   - the server disconnected this subscriber or could not fetch. The
 *              graph on screen is stale and must not be presented as current,
 *              so the reason is surfaced and the subscription is restarted.
 *
 * `after` is deliberately not sent: the server always answers a new
 * subscription with a fresh SNAPSHOT, so claiming to resume from a sequence it
 * cannot honour would be a lie in the protocol.
 */
export function useTopology(
  graphqlUrl: string | null,
  scope: string,
  level: Level,
): UseTopologyResult {
  const [topology, setTopology] = useState<Topology | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [connection, setConnection] = useState<ConnectionState>("connecting");
  const [ready, setReady] = useState(false);
  const [selectedEdge, setSelectedEdge] = useState<string | null>(null);
  const [series, setSeries] = useState<SeriesPoint[]>([]);
  const [seriesLoading, setSeriesLoading] = useState(false);
  const [namespaces, setNamespaces] = useState<string[]>([]);

  // The pending view is held in a ref and flushed on an interval, so a burst of
  // frames costs one render rather than one per frame.
  const pendingRef = useRef<Topology | null>(null);
  const flushTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const flush = useCallback(() => {
    const next = pendingRef.current;
    if (next === null) {
      return;
    }
    pendingRef.current = null;
    setTopology(next);
  }, []);

  useEffect(() => {
    flushTimerRef.current = setInterval(flush, RENDER_INTERVAL_MS);
    return () => {
      if (flushTimerRef.current !== null) {
        clearInterval(flushTimerRef.current);
        flushTimerRef.current = null;
      }
      // Flush rather than discard: a frame already received should not be lost
      // just because the component is going away mid-interval.
      flush();
    };
  }, [flush]);

  // A scope or level change means the graph on screen belongs to a different
  // view, so it is cleared rather than shown while the new one loads.
  useEffect(() => {
    pendingRef.current = null;
    setTopology(null);
    setReady(false);
    setError(null);
  }, [scope, level]);

  useEffect(() => {
    if (graphqlUrl === null) {
      return;
    }

    let disposed = false;
    let client: Client | null = null;
    let unsubscribe: (() => void) | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;
    // Both `on.closed` and the sink's `error` can fire for one failure. Without
    // this guard a single drop would schedule two reconnects and leak a client.
    let reconnecting = false;

    const teardown = () => {
      try {
        unsubscribe?.();
      } catch {
        // Already closed; nothing to release.
      }
      unsubscribe = null;
      try {
        void client?.dispose();
      } catch {
        // Same.
      }
      client = null;
    };

    const connect = () => {
      if (disposed) {
        return;
      }

      reconnecting = false;
      setConnection(attempt === 0 ? "connecting" : "reconnecting");

      client = createClient({
        url: toWebSocketUrl(graphqlUrl),
        // Retries are handled here rather than by the library so that a RESYNC
        // frame and a transport failure take the same path.
        retryAttempts: 0,
        lazy: false,
        on: {
          connected: () => {
            if (disposed) {
              return;
            }
            attempt = 0;
            setConnection("live");
            setError(null);
          },
          closed: () => scheduleReconnect("connection closed"),
          error: (err) =>
            scheduleReconnect(err instanceof Error ? err.message : String(err)),
        },
      });

      unsubscribe = client.subscribe<TopologyEventsData, TopologyEventsVars>(
        { query: TOPOLOGY_EVENTS, variables: { scope, level, after: null } },
        {
          next: (result) => {
            if (disposed) {
              return;
            }
            const ev: TopologyEvent | undefined = result.data?.topologyEvents;
            if (!ev) {
              return;
            }

            if (ev.kind === "RESYNC") {
              // The server explicitly says the view cannot be trusted. Restart
              // rather than continuing with a gap the operator cannot see.
              setError(ev.reason ?? "the server requested a resync");
              restart();
              return;
            }

            if (ev.topology) {
              // Canonicalised here so no consumer has to remember that the
              // server serialises enums in lowercase.
              pendingRef.current = normalizeTopology(ev.topology);
              setReady(true);
              setError(null);
            }
          },
          error: (err) =>
            scheduleReconnect(err instanceof Error ? err.message : String(err)),
          complete: () => scheduleReconnect("subscription completed"),
        },
      );
    };

    const scheduleReconnect = (why: string) => {
      if (disposed || reconnecting) {
        return;
      }
      reconnecting = true;
      teardown();

      attempt += 1;
      const delay = Math.min(
        RECONNECT_MAX_MS,
        RECONNECT_MIN_MS * 2 ** (attempt - 1),
      );

      // The graph stays on screen during a reconnect -- blanking it would make a
      // transient blip look like data loss -- but the connection state says it
      // is not live, so nobody reads it as current.
      setConnection("reconnecting");
      setError(why);

      retryTimer = setTimeout(connect, delay);
    };

    const restart = () => {
      teardown();
      attempt = 0;
      connect();
    };

    connect();

    return () => {
      disposed = true;
      if (retryTimer !== null) {
        clearTimeout(retryTimer);
        retryTimer = null;
      }
      teardown();
    };
  }, [graphqlUrl, scope, level]);

  // Per-edge history drives the detail sparkline.
  useEffect(() => {
    if (graphqlUrl === null || selectedEdge === null) {
      setSeries([]);
      setSeriesLoading(false);
      return;
    }

    let cancelled = false;
    setSeriesLoading(true);

    void (async () => {
      try {
        const res = await fetch(graphqlUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            query: SERIES_QUERY,
            variables: { edgeId: selectedEdge, level } satisfies SeriesVars,
          }),
        });

        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }

        const body = (await res.json()) as {
          data?: SeriesQueryData;
          errors?: { message: string }[];
        };

        if (cancelled) {
          return;
        }

        // An error or an empty series both render as "no history", which is
        // honest: the server has no buckets for this edge, and inventing a flat
        // line would imply measured zero traffic.
        setSeries(body.errors?.length ? [] : (body.data?.series ?? []));
      } catch {
        if (!cancelled) {
          setSeries([]);
        }
      } finally {
        if (!cancelled) {
          setSeriesLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [graphqlUrl, selectedEdge, level]);

  const selectEdge = useCallback((edgeId: string | null) => {
    setSelectedEdge(edgeId);
  }, []);

  // The namespace list is fetched once per connection, not per scope change:
  // it is deliberately scope-independent, so re-fetching it when the scope
  // changes would be work whose result cannot differ.
  useEffect(() => {
    if (graphqlUrl === null) {
      return;
    }
    let cancelled = false;

    const fetchNamespaces = async () => {
      try {
        const res = await fetch(graphqlUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ query: NAMESPACES_QUERY }),
        });
        if (!res.ok) {
          return;
        }
        const body = (await res.json()) as { data?: NamespacesQueryData };
        if (!cancelled && body.data?.namespaces) {
          setNamespaces(body.data.namespaces);
        }
      } catch {
        // A failed namespace fetch must not blank the graph. The dropdown falls
        // back to whatever the current view contains, which is the previous
        // behaviour rather than an empty selector.
      }
    };

    void fetchNamespaces();
    // Refresh on a slow cadence: namespaces appear and disappear as workloads
    // are deployed, and the list is cheap. 30s is slower than the 5s topology
    // tick because a namespace list changes far less often than edges do.
    const timer = setInterval(() => void fetchNamespaces(), 30_000);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [graphqlUrl]);

  return { topology, error, connection, ready, series, seriesLoading, selectEdge, namespaces };
}
