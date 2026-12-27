// SPDX-License-Identifier: Apache-2.0

import type { Level, SeriesPoint, Topology, TopologyEvent } from "./types";

/**
 * The fragments every topology selection shares.
 *
 * `degraded` is requested on EVERY response and never conditionally: a
 * security engineer must never conclude "no egress exists" from a graph that
 * simply did not see it, and a query that omitted the field would make that
 * mistake possible.
 */
const TOPOLOGY_FIELDS = `
  level
  unit
  generatedAt
  degraded { code detail }
  findings { overlay severity nodes edges detail }
  nodes {
    key kind label namespace name podUID clusterNode
    workloadKind workloadName
    geo { asn asOrg country countryName city region }
    processes { pid comm exePath systemdUnit }
    labels { key value }
    containers { name image imageID running }
    deleted
  }
  edges {
    id src dst protocol portClass
    connections newFlows closedFlows truncated errors lastSeen
    inbound outbound unknownDirection
    processes { pid comm exePath image records lastSeen }
  }
`;

export const TOPOLOGY_QUERY = `
  query Topology($level: Level!) {
    topology(level: $level) { ${TOPOLOGY_FIELDS} }
  }
`;

export const TOPOLOGY_EVENTS = `
  subscription TopologyEvents($scope: String!, $level: Level!, $after: Int) {
    topologyEvents(scope: $scope, level: $level, after: $after) {
      kind
      sequence
      reason
      topology { ${TOPOLOGY_FIELDS} }
    }
  }
`;

export const SERIES_QUERY = `
  query Series($edgeId: ID!, $level: Level!) {
    series(edgeId: $edgeId, level: $level) { at connections newFlows }
  }
`;

export interface TopologyQueryData {
  topology: Topology;
}

export interface TopologyEventsData {
  topologyEvents: TopologyEvent;
}

export interface SeriesQueryData {
  series: SeriesPoint[];
}

export interface TopologyVars {
  level: Level;
}

export interface TopologyEventsVars {
  scope: string;
  level: Level;
  after: number | null;
}

export interface SeriesVars {
  edgeId: string;
  level: Level;
}

/**
 * Every namespace in the window, unscoped.
 *
 * A separate query from the topology because the answer must NOT depend on the
 * caller's scope: a dropdown built from a scoped view collapses to the one
 * namespace selected, so the reader cannot switch anywhere without first
 * returning to the whole cluster.
 */
export const NAMESPACES_QUERY = `
  query Namespaces {
    namespaces
  }
`;

export interface NamespacesQueryData {
  namespaces: string[];
}
