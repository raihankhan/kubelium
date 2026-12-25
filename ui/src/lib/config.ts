// SPDX-License-Identifier: Apache-2.0

/**
 * Runtime configuration.
 *
 * The GraphQL endpoint is resolved at RUNTIME, not baked at build time. A
 * build-time URL would mean every deployment needs its own image, and a
 * same-origin-only URL would force every deployment to route `/query` through
 * its ingress. Reading it from a server route keeps one image deployable
 * anywhere.
 */

/** What `/api/config` returns. */
export interface RuntimeConfig {
  graphqlUrl: string;
}

/**
 * The same-origin default.
 *
 * It works when the ingress routes `/query` to graph-api alongside the UI,
 * which is the recommended deployment and needs no configuration at all.
 */
export const DEFAULT_GRAPHQL_URL = "/query";

/**
 * fetchConfig loads the endpoint.
 *
 * On failure it falls back to the same-origin default rather than surfacing an
 * error: a missing config route is a deployment mistake, and refusing to render
 * the UI over it would hide a usable graph.
 */
export async function fetchConfig(): Promise<RuntimeConfig> {
  try {
    const res = await fetch("/api/config", { cache: "no-store" });
    if (!res.ok) {
      return { graphqlUrl: DEFAULT_GRAPHQL_URL };
    }
    const body = (await res.json()) as Partial<RuntimeConfig>;
    return { graphqlUrl: body.graphqlUrl || DEFAULT_GRAPHQL_URL };
  } catch {
    return { graphqlUrl: DEFAULT_GRAPHQL_URL };
  }
}

/**
 * toWebSocketUrl converts an HTTP endpoint to its WebSocket form.
 *
 * graphql-ws needs an absolute ws:// or wss:// URL, and a relative path is not
 * accepted, so the origin is taken from the page. A same-origin `/query` is
 * therefore upgraded against the host the UI was served from -- correct even
 * behind a path-prefixed ingress, because the prefix is already in the path.
 */
export function toWebSocketUrl(graphqlUrl: string): string {
  if (/^wss?:\/\//i.test(graphqlUrl)) {
    return graphqlUrl;
  }
  if (/^https?:\/\//i.test(graphqlUrl)) {
    return graphqlUrl.replace(/^http/i, "ws");
  }

  const { protocol, host } = window.location;
  const scheme = protocol === "https:" ? "wss:" : "ws:";
  const path = graphqlUrl.startsWith("/") ? graphqlUrl : `/${graphqlUrl}`;
  return `${scheme}//${host}${path}`;
}
