// SPDX-License-Identifier: Apache-2.0

import { NextResponse } from "next/server";

/**
 * Runtime configuration.
 *
 * The GraphQL endpoint is resolved at RUNTIME rather than baked at build time.
 * A build-time URL would force a separate image per deployment, and the
 * alternative -- a same-origin-only URL -- would force every deployment to
 * route `/query` through its own ingress.
 *
 * The default is same-origin, which is the recommended deployment and needs no
 * configuration at all.
 */
export const dynamic = "force-dynamic";

export async function GET() {
  const graphqlUrl = process.env.KUBELIUM_GRAPHQL_URL?.trim() || "/query";

  return NextResponse.json(
    { graphqlUrl },
    {
      headers: {
        // The endpoint is deployment configuration, not user data, but it is
        // still not worth caching: a stale value after a redeploy would send
        // the browser to the wrong backend with no error.
        "cache-control": "no-store",
      },
    },
  );
}
