// SPDX-License-Identifier: Apache-2.0

import type { NextConfig } from "next";
import path from "node:path";

const config: NextConfig = {
  // Standalone output keeps the runtime image small: only the traced
  // dependencies ship, not node_modules.
  output: "standalone",

  // Pin the trace root to this directory.
  //
  // Without it Next.js walks up looking for a lockfile and can pick one OUTSIDE
  // this project -- on this machine it chose the home directory, because a
  // stray package-lock.json lives there. That silently changes which files are
  // traced into the standalone output, so the image could ship without a
  // dependency it needs or with files from an unrelated tree. Inside the
  // container the build context is only this directory, so the result would
  // differ from a local build.
  outputFileTracingRoot: path.resolve(__dirname),

  // Drop build-time-only and unused native dependencies from the image.
  //
  // `sharp` and its platform binaries are ~19 MB of native code that Next.js
  // traces because `next/image` MAY need it. This app renders no images and
  // never hits the optimizer, so it is dead weight in a distroless image.
  // `typescript` is 9 MB used only by `tsc` at build time.
  //
  // Excluding a module that is later required at runtime would break the server
  // at startup, so this is verified by actually starting the standalone server
  // in CI rather than assumed.
  outputFileTracingExcludes: {
    "*": [
      "./node_modules/sharp/**",
      "./node_modules/@img/**",
      "./node_modules/typescript/**",
    ],
  },

  reactStrictMode: true,

  // The topology view is the whole product; there is no static marketing page
  // to pre-render, and a static export would break the live subscription.
  poweredByHeader: false,
};

export default config;
