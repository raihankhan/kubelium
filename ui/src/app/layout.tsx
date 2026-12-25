// SPDX-License-Identifier: Apache-2.0

import type { Metadata } from "next";

import "@fontsource-variable/inter";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "@fontsource/ibm-plex-mono/600.css";

import "./globals.css";

/**
 * Fonts are BUNDLED, not fetched from a CDN.
 *
 * next/font/google downloads from Google at build time, which means the build
 * depends on a third party being reachable and pins a version that can be
 * changed upstream. Worse, a CDN request from the browser would leak the
 * operator's IP to a third party on a page that shows them their cluster's
 * network topology.
 *
 * The fontsource packages ship the woff2 files in node_modules, so the build is
 * hermetic and the browser makes no external request at all.
 */
export const metadata: Metadata = {
  title: "KUBELIUM — network topology",
  description:
    "Live network topology measured at the kernel. Zero instrumentation, no packet capture.",
  robots: { index: false, follow: false },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
