# Kubernetes icons

These are the official Kubernetes architecture icons, vendored unmodified.

- Source: https://github.com/kubernetes/community/tree/master/icons/svg
  (`resources/unlabeled/*` and `infrastructure_components/unlabeled/node.svg`)
- Licence: Apache-2.0 (the `kubernetes/community` repository)
- Fetched: 2026-12-25

The files are byte-identical to upstream. The `unlabeled` variants are used
because the node card renders the name as text next to the icon, so a labeled
icon would duplicate it at a size too small to read.

`node.svg` is the cluster-node icon from `infrastructure_components`, used for
HOST nodes. There is no official icon for an external address or an
unattributed endpoint, so those keep a text glyph.

Do not edit these by hand. Re-fetch and re-verify checksums instead.
