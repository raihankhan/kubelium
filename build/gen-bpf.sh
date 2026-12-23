#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Generate the bpf2go loaders for both target architectures.
#
# Runs INSIDE the BPF toolchain container (see the Makefile's generate target),
# so paths are container paths.
#
# vmlinux.h is ARCHITECTURE-SPECIFIC: it is generated from a real kernel's BTF,
# so an arm64-derived header cannot build for amd64 ("no member named 'ax' in
# 'struct pt_regs'"). Each architecture therefore uses its own header, copied to
# a stable name because the BPF sources include <vmlinux.h>.

set -eu

BPF_DIR=/repo/bpf
GEN_DIR=/repo/internal/bpf/gen
HDR_DIR=/tmp/hdr

export PATH=/usr/local/go/bin:/root/go/bin:$PATH

mkdir -p "$GEN_DIR" "$HDR_DIR"
cd "$GEN_DIR"

export GOPACKAGE=gen
export GOFILE=gen.go

for arch in arm64 amd64; do
    echo "--- $arch ---"

    hdr="$BPF_DIR/headers/vmlinux_$arch.h"
    if [ ! -f "$hdr" ]; then
        echo "    ERROR: missing $hdr" >&2
        exit 1
    fi
    cp "$hdr" "$HDR_DIR/vmlinux.h"

    # The accept fexit program can only be COMPILED when the target kernel
    # defines struct proto_accept_arg (6.12+). On an older kernel the type does
    # not exist, so the BPF_PROG argument list cannot be written and the whole
    # object fails to build. Detect it from the header rather than hardcoding a
    # per-architecture table, so a header refresh cannot silently go stale.
    if grep -q '^struct proto_accept_arg {' "$hdr"; then
        have=1
    else
        have=0
    fi
    echo "    struct proto_accept_arg present: $have"

    bpf2go \
        -target "$arch" \
        -go-package gen \
        -output-stem kubelium \
        -cflags "-O2 -g -I$BPF_DIR -I$HDR_DIR -DKUBELIUM_HAVE_PROTO_ACCEPT_ARG=$have" \
        kubelium "$BPF_DIR/kubelium.bpf.c"
done

echo "==> generated:"
ls -1 "$GEN_DIR"
