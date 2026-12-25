# SPDX-License-Identifier: Apache-2.0
#
# KUBELIUM node sensor image.
#
# The BPF objects are ALREADY COMPILED and committed under internal/bpf/gen:
# bpf2go embeds them into the binary via go:embed. This image therefore only
# needs a Go toolchain, not clang or bpftool — which keeps the runtime image
# small and free of a compiler.
#
# To refresh the embedded objects, run `make generate` before building.
#
# Multi-arch: build with
#   docker buildx build --platform linux/amd64,linux/arm64 -t kubelium/sensor:TAG .

# --- build stage -------------------------------------------------------------
#
# The Go patch version is PINNED, not floating. `golang:1.26` resolves to
# whatever 1.26.x is current at build time, so two builds of the same commit can
# ship different standard libraries — and an older one carries known
# vulnerabilities. govulncheck reports 32 stdlib findings against go1.26.0 and
# none against go1.26.12. Keep this in sync with GO_VERSION in the Makefile.
ARG GO_VERSION=1.26.12
FROM golang:${GO_VERSION}-bookworm AS build

WORKDIR /src

# Dependencies first, so a source-only change reuses the module cache.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
ARG TARGETARCH

# CGO_ENABLED=0 produces a static binary, so the runtime image needs no libc
# and the sensor has a minimal attack surface.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath \
      -ldflags "-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.BuildDate=${DATE}" \
      -o /out/kubelium ./cmd/kubelium

# --- runtime stage -----------------------------------------------------------
#
# distroless: no shell, no package manager, no libc. A compromised sensor has
# nothing to execute and no tools to pivot with. This matters for a process
# that runs with host PID visibility and BPF privileges.
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

# The sensor needs root to load BPF programs on the kernels tested, but the
# image's default user is nonroot. The DaemonSet sets runAsUser explicitly.
USER 0:0

COPY --from=build /out/kubelium /usr/local/bin/kubelium

# The status socket lives here; the DaemonSet mounts a writable emptyDir.
VOLUME ["/var/run/kubelium"]

EXPOSE 9108

ENTRYPOINT ["/usr/local/bin/kubelium"]
CMD ["run"]

LABEL org.opencontainers.image.title="kubelium-sensor" \
      org.opencontainers.image.description="eBPF node sensor for process-attributed network observation" \
      org.opencontainers.image.licenses="Apache-2.0"
