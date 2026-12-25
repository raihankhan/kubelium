# SPDX-License-Identifier: Apache-2.0
#
# KUBELIUM node sensor build.
#
# BPF objects cannot be compiled on macOS: Apple clang ships no BPF target.
# All BPF work therefore runs inside the pinned Linux toolchain image.

SHELL := /bin/bash
.DEFAULT_GOAL := help

# --- toolchain ---------------------------------------------------------------

# Go toolchain. Pinned to the newest version govulncheck can actually scan:
# go1.27.x exists but govulncheck's type-checker cannot parse the 1.27 stdlib.
# See docs/IMPLEMENTATION_PLAN.md §5.3.
GO_VERSION ?= 1.26.12
export GOTOOLCHAIN := go$(GO_VERSION)

# BPF build image.
BPF_IMAGE ?= kubelium-bpftoolchain:dev
BPF_IMAGE_PLATFORM ?= linux/arm64

# --- version -----------------------------------------------------------------

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -X main.Version=$(VERSION) \
           -X main.Commit=$(COMMIT) \
           -X main.BuildDate=$(DATE)

# --- paths -------------------------------------------------------------------

BIN_DIR := bin
BPF_DIR := bpf
GEN_DIR := internal/bpf/gen
# NOTE: the generated .go files under $(GEN_DIR) ARE committed, because they
# embed the compiled CO-RE objects. Only the intermediate .o files are ignored.
#
# bpf2go runs with its working directory set to $(GEN_DIR), so include paths
# MUST be absolute inside the container. A relative -I would resolve against the
# gen directory and fail with "vmlinux.h file not found".
#
# vmlinux.h is ARCHITECTURE-SPECIFIC: it is generated from a real kernel's BTF,
# so an arm64-derived header cannot build for amd64 ("no member named 'ax' in
# 'struct pt_regs'"). Per-architecture headers live in bpf/headers/, and the
# Makefile picks the one matching the target architecture.
BPF_HEADERS_DIR := /repo/$(BPF_DIR)/headers

# vmlinux.h is selected by a per-architecture symlink-free copy: the build copies
# the correct header to vmlinux.h inside the container before compiling.
BPF_CFLAGS := -O2 -g -I/repo/$(BPF_DIR) -I$(BPF_HEADERS_DIR)

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

# --- BPF ---------------------------------------------------------------------

.PHONY: bpf-image
bpf-image: ## Build the pinned BPF toolchain image
	docker build --platform $(BPF_IMAGE_PLATFORM) \
		--build-arg GO_VERSION=$(GO_VERSION) \
		-t $(BPF_IMAGE) -f build/Dockerfile.bpf build/

.PHONY: generate
generate: ## Regenerate the bpf2go loader from the BPF sources (arm64 + amd64)
	@command -v docker >/dev/null || { echo "docker required" >&2; exit 1; }
	@echo "==> generating BPF loaders (arm64 + amd64)"
	@docker run --rm --platform $(BPF_IMAGE_PLATFORM) \
		-v "$(CURDIR):/repo" -w /repo $(BPF_IMAGE) sh /repo/build/gen-bpf.sh

# --- Go ----------------------------------------------------------------------

.PHONY: build
build: ## Build the sensor for linux/arm64 and linux/amd64
	@mkdir -p $(BIN_DIR)
	@echo "==> linux/arm64"
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" \
		-o $(BIN_DIR)/kubelium-linux-arm64 ./cmd/kubelium
	@echo "==> linux/amd64"
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" \
		-o $(BIN_DIR)/kubelium-linux-amd64 ./cmd/kubelium
	@ls -la $(BIN_DIR)

.PHONY: build-local
build-local: ## Build for the host platform (development)
	go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/kubelium ./cmd/kubelium

.PHONY: test
test: ## Run unit tests
	go test -race -count=1 ./...

.PHONY: vet
vet: ## Run go vet
	go vet ./...

.PHONY: lint
lint: vet ## Run linters (vet + gofmt check)
	@echo "==> gofmt"
	@out=$$(gofmt -l . 2>/dev/null | grep -v '^$(GEN_DIR)/' || true); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	@echo "==> gofmt clean"

.PHONY: tidy
tidy: ## Tidy modules, then re-assert the security pins
	go mod tidy
	@$(MAKE) verify-pins

# --- security ----------------------------------------------------------------

.PHONY: verify-pins
verify-pins: ## Fail if a security-critical dependency drifted
	@echo "==> verifying dependency pins"
	@fail=0; \
	check() { \
		got=$$(go list -m $$1 2>/dev/null | awk '{print $$2}'); \
		if [ "$$got" != "$$2" ]; then \
			echo "  PIN DRIFT: $$1 is $$got, expected $$2"; fail=1; \
		else \
			echo "  ok  $$1 $$got"; \
		fi; \
	}; \
	check github.com/cilium/ebpf v0.22.0; \
	check github.com/rs/zerolog v1.35.1; \
	check k8s.io/client-go v0.31.14; \
	check github.com/spf13/cobra v1.10.2; \
	check github.com/prometheus/client_golang v1.25.0; \
	check golang.org/x/sys v0.51.0; \
	check golang.org/x/net v0.65.0; \
	check sigs.k8s.io/yaml v1.6.0; \
	check github.com/99designs/gqlgen v0.17.98; \
	check github.com/coder/websocket v1.8.15; \
	if [ $$fail -ne 0 ]; then \
		echo; \
		echo "A security-critical dependency drifted. See docs/IMPLEMENTATION_PLAN.md §5.3."; \
		echo "'go mod tidy' silently upgrades golang.org/x/net to a version with known CVEs."; \
		exit 1; \
	fi
	@echo "==> all pins intact"

.PHONY: vulncheck
vulncheck: ## Run govulncheck against the dependency set
	@command -v govulncheck >/dev/null || { \
		echo "installing govulncheck"; \
		GOBIN=$$(pwd)/$(BIN_DIR) go install golang.org/x/vuln/cmd/govulncheck@latest; \
	}
	@echo "==> govulncheck"
	@PATH="$$(pwd)/$(BIN_DIR):$$PATH" govulncheck ./...

.PHONY: verify
verify: lint test verify-pins vulncheck ## Run every check (Go only, no Node)

# --- UI ----------------------------------------------------------------------

# The UI targets are deliberately separate from `verify`, which must stay
# runnable without Node: the Go checks gate every PR and a Node toolchain
# should not be a prerequisite for them.

UI_DIR := ui

.PHONY: ui-install
ui-install: ## Install UI dependencies exactly as locked
	cd $(UI_DIR) && npm ci --no-audit --no-fund

.PHONY: ui-typecheck
ui-typecheck: ## Typecheck the UI
	cd $(UI_DIR) && npm run typecheck

.PHONY: ui-build
ui-build: ## Build the UI
	cd $(UI_DIR) && npm run build

.PHONY: ui-audit
ui-audit: ## Fail on any HIGH or CRITICAL UI dependency advisory
	@echo "==> npm audit (high+)"
	@cd $(UI_DIR) && npm audit --audit-level=high

.PHONY: ui-verify
ui-verify: ui-typecheck ui-build ui-audit ## Run every UI check

.PHONY: verify-all
verify-all: verify ui-verify ## Run every Go and UI check

# --- container ---------------------------------------------------------------

.PHONY: docker
docker: ## Build the sensor container image
	docker build --build-arg GO_VERSION=$(GO_VERSION) \
		-t kubelium/sensor:$(VERSION) -f build/Dockerfile .

.PHONY: docker-all
docker-all: ## Build every container image
	docker build --build-arg GO_VERSION=$(GO_VERSION) \
		-t kubelium/sensor:$(VERSION) -f build/Dockerfile .
	docker build --build-arg GO_VERSION=$(GO_VERSION) \
		-t kubelium/trace-ingest:$(VERSION) -f build/Dockerfile.trace-ingest .
	docker build --build-arg GO_VERSION=$(GO_VERSION) \
		-t kubelium/identity:$(VERSION) -f build/Dockerfile.identity .
	docker build --build-arg GO_VERSION=$(GO_VERSION) \
		-t kubelium/graph-api:$(VERSION) -f build/Dockerfile.graph-api .
	docker build \
		-t kubelium/ui:$(VERSION) -f build/Dockerfile.ui .

.PHONY: helm-lint
helm-lint: ## Lint the Helm chart
	helm lint deploy/helm/kubelium-sensor

# --- cleanup -----------------------------------------------------------------

.PHONY: clean
clean: ## Remove build output
	rm -rf $(BIN_DIR)
	rm -rf $(UI_DIR)/.next
