.DEFAULT_GOAL := help

# Single source for the Go toolchain.
GO_VERSION := $(shell tr -d '[:space:]' < version.txt)
export GO_VERSION

# Local build identity, injected at link time into internal/version.
CI_COMMIT_SHORT_SHA := $(shell git rev-parse --short=7 HEAD)
CI_COMMIT_REF_NAME := $(shell git rev-parse --abbrev-ref HEAD)
CI_COMMIT_TIMESTAMP := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
IMAGE_TAG := local-$(CI_COMMIT_SHORT_SHA)
BUILD_ID ?= local-$(CI_COMMIT_SHORT_SHA)
# Rule and logic: scripts/version.ts (MAJOR.MINOR.(PATCH+commits since tag)[-g<sha7>][-dirty]).
GIT_VERSION ?= $(or $(shell bun scripts/version.ts 2>/dev/null),dev)

BIN := circle6-dns64
# NAT64 binary: built by `make build` beside BIN; start/stop do not run it (needs root, owner only).
NAT64_BIN := circle6-nat64
# Output-name suffixes. Both targets are pinned: the Mac and the router (linux/arm64).
DARWIN_SUFFIX := darwin-arm64
LINUX_SUFFIX := linux-arm64
V := github.com/venus-8/circle6/internal/version
LDFLAGS := -s -w -X $(V).Version=$(GIT_VERSION) -X $(V).Build=$(BUILD_ID) -X $(V).Commit=$(CI_COMMIT_SHORT_SHA) -X $(V).Ref=$(CI_COMMIT_REF_NAME) -X $(V).BuiltAt=$(CI_COMMIT_TIMESTAMP)

CONFIG ?= examples/dns64.cue
ARGS ?=
PID := build/$(BIN).pid
LOG := build/$(BIN).log
export CONFIG ARGS PID LOG

.PHONY: help test lint check-go-version vuln check build build-linux-arm64 docker start stop local docs-check docs-sweep

help:
	@echo "test            fast unit tests (go test -race ./...)"
	@echo "lint            golangci-lint"
	@echo "check-go-version  assert go.mod matches version.txt"
	@echo "vuln            govulncheck ./..."
	@echo "build           darwin/arm64 and the router (linux/arm64), flat in build/: $(BIN)-$(DARWIN_SUFFIX), $(NAT64_BIN)-$(DARWIN_SUFFIX), $(BIN)-$(LINUX_SUFFIX), $(NAT64_BIN)-$(LINUX_SUFFIX)"
	@echo "build-linux-arm64  the router (linux/arm64) binaries only: build/$(BIN)-$(LINUX_SUFFIX) and build/$(NAT64_BIN)-$(LINUX_SUFFIX)"
	@echo "docker          builds both images locally and does not push"
	@echo "start           run build/$(BIN)-$(DARWIN_SUFFIX) in the background, unprivileged (CONFIG=, ARGS=); pid in $(PID), log in $(LOG); refuses if running"
	@echo "stop            stop the instance started by start, remove the pidfile; exit 0 if none"
	@echo "local           macOS app: Release build, quit the running Circle6, install into /Applications, open (owner only)"
	@echo "docs-check      verify docs/ against the docs rules; judge by exit code, report in .docs-check.log (run when docs changed)"
	@echo "docs-sweep      no-op in the product tree; workshop Archive when: is \`make docs-work-sweep\` at the repo root"
	@echo "check           MANDATORY local smoke before reporting done: check-go-version lint test vuln"

test:
	go test -race ./...

lint:
	PATH="$$(go env GOPATH)/bin:$$PATH" golangci-lint run ./...

GOVULNCHECK_VERSION := v1.9.0

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# Mandatory local smoke: run it before declaring any work done.
check: check-go-version lint test vuln

# Router pair first, then the Mac pair. Both targets are pinned.
build: check-go-version build-linux-arm64
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o build/$(BIN)-$(DARWIN_SUFFIX) ./cmd/$(BIN)
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o build/$(NAT64_BIN)-$(DARWIN_SUFFIX) ./cmd/$(NAT64_BIN)

# The router (linux/arm64) binaries alone, static. `make build` runs this too. The owner copies them over.
build-linux-arm64: check-go-version
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o build/$(BIN)-$(LINUX_SUFFIX) ./cmd/$(BIN)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o build/$(NAT64_BIN)-$(LINUX_SUFFIX) ./cmd/$(NAT64_BIN)

# Host platform only, no push. The Dockerfile has no ARG defaults: every value is passed explicitly.
docker: check-go-version
	docker build \
		--build-arg GO_VERSION=$(GO_VERSION) \
		--build-arg BIN=$(BIN) \
		--build-arg VERSION=$(GIT_VERSION) \
		--build-arg BUILD_ID=$(BUILD_ID) \
		--build-arg CI_COMMIT_SHORT_SHA=$(CI_COMMIT_SHORT_SHA) \
		--build-arg CI_COMMIT_REF_NAME=$(CI_COMMIT_REF_NAME) \
		--build-arg CI_COMMIT_TIMESTAMP=$(CI_COMMIT_TIMESTAMP) \
		-t circle6:dns64-$(IMAGE_TAG) .
	docker build \
		--build-arg GO_VERSION=$(GO_VERSION) \
		--build-arg BIN=$(NAT64_BIN) \
		--build-arg VERSION=$(GIT_VERSION) \
		--build-arg BUILD_ID=$(BUILD_ID) \
		--build-arg CI_COMMIT_SHORT_SHA=$(CI_COMMIT_SHORT_SHA) \
		--build-arg CI_COMMIT_REF_NAME=$(CI_COMMIT_REF_NAME) \
		--build-arg CI_COMMIT_TIMESTAMP=$(CI_COMMIT_TIMESTAMP) \
		-t circle6:nat64-$(IMAGE_TAG) .

# start/stop: logic in scripts/run.ts (bun). Everything runs unprivileged; the example config listens on [::1]:5300.
start:
	@BIN=build/$(BIN)-$(DARWIN_SUFFIX) bun scripts/run.ts start

stop:
	@BIN=build/$(BIN)-$(DARWIN_SUFFIX) bun scripts/run.ts stop

# local: the macOS app (#87, owner order 2026-11-15): Release build, quit the running app, install into
# /Applications, open. Owner only. The dns64 build is `make build`.
local:
	@$(MAKE) --no-print-directory -C macos local

# docs-check / docs-sweep: plain shell scripts (scripts/docs-*.sh).
# Judge docs-check by its exit code, not its stdout: the full report lands in .docs-check.log
# (gitignored via *.log).
docs-check:
	@./scripts/docs-check.sh

docs-sweep:
	@./scripts/docs-sweep.sh

check-go-version:
	@mod="$$(sed -n 's/^go //p' go.mod | head -1 | tr -d '[:space:]')" && \
	if [ "$$mod" != "$(GO_VERSION)" ]; then \
		echo "go.mod ($$mod) != version.txt ($(GO_VERSION))" >&2; \
		exit 1; \
	fi
