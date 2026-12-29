# orb-agent — contributor & agent guide

This is the canonical guide for both humans and coding agents (Claude Code,
Codex, etc.) working in this repository. `CLAUDE.md` points here.

`orb-agent` runs network-discovery backends as managed subprocesses. The
discovery backends (device, network, snmp, gnmi) and the worker live in this
repo under `orb-discovery/`; the agent talks to them only by exec'ing binaries
on PATH.

## Contributing & releases

- PRs are **squash-merged into `develop`**; the PR title becomes the commit
  message and must follow Conventional Commits with **one allowlisted scope**
  (e.g. `feat(agent): …`). The **Validate PR title** check enforces this.
- A versioned **agent release** is cut only from agent-scoped changes (`agent/`,
  `cmd/`) or a manual `workflow_dispatch` — not from backend-only changes.
- See **[CONTRIBUTING.md](CONTRIBUTING.md)** for the full scope allowlist and the
  type→release mapping.
- Every PR to `develop` reports one result check per test workflow
  (`agent-tests`, `<backend>-tests`), plus `lint` and `Dependency Review`, even
  when nothing they cover changed.
  [Checks on a pull request](CONTRIBUTING.md#checks-on-a-pull-request) lists
  every check, what it checks and what to do when one fails.

## Dependency updates

Dependency updates arrive as pull requests from the central Renovate, which runs
from `netboxlabs/renovate` (every 3 hours on weekdays, opening PRs before 04:00 UTC)
and reads [`renovate.json5`](renovate.json5). There is no Renovate workflow in this
repo. Dependabot stays on for security alerts only.

- It covers the Go modules (the agent and each backend), the Python backends'
  `pyproject.toml`, `agent/docker/Dockerfile` (including `ARG GO_VERSION`), the
  golangci-lint version in `lint.yaml` and the `Makefile`, the semantic-release
  `package.json` files, the GitHub Actions pins, and the `pktvisor` and
  `opentelemetry-infinity` images an agent release bundles (`_agent-release.yaml`).
- Grouped PRs: non-major Go modules, non-major Python, non-major Docker, non-major
  GitHub Actions, and the Go toolchain (every `go` directive, `ARG GO_VERSION`,
  snmp-discovery's integration image and `.tool-versions`). Majors get one PR per
  package.
- golangci-lint gets its own `ci(repo)` PR. It will not lint a Go minor newer than
  the Go it was built with, so merge its PR before a Go minor bump.
- A new release is held for 7 days before a PR opens. Security fixes skip that wait.
- A minor of the Python image (`python:3.X-alpine`) gets its own PR and waits for
  approval on the Dependency Dashboard. netutils, which napalm needs, excludes
  Python 3.15, so pip there installs a netutils from 2025. Approve it once a
  netutils release allows 3.15, and in the same PR add 3.15 to the Python
  backends' test matrix (`_backend-test-python.yaml`), its row in
  CONTRIBUTING.md and the backends' pyproject classifiers.
- Nothing automerges. Review a Renovate PR like any other: it must pass the same
  checks, and its title already carries an allowlisted scope (`chore(deps)`,
  `chore(deps-dev)`, `ci(repo)`). `chore(deps)` cuts an agent patch release.
- The Dependency Dashboard issue lists every pending update. To run Renovate now,
  start the **Renovate** workflow in `netboxlabs/renovate` with `repository` set
  to `netboxlabs/orb-agent`.
- An agent release bundles the `pktvisor` and `opentelemetry-infinity` images
  pinned by version and digest in the `env` of `_agent-release.yaml`, and its
  release notes name them. Each new version or rebuild gets its own `chore(deps)`
  PR, without the 7-day hold, and `Build & Scan` builds that PR's image with the
  new pins. A merged bump ships with the next agent release but doesn't start
  one. Develop images, and PR images that leave the pins alone, bundle the
  develop tags instead.

## Commands

```bash
# Build binary
make agent_bin              # output: build/orb-agent

# Build Docker image
make agent                  # docker build --no-cache (clean build)
make agent_fast             # docker build (uses layer cache)

# Test
make test                   # go test -race ./...
go test -race -run TestName ./agent/configmgr/...  # single test or package

# Lint
make lint                   # golangci-lint (config: .github/golangci.yaml)
make fix-lint               # lint with --fix (gci + gofumpt formatters)

# Dependencies
make deps                   # go mod tidy

# Local multi-module workspace (agent + Go discovery backends)
make work                   # generate a git-ignored go.work for local dev
                            # use GOWORK=off for single-module commands
```

The discovery backends live in their own modules under `orb-discovery/`. `go.work`
is a local convenience only — it is git-ignored, and the agent image and CI build
the agent as a single module. If your global `go env` sets `GOFLAGS=-mod=mod`, clear
it (`go env -u GOFLAGS`): `-mod=mod` is invalid in workspace mode and breaks
gopls/govulncheck while a `go.work` exists. `make` targets are unaffected — they run
with `GOWORK=off`.

After editing, always run `make fix-lint` — gci (import ordering) and gofumpt (formatting) are enforced in CI.

## Architecture

**Module:** `github.com/netboxlabs/orb-agent` (Go 1.27)

### Agent Lifecycle

`cmd/main.go` → parses YAML config(s) + flags → calls `agent.New()` then `agent.Start()`.

`agent.New()` wires together six subsystems:
1. **SecretManager** — resolves `${VAR}` placeholders (vault / fleet / dummy)
2. **FilesManager** — fetches, verifies, and tracks files on disk at runtime (binaries, plugin bundles)
3. **PolicyManager** — owns the in-memory `PolicyRepo`, applies policies to backends
4. **BackendStateManager** — tracks backend health; triggers restarts in fleet mode (no-op in local/git mode); also restarts backends when their managed file changes via FilesManager events
5. **Supervisor** (`agent/supervisor`) — owns backend lifecycle: declares each configured backend as an entry with a phase, starts the eager ones at agent start and the on-demand ones when their first policy arrives (retrying a failed on-demand start on a timer), restarts them on health, fleet or binary-upgrade requests (re-applying their policies after the restart), runs the fleet full reset, and stops them at shutdown through one gated stop
6. **ConfigManager** — drives policy lifecycle (local / git / fleet strategies)

`agent.Start()` sequences: start secrets → start backends → start config manager. The config manager is started *last* so all backends are ready to receive the initial policy push.

`agent.Stop()` sequences: stop backends → `FailNonTerminalRuns` (marks in-flight runs as failed) → stop config manager.

### Key Interfaces

All five subsystems are consumed through interfaces, making them easily swappable and mockable in tests:

| Interface | Defined in |
|---|---|
| `Agent` | `agent/agent.go` |
| `backend.Backend` | `agent/backend/backend.go` |
| `configmgr.Manager` | `agent/configmgr/manager.go` |
| `filesmgr.Manager` | `agent/filesmgr/manager.go` |
| `policymgr.PolicyManager` | `agent/policymgr/manager.go` |
| `secretsmgr.Manager` | `agent/secretsmgr/manager.go` |
| `policies.PolicyRepo` | `agent/policies/repo.go` |

### Backend Plugin Registry

`cmd/main.go` has its own `init()` that explicitly calls each backend's `Register()` function. When adding a new backend, import its package and add a `Register()` call there.

### Policy Federation via Datasets

A policy can belong to multiple *datasets* (fleet groups). `PolicyRepo.EnsureDataset` / `RemoveDataset` manage this. When `RemoveDataset` removes the *last* dataset from a policy, the policy itself is deleted and removed from the backend. This means fleet can manage multiple agent instances without each instance needing to know about others.

### Config Manager Strategies

**Local:** Reads policies from the YAML config file at startup, assigns random UUIDs for policy IDs.

**Git:** Polls a git repo on a schedule; diffs policy state between polls.

### Secret Solving

Secrets are solved at *apply time*, not at *store time*. `SolvePolicySecrets` is called each time a policy is applied to a backend. This allows dynamic secret rotation: when the secret manager refreshes credentials, it fires a callback → policy manager re-applies all affected policies.

### Context Pattern in Backends

Each backend's `Start(ctx, cancelFunc)` receives a context derived from the root context with a `"routine"` key set to the backend name. Backends must respect cancellation; `cancelFunc` is called by the backend itself if it encounters a fatal error (self-termination pattern).

## Testing Patterns

Tests use `testify/assert` + `testify/require`. Mocks are interface-based, defined inline in `_test.go` files (no generated mocks).
