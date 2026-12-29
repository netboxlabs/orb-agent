# Contributing to orb-agent

orb-agent hosts the discovery backends (device, network, snmp, gnmi), the snmp
telemetry backend, and the worker alongside the agent in a single repository. To
keep versioning and release notes coherent across all of these, the release
pipeline keys off **PR titles** — so titles must follow the convention below.

## How releases work

- PRs are **squash-merged into `develop`**; the PR title becomes the single
  commit message. `develop` is later promoted to `release`.
- **A versioned agent release fires only on agent-scoped changes** (under
  `agent/` or `cmd/`) or via a manual `workflow_dispatch`. A backend-only change
  does **not** cut a new agent version — backends release on their own cadence,
  and a small backend release should not force an agent version bump.
- When an agent release does fire, it **aggregates everything**: the release
  notes include every commit since the last `vX.Y.Z` tag — agent changes and any
  interim backend changes — grouped by type and scope.
- An agent release bundles the `pktvisor` and `opentelemetry-infinity` images
  pinned by version and digest in the `env` of
  [`_agent-release.yaml`](.github/workflows/_agent-release.yaml), and a
  **Bundled images** table at the end of its release notes names both. The
  `orb-agent:develop` image bundles their develop tags instead (`develop-alpine`
  and `develop`).
  - Renovate opens a `chore(deps)` PR for a new version or a rebuild, and
    `Build & Scan` builds that PR's image with the new pins.
  - Once merged, the bump ships with the next agent release. If promoting
    `develop` to `release` changes nothing under `agent/`, `cmd/`, `go.mod` or
    `go.sum`, the release doesn't start, so run **Orb Agent - release** on the
    `release` branch by hand.
  - A rebuilt image, such as a security fix, also ships only through its PR, so
    merge any pending bundled-image PR before a security release. Renovate opens
    PRs only before 04:00 UTC on weekdays. To get one sooner, tick the update
    under **Awaiting Schedule** on the Dependency Dashboard and run Renovate, or
    bump the digest by hand.
- **Per-backend releases** cut their own version from commits scoped to that
  backend (filtered by `orb-discovery/<backend>/**` or
  `orb-telemetry/<backend>/**`, whichever holds it), tagged
  `<backend>/v<version>` (e.g. `snmp-discovery/v1.2.3`). The
  `semantic-release-monorepo` plugin renders the GitHub Release *title* with a
  dash (`snmp-discovery-v1.2.3`); this is cosmetic — the git tag and ref keep the
  slash form. `worker` and `device-discovery` also publish to PyPI.
- Pushing to `develop` rebuilds and publishes the `orb-agent:develop` image.
  This fires on changes under `agent/`, `cmd/`, `orb-discovery/` or
  `orb-telemetry/`, so a change to a backend the image bundles still refreshes
  it continuously.
- The **Validate PR title** check runs on every PR targeting `develop`. Once it
  is marked a required status check in branch protection, it blocks merge when
  the title doesn't match the convention; until then it reports status without
  blocking.

## PR title convention (enforced)

Use a Conventional Commits title with **one scope** from the allowlist:

```
<type>(<scope>): <subject>
```

The automated check requires an allowlisted scope and rejects unknown scopes or
a subject that starts with an uppercase letter.

### Allowed types

`feat`, `fix`, `perf`, `refactor`, `chore`, `docs`, `test`, `build`, `ci`, `revert`

### Allowed scopes

Agent:

- `agent` — the orb-agent itself. `feat`/`fix`/`perf` here cuts an agent release.

Releasable backends (each cuts its own release and contributes to the
aggregated agent release):

- `device-discovery`
- `gnmi-discovery`
- `gnmi-telemetry`
- `network-discovery`
- `snmp-discovery`
- `snmp-telemetry`
- `worker`

Other scopes:

- `deps` / `deps-dev` — dependency bumps (e.g. from Renovate). `chore(deps)`
  cuts a **patch**; `chore(deps-dev)` does not release.
- `ci` — CI / workflow changes (no release)
- `docs` — documentation (no release)
- `repo` — repo-wide / cross-cutting changes (no release)

### Type → release mapping

| Type / commit | Release |
|---------------|---------|
| breaking (`!` suffix or `BREAKING CHANGE:` footer) | major |
| `feat` | minor |
| `fix` | patch |
| `perf` | patch |
| `chore(deps)` | patch |
| everything else (`docs`, `ci`, `test`, `refactor`, `build`, other `chore`) | none |

> **Agent version vs. non-agent scopes.** The mapping above is the per-component
> rule. For the **agent** release specifically, both the backend scopes
> (`device-discovery`, `network-discovery`, `snmp-discovery`, `gnmi-discovery`,
> `gnmi-telemetry`, `snmp-telemetry`, `worker`) and the no-release scopes (`repo`, `ci`, `docs`,
> `deps-dev`) are set to `release: false`, so even a releasing *type* on those
> scopes (e.g. `feat(repo)`, `fix(ci)`) does **not** bump the agent version.
> Backend commits still appear in the aggregated agent release notes. The one
> exception is a backend **breaking change** (`BREAKING CHANGE:` footer), which
> `semantic-release` always treats as major; such a change bumps the agent to a
> major as well.

### Keep PRs scoped

Prefer one component per PR so the scope is unambiguous. Cross-cutting work
should use the `repo` scope or be split into per-component PRs.

## Examples

- `feat(agent): add fleet-mode backend restart backoff`
- `fix(agent): respect context cancellation in policy apply`
- `docs(device-discovery): lead with supported driver and vendor counts`
- `chore(deps): bump go.opentelemetry.io/otel/sdk`
- `ci(repo): bump GitHub Actions to Node 24-compatible releases`

## Checks on a pull request

Pull requests to `develop` get the checks below. The result checks of the test
and lint workflows (`agent-tests`, the `<backend>-tests` checks and `lint`) and
`Dependency Review` report on every pull request. The others are skipped in the
cases the table names.

The test and lint workflows run on every pull request. Each starts with a
`changes` job that compares the pull request's files with the paths the
workflow covers. When none of them changed, the test or lint jobs are skipped
and the workflow's result check passes. The result check fails when a test or
lint job fails, is cancelled or times out. A test workflow also runs its tests
when its own workflow file, or the reusable workflow it calls
(`_backend-test-go.yaml` or `_backend-test-python.yaml`), changes. A push or
manual run of these workflows names its result check after its event, for
example `lint (push)`, and a pull request into another branch names it after
that branch, for example `lint (into release)`. So only a pull request into
`develop` reports under the names below, and a run against another base
cannot stand in for one against `develop`.

| Check | Workflow | What it checks |
|-------|----------|----------------|
| `agent-tests` | `tests.yaml` | `go test` for the agent, when `agent/`, `cmd/`, `go.mod`, `go.sum` or the root `Makefile` changes. Under `agent/docker/`, every file counts except `Dockerfile`, `orb-agent-entry.sh` and `stamp_version.py`: the tests load `default_config.yaml`, and a new file counts until it is excluded. |
| `gnmi-discovery-tests`, `gnmi-telemetry-tests`, `network-discovery-tests`, `snmp-discovery-tests`, `snmp-telemetry-tests` | `<backend>-tests.yaml` | `go test` for that backend, when its directory changes, except its `docker/`. The tests of `gnmi-discovery`, `network-discovery` and `snmp-discovery` check the policy samples in their pages under `docs/backends/`, so those pages count too; for `network-discovery` and `snmp-discovery`, so do `docs/config_samples.md`, `docs/advanced_config/env_config.md` and `docs/configs/agent_yaml.md`. |
| `device-discovery-tests`, `worker-tests` | `<backend>-tests.yaml` | `pytest` on Python 3.11 to 3.14 for that backend, when its directory changes. |
| `lint` | `lint.yaml` | golangci-lint on the agent and each Go backend (the `go-lint (<dir>)` jobs) and Ruff on each Python backend (the `py-lint (<dir>)` jobs), when a Go or Python file, a `go.mod`, `go.sum` or `pyproject.toml`, or the lint configuration changes. |
| `Dependency Review` | `dependency-review.yml` | Fails when the pull request adds a runtime dependency with a known High or Critical vulnerability. |
| `License Review` | `dependency-review.yml` | Lists in its job summary each runtime dependency the pull request adds under a license outside the workflow's allow list. It reports only: a listed license does not fail it. |
| `Build & Scan` | `build.yaml` | Builds the agent image and scans it with Trivy. Fails on a Critical or High vulnerability that has a fix. The image bundles the develop tags of pktvisor and opentelemetry-infinity. When the pull request changes a pin in `_agent-release.yaml`, it bundles that file's release pins instead, and fails if a pin it changes names a digest its tag no longer has. It does not run when the pull request changes only `docs/` or Markdown files. |
| `Trivy` | Code scanning | Shows the Trivy findings that `Build & Scan` uploads to code scanning. The gate is `Build & Scan`, not this check. |
| `Analyze (actions)`, `Analyze (go)`, `Analyze (python)`, `CodeQL` | CodeQL default setup | CodeQL analysis. `CodeQL` fails when the change adds a code scanning alert at or above the repository's severity threshold. Default setup does not analyse pull requests from forks, so these checks are missing on them. |
| `Validate PR title` | `pr-title-lint.yaml` | The [PR title convention](#pr-title-convention-enforced). |

The workflows of a pull request from someone who has not contributed before
wait for a maintainer to approve them, so its checks stay pending until then.

The workflows that run on `pull_request` (the test and lint workflows,
`Dependency Review` and `Build & Scan`) run when a pull request is opened,
reopened or gets a new commit. Changing its base branch does not run them
again: after retargeting a pull request to `develop`, push a commit, or close
and reopen it. `Validate PR title` runs on `pull_request` as well, and also on
edits, so it runs again after the title changes or the pull request is
retargeted to `develop`. A head commit whose message contains `[skip ci]` runs
none of these workflows, the title check included, so their checks never
report.

### When a check fails

- **`agent-tests` or a `<backend>-tests` check.** Open the failing test job in
  the same run (`go-test`, `test / go-test` or `test / tests (3.x)`) and read
  the test output. To run the tests locally, use `make test` at the repository
  root for the agent, `make test` in the backend's directory for a Go backend,
  or `pip install '.[test]' && pytest` in the backend's directory for a Python
  backend. If the result check says the `changes` job failed, re-run the
  workflow.
- **`lint`.** Open the failing `go-lint (<dir>)` or `py-lint (<dir>)` job. For
  Go, run `make fix-lint` in that directory. For Python, run
  `ruff check --fix .` in that directory with Ruff 0.15.10, the version CI
  uses.
- **`Dependency Review`.** The job summary lists each vulnerable dependency
  and its advisory. A pull request from a branch in this repository also gets
  a comment; one from a fork does not, because its token is read-only. Upgrade
  to a version that fixes it, or use another dependency. If no fixed version
  exists, ask a maintainer.
- **`Build & Scan`.** The job summary lists the vulnerabilities in the image,
  and so does a comment on a pull request from a branch in this repository.
  Upgrade the package or the base image. A finding whose source is
  `usr/local/bin/otlpinf` comes from the opentelemetry-infinity image the
  Dockerfile copies that binary from, so no change here fixes it. It clears
  once that image's `develop` tag is rebuilt with the fix, or, on a pull
  request that changes the release pins, once the pin names a fixed image. An
  accepted risk goes in `.trivyignore.yaml` with an expiry date and the reason,
  as that file describes, and a maintainer reviews it.
- **`CodeQL`.** Open the alert from the check's details and fix the code. If
  you think the alert is wrong, explain why in the pull request and ask a
  maintainer to review it.
- **`Validate PR title`.** Edit the title. The check runs again.
