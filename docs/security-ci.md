# Security and CI gates

This document describes what the CI pipeline actually enforces, what it can
prove, and — deliberately — what it cannot. It is a companion to
`docs/production-readiness.md`, not a production-readiness claim.

## Gate map

| Gate | Job | Tooling | Blocking signal |
| --- | --- | --- | --- |
| Formatting | `lint` | Ruff | Non-zero exit |
| Static typing | `typecheck` | mypy `--strict` | Non-zero exit |
| Secret scanning | `secret-scan` | gitleaks | Any finding |
| Workflow security | `workflow-security` | zizmor (pinned action) | Findings at/above medium severity + high confidence (`advanced-security: false` makes findings fail the job) |
| Dependency vulnerability audit | `supply-chain` | pip-audit | Any known vulnerability in the locked manifest (no ignore list) |
| SAST | `supply-chain` | Bandit (`make sast`) | Any finding |
| Dependency audit | `supply-chain` | pip-audit (`make audit-deps`) | Any known vulnerability; hashed export, no ignore list |
| IaC / misconfig / secret | `supply-chain` | Trivy `fs` (`vuln,misconfig,secret`) | CRITICAL/HIGH, fixed-only |
| SBOM | `supply-chain` | Trivy CycloneDX | Artifact generation failure |
| Build + compose | `build` | `docker build`, `docker compose config -q` | Build or config failure |
| Container scan | `build` | Trivy image `vuln,secret,misconfig` | CRITICAL/HIGH, fixed-only |
| DAST | `dast` | OWASP ZAP baseline | Any configured FAIL rule |
| Test suites | `unit-tests` … `scenarios` | pytest markers | Any failure; strict services mean no silent skips |
| Summary | `ci-summary` | `tools/ci_summary.py` | Missing report, zero-test or fully-skipped report, stale provenance stamp, undeclared retention, any failure, or a required job that did not succeed |

`ci-summary` consumes `${{ toJSON(needs) }}` via `NEEDS_RESULTS`, so a required
job that fails without producing a JUnit artifact still fails the summary.
**All 15 jobs are required, DAST included**: `tools/ci_summary.py` names the
set in `REQUIRED_JOBS`, fails when a required job is absent from the payload
or did not reach `success`, and has no default exemption. The
`--optional-jobs` escape hatch exists but is empty by default, and the
summary always prints the owner-marked optional list.

See [`docs/ci/README.md`](ci/README.md) for the job-by-job contract and
[`docs/ci/release-path.md`](ci/release-path.md) for the release path.

## DAST scope and honesty

`tools/dast.sh` runs the OWASP ZAP baseline script against
`tools/dast_target.py`:

- it composes the **real** `create_app` factory, the real security-headers
  middleware, the real HMAC ingestion boundary, and the real authenticator;
- persistence is in-memory and explicitly non-production;
- the target binds `127.0.0.1` only and the scan is passive (no attack
  payloads), bounded to one minute;
- `ci/zap-baseline.conf` fails the job only for headers the application
  actually sets, so removing a hardening header breaks CI.

It does **not** prove that the production process serves HTTP correctly, that
the database is reachable, or that authentication is correctly configured in a
deployed environment. Those remain covered (or not) by the integration and E2E
suites and by deployment qualification.

## Container hardening

- The runtime image runs as an unprivileged user (`uid 10001`).
- Compose services run with `read_only: true`, `cap_drop: [ALL]`,
  `no-new-privileges:true`, and a writable `/tmp` tmpfs only.
- Trivy scans the built image for OS/library vulnerabilities, secrets, and
  Dockerfile misconfiguration.

Verified locally:

```
docker build -t itsm-api:local-test .
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges:true itsm-api:local-test id
# uid=10001(itsm) gid=999(itsm) groups=999(itsm)
```

## Local parity

CI invokes the same `make` targets used locally. Before pushing, run:

```
make verify-fast   # fast, offline, no services
make verify-ci     # strict CI-equivalent (needs PostgreSQL + NATS)
```

and, optionally, execute the workflow locally with `act`; see
`docs/ci/act-local-ci.md` for the bounded runner and its limitations.

## Known limitations

- **`orjson` is temporarily replaced, not waived.** Upstream `orjson 3.13.0` has
  four advisories (`PYSEC-2026-4403`, `-4404`, `-4405`, `-4406`) and is the
  latest PyPI release, so no upgrade path exists. The runtime now depends on
  `meteorjson[orjson]`, the API-compatible fork, and
  `[tool.uv] exclude-dependencies = ["orjson"]` prevents `langgraph-sdk` and
  `langsmith` from reinstalling upstream. `meteorjson-orjson` aliases
  `import orjson` to `meteorjson` through a `.pth` import hook, so third-party
  code resolves to the fork; no upstream `orjson` distribution or native
  extension is installed. `make audit-deps` keeps its hashed export and has no
  ignore list. Verified by `tests/unit/test_orjson_shim.py`.
  **Deadline 2027-05-31**: Trail of Bits supports the fork until then. Before
  that date, migrate to a fixed upstream `orjson` or another maintained JSON
  implementation, and delete the dependency, the `[tool.uv]` table, and the
  test.
- The base image is upgraded (`apt-get upgrade -y`) rather than pinned, so the
  OS layer is not byte-identical between builds. The Trivy image gate is the
  deterministic check on image contents: it fails on CRITICAL/HIGH OS/library
  findings that **already have a fixed version**. Every Trivy invocation sets
  `ignore-unfixed: true`, so findings with no available fix are filtered before
  the exit code is computed — that is an accepted, documented risk, not
  evidence that the image is free of them. `make audit-deps` has no ignore list
  and does gate unfixed *Python* dependency advisories, but it cannot see
  Debian packages or native libraries, so an unfixed OS-layer advisory does not
  turn any gate red.
- `ignore-unfixed: true` also covers the `affected`, `will_not_fix`,
  `fix_deferred`, and `end_of_life` statuses, so an end-of-life base package
  does not fail the container scan. Revisit this if OS-layer coverage becomes a
  release requirement.
- Trivy container scanning uses a tag-based ZAP image; digest pinning of
  scanner images is a follow-up.
- The DAST lane targets an in-memory stub, not a fully wired API process.
- zizmor results are console-gated; SARIF upload to GitHub Advanced Security
  is intentionally not enabled.
- `make typecheck` covers `src/` and `tests/` only. `tools/` is formatted and
  linted by CI (`ruff format --check .`, `ruff check .`) but is not covered by
  the mypy gate, so `tools/ci_summary.py` is type-checked manually
  (`uv run mypy tools`), not by the pipeline.
- Dependency review was removed because this repository has GitHub Dependency
  Graph disabled (a repository setting an agent cannot change), which made the
  action fail with "not supported". pip-audit remains the blocking dependency
  gate. To restore the action, enable Dependency Graph under Settings →
  Security and re-add the job.
- No release qualification is implied by a green pipeline; see the release
  gate in `docs/production-readiness.md`.
- Release qualification is a separate, exact-SHA evidence record; see
  `docs/release-qualification.md`. A green pipeline here does not by itself
  qualify a release.
