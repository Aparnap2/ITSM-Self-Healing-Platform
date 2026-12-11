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
| Dependency vulnerability audit | `supply-chain` | pip-audit | Any known vulnerability that has a published fix, plus an explicit dated allowlist for advisories with no fix (see below) |
| SAST | `supply-chain` | Bandit (`make sast`) | Any finding |
| Dependency audit | `supply-chain` | pip-audit (`make audit-deps`) | Any known fixable vulnerability; unfixed advisories require a dated, reasoned entry in `PIP_AUDIT_UNFIXED_IGNORES` |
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

- `make audit-deps` suppresses four advisories that have **no published fix**:
  `PYSEC-2026-4403`, `-4404`, `-4405`, and `-4406` against `orjson 3.13.0`
  (added 2026-12-11). `3.13.0` is the latest PyPI release and each advisory
  lists `last_affected: 3.13.0`; there is no downgrade path (the affected
  ranges start at 2.0.10/3.5.0/3.8.4). `orjson` is transitive via
  `langgraph-sdk`/`langsmith`, is never imported directly, and the tracing path
  is unconfigured. This mirrors the `ignore-unfixed: true` policy already used
  by the Trivy image and filesystem scans. Remove the entries from
  `PIP_AUDIT_UNFIXED_IGNORES` as soon as `orjson > 3.13.0` is published.
- The base image is upgraded (`apt-get upgrade -y`) rather than pinned, so the
  OS layer is not byte-identical between builds. The Trivy image gate is the
  deterministic check, and it still fails closed when a fix is not yet
  available.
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
