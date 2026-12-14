# Event-Driven, Evidence-First Agentic Security Audit System

A headless security audit platform: it ingests security events from AWS
CloudTrail, pgAudit, GitHub, and identity/approval sources, preserves
immutable evidence, runs deterministic detection and policy evaluation,
selectively invokes bounded agentic investigation, and produces an
auditable evidence bundle for a human reviewer — without claiming
certification.

**The point:** agentic reasoning inside deterministic audit boundaries. The
LLM proposes and explains; policy code authorizes; allowlisted adapters
execute; an independent verifier establishes success. A model proposal is
never authorization.

## Status

**Working vertical slice, not production ready.** One canonical event can
now travel the whole durable path:

```
source event ──► PostgreSQL (inbox + source_events + outbox, one transaction)
             ──► outbox relay ──► NATS JetStream
             ──► durable detection consumer (tenant re-validated against PG)
             ──► identity/resource resolution ──► deterministic detection
             ──► findings + processing_records (same transaction) ──► ACK
             ──► reviewer HTTP API ──► append-only review decisions
```

Proven by tests running against real PostgreSQL and NATS JetStream (not mocks):

- **Atomic acceptance** — inbox receipt, canonical source event, and outbox
  record commit in one transaction; duplicates return `DUPLICATE` and are
  not re-published.
- **At-least-once processing** — the consumer is idempotent on
  `(tenant_id, source, event_id, processing_version)`. Redelivery after a
  crash between commit and ACK creates **no duplicate findings**; the
  completed record short-circuits and the message is ACKed.
- **Canonical-state trust** — the consumer re-reads the event from
  PostgreSQL and rejects a message whose tenant does not match the stored
  tenant. Unknown events are rejected (dead-lettered) and leave no
  processing record.
- **Tenant isolation** — two tenants with identical external event ids
  produce isolated findings and processing records; cross-tenant reads
  return 404.
- **Deterministic detection** — privilege escalation, failed-access
  patterns, and approval-evidence checks (`MISSING_APPROVAL`,
  `DENIED_APPROVAL`, `EXPIRED_APPROVAL`, `REVOKED_APPROVAL`,
  `MISMATCHED_APPROVAL`, coverage gaps, inconclusive). No LLM is called on
  this path.
- **Append-only review** — reviewer decisions are insert-only and
  tenant-scoped, and survive an API process restart.
- **Authenticated reviewer boundary** — bearer-token verification, RBAC
  (`auditor` / `analyst` / `reviewer` / `admin`), tenant-membership checks, and
  actor provenance taken from the credential (never the request body). Tested
  offline and against real PostgreSQL.
- **Database-enforced tenant isolation** — PostgreSQL row-level security
  (enabled *and* forced) on every tenant-owned table, keyed on a
  transaction-local context. Missing context sees zero rows; pooled
  connections cannot leak a tenant across transactions.
- **Retention and erasure semantics** — append-only evidence is never
  rewritten: expiry records a tombstone that preserves the integrity hash,
  while only rebuildable derived projections are deleted. Legal holds block
  execution.

At-least-once delivery only. There is no exactly-once claim anywhere in this
repository: PostgreSQL is canonical, NATS is transport, and consumers must
be idempotent.

### Demonstrated end to end (executed, not asserted)

The whole path above also runs as a live local stack — real PostgreSQL, real
NATS JetStream, an RS256 identity simulator, Mockoon as the ITSM stand-in,
Prometheus plus an OTel collector, and a real bounded model call — driven by
three commands (`make demo-up`, `make demo-verify`, `make demo-run`).

All three gates were executed at the same commit, `b9644e4`:

| Gate | Result |
| --- | --- |
| CI (15 required jobs) | **15/15**, 856 executions, 0 failures, 0 skipped |
| `STAGING_READY` | **14/14** emitted checks, full mode, including a real 100-second token-expiry probe |
| `DEMO_QUALIFIED` | **14/14** stage criteria (13 recorded steps plus a derived audit-trail check), 1 model call of a 3-call budget, `OPEN → OPEN (after investigation) → VERIFIED (after review)` |

The sequence that matters: a signed CloudTrail-shaped event is accepted
durably, relayed, detected deterministically, investigated by a real model
that cites a persisted evidence id, and then closed by **two distinct
reviewer identities** — with the finding's status sampled immediately after
the investigation to show the model did not move it.

What this does **not** establish: the two reviewers are simulator-issued
application identities, not independently accountable humans, so the
independent-human-review criterion is **NOT SATISFIED**. It is one run on one
tenant, not a sample of model quality, and nothing here is a production
deployment.

Record, per-criterion verdicts and captured evidence:
`docs/staging-demo-qualification.md` and `evals/reports/staging/`.

### Explicitly not done yet

- The HMAC bearer is a minimal replaceable point, not an IdP: no key
  rotation, revocation, or server-side role freshness. An OIDC relying party
  is implemented and wired into the API entrypoint (`ITSM_AUTH_MODE=oidc`:
  cached HTTPS JWKS plus the Postgres reviewer directory). mTLS is still
  absent.
- Retention runs on a schedule: the resumable scheduler
  (`src/itsm_agent/privacy/scheduler.py`) is packaged as
  `python -m itsm_agent.workers.retention` and run by the compose `retention`
  service. It leases due requests, honors legal holds, and marks retry
  exhaustion `FAILED`; raw evidence is tombstoned rather than removed from
  external object storage.
- No pagination, no finding status transitions beyond the append-only
  decision lifecycle (migration 015), and no management API for principals,
  roles, or tenants.
- Forced RLS covers the audit domain plus the incident/workflow/action/
  approval/audit tables added by `migrations/011_tenant_owned_workflow.sql`;
  it does not cover tables outside that set.
- Packaged process entrypoints exist for the API (`python -m itsm_agent.api`),
  the audit pipeline (`python -m itsm_agent.workers.audit_pipeline`), and the
  outbox relay (`python -m itsm_agent.workers.relay`). The compose stack wires
  them against the constrained `itsm_app` role. The `worker` service runs the
  audit pipeline, which owns the single durable consumer (`itsm-workflow`) for
  `ITSM_EVENTS` and routes each relay envelope by `event_type`:
  `IncidentCreated` to the remediation workflow, everything else to
  deterministic detection. NATS allows only one consumer per subject on a
  work-queue stream, so the remediation-only
  (`python -m itsm_agent.workers.consumer`) and detection-only
  (`python -m itsm_agent.workers.audit_consumer`) entrypoints remain usable on
  their own but cannot run alongside the pipeline.
- The Jira Service Management adapter is not implemented; Mockoon remains
  the audited acceptance connector for ITSM.
- No production deployment has been validated. Nothing here is "production
  ready"; see `IMPLEMENTATION_PLAN.md` for the acceptance gate history.

## Stack

Python 3.12 · Pydantic v2 · LangGraph (PostgreSQL checkpointing) ·
PostgreSQL (durable source of truth) · NATS JetStream (event backbone) ·
Mockoon (deterministic HTTP simulators) · Moto (AWS API simulator) ·
Ollama / Groq-compatible endpoint (optional LLM) · OpenTelemetry /
Prometheus.

Headless by design: no UI, no dashboard.

## Repository layout

```text
src/itsm_agent/
  domain/            canonical event contract, models, identity resolution
  detection/         deterministic detection rules (no LLM, no I/O)
  investigations/    bounded LLM-assisted investigation (proposes only)
  reporting/         evidence bundle assembly
  application/       use cases: replay, ITSM worker, audit consumer
  ports/             protocols (repositories, adapters, LLM)
  adapters/          psycopg repositories, NATS bus, sources, simulators
  api/               FastAPI ingestion webhook + findings/reviewer surface
                     (entrypoint: python -m itsm_agent.api)
  workers/           consumer, outbox-relay, and retention entrypoints
simulators/          Mockoon fixtures, infrastructure simulator, seeds
tests/               unit, contract, integration, security,
                     fault_injection, scenarios, e2e
evals/               evaluation datasets and generated reports
docs/                architecture, ADRs, runbooks, API contracts
migrations/          forward-only PostgreSQL migrations (001-017)
ci/                  NATS server config used by CI and local integration runs
```

## The durable pipeline in code

| Stage | Entry point |
| --- | --- |
| Canonical event + atomic accept | `adapters/persistence/ingestion_sink.py` (`PsycopgSourceEventSink.accept_source_event`) |
| Outbox → JetStream | `adapters/messaging/outbox_relay.py` (`OutboxRelay.relay_once`) |
| JetStream publish/consume, DLQ | `adapters/messaging/nats_bus.py` |
| Durable detection consumer | `application/audit_consumer.py` (`consume_source_event`) |
| Idempotency ledger | `migrations/006_audit_processing.sql` (`processing_records`) |
| Deterministic rules | `detection/engine.py` (`run_detection`) |
| Findings + decisions persistence | `adapters/persistence/repositories.py` |
| Reviewer API | `api/routes/findings.py` |

`consume_source_event` performs: envelope validation → poison-message
dead-lettering → canonical tenant re-read → processing claim → detection →
findings upsert + `COMPLETED` record in one transaction → ACK. Retries are
bounded; exhausted messages are dead-lettered rather than silently resolved.

## HTTP surface

### Ingestion (existing, signed)

`POST /v1/incidents/webhook` — HMAC-signed, replay-protected, rate-limited,
strict schema. ACKs only after durable commit.

### Findings queue and reviewer decisions

Tenant scoping is a required query parameter on every call. A finding that
belongs to another tenant is reported as `404`, exactly like a missing one.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/findings?tenant_id=…` | List findings for a tenant |
| `GET` | `/v1/findings/{id}?tenant_id=…` | Finding detail + its decisions |
| `POST` | `/v1/findings/{id}/decisions?tenant_id=…` | Append a reviewer decision (`201`) |
| `GET` | `/v1/findings/{id}/decisions?tenant_id=…` | List decisions for a finding |

```bash
curl -s -H "Authorization: Bearer $REVIEWER_TOKEN" \
  "http://localhost:8000/v1/findings?tenant_id=$TENANT_ID"

curl -s -X POST \
  -H "Authorization: Bearer $REVIEWER_TOKEN" \
  "http://localhost:8000/v1/findings/$FINDING_ID/decisions?tenant_id=$TENANT_ID" \
  -H 'content-type: application/json' \
  -d '{
        "decision": "CONFIRMED",
        "rationale": "AssumeRole to Admin by an unapproved principal.",
        "evidence_pack_ref": "bundle-2026-11-01-001"
      }'
```

Decision body: `decision` in
`CONFIRMED | FALSE_POSITIVE | ACCEPTED_RISK | NEEDS_MORE_EVIDENCE`,
`rationale` (1–2000 chars), optional `evidence_pack_ref`. `reviewer_id` is
derived from the credential and rejected in the body. Status codes:
`200` read, `201` appended, `401` missing/invalid credential, `403`
cross-tenant or missing permission, `404` unknown/cross-tenant, `422` invalid
body,
`503` store not configured. Full contract and known gaps:
[`docs/findings-api.md`](docs/findings-api.md). Tokens are minted out of band
with `itsm_agent.api.auth.mint_token`; there is no token endpoint yet.

## Local development

Integration tests expect PostgreSQL and NATS JetStream. CI uses these
exact shapes; locally they are published on **5544** and **4224** to avoid
clashing with other projects.

```bash
# PostgreSQL 16
docker run -d --name itsm-test-pg \
  -e POSTGRES_USER=itsm -e POSTGRES_PASSWORD=itsm -e POSTGRES_DB=itsm_test \
  -p 5544:5432 postgres:16

# NATS with JetStream
# The config path is passed explicitly and the tag is pinned to the version CI
# uses. Newer `nats:2` images read a relative `nats-server.conf` that shadows
# this mount, which silently gives you a server with JetStream disabled and
# four fault-injection tests failing with ServiceUnavailableError.
docker run -d --name itsm-test-nats -p 4224:4222 -p 8224:8222 \
  -v "$PWD/ci/nats.conf:/etc/nats/nats-server.conf:ro" \
  nats:2.12.10-alpine -c /etc/nats/nats-server.conf -js

# Apply migrations (forward-only, idempotent, tracked in schema_migrations)
uv run python -m migrations.apply \
  --dsn "postgresql://itsm:itsm@localhost:5544/itsm_test"

# Run everything under strict mode (unreachable services fail, never skip)
ITSM_TEST_STRICT=1 \
ITSM_TEST_PG_DSN="postgresql://itsm:itsm@localhost:5544/itsm_test" \
ITSM_TEST_NATS_URL="nats://localhost:4224" \
uv run pytest -q
```

Targeted suites:

```bash
uv run pytest -m unit -q                 # no network, no containers
uv run pytest -m contract -q             # Mockoon/Moto/respx, offline
uv run pytest -m security -q             # fail-closed invariants
uv run pytest -m integration -q          # real PostgreSQL + NATS
uv run pytest -m fault_injection -q      # deterministic failure modes
uv run pytest -m scenarios -q            # scenario harness
uv run pytest -m e2e -q                  # end-to-end acceptance
```

Quality gates (all must be green before a push):

```bash
uv run ruff format --check . && uv run ruff check . && uv run mypy src tests
```

### Running the worker

Set `ITSM_POSTGRES_DSN` and `ITSM_NATS_URL`, then:

```bash
python -m itsm_agent.workers.audit_pipeline
```

Environment: `ITSM_POSTGRES_DSN`/`DATABASE_URL`,
`ITSM_NATS_URL`/`NATS_URL`, `ITSM_AUDIT_COVERED_SOURCES`,
`ITSM_AUDIT_FETCH_TIMEOUT_SECONDS`, `ITSM_AUDIT_POLL_SECONDS`,
`ITSM_AUDIT_SHUTDOWN_SECONDS`, and `ITSM_SIMULATOR_SEED` (default 42).
The investigation stage is off unless `ITSM_INVESTIGATION_ENABLED=true`, and
enabling it without `ITSM_GROQ_API_KEY` fails startup closed. The audit
pipeline subscribes to `itsm.events.>` on the `ITSM_EVENTS` stream (durable
consumer `itsm-workflow`) and routes by the relay envelope `event_type`. It
ACKs only after durable processing, NAKs transient failures within a bounded
attempt cap (5 for source events, 3 for incidents), and dead-letters poison
messages. Startup binds an existing durable consumer instead of recreating it,
so a restart resumes the delivery-attempt count.
`python -m itsm_agent.workers.consumer` (remediation only) and
`python -m itsm_agent.workers.audit_consumer` (detection only) remain
available for isolated use.

### Running the API, outbox relay, and retention scheduler

All three read the runtime DSN (`ITSM_POSTGRES_DSN`/`DATABASE_URL`), connect
as the constrained `itsm_app` role, and fail closed at startup if that role
can bypass row-level security. The relay additionally needs the NATS URL.

```bash
python -m itsm_agent.api        # webhook + findings API; GET /healthz

python -m itsm_agent.workers.relay
# bounds: ITSM_RELAY_BATCH_SIZE (10), ITSM_RELAY_POLL_SECONDS (1.0),
# ITSM_RELAY_LEASE_SECONDS (60.0)

python -m itsm_agent.workers.retention
# bounds: ITSM_RETENTION_INTERVAL_SECONDS (60), ITSM_RETENTION_BATCH_SIZE (10),
# ITSM_RETENTION_LEASE_SECONDS (60), ITSM_RETENTION_MAX_ATTEMPTS (5),
# ITSM_RETENTION_BACKOFF_SECONDS (30)
```

The API also needs `ITSM_WEBHOOK_SECRET`, `ITSM_AUTH_MODE`, and
`ITSM_AUTH_HMAC_SECRET` (or the OIDC issuer/audience/JWKS triplet); see
`.env.example`. In the compose stack, `api`, `worker`, `relay`, and
`retention` all run against `itsm_app`: the postgres first-boot hook creates
that login from
`ITSM_RUNTIME_DB_PASSWORD`, and migrations must be applied before the
application startup check can pass.

## Safety invariants

These are enforced in code and covered by tests; they are the reason the
LLM cannot talk its way into an action.

1. Unknown action, target, or principal → deny (fail closed).
2. A model proposal is not authorization; deterministic policy decides.
3. Approval is exact-action-bound, unexpired, single-use, and revalidated.
4. No side effect before durable action intent and policy decision.
5. Uncertain outcome → reconcile target state before any retry.
6. A tool success response is not proof of recovery; an independent
   verifier establishes success.
7. No resolution without independent postcondition verification.
8. Terminal outcomes carry required audit records; retry exhaustion
   escalates, never silently resolves.
9. Tenant ownership is re-read from PostgreSQL before processing; message
   metadata is not trusted.
10. No secrets in Git, logs, traces, test output, or audit payloads.
    Deterministic tests never require a remote LLM, SaaS, or internet.
11. Reviewer identity and tenant scope come from a verified credential, never
    from the request body; RBAC is deny-by-default.
12. Tenant isolation is enforced by PostgreSQL RLS *and* by query predicates;
    missing tenant context sees zero rows (fail closed).
13. Append-only evidence is never rewritten by retention; erasure preserves
    an integrity tombstone and deletes only rebuildable projections.

## Documentation

- [`PRD.md`](PRD.md) — full specification, contracts, SOPs, test plan
- [`docs/architecture.md`](docs/architecture.md) — system boundaries,
  component responsibilities, trust boundaries, import rules
- [`docs/adr/`](docs/adr/) — architecture decision records: hexagonal
  ports/adapters, inbox/outbox durable publishing, Moto vs LocalStack
  licensing, LangGraph checkpointing, deny-by-default policy
- [`docs/event-contract.md`](docs/event-contract.md) — canonical event
  fields, timestamp and schema-versioning rules
- [`docs/source-integration-matrix.md`](docs/source-integration-matrix.md) —
  source coverage and trust levels
- [`docs/security-boundaries.md`](docs/security-boundaries.md) —
  authentication, RBAC, row-level security, and the honest gaps
- [`docs/privacy-retention.md`](docs/privacy-retention.md) — retention,
  legal hold, erasure tombstones, and redaction
- [`docs/findings-api.md`](docs/findings-api.md) — findings queue and
  reviewer-decision HTTP contract (tenant scoping, status codes,
  evidence-first invariants, known gaps)
- [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) — task status, commit
  evidence, and the CI acceptance gate

## License

Proprietary. See `pyproject.toml`.
