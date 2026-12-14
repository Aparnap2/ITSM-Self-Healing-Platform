"""H6-R10 recovery and tenant-isolation scenarios against the running stack.

This tool exists for one reason: the staged rehearsal proves the happy path,
but H6-R10 also requires evidence that processing *resumes* after the consumer
restarts without producing duplicates, and that cross-tenant access is refused
by the running API (not only by a unit test).

It drives the real Compose topology — PostgreSQL, NATS, and the packaged
``worker`` (the audit pipeline) — and refuses to pretend otherwise:

* the source event is ingested durably and relayed to NATS while the consumer
  is stopped, so the message must be waiting when the consumer starts;
* the consumer is then restarted and the same event must produce exactly one
  finding, and none on the replay;
* a second event after the restart must still produce exactly one finding;
* a reviewer of tenant A asking for tenant B must get 403, an unknown principal
  401, and missing credentials 401.

Exit code 0 only when every scenario passes. A skipped scenario (no Compose,
no restart permission) is not a pass.

Usage:
    uv run python tools/e2e_recovery_run.py --report evals/reports/staging/<run>/recovery.json
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any
from uuid import UUID

import httpx

from itsm_agent.adapters.messaging.nats_bus import JetStreamPublisher, MessagingConfig
from itsm_agent.adapters.messaging.outbox_relay import OutboxRelay
from itsm_agent.adapters.persistence.ingestion_sink import PsycopgSourceEventSink
from itsm_agent.adapters.persistence.pool import PersistenceConfig, create_pool
from itsm_agent.adapters.persistence.repositories import RepositoryBundle
from itsm_agent.collectors.aws.cloudtrail import normalize_record

REPO_ROOT = Path(__file__).resolve().parents[1]
REHEARSAL_PATH = REPO_ROOT / "tools" / "e2e_staging_run.py"

#: Status codes the running API must return for each isolation probe.
ISOLATION_EXPECTATIONS: dict[str, int] = {
    "own_tenant": 200,
    "foreign_tenant": 403,
    "unknown_principal": 401,
    "no_credentials": 401,
}

#: The tenant `provision_reviewer` authorizes `reviewer-a` for. The isolation
#: probe needs a tenant the reviewer is actually a member of; a freshly created
#: tenant has no reviewer authorization by design, so it would 403 for the
#: wrong reason and prove nothing about isolation.
DEMO_TENANT = UUID("11111111-1111-1111-1111-111111111111")


class RecoveryRunError(RuntimeError):
    """The recovery scenario could not be completed."""


def _load_rehearsal() -> ModuleType:
    """The recovery tool borrows the rehearsal's deterministic fixture.

    It is the same source event the end-to-end rehearsal uses, so the two
    reports describe the same scenario rather than two hand-rolled variants.
    """
    spec = importlib.util.spec_from_file_location("e2e_staging_run_shared", REHEARSAL_PATH)
    if spec is None or spec.loader is None:  # pragma: no cover - import machinery
        raise RecoveryRunError(f"cannot load {REHEARSAL_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def finding_counts(per_event: Mapping[str, int]) -> dict[str, Any]:
    """A source event must map to exactly one finding, on the first run and replay."""
    duplicates = {event: count for event, count in per_event.items() if count > 1}
    missing = [event for event, count in per_event.items() if count == 0]
    return {
        "per_event": dict(per_event),
        "duplicates": duplicates,
        "missing": missing,
        "ok": not duplicates and not missing,
    }


def isolation_verdict(observed: Mapping[str, int | None]) -> dict[str, Any]:
    """Compare observed status codes to the required ones; no leniency."""
    mismatches = {
        case: {"expected": expected, "observed": observed.get(case)}
        for case, expected in ISOLATION_EXPECTATIONS.items()
        if observed.get(case) != expected
    }
    return {
        "expected": dict(ISOLATION_EXPECTATIONS),
        "observed": dict(observed),
        "mismatches": mismatches,
        "ok": not mismatches,
    }


def _compose(*args: str, timeout: int = 180) -> dict[str, Any]:
    command = ["docker", "compose", *args]
    try:
        completed = subprocess.run(
            command, cwd=REPO_ROOT, capture_output=True, text=True, timeout=timeout
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "command": " ".join(command),
            "exit_code": None,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {
        "command": " ".join(command),
        "exit_code": completed.returncode,
        "stdout": completed.stdout.strip()[-400:],
        "stderr": completed.stderr.strip()[-400:],
    }


@dataclass(frozen=True)
class RecoveryOptions:
    env: Mapping[str, str]
    api_base_url: str
    tenant_id: UUID
    poll_seconds: float = 60.0
    restart_consumer: bool = True
    isolation_tenant: UUID = DEMO_TENANT

    @property
    def dsn(self) -> str:
        for name in ("ITSM_POSTGRES_DSN", "DATABASE_URL"):
            value = (self.env.get(name) or "").strip()
            if value:
                return value
        raise RecoveryRunError("no database DSN is configured")

    @property
    def nats_url(self) -> str:
        for name in ("ITSM_NATS_URL", "NATS_URL"):
            value = (self.env.get(name) or "").strip()
            if value:
                return value
        raise RecoveryRunError("no NATS URL is configured")


async def _findings_for_event(
    repositories: RepositoryBundle, tenant_id: UUID, source_event_id: UUID
) -> int:
    """Count findings that reference exactly this source event.

    The finding list alone cannot answer this: after a replay the tenant holds
    two findings and the question is which event each one came from.
    """
    count = 0
    for candidate in await repositories.findings.list_for_tenant(tenant_id):
        references = await repositories.evidence_references.list_for_tenant_finding(
            tenant_id, candidate.id
        )
        if any(ref.source_event_id == source_event_id for ref in references):
            count += 1
    return count


async def _wait_for_finding(
    repositories: RepositoryBundle,
    tenant_id: UUID,
    source_event_id: UUID,
    *,
    timeout_seconds: float,
) -> int:
    deadline = datetime.now(tz=UTC).timestamp() + timeout_seconds
    count = 0
    while datetime.now(tz=UTC).timestamp() < deadline:
        count = await _findings_for_event(repositories, tenant_id, source_event_id)
        if count:
            # Allow a duplicate to become visible before deciding.
            await asyncio.sleep(1.0)
            return await _findings_for_event(repositories, tenant_id, source_event_id)
        await asyncio.sleep(0.5)
    return count


async def _ingest_event(
    *,
    pool: Any,
    publisher: JetStreamPublisher,
    repositories: RepositoryBundle,
    tenant_id: UUID,
    record_factory: Any,
) -> UUID:
    record = record_factory()
    source_event = normalize_record(record, tenant_id)
    sink = PsycopgSourceEventSink(pool)
    outcome = await sink.accept_source_event(source_event)
    if outcome.value != "ACCEPTED":
        raise RecoveryRunError(f"source event was not durably accepted: {outcome.value}")
    relay = OutboxRelay(repositories.outbox, publisher, backoff_seconds=0.0, max_attempts=5)
    published = await relay.relay_once(tenant_id=tenant_id)
    if published < 1:
        raise RecoveryRunError("the outbox did not publish the source event")
    return source_event.event_id


async def run_recovery(options: RecoveryOptions) -> tuple[dict[str, Any], int]:
    rehearsal = _load_rehearsal()
    started_at = datetime.now(tz=UTC)
    scenarios: list[dict[str, Any]] = []

    pool = create_pool(PersistenceConfig(dsn=options.dsn))
    await pool.open()
    messaging = MessagingConfig(servers=(options.nats_url,), connect_timeout_seconds=5.0)
    publisher = JetStreamPublisher(messaging)
    await publisher.ensure_stream()
    try:
        repositories = RepositoryBundle(pool)
        await repositories.tenants.ensure(options.tenant_id, name="h6-recovery")

        # --- Scenario R10-08: consumer restart and recovery ----------------
        restart_evidence: list[dict[str, Any]] = []
        per_event: dict[str, int] = {}
        checks: list[dict[str, Any]] = []
        if not options.restart_consumer:
            scenarios.append(
                {
                    "id": "E2E-08",
                    "name": "consumer restart and recovery",
                    "status": "SKIPPED",
                    "reason": "restart disabled for this invocation",
                }
            )
        else:
            stop = _compose("stop", "worker")
            restart_evidence.append({"step": "stop", **stop})
            if stop.get("exit_code") != 0:
                checks.append({"check": "worker stopped", "ok": False, "detail": stop})

            first_event = await _ingest_event(
                pool=pool,
                publisher=publisher,
                repositories=repositories,
                tenant_id=options.tenant_id,
                record_factory=rehearsal.malicious_cloudtrail_record,
            )
            start = _compose("start", "worker")
            restart_evidence.append({"step": "start", **start})
            first_count = await _wait_for_finding(
                repositories, options.tenant_id, first_event, timeout_seconds=options.poll_seconds
            )
            per_event[str(first_event)] = first_count
            checks.append(
                {
                    "check": "event published while the consumer was stopped is processed on start",
                    "ok": start.get("exit_code") == 0 and first_count == 1,
                    "detail": {"start_exit": start.get("exit_code"), "findings": first_count},
                }
            )

            restart = _compose("restart", "worker")
            restart_evidence.append({"step": "restart", **restart})
            await asyncio.sleep(3.0)
            first_after_restart = await _findings_for_event(
                repositories, options.tenant_id, first_event
            )
            per_event[str(first_event)] = first_after_restart
            checks.append(
                {
                    "check": "replay after restart did not duplicate the finding",
                    "ok": restart.get("exit_code") == 0 and first_after_restart == 1,
                    "detail": {
                        "restart_exit": restart.get("exit_code"),
                        "findings": first_after_restart,
                    },
                }
            )

            second_event = await _ingest_event(
                pool=pool,
                publisher=publisher,
                repositories=repositories,
                tenant_id=options.tenant_id,
                record_factory=rehearsal.malicious_cloudtrail_record,
            )
            second_count = await _wait_for_finding(
                repositories, options.tenant_id, second_event, timeout_seconds=options.poll_seconds
            )
            per_event[str(second_event)] = second_count
            checks.append(
                {
                    "check": "a new event is still processed after the restart",
                    "ok": second_count == 1,
                    "detail": {"findings": second_count},
                }
            )

            # Re-read the first event after the second one, so a late duplicate
            # cannot hide behind the earlier sample.
            first_final = await _findings_for_event(repositories, options.tenant_id, first_event)
            per_event[str(first_event)] = first_final
            counts = finding_counts(per_event)
            checks.append(
                {
                    "check": "each source event maps to exactly one finding",
                    "ok": counts["ok"],
                    "detail": counts,
                }
            )
            status = "PASS" if all(check["ok"] for check in checks) else "FAIL"
            scenarios.append(
                {
                    "id": "E2E-08",
                    "name": "consumer restart and recovery",
                    "status": status,
                    "checks": checks,
                    "counts": finding_counts(per_event),
                    "restart_evidence": restart_evidence,
                }
            )

        # --- Scenario R10-09: tenant isolation ------------------------------
        async with httpx.AsyncClient(timeout=10.0) as client:
            tokens = await _acquire_tokens(options)
            foreign = uuid.uuid4()
            observed: dict[str, int | None] = {}
            for case, tenant, token in (
                ("own_tenant", options.isolation_tenant, tokens["reviewer"]),
                ("foreign_tenant", foreign, tokens["reviewer"]),
                ("unknown_principal", options.isolation_tenant, tokens["intruder"]),
                ("no_credentials", options.isolation_tenant, None),
            ):
                headers = {"authorization": f"Bearer {token}"} if token else {}
                try:
                    response = await client.get(
                        f"{options.api_base_url.rstrip('/')}/v1/findings",
                        params={"tenant_id": str(tenant)},
                        headers=headers,
                    )
                    observed[case] = response.status_code
                except httpx.HTTPError:
                    observed[case] = None
                scenarios.append(
                    {
                        "id": f"E2E-09/{case}",
                        "name": f"tenant isolation: {case}",
                        "status": (
                            "PASS" if observed[case] == ISOLATION_EXPECTATIONS[case] else "FAIL"
                        ),
                        "expected_status": ISOLATION_EXPECTATIONS[case],
                        "observed_status": observed[case],
                    }
                )
            isolation = isolation_verdict(observed)
            scenarios.append(
                {
                    "id": "E2E-09",
                    "name": "tenant isolation",
                    "status": "PASS" if isolation["ok"] else "FAIL",
                    "verdict": isolation,
                }
            )

        report = {
            "tool": "e2e_recovery_run",
            "git_sha": _git_sha(),
            "tenant_id": str(options.tenant_id),
            "api_base_url": options.api_base_url,
            "started_at": started_at.isoformat(),
            "finished_at": datetime.now(tz=UTC).isoformat(),
            "scenarios": scenarios,
            # SKIPPED is not a pass: a qualification run that could not restart
            # the consumer has not demonstrated recovery.
            "all_passed": all(scenario["status"] == "PASS" for scenario in scenarios),
        }
        return report, 0 if report["all_passed"] else 1
    finally:
        await publisher.close()
        await pool.close()


async def _acquire_tokens(options: RecoveryOptions) -> dict[str, str]:
    """A reviewer token for the tenant and a signed token for an unknown principal."""
    from itsm_agent.simulators.identity.client import fetch_token

    identity = (options.env.get("ITSM_IDENTITY_BASE_URL") or "https://127.0.0.1:8444").strip()
    ca = (
        options.env.get("ITSM_IDENTITY_CA_FILE") or "./demo-state/identity/simulator-ca.pem"
    ).strip()
    reviewer = await fetch_token(base_url=identity, subject="reviewer-a", ca_path=ca)
    intruder = await fetch_token(base_url=identity, subject="reviewer-intruder", ca_path=ca)
    return {"reviewer": reviewer, "intruder": intruder}


def _git_sha() -> str | None:
    try:
        sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return sha if len(sha) == 40 else None


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--api-base-url", default=os.environ.get("ITSM_API_BASE_URL", "http://127.0.0.1:8000")
    )
    parser.add_argument("--report", required=True)
    parser.add_argument("--tenant", default="")
    parser.add_argument(
        "--isolation-tenant",
        default=str(DEMO_TENANT),
        help="tenant the reviewer is authorized for, used for the own-tenant probe",
    )
    parser.add_argument("--poll-seconds", type=float, default=60.0)
    parser.add_argument(
        "--no-restart",
        dest="restart_consumer",
        action="store_false",
        help="record E2E-08 as SKIPPED instead of restarting the consumer",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    tenant = UUID(args.tenant) if args.tenant else uuid.uuid4()
    options = RecoveryOptions(
        env=os.environ,
        api_base_url=args.api_base_url,
        tenant_id=tenant,
        poll_seconds=args.poll_seconds,
        restart_consumer=args.restart_consumer,
        isolation_tenant=UUID(args.isolation_tenant),
    )
    try:
        report, code = asyncio.run(run_recovery(options))
    except Exception as exc:  # noqa: BLE001 - the failure itself is the evidence
        report = {
            "tool": "e2e_recovery_run",
            "git_sha": _git_sha(),
            "tenant_id": str(tenant),
            "api_base_url": args.api_base_url,
            "finished_at": datetime.now(tz=UTC).isoformat(),
            "scenarios": [],
            "error": f"{type(exc).__name__}: {exc}",
            "all_passed": False,
        }
        code = 1
    path = Path(args.report)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"recovery report: {path}")
    for scenario in report["scenarios"]:
        print(f"  {scenario['status']:<8} {scenario['id']} {scenario['name']}")
    if report.get("error"):
        print(f"  error: {report['error']}")
    return code


if __name__ == "__main__":  # pragma: no cover - process boundary
    sys.exit(main())
