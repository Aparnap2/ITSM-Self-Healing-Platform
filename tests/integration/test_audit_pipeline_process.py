"""Integration: the packaged single-durable audit pipeline on real PostgreSQL + NATS.

Marker: ``integration``. The pipeline is the Compose-managed consumer
(``python -m itsm_agent.workers.audit_pipeline``). Because ``ITSM_EVENTS`` is a
work-queue stream with exactly one consumer, this process must handle **both**
event kinds:

* a relayed source event -> deterministic detection -> finding;
* a relayed ``IncidentCreated`` event -> remediation workflow -> terminal
  incident state.

Neither test calls a model: the investigation stage is disabled, so the run is
deterministic and offline. Both assert a clean ``SIGTERM`` shutdown (exit 0),
which is the container stop path.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from itsm_agent.adapters.messaging.nats_bus import JetStreamPublisher, MessagingConfig
from itsm_agent.adapters.messaging.outbox_relay import OutboxRelay
from itsm_agent.adapters.persistence.ingestion_sink import (
    PsycopgIngestionSink,
    PsycopgSourceEventSink,
)
from itsm_agent.adapters.persistence.pool import PersistenceConfig, create_pool
from itsm_agent.adapters.persistence.repositories import RepositoryBundle
from itsm_agent.collectors.aws.cloudtrail import normalize_record
from itsm_agent.domain.events import IncidentCreated

pytestmark = pytest.mark.integration

#: Upper bound for one dispatched message to become durable.
OUTCOME_TIMEOUT_SECONDS = 45.0


def _ct_record() -> dict[str, object]:
    return {
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDA",
            "arn": "arn:aws:iam::123:user/alice",
            "accountId": "123",
            "userName": "alice",
        },
        "eventTime": "2026-01-01T12:00:00Z",
        "eventSource": "sts.amazonaws.com",
        "eventName": "AssumeRole",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.5",
        "requestParameters": {"roleArn": "arn:aws:iam::123:role/Admin"},
        "requestID": "req-pipeline-1",
        "eventID": f"evt-{uuid.uuid4().hex}",
        "readOnly": False,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": "123",
        "eventCategory": "Management",
    }


async def _reset(pg_dsn: str, nats_url: str) -> None:
    pool = create_pool(PersistenceConfig(dsn=pg_dsn))
    await pool.open()
    try:
        async with pool.connection() as conn:
            await conn.execute(
                "TRUNCATE source_events, event_inbox, outbox, findings, "
                "processing_records, investigation_requests, investigation_proposals, "
                "evidence_references, coverage_status, tenants, incidents, "
                "workflow_state, audit_events, approvals, action_intents CASCADE"
            )
    finally:
        await pool.close()

    import nats

    client = await nats.connect(servers=[nats_url], connect_timeout=2.0)
    try:
        js = client.jetstream()
        for name in ("ITSM_EVENTS", "ITSM_DLQ"):
            with contextlib.suppress(Exception):
                await js.delete_stream(name)
    finally:
        await client.drain()


def _pipeline_env(pg_dsn: str, runtime_dsn: str, nats_url: str) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path("src").resolve())
    env["ITSM_POSTGRES_DSN"] = runtime_dsn
    env["ITSM_NATS_URL"] = nats_url
    env["ITSM_SIMULATOR_SEED"] = "42"
    env["ITSM_INVESTIGATION_ENABLED"] = "false"
    env["ITSM_LOG_LEVEL"] = "INFO"
    env["PYTHONUNBUFFERED"] = "1"
    env.pop("ITSM_GROQ_API_KEY", None)
    return env


async def _seed_source_event(pg_dsn: str, nats_url: str) -> tuple[UUID, UUID]:
    pool = create_pool(PersistenceConfig(dsn=pg_dsn))
    await pool.open()
    try:
        repositories = RepositoryBundle(pool)
        tenant = uuid.uuid4()
        await repositories.tenants.ensure(tenant, name="audit-pipeline-integration")
        event = normalize_record(_ct_record(), tenant)
        sink = PsycopgSourceEventSink(pool)
        assert (await sink.accept_source_event(event)).value == "ACCEPTED"

        publisher = JetStreamPublisher(
            MessagingConfig(servers=(nats_url,), connect_timeout_seconds=2.0)
        )
        await publisher.ensure_stream()
        relay = OutboxRelay(repositories.outbox, publisher, backoff_seconds=0.0, max_attempts=10)
        assert await relay.relay_once(tenant_id=tenant) == 1
        await publisher.close()
        return tenant, event.event_id
    finally:
        await pool.close()


async def _seed_incident_event(pg_dsn: str, nats_url: str) -> IncidentCreated:
    pool = create_pool(PersistenceConfig(dsn=pg_dsn))
    await pool.open()
    try:
        sink = PsycopgIngestionSink(pool)
        event = IncidentCreated(
            schema_version="1.0",
            event_id=uuid4(),
            source_system="mockoon-itsm",
            source_incident_id="INC-PIPE-1",
            external_event_id=f"evt-{uuid4().hex}",
            occurred_at=datetime.now(UTC),
            correlation_id=uuid4(),
            title="payments-api unhealthy",
            description="Health check failing",
            service_name="payments-api",
            severity="P2",
            environment="test",
        )
        assert (await sink.accept_incident(event)).value == "ACCEPTED"

        repositories = RepositoryBundle(pool)
        publisher = JetStreamPublisher(
            MessagingConfig(servers=(nats_url,), connect_timeout_seconds=2.0)
        )
        await publisher.ensure_stream()
        relay = OutboxRelay(repositories.outbox, publisher, backoff_seconds=0.0, max_attempts=10)
        assert await relay.relay_once() == 1
        await publisher.close()
        return event
    finally:
        await pool.close()


def _start_pipeline(env: dict[str, str]) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, "-m", "itsm_agent.workers.audit_pipeline"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def _stop_pipeline(proc: subprocess.Popen[bytes]) -> tuple[int | None, str]:
    proc.terminate()
    try:
        output = (proc.stdout.read() if proc.stdout else b"").decode("utf-8", "replace")
    except Exception:  # pragma: no cover - best-effort log capture
        output = ""
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:  # pragma: no cover - defensive
        proc.kill()
        proc.wait(timeout=10)
    return proc.returncode, output


async def test_packaged_pipeline_routes_a_source_event_to_detection(
    pg_dsn: str, runtime_dsn: str, nats_url: str
) -> None:
    await _reset(pg_dsn, nats_url)
    tenant, _event_id = await _seed_source_event(pg_dsn, nats_url)

    proc = _start_pipeline(_pipeline_env(pg_dsn, runtime_dsn, nats_url))
    try:
        pool = create_pool(PersistenceConfig(dsn=pg_dsn))
        await pool.open()
        try:
            repositories = RepositoryBundle(pool)
            findings = []
            deadline = asyncio.get_running_loop().time() + OUTCOME_TIMEOUT_SECONDS
            while asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.5)
                findings = await repositories.findings.list_for_tenant(tenant)
                if findings:
                    break
            assert findings, "the packaged pipeline produced no finding for a source event"
            assert findings[0].status == "OPEN"
        finally:
            await pool.close()
    finally:
        returncode, output = _stop_pipeline(proc)

    assert returncode == 0, f"pipeline exited {returncode}: {output}"
    assert "audit pipeline started" in output


async def test_packaged_pipeline_routes_incident_created_to_remediation(
    pg_dsn: str, runtime_dsn: str, nats_url: str
) -> None:
    await _reset(pg_dsn, nats_url)
    event = await _seed_incident_event(pg_dsn, nats_url)

    proc = _start_pipeline(_pipeline_env(pg_dsn, runtime_dsn, nats_url))
    try:
        pool = create_pool(PersistenceConfig(dsn=pg_dsn))
        await pool.open()
        try:
            repositories = RepositoryBundle(pool)
            terminal: str | None = None
            deadline = asyncio.get_running_loop().time() + OUTCOME_TIMEOUT_SECONDS
            while asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.5)
                incident = await repositories.incidents.find_by_external_event(
                    event.source_system, event.external_event_id
                )
                if incident is not None and incident.status in ("RESOLVED", "ESCALATED"):
                    terminal = str(incident.status)
                    break
            assert terminal == "RESOLVED", f"terminal={terminal}"
        finally:
            await pool.close()
    finally:
        returncode, output = _stop_pipeline(proc)

    assert returncode == 0, f"pipeline exited {returncode}: {output}"
    assert "audit pipeline started" in output
