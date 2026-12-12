"""Single-durable audit pipeline: detection **and** remediation in one service.

Why one consumer instead of two containers
------------------------------------------
``ITSM_EVENTS`` is a JetStream **work-queue** stream. NATS permits only one
consumer per subject on a work-queue stream (consumer subject filters must not
overlap), and each message is deleted after it is acknowledged. The detection
pipeline and the remediation pipeline therefore cannot own separate consumers
on ``itsm.events.>``: a second consumer is rejected, and reusing the same
durable consumer from two processes makes them split the stream and
dead-letter each other's messages (the remediation handler treats anything
that is not ``IncidentCreated`` as poison).

This module owns the one durable consumer (``itsm-workflow``) and routes each
message by its relay envelope ``event_type``:

* ``IncidentCreated`` -> the remediation workflow (``application.worker``);
* anything else      -> the detection pipeline (``application.audit_consumer``).

Both handlers are idempotent and acknowledge only after their durable work
commits, so a crash between processing and ack is redelivered without a
duplicate side effect, and a restart binds to the existing durable consumer
instead of resetting its delivery state.

Safety properties
-----------------
* **Startup fails closed.** The runtime database role is checked with
  ``verify_runtime_database`` before any message is consumed; a role that can
  bypass row-level security aborts the start (exit code 2).
* **The investigation stage stays optional and bounded.** It is off unless
  explicitly enabled *and* a model is configured; enabling it without a model
  is a startup error, not a silently degraded stage.
* **Graceful shutdown finishes in-flight work.** A signal stops the poll loop
  after the current message is handled (and acknowledged), then resources are
  closed within a bounded timeout.
* **Unexpected dispatcher failures are bounded.** A message that cannot be
  routed or handled is redelivered while attempts remain and dead-lettered
  once the cap is reached; it is never silently dropped or silently resolved.

Exit codes: ``0`` clean shutdown, ``1`` unexpected crash, ``2`` configuration
or startup-safety error.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import signal
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool

from itsm_agent.adapters.messaging.nats_bus import (
    EVENT_SUBJECT_PREFIX,
    JetStreamConsumer,
    JetStreamPublisher,
    MessagingConfig,
)
from itsm_agent.adapters.persistence.pool import PersistenceConfig, create_pool
from itsm_agent.adapters.persistence.privileges import (
    DatabaseSafetyError,
    verify_runtime_database,
)
from itsm_agent.adapters.persistence.repositories import (
    PsycopgFindingRepository,
    PsycopgProcessingRecordRepository,
    RepositoryBundle,
)
from itsm_agent.application.audit_consumer import handle_source_message
from itsm_agent.application.commands import WorkflowDeps
from itsm_agent.application.worker import handle_incident_message
from itsm_agent.application.worker_deps import build_simulated_workflow_deps
from itsm_agent.config import ConfigError
from itsm_agent.observability.metrics import (
    observe_audit_event,
    observe_batch_processing,
    observe_consumer_message,
    observe_workflow_duration,
)
from itsm_agent.observability.tracing import resolve_exporter_endpoint, setup_tracing
from itsm_agent.ports.event_bus import ConsumedMessage
from itsm_agent.workers.audit_consumer import (
    AuditConsumerConfig,
    InstrumentedFindingRepository,
    build_investigation_service,
)

logger = logging.getLogger("itsm.audit_pipeline")

#: Bounded redelivery caps. Detection tolerates one more attempt than
#: remediation because a source event may legitimately hit a concurrent
#: processing row; the remediation workflow commits terminal state early.
SOURCE_MAX_DELIVER = 5
INCIDENT_MAX_DELIVER = 3

#: The only event type routed to the remediation workflow. Everything else is
#: a source event for deterministic detection (including unknown sources,
#: which produce a coverage-gap finding rather than a dead letter).
INCIDENT_EVENT_TYPE = "IncidentCreated"

Route = Literal["incident", "source"]

_ACCEPTED_OUTCOMES = frozenset({"processed", "duplicate", "retry", "poison", "dead_lettered"})


@dataclass(frozen=True)
class PipelineContext:
    """Everything one dispatched message needs; built once at startup."""

    pool: AsyncConnectionPool[AsyncConnection]
    repositories: RepositoryBundle
    findings_repo: PsycopgFindingRepository
    processing_repo: PsycopgProcessingRecordRepository
    workflow_deps: WorkflowDeps
    covered_sources: frozenset[str]
    clock: Callable[[], datetime]
    investigation_enabled: bool
    investigation_service: Any | None


def route_event_type(event_type: str | None, subject: str) -> Route:
    """Decide the pipeline for one message. Deterministic, no I/O.

    The outbox relay always writes ``event_type`` into the envelope and
    mirrors it into the subject as ``itsm.events.<event_type>``. The subject
    is the fallback when an older envelope omits the field. An unknown or
    missing type is a source event: detection turns it into a coverage-gap
    finding, which is visible to a reviewer, instead of a silent drop.
    """
    resolved = event_type
    if not resolved and subject.startswith(EVENT_SUBJECT_PREFIX):
        resolved = subject[len(EVENT_SUBJECT_PREFIX) :]
    return "incident" if resolved == INCIDENT_EVENT_TYPE else "source"


def _decode_envelope(message: ConsumedMessage) -> dict[str, Any]:
    raw = json.loads(message.payload.decode("utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("envelope must be a JSON object")
    return raw


async def dispatch_message(
    *,
    consumer: JetStreamConsumer,
    message: ConsumedMessage,
    context: PipelineContext,
) -> str:
    """Route one already-fetched message to its handler.

    Invalid envelopes are dead-lettered here, before routing, so neither
    handler has to guess at a shape it cannot parse. Handler-level success,
    retry and dead-letter semantics are unchanged.
    """
    try:
        envelope = _decode_envelope(message)
    except Exception as exc:  # noqa: BLE001 - poison message path
        logger.warning("poison message on %s: %s", message.subject, exc)
        await consumer.dead_letter(message, error=f"invalid envelope: {exc}", reason="poison")
        return "poison"

    event_type = envelope.get("event_type")
    route = route_event_type(
        event_type if isinstance(event_type, str) else None,
        message.subject,
    )

    if route == "incident":
        return await handle_incident_message(
            consumer=consumer,
            message=message,
            deps=context.workflow_deps,
            incidents=context.repositories.incidents,
            workflow_states=context.repositories.workflow_state,
            terminal_state=context.repositories.terminal_state,
            clock_now=context.clock,
            max_deliver=INCIDENT_MAX_DELIVER,
        )

    return await handle_source_message(
        consumer=consumer,
        message=message,
        pool=context.pool,
        findings_repo=context.findings_repo,
        processing_repo=context.processing_repo,
        covered_sources=context.covered_sources,
        clock_now=context.clock,
        investigation_enabled=context.investigation_enabled,
        investigation_service=context.investigation_service,
        max_deliver=SOURCE_MAX_DELIVER,
    )


def _observe(route: Route, outcome: str, elapsed: float) -> None:
    if outcome == "none" or outcome not in _ACCEPTED_OUTCOMES:
        return
    observe_consumer_message(outcome if outcome != "retry" else "redelivered")
    if route == "incident":
        observe_workflow_duration(outcome, elapsed)
    else:
        observe_audit_event(outcome)
        observe_batch_processing(outcome, elapsed)


async def run_loop(
    *,
    consumer: JetStreamConsumer,
    context: PipelineContext,
    stop: asyncio.Event,
    fetch_timeout_seconds: float = 1.0,
    poll_interval_seconds: float = 0.05,
) -> None:
    """Poll, route and handle one message at a time until ``stop`` is set.

    The handler is awaited inline, so a signal that arrives mid-message stops
    the loop only *after* that message is handled and acknowledged. That is
    the graceful-shutdown contract: no in-flight work is cancelled, and no
    message is acknowledged before its durable work commits.
    """
    while not stop.is_set():
        started = time.perf_counter()
        try:
            messages = await consumer.fetch(
                timeout_seconds=fetch_timeout_seconds,
                batch=1,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - broker hiccup: bounded retry
            logger.warning("fetch failed: %s", exc)
            await asyncio.sleep(poll_interval_seconds)
            continue

        if not messages:
            await asyncio.sleep(poll_interval_seconds)
            continue

        message = messages[0]
        route = route_event_type(None, message.subject)
        try:
            outcome = await dispatch_message(
                consumer=consumer,
                message=message,
                context=context,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - dispatcher bug or unexpected handler error
            # Handlers own their own bounded retry. Reaching here means the
            # message could not be routed or a handler raised unexpectedly:
            # retry within the cap, then dead-letter. Never drop silently and
            # never acknowledge a message whose work did not commit.
            logger.exception("dispatcher failure on %s: %s", message.subject, exc)
            cap = INCIDENT_MAX_DELIVER if route == "incident" else SOURCE_MAX_DELIVER
            if message.delivery_attempt >= cap:
                await consumer.dead_letter(
                    message,
                    error=f"dispatcher error: {exc}",
                    reason="dispatcher_error",
                )
                outcome = "dead_lettered"
            else:
                await consumer.nak(message, delay_seconds=0.5)
                outcome = "retry"

        _observe(route, outcome, time.perf_counter() - started)
        if outcome != "none":
            logger.info(
                "message subject=%s route=%s outcome=%s",
                message.subject,
                route,
                outcome,
            )

        if stop.is_set():
            break
        await asyncio.sleep(poll_interval_seconds)


async def serve(config: AuditConsumerConfig) -> None:
    setup_tracing(
        service_name="itsm-audit-pipeline",
        exporter_endpoint=resolve_exporter_endpoint(),
    )
    pool = create_pool(PersistenceConfig(dsn=config.dsn))
    await pool.open()
    await pool.wait()
    consumer: JetStreamConsumer | None = None
    publisher: JetStreamPublisher | None = None
    model: Any | None = None
    try:
        await verify_runtime_database(pool)

        repositories = RepositoryBundle(pool)
        findings_repo = InstrumentedFindingRepository(pool, repositories.tenant_id)
        investigation_service, model = build_investigation_service(
            repositories=repositories,
            config=config,
        )
        context = PipelineContext(
            pool=pool,
            repositories=repositories,
            findings_repo=findings_repo,
            processing_repo=repositories.processing_records,
            workflow_deps=build_simulated_workflow_deps(repositories),
            covered_sources=frozenset(config.covered_sources),
            clock=lambda: datetime.now(tz=UTC),
            investigation_enabled=config.investigation_enabled,
            investigation_service=investigation_service,
        )

        messaging = MessagingConfig(servers=(config.nats_url,), connect_timeout_seconds=5.0)
        publisher = JetStreamPublisher(messaging)
        await publisher.ensure_stream()
        await publisher.close()
        publisher = None
        consumer = JetStreamConsumer(messaging)
        await consumer.ensure_consumer()

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, stop.set)

        logger.info(
            "audit pipeline started (investigation=%s covered_sources=%d)",
            config.investigation_enabled,
            len(config.covered_sources),
        )
        await run_loop(
            consumer=consumer,
            context=context,
            stop=stop,
            fetch_timeout_seconds=config.fetch_timeout_seconds,
            poll_interval_seconds=config.poll_interval_seconds,
        )
        logger.info("audit pipeline stopped")
    finally:
        await _shutdown(
            consumer=consumer,
            publisher=publisher,
            model=model,
            pool=pool,
            timeout_seconds=config.shutdown_timeout_seconds,
        )


async def _shutdown(
    *,
    consumer: JetStreamConsumer | None,
    publisher: JetStreamPublisher | None,
    model: Any | None,
    pool: AsyncConnectionPool[AsyncConnection],
    timeout_seconds: float,
) -> None:
    try:
        await asyncio.wait_for(
            _close_all(consumer=consumer, publisher=publisher, model=model, pool=pool),
            timeout=timeout_seconds,
        )
    except TimeoutError:
        logger.warning("shutdown timeout exceeded after %.0fs; forcing close", timeout_seconds)


async def _close_all(
    *,
    consumer: JetStreamConsumer | None,
    publisher: JetStreamPublisher | None,
    model: Any | None,
    pool: AsyncConnectionPool[AsyncConnection],
) -> None:
    if consumer is not None:
        await consumer.close()
    if publisher is not None:
        await publisher.close()
    if model is not None and hasattr(model, "aclose"):
        await model.aclose()
    await pool.close()


def main() -> int:
    logging.basicConfig(level=os.environ.get("ITSM_LOG_LEVEL", "INFO"))
    try:
        config = AuditConsumerConfig.from_env()
    except ConfigError as exc:
        logger.error("startup config error: %s", exc)
        return 2
    try:
        asyncio.run(serve(config))
    except DatabaseSafetyError as exc:
        logger.error("startup config error: %s", exc)
        return 2
    except KeyboardInterrupt:
        return 0
    except Exception:  # noqa: BLE001 - process boundary: log and exit non-zero
        logger.exception("audit pipeline crashed")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
