"""Unit tests for the single-durable audit pipeline dispatcher (H4).

These tests pin the routing decision and the shutdown/retry contract without a
broker or a database:

* ``IncidentCreated`` goes to the remediation workflow, everything else goes
  to deterministic detection (an unknown source must become a coverage-gap
  finding, never a silent drop);
* an unparseable envelope is dead-lettered as poison;
* an unexpected dispatcher failure is retried while attempts remain and
  dead-lettered once the cap is reached;
* a stop request that arrives mid-message does not cancel the in-flight
  message: it is handled and acknowledged first.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast

import pytest

from itsm_agent.adapters.messaging.nats_bus import JetStreamConsumer
from itsm_agent.ports.event_bus import ConsumedMessage
from itsm_agent.workers import audit_pipeline

pytestmark = pytest.mark.unit


def _message(
    *,
    event_type: str | None = "cloudtrail.AccessDenied",
    subject: str | None = None,
    payload: bytes | None = None,
    delivery_attempt: int = 1,
) -> ConsumedMessage:
    if payload is None:
        envelope: dict[str, Any] = {"payload": {"event_id": "evt-1"}}
        if event_type is not None:
            envelope["event_type"] = event_type
        payload = json.dumps(envelope).encode()
    if subject is None:
        subject = f"itsm.events.{event_type or 'unknown'}"
    return ConsumedMessage(
        subject=subject,
        payload=payload,
        headers=None,
        delivery_attempt=delivery_attempt,
        stream_sequence=1,
    )


def _context(**overrides: Any) -> audit_pipeline.PipelineContext:
    values: dict[str, Any] = {
        "pool": cast(Any, object()),
        "repositories": cast(
            Any,
            SimpleNamespace(incidents=None, workflow_state=None, terminal_state=None),
        ),
        "findings_repo": cast(Any, object()),
        "processing_repo": cast(Any, object()),
        "workflow_deps": cast(Any, object()),
        "covered_sources": frozenset({"cloudtrail"}),
        "clock": lambda: datetime.now(tz=UTC),
        "investigation_enabled": False,
        "investigation_service": None,
    }
    values.update(overrides)
    return audit_pipeline.PipelineContext(**values)


class FakeConsumer:
    """Minimal pull-consumer double that records terminal actions."""

    def __init__(
        self,
        batches: list[list[ConsumedMessage]],
        *,
        on_nak: Any = None,
        on_dead_letter: Any = None,
    ) -> None:
        self._batches = list(batches)
        self.acked: list[ConsumedMessage] = []
        self.naked: list[ConsumedMessage] = []
        self.dead: list[tuple[ConsumedMessage, str]] = []
        self._on_nak = on_nak
        self._on_dead_letter = on_dead_letter

    async def fetch(self, *, timeout_seconds: float, batch: int = 1) -> list[ConsumedMessage]:
        if not self._batches:
            return []
        return self._batches.pop(0)

    async def ack(self, message: ConsumedMessage) -> None:
        self.acked.append(message)

    async def nak(self, message: ConsumedMessage, *, delay_seconds: float = 0.0) -> None:
        self.naked.append(message)
        if self._on_nak is not None:
            self._on_nak()

    async def dead_letter(
        self,
        message: ConsumedMessage,
        *,
        error: str,
        reason: str = "redelivery_exhausted",
    ) -> None:
        self.dead.append((message, reason))
        if self._on_dead_letter is not None:
            self._on_dead_letter()


def _as_consumer(fake: FakeConsumer) -> JetStreamConsumer:
    return cast(JetStreamConsumer, fake)


@pytest.mark.parametrize(
    ("event_type", "subject", "expected"),
    [
        ("IncidentCreated", "itsm.events.IncidentCreated", "incident"),
        ("cloudtrail.AccessDenied", "itsm.events.cloudtrail.AccessDenied", "source"),
        (None, "itsm.events.IncidentCreated", "incident"),
        (None, "itsm.events.github.push_protection", "source"),
        (None, "not-our-prefix", "source"),
        ("", "itsm.events.IncidentCreated", "incident"),
    ],
)
def test_route_event_type(event_type: str | None, subject: str, expected: str) -> None:
    assert audit_pipeline.route_event_type(event_type, subject) == expected


async def test_dispatch_routes_incident_envelope_to_remediation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    async def fake_incident(**kwargs: Any) -> str:
        calls.append("incident")
        await kwargs["consumer"].ack(kwargs["message"])
        return "processed"

    async def fake_source(**kwargs: Any) -> str:
        calls.append("source")
        return "processed"

    monkeypatch.setattr(audit_pipeline, "handle_incident_message", fake_incident)
    monkeypatch.setattr(audit_pipeline, "handle_source_message", fake_source)

    consumer = FakeConsumer([])
    message = _message(event_type="IncidentCreated")
    outcome = await audit_pipeline.dispatch_message(
        consumer=_as_consumer(consumer),
        message=message,
        context=_context(),
    )

    assert outcome == "processed"
    assert calls == ["incident"]
    assert consumer.acked == [message]


async def test_dispatch_routes_unknown_source_to_detection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str]] = []

    async def fake_incident(**kwargs: Any) -> str:
        calls.append(("incident", kwargs["message"].subject))
        return "processed"

    async def fake_source(**kwargs: Any) -> str:
        calls.append(("source", kwargs["message"].subject))
        return "processed"

    monkeypatch.setattr(audit_pipeline, "handle_incident_message", fake_incident)
    monkeypatch.setattr(audit_pipeline, "handle_source_message", fake_source)

    message = _message(event_type="totally-unknown-source")
    outcome = await audit_pipeline.dispatch_message(
        consumer=_as_consumer(FakeConsumer([])),
        message=message,
        context=_context(),
    )

    assert outcome == "processed"
    # An unknown source is detection's coverage-gap path, not a dead letter.
    assert calls == [("source", "itsm.events.totally-unknown-source")]


async def test_dispatch_dead_letters_an_unparseable_envelope() -> None:
    consumer = FakeConsumer([])
    message = _message(payload=b"not json", event_type=None, subject="itsm.events.broken")

    outcome = await audit_pipeline.dispatch_message(
        consumer=_as_consumer(consumer),
        message=message,
        context=_context(),
    )

    assert outcome == "poison"
    assert len(consumer.dead) == 1
    assert consumer.dead[0][1] == "poison"
    assert consumer.acked == []


async def test_run_loop_naks_an_unexpected_failure_below_the_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    message = _message(delivery_attempt=1)

    async def boom(**kwargs: Any) -> str:
        raise RuntimeError("dispatcher bug")

    monkeypatch.setattr(audit_pipeline, "dispatch_message", boom)

    stop = asyncio.Event()
    consumer = FakeConsumer([[message]], on_nak=stop.set)
    await audit_pipeline.run_loop(
        consumer=_as_consumer(consumer),
        context=_context(),
        stop=stop,
        poll_interval_seconds=0.0,
    )

    assert consumer.naked == [message]
    assert consumer.dead == []


async def test_run_loop_dead_letters_at_the_retry_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    message = _message(delivery_attempt=audit_pipeline.SOURCE_MAX_DELIVER)

    async def boom(**kwargs: Any) -> str:
        raise RuntimeError("dispatcher bug")

    monkeypatch.setattr(audit_pipeline, "dispatch_message", boom)

    stop = asyncio.Event()
    consumer = FakeConsumer([[message]], on_dead_letter=stop.set)
    await audit_pipeline.run_loop(
        consumer=_as_consumer(consumer),
        context=_context(),
        stop=stop,
        poll_interval_seconds=0.0,
    )

    assert consumer.dead and consumer.dead[0][1] == "dispatcher_error"
    assert consumer.acked == []


async def test_stop_mid_message_finishes_and_acks_the_inflight_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    message = _message()
    started = asyncio.Event()
    release = asyncio.Event()
    stop = asyncio.Event()

    async def slow_dispatch(**kwargs: Any) -> str:
        started.set()
        await release.wait()
        await kwargs["consumer"].ack(kwargs["message"])
        return "processed"

    monkeypatch.setattr(audit_pipeline, "dispatch_message", slow_dispatch)

    consumer = FakeConsumer([[message]])
    task = asyncio.create_task(
        audit_pipeline.run_loop(
            consumer=_as_consumer(consumer),
            context=_context(),
            stop=stop,
            poll_interval_seconds=0.0,
        )
    )
    await started.wait()
    # A shutdown signal lands while the handler is in flight.
    stop.set()
    release.set()
    await asyncio.wait_for(task, timeout=5.0)

    assert consumer.acked == [message]
    assert consumer.naked == []
    assert consumer.dead == []
