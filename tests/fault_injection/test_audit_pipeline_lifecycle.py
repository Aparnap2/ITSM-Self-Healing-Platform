"""H4: the container-managed pipeline survives a restart without resetting
delivery state.

The pipeline runs as a Compose service, so restarts are normal operation. A
restart must **bind** the existing durable consumer, not delete and recreate
it. On a work-queue stream an unacknowledged message survives either way (it
is only deleted on ack), so the property that actually distinguishes bind from
recreate is the **delivery-attempt counter**: recreating the durable resets it
to 1, which lets a poison message be retried forever across restarts and
defeats ``max_deliver``.

This test accumulates attempts, restarts without acknowledging, and asserts
the redelivery continues the count. It is red against a startup that recreates
the durable consumer.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from typing import Any
from uuid import uuid4

import nats
import pytest

from itsm_agent.adapters.messaging.nats_bus import (
    EVENT_STREAM,
    JetStreamConsumer,
    JetStreamPublisher,
    MessagingConfig,
)

pytestmark = [pytest.mark.integration, pytest.mark.fault_injection]


async def _reset_event_stream(nats_url: str) -> None:
    """Delete leftover consumers and messages.

    ``ITSM_EVENTS`` is a work-queue stream, so it may hold only one consumer
    per (non-overlapping) subject filter. Earlier tests leave the durable
    ``itsm-workflow`` behind; binding it would give this test whatever
    ``ack_wait`` that consumer was created with. Reset to a known state.
    """
    client = await nats.connect(servers=[nats_url], connect_timeout=2)
    try:
        js = client.jetstream()
        with contextlib.suppress(Exception):
            for consumer in await js.consumers_info(EVENT_STREAM):
                await js.delete_consumer(EVENT_STREAM, consumer.name)
        # The caller ensures the stream exists before purging.
        await js.purge_stream(EVENT_STREAM)
    finally:
        await client.drain()


async def _fetch_until(
    consumer: JetStreamConsumer,
    *,
    deadline_seconds: float,
) -> Any:
    """Bounded poll loop; no fixed sleeps beyond the broker ack-wait."""
    deadline = time.monotonic() + deadline_seconds
    while time.monotonic() < deadline:
        messages = await consumer.fetch(timeout_seconds=0.5, batch=1)
        if messages:
            return messages[0]
        await asyncio.sleep(0.05)
    return None


async def test_restart_preserves_delivery_attempt_history(nats_url: str) -> None:
    # A unique durable keeps the test hermetic: a durable left behind by an
    # earlier test would be *bound* (with its own ack_wait and attempt count)
    # instead of created with the policy this test needs.
    durable = f"itsm-h4-restart-{uuid4().hex}"
    config = MessagingConfig(
        servers=(nats_url,),
        connect_timeout_seconds=2.0,
        ack_wait_seconds=1.0,
        durable_name=durable,
    )

    publisher = JetStreamPublisher(config)
    await publisher.ensure_stream()
    await _reset_event_stream(nats_url)
    payload = b'{"event_id": "evt-restart", "source": "cloudtrail"}'
    await publisher.publish("itsm.events.cloudtrail.AccessDenied", payload)
    await publisher.close()

    # --- process 1: one failed attempt, then a second attempt left unacked --
    first = JetStreamConsumer(config)
    await first.ensure_consumer()
    attempt_one = await _fetch_until(first, deadline_seconds=5.0)
    assert attempt_one is not None, "the pipeline never received the published event"
    assert attempt_one.delivery_attempt == 1

    await first.nak(attempt_one, delay_seconds=0.0)
    attempt_two = await _fetch_until(first, deadline_seconds=5.0)
    assert attempt_two is not None
    assert attempt_two.delivery_attempt == 2
    await first.close()  # no ack: crash-before-ack window

    # --- process 2: bind the existing durable, do not recreate it ----------
    second = JetStreamConsumer(config)
    await second.ensure_consumer()
    try:
        redelivered = await _fetch_until(second, deadline_seconds=15.0)
        assert redelivered is not None, "the unacknowledged message was lost on restart"
        assert redelivered.payload == payload
        assert redelivered.delivery_attempt > attempt_two.delivery_attempt, (
            "restart recreated the durable consumer: delivery attempts reset to "
            f"{redelivered.delivery_attempt} after {attempt_two.delivery_attempt} before restart"
        )
        await second.ack(redelivered)
    finally:
        await second.close()
        await _delete_consumer(nats_url, durable)


async def _delete_consumer(nats_url: str, durable: str) -> None:
    client = await nats.connect(servers=[nats_url], connect_timeout=2)
    try:
        with contextlib.suppress(Exception):
            await client.jetstream().delete_consumer(EVENT_STREAM, durable)
    finally:
        await client.drain()
