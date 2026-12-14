"""Long-running NATS JetStream consumer process.

Delegates all business processing to ``itsm_agent.application.worker``;
this module owns only the process lifecycle, connection management, and
graceful shutdown.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import time
from datetime import UTC, datetime
from typing import Any

from nats.aio.client import Client as NatsClient

from itsm_agent.adapters.messaging.nats_bus import (
    JetStreamConsumer,
    JetStreamPublisher,
    MessagingConfig,
)
from itsm_agent.adapters.persistence.pool import PersistenceConfig, create_pool
from itsm_agent.adapters.persistence.repositories import RepositoryBundle
from itsm_agent.application.commands import WorkflowDeps
from itsm_agent.application.worker import consume_one
from itsm_agent.application.worker_deps import build_simulated_workflow_deps
from itsm_agent.observability.metrics import (
    observe_consumer_message,
    observe_workflow_duration,
)
from itsm_agent.observability.tracing import resolve_exporter_endpoint, setup_tracing

logger = logging.getLogger("itsm.worker")

#: Maps the consumer's outcome vocabulary onto the bounded metric vocabulary.
_OUTCOME_LABELS: dict[str, str] = {
    "processed": "processed",
    "duplicate": "duplicate",
    "retry": "redelivered",
    "poison": "poison",
    "dead_lettered": "dead_lettered",
}


def _env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None or value == "":
        raise RuntimeError(f"missing required env var: {name}")
    return value


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return int(raw)


class Worker:
    def __init__(
        self,
        *,
        pg_dsn: str,
        nats_url: str,
        concurrency: int = 4,
        shutdown_timeout: float = 30.0,
    ) -> None:
        self.pg_dsn = pg_dsn
        self.nats_url = nats_url
        self.concurrency = max(1, concurrency)
        self.shutdown_timeout = shutdown_timeout
        self._stop = asyncio.Event()
        self._inflight = 0
        self._inflight_lock = asyncio.Lock()
        self._nc: NatsClient | None = None
        self._consumer: JetStreamConsumer | None = None
        self._pool: Any = None
        self._repos: RepositoryBundle | None = None
        self._deps: WorkflowDeps | None = None

    async def start(self) -> None:
        # Configure tracing BEFORE the first span is created: the tracer
        # provider is a process-wide singleton, so the first caller decides
        # the exporter.
        setup_tracing(
            service_name="itsm-worker",
            exporter_endpoint=resolve_exporter_endpoint(),
        )
        # --- database -------------------------------------------------------
        self._pool = create_pool(PersistenceConfig(dsn=self.pg_dsn, min_size=1, max_size=10))
        await self._pool.open()
        from itsm_agent.adapters.persistence.privileges import verify_runtime_database

        await verify_runtime_database(self._pool)
        self._repos = RepositoryBundle(self._pool)

        # --- simulator-backed adapters (deterministic, simulated env) --------
        bundle = self._repos
        assert bundle is not None
        self._deps = build_simulated_workflow_deps(bundle)

        # --- NATS -----------------------------------------------------------
        mc = MessagingConfig(servers=(self.nats_url,), connect_timeout_seconds=5.0)
        # ensure stream exists BEFORE creating the durable consumer
        pub = JetStreamPublisher(mc)
        await pub.ensure_stream()
        await pub.close()
        self._consumer = JetStreamConsumer(mc)
        await self._consumer.ensure_consumer()
        logger.info("worker started: concurrency=%d", self.concurrency)

    def _observe_outcome(self, outcome: str, elapsed: float) -> None:
        """Record the bounded outcome of one consume-and-process cycle."""
        if outcome == "none":
            return
        label = _OUTCOME_LABELS.get(outcome, outcome)
        observe_consumer_message(label)
        observe_workflow_duration(label, elapsed)

    async def _handle(self, message: Any) -> None:
        assert self._consumer is not None
        assert self._repos is not None
        assert self._deps is not None
        async with self._inflight_lock:
            self._inflight += 1
        try:
            started = time.perf_counter()
            outcome = await consume_one(
                consumer=self._consumer,
                deps=self._deps,
                incidents=self._repos.incidents,
                workflow_states=self._repos.workflow_state,
                terminal_state=self._repos.terminal_state,
                clock_now=lambda: datetime.now(UTC),
                max_deliver=3,
                timeout_seconds=2.0,
            )
            self._observe_outcome(outcome, time.perf_counter() - started)
            logger.info("message outcome=%s", outcome)
        except Exception as exc:  # noqa: BLE001
            logger.exception("unhandled error processing message: %s", exc)
        finally:
            async with self._inflight_lock:
                self._inflight -= 1

    async def run(self) -> None:
        await self.start()
        assert self._consumer is not None
        assert self._repos is not None
        assert self._deps is not None
        sem = asyncio.Semaphore(self.concurrency)
        tasks: set[asyncio.Task[None]] = set()

        async def worker_loop() -> None:
            while not self._stop.is_set():
                async with sem:
                    if self._stop.is_set():
                        break
                    task = asyncio.create_task(self._handle(None))
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
                await asyncio.sleep(0.05)

        # Simpler: poll fetch in a loop with bounded concurrency
        async def loop() -> None:
            while not self._stop.is_set():
                try:
                    from typing import cast

                    _consumer = cast(JetStreamConsumer, self._consumer)
                    _deps = cast(WorkflowDeps, self._deps)
                    _repos = cast(RepositoryBundle, self._repos)
                    started = time.perf_counter()
                    outcome = await consume_one(
                        consumer=_consumer,
                        deps=_deps,
                        incidents=_repos.incidents,
                        workflow_states=_repos.workflow_state,
                        terminal_state=_repos.terminal_state,
                        clock_now=lambda: datetime.now(UTC),
                        max_deliver=3,
                        timeout_seconds=1.0,
                    )
                    self._observe_outcome(outcome, time.perf_counter() - started)
                    if outcome not in ("none",):
                        logger.info("message outcome=%s", outcome)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("consume error: %s", exc)
                    await asyncio.sleep(1.0)
                await asyncio.sleep(0.05)

        loop_task = asyncio.create_task(loop())
        await self._stop.wait()
        loop_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await loop_task
        # wait for in-flight
        if tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True), timeout=self.shutdown_timeout
                )
            except TimeoutError:
                logger.warning("shutdown timeout; %d tasks still in flight", len(tasks))

    async def stop(self) -> None:
        self._stop.set()
        if self._consumer is not None:
            await self._consumer.close()
        if self._pool is not None:
            await self._pool.close()
        logger.info("worker stopped")

    def request_stop(self) -> None:
        self._stop.set()


async def main() -> int:
    logging.basicConfig(level=os.environ.get("ITSM_LOG_LEVEL", "INFO"))
    try:
        pg_dsn = (
            os.environ.get("ITSM_POSTGRES_DSN")
            or os.environ.get("DATABASE_URL")
            or "postgresql://itsm:itsm@localhost:5432/itsm"
        )
        nats_url = (
            os.environ.get("ITSM_NATS_URL") or os.environ.get("NATS_URL") or "nats://localhost:4222"
        )
        if not pg_dsn or not nats_url:
            raise RuntimeError("missing database/nats url")
    except RuntimeError as exc:
        logger.error("startup config error: %s", exc)
        return 2
    concurrency = _int_env("ITSM_WORKER_CONCURRENCY", 4)
    shutdown_timeout = float(os.environ.get("ITSM_WORKER_SHUTDOWN_TIMEOUT", "30"))
    worker = Worker(
        pg_dsn=pg_dsn,
        nats_url=nats_url,
        concurrency=concurrency,
        shutdown_timeout=shutdown_timeout,
    )

    loop = asyncio.get_event_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, worker.request_stop)

    try:
        await worker.run()
    except Exception as exc:  # noqa: BLE001
        logger.exception("worker crashed: %s", exc)
        await worker.stop()
        return 1
    await worker.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
