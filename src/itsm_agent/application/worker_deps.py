"""Simulator-backed workflow dependencies.

The remediation workflow runs against simulated infrastructure: the model
proposes, the executor mutates a deterministic in-memory simulator, and the
independent verifier reads the simulator back. Nothing here talks to a real
provider, so the dependency bundle is safe to build in tests, in the worker
process, and in the container-managed audit pipeline.

Keeping the construction in one module matters: two entrypoints (the
standalone remediation ``workers.consumer`` and the single-durable dispatcher
``workers.audit_pipeline``) must not drift into running different simulated
infrastructure or different execution limits.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from itsm_agent.adapters.persistence.audit_port import PsycopgAuditPort
from itsm_agent.adapters.persistence.repositories import RepositoryBundle
from itsm_agent.adapters.persistence.workflow_intents import WorkflowIntentStore
from itsm_agent.application.commands import (
    DiagnosticsPort,
    ExecutionLimits,
    ExecutorPort,
    ReconcilerPort,
    VerifierPort,
    WorkflowDeps,
)
from itsm_agent.domain.events import (
    DiagnosticObservation,
    ToolResult,
    VerificationResult,
)
from itsm_agent.domain.policies import default_policy_snapshot
from itsm_agent.ports.model import ModelPort, TriageOutput
from itsm_agent.simulators.infrastructure.reconciler import InfrastructureReconciler
from itsm_agent.simulators.infrastructure.simulator import InfrastructureSimulator
from itsm_agent.simulators.infrastructure.verifier import IndependentVerifier

#: Services pre-seeded in the deterministic simulator. A workflow can only
#: remediate a service the simulator knows about; an unknown service is a
#: policy/invariant failure, not an implicit create.
SEEDED_SERVICES: tuple[str, ...] = ("payments-api", "checkout-api", "search-api")


class SimExecutor(ExecutorPort):
    def __init__(self, simulator: InfrastructureSimulator) -> None:
        self._simulator = simulator

    async def execute(self, proposal: Any, idempotency_key: str) -> Any:
        service = getattr(proposal, "service_name", "payments-api")
        environment = getattr(proposal, "environment", "test")
        result = self._simulator.restart_service(
            service_name=service,
            environment=environment,
            idempotency_key=idempotency_key,
        )
        return ToolResult(
            action_attempt_id=uuid4(),
            idempotency_key=idempotency_key,
            status=result.status,
            result_code=result.result_code,
            summary="ok",
            observed_at=datetime.now(UTC),
            evidence_ids=[],
        )


class SimVerifier(VerifierPort):
    def __init__(self, simulator: InfrastructureSimulator) -> None:
        self._simulator = simulator
        self._verifier = IndependentVerifier(simulator)

    async def verify(self, incident_id: Any, action_attempt_id: Any) -> Any:
        observation = self._verifier.verify(
            service_name="payments-api",
            environment="test",
            predicate="service_healthy",
        )
        return VerificationResult(
            verification_id=uuid4(),
            incident_id=incident_id,
            action_attempt_id=action_attempt_id,
            predicate="service_healthy",
            passed=observation.passed,
            observed_state=observation.observed_state,
            evidence_id=uuid4(),
            verified_at=datetime.now(UTC),
            verifier_version=observation.verifier_version,
        )


class SimReconciler(ReconcilerPort):
    def __init__(self, simulator: InfrastructureSimulator) -> None:
        self._reconciler = InfrastructureReconciler(simulator)

    async def reconcile(
        self, proposal: Any, *, idempotency_key: str, action_attempt_id: Any
    ) -> Any:
        return self._reconciler.reconcile(
            proposal,
            idempotency_key=idempotency_key,
            action_attempt_id=action_attempt_id,
        )


class FakeDiagnostics(DiagnosticsPort):
    async def collect(self, incident: Any, max_calls: int) -> list[Any]:
        return [
            DiagnosticObservation(
                evidence_id=uuid4(),
                source="sim",
                kind="HEALTH_CHECK",
                observed_at=datetime.now(UTC),
                content_hash="0" * 64,
                sanitized_summary="unhealthy",
                structured_facts={"healthy": False},
                trust_level="SIMULATOR_OBSERVATION",
            )
        ]


class FakeModel(ModelPort):
    async def triage(self, request: Any) -> TriageOutput:
        return TriageOutput(
            category="SERVICE_UNHEALTHY",
            suspected_failure_class="PROCESS_DOWN",
            urgency="HIGH",
            confidence=0.9,
            rationale="simulated triage",
        )


class FakeApprovals:
    """No approval source in the simulated environment.

    Requesting an approval is a workflow bug here, not a degraded path: the
    simulated policy never requires human authorization for the seeded
    actions, so a request means the policy snapshot or the proposal changed
    unexpectedly. Failing loudly keeps that visible.
    """

    async def create_request(
        self,
        incident_id: Any,
        workflow_id: Any,
        proposal_hash: str,
        action_type: str,
        resource_id: str,
        parameters_hash: str,
        requested_at: datetime,
        expires_at: datetime,
    ) -> Any:
        raise RuntimeError("approval not expected in test env")

    async def get_decision(self, approval_id: Any) -> None:
        return None


class FakeClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


def seed_simulator(*, seed: int | None = None) -> InfrastructureSimulator:
    """Build the deterministic simulator with the services a workflow needs."""
    resolved = seed if seed is not None else int(os.environ.get("ITSM_SIMULATOR_SEED", "42"))
    simulator = InfrastructureSimulator(seed=resolved)
    for service in SEEDED_SERVICES:
        simulator.seed_service(
            service_name=service,
            environment="test",
            status="DOWN",
            restart_count=0,
        )
    return simulator


def build_simulated_workflow_deps(
    bundle: RepositoryBundle,
    *,
    simulator: InfrastructureSimulator | None = None,
) -> WorkflowDeps:
    """Build the complete, offline workflow dependency bundle."""
    resolved = simulator if simulator is not None else seed_simulator()
    return WorkflowDeps(
        model=FakeModel(),
        diagnostics=FakeDiagnostics(),
        executor=SimExecutor(resolved),
        verifier=SimVerifier(resolved),
        reconciler=SimReconciler(resolved),
        intents=WorkflowIntentStore(bundle.action_intents),
        approvals=FakeApprovals(),
        audit=PsycopgAuditPort(bundle.audit),
        clock=FakeClock(),
        limits=ExecutionLimits(),
        policy_snapshot=default_policy_snapshot(),
    )
