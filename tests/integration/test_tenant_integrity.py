"""H3: tenant integrity is enforced by PostgreSQL, not by application filters.

The tests connect as the migration-issued constrained runtime role
(``itsm_app``: NOSUPERUSER / NOBYPASSRLS) for every cross-tenant attempt, so a
superuser connection cannot mask a foreign-key or row-security failure. Fixtures
are seeded through the administration connection; every tenant id is generated
per test and never reused.

Covered acceptance items:

* TENANT-001 -- a cross-tenant finding reference is rejected by a composite FK
  (``finding_transitions`` is the table that was missing one).
* TENANT-002 -- RLS is ENABLED and FORCED on every tenant-owned table.
* TENANT-003 -- ``evidence_references.access_fact_id`` is tenant-bound.
* TENANT-004 -- ``evidence_references.source_event_id`` references
  ``source_events`` and is tenant-bound.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest
from psycopg import AsyncConnection, errors

from itsm_agent.adapters.persistence.privileges import (
    TENANT_RLS_TABLES,
    assert_runtime_database_safety,
)

pytestmark = [pytest.mark.integration, pytest.mark.security]

_ZERO_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class _Seed:
    """Two fully isolated tenant scopes for cross-tenant attempts."""

    tenant_a: uuid.UUID
    tenant_b: uuid.UUID
    finding_a: uuid.UUID
    finding_b: uuid.UUID
    event_a: uuid.UUID
    event_b: uuid.UUID
    fact_a: uuid.UUID
    fact_b: uuid.UUID


async def _seed(pg_dsn: str) -> _Seed:
    """Seed an event, access fact, and finding for two distinct tenants."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    event_a, event_b = uuid.uuid4(), uuid.uuid4()
    fact_a, fact_b = uuid.uuid4(), uuid.uuid4()
    finding_a, finding_b = uuid.uuid4(), uuid.uuid4()
    now = datetime.now(UTC)

    async with await AsyncConnection.connect(pg_dsn, autocommit=True) as conn:
        for tenant, event in ((tenant_a, event_a), (tenant_b, event_b)):
            await conn.execute(
                """
                INSERT INTO source_events (
                    id, tenant_id, source, idempotency_key,
                    canonical_schema_version, event_type, event_category,
                    event_time, observed_at, action, payload_hash
                ) VALUES (%s, %s, 'cloudtrail', %s, '1.0', 'AssumeRole', 'auth',
                          %s, %s, 'sts:AssumeRole', %s)
                """,
                (event, tenant, f"h3-key-{event}", now, now, _ZERO_HASH),
            )

        for tenant, event, fact in (
            (tenant_a, event_a, fact_a),
            (tenant_b, event_b, fact_b),
        ):
            await conn.execute(
                """
                INSERT INTO access_facts (
                    id, tenant_id, source_event_id, principal_id, action,
                    observed_at, fact_hash
                ) VALUES (%s, %s, %s, 'principal', 'sts:AssumeRole', %s, %s)
                """,
                (fact, tenant, event, now, f"h3-fact-{fact}"),
            )

        for tenant, finding, label in (
            (tenant_a, finding_a, "a"),
            (tenant_b, finding_b, "b"),
        ):
            await conn.execute(
                """
                INSERT INTO findings (
                    id, tenant_id, finding_type, severity, status, title,
                    description, rule_version, risk_score, outcome
                ) VALUES (%s, %s, 'PRIVILEGE_ESCALATION', 'P2', 'OPEN', %s,
                          'h3 tenant integrity fixture', 'rule-v1', 60, 'VIOLATION')
                """,
                (finding, tenant, f"h3-{label}-{tenant}"),
            )

    return _Seed(
        tenant_a=tenant_a,
        tenant_b=tenant_b,
        finding_a=finding_a,
        finding_b=finding_b,
        event_a=event_a,
        event_b=event_b,
        fact_a=fact_a,
        fact_b=fact_b,
    )


async def _insert_as_tenant(
    dsn: str,
    tenant: uuid.UUID,
    statement: str,
    params: tuple[object, ...],
) -> None:
    """Execute one write inside a transaction-local tenant context."""
    async with await AsyncConnection.connect(dsn) as conn, conn.transaction():
        await conn.execute("SELECT set_config('itsm.tenant_id', %s, true)", (str(tenant),))
        await conn.execute(statement, params)


def _evidence_reference_statement() -> str:
    return """
        INSERT INTO evidence_references (
            id, tenant_id, finding_id, source_event_id, access_fact_id,
            content_hash, excerpt, trust_level, collected_at
        ) VALUES (%s, %s, %s, %s, %s, %s, 'h3 fixture', 'SIMULATOR_OBSERVATION', now())
    """


def _finding_transition_statement() -> str:
    return """
        INSERT INTO finding_transitions (
            id, tenant_id, finding_id, from_status, to_status,
            actor_id, verifier_id, reason
        ) VALUES (%s, %s, %s, 'OPEN', 'ACKNOWLEDGED', 'actor', NULL, 'h3 fixture')
    """


async def test_all_tenant_owned_tables_have_rls_enabled_and_forced(pg_dsn: str) -> None:
    """TENANT-002: inspect the catalog directly, not the repository filters."""
    async with await AsyncConnection.connect(pg_dsn) as conn:
        rows = await (
            await conn.execute(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                  FROM pg_class c
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'public'
                   AND c.relkind = 'r'
                   AND c.relname = ANY(%s)
                """,
                (list(TENANT_RLS_TABLES),),
            )
        ).fetchall()

    observed = {str(row[0]): (bool(row[1]), bool(row[2])) for row in rows}
    missing = [table for table in TENANT_RLS_TABLES if table not in observed]
    not_enabled = [
        table for table in TENANT_RLS_TABLES if not observed.get(table, (False, False))[0]
    ]
    not_forced = [
        table for table in TENANT_RLS_TABLES if not observed.get(table, (False, False))[1]
    ]

    assert missing == [], f"tenant-owned tables missing from the catalog: {missing}"
    assert not_enabled == [], f"RLS not ENABLED on: {not_enabled}"
    assert not_forced == [], f"RLS not FORCED on: {not_forced}"


async def test_runtime_role_passes_the_rls_and_privilege_invariant(runtime_dsn: str) -> None:
    """TENANT-002: the real constrained role sees every table RLS-forced."""
    async with await AsyncConnection.connect(runtime_dsn) as conn:
        await assert_runtime_database_safety(conn)


async def test_cross_tenant_finding_transition_is_rejected(pg_dsn: str, runtime_dsn: str) -> None:
    """TENANT-001: a transition cannot point at another tenant's finding."""
    seed = await _seed(pg_dsn)

    with pytest.raises(errors.ForeignKeyViolation):
        await _insert_as_tenant(
            runtime_dsn,
            seed.tenant_a,
            _finding_transition_statement(),
            (uuid.uuid4(), seed.tenant_a, seed.finding_b),
        )


async def test_cross_tenant_evidence_finding_reference_is_rejected(
    pg_dsn: str, runtime_dsn: str
) -> None:
    """TENANT-001: evidence cannot cite a finding owned by another tenant."""
    seed = await _seed(pg_dsn)

    with pytest.raises(errors.ForeignKeyViolation):
        await _insert_as_tenant(
            runtime_dsn,
            seed.tenant_a,
            _evidence_reference_statement(),
            (uuid.uuid4(), seed.tenant_a, seed.finding_b, None, None, _ZERO_HASH),
        )


async def test_evidence_access_fact_reference_is_tenant_bound(
    pg_dsn: str, runtime_dsn: str
) -> None:
    """TENANT-003: an evidence row cannot cite another tenant's access fact."""
    seed = await _seed(pg_dsn)

    with pytest.raises(errors.ForeignKeyViolation):
        await _insert_as_tenant(
            runtime_dsn,
            seed.tenant_a,
            _evidence_reference_statement(),
            (
                uuid.uuid4(),
                seed.tenant_a,
                seed.finding_a,
                None,
                seed.fact_b,
                _ZERO_HASH,
            ),
        )


async def test_evidence_source_event_reference_is_tenant_bound(
    pg_dsn: str, runtime_dsn: str
) -> None:
    """TENANT-004: an evidence row cannot cite another tenant's source event."""
    seed = await _seed(pg_dsn)

    with pytest.raises(errors.ForeignKeyViolation):
        await _insert_as_tenant(
            runtime_dsn,
            seed.tenant_a,
            _evidence_reference_statement(),
            (
                uuid.uuid4(),
                seed.tenant_a,
                seed.finding_a,
                seed.event_b,
                None,
                _ZERO_HASH,
            ),
        )


async def test_evidence_source_event_reference_must_exist(pg_dsn: str, runtime_dsn: str) -> None:
    """TENANT-004: the FK rejects an unknown source event, not only a foreign one."""
    seed = await _seed(pg_dsn)

    with pytest.raises(errors.ForeignKeyViolation):
        await _insert_as_tenant(
            runtime_dsn,
            seed.tenant_a,
            _evidence_reference_statement(),
            (
                uuid.uuid4(),
                seed.tenant_a,
                seed.finding_a,
                uuid.uuid4(),
                None,
                _ZERO_HASH,
            ),
        )


async def test_same_tenant_evidence_and_transition_still_succeed(
    pg_dsn: str, runtime_dsn: str
) -> None:
    """The new constraints reject only cross-tenant/orphan references."""
    seed = await _seed(pg_dsn)

    await _insert_as_tenant(
        runtime_dsn,
        seed.tenant_a,
        _evidence_reference_statement(),
        (
            uuid.uuid4(),
            seed.tenant_a,
            seed.finding_a,
            seed.event_a,
            seed.fact_a,
            _ZERO_HASH,
        ),
    )
    await _insert_as_tenant(
        runtime_dsn,
        seed.tenant_a,
        _finding_transition_statement(),
        (uuid.uuid4(), seed.tenant_a, seed.finding_a),
    )

    async with await AsyncConnection.connect(pg_dsn) as conn:
        evidence = await (
            await conn.execute(
                """
                SELECT count(*) FROM evidence_references
                 WHERE tenant_id = %s AND finding_id = %s
                   AND source_event_id = %s AND access_fact_id = %s
                """,
                (seed.tenant_a, seed.finding_a, seed.event_a, seed.fact_a),
            )
        ).fetchone()
        transitions = await (
            await conn.execute(
                """
                SELECT count(*) FROM finding_transitions
                 WHERE tenant_id = %s AND finding_id = %s
                """,
                (seed.tenant_a, seed.finding_a),
            )
        ).fetchone()

    assert evidence is not None and evidence[0] == 1
    assert transitions is not None and transitions[0] == 1
