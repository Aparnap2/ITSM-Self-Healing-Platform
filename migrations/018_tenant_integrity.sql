-- 018_tenant_integrity.sql (H3: tenant integrity)
--
-- Closes the storage-level tenant-integrity gaps catalogued in
-- ``docs/specs/SCHEMA_CATALOG_V1.md`` §2.7 and accepted by TENANT-001..004:
--
--   * TENANT-001 -- a cross-tenant *finding* reference must be rejected by a
--     database constraint. ``evidence_references`` and ``review_decisions``
--     already carry a composite ``(tenant_id, finding_id)`` foreign key from
--     migration 007; ``finding_transitions`` (migration 015) still referenced
--     ``findings(id)`` alone, so a transition row could point at another
--     tenant's finding. This migration adds the missing composite FK.
--   * TENANT-003 -- ``evidence_references.access_fact_id`` was bound only to
--     ``access_facts(id)``. A reference owned by tenant A could cite tenant B's
--     access fact. A composite ``(tenant_id, access_fact_id)`` FK makes the
--     reference tenant-bound.
--   * TENANT-004 -- ``evidence_references.source_event_id`` had no foreign key
--     at all. It could cite a UUID that never existed (or another tenant's
--     event). A composite ``(tenant_id, source_event_id)`` FK to
--     ``source_events(tenant_id, id)`` anchors evidence to immutable canonical
--     evidence.
--   * TENANT-002 -- re-assert ENABLE + FORCE row-level security and the
--     ``tenant_isolation`` policy on every tenant-owned table. These already
--     exist in the baseline; re-asserting them here keeps the H3 invariant in
--     one place and fails loudly if a table is ever created without RLS.
--
-- Design notes:
--   * Composite FKs require a unique anchor on the referenced columns. ``id`` is
--     already the primary key, but PostgreSQL requires a unique constraint on
--     exactly ``(tenant_id, id)`` before it can reference that column list.
--   * The existing single-column FKs are deliberately retained: they remain the
--     integrity anchor if a future migration drops the composite constraint,
--     and they give a clearer error name for a missing parent. The composite
--     keys add the tenant dimension only.
--   * A ``NULL`` child key (``access_fact_id`` / ``source_event_id``) is not
--     checked by a default ``MATCH SIMPLE`` composite FK, so optional evidence
--     anchors keep working.
--   * The migration fails closed: if a pre-existing row already violates a new
--     FK, migration application aborts rather than silently accepting corrupt
--     evidence.
--
-- Idempotent: safe to re-run against a populated database.

BEGIN;

-- ---------------------------------------------------------------------------
-- 1. Unique anchors for the composite foreign keys.
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'uq_source_events_tenant_id'
           AND conrelid = 'source_events'::regclass
    ) THEN
        ALTER TABLE source_events
            ADD CONSTRAINT uq_source_events_tenant_id UNIQUE (tenant_id, id);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'uq_access_facts_tenant_id'
           AND conrelid = 'access_facts'::regclass
    ) THEN
        ALTER TABLE access_facts
            ADD CONSTRAINT uq_access_facts_tenant_id UNIQUE (tenant_id, id);
    END IF;
END $$;

-- ---------------------------------------------------------------------------
-- 2. Tenant-bound foreign keys.
--
-- ``findings(tenant_id, id)`` is provided by migration 007 (uq_findings_tenant_id).
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'fk_finding_transitions_tenant_finding'
           AND conrelid = 'finding_transitions'::regclass
    ) THEN
        ALTER TABLE finding_transitions
            ADD CONSTRAINT fk_finding_transitions_tenant_finding
            FOREIGN KEY (tenant_id, finding_id)
            REFERENCES findings (tenant_id, id);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'fk_evidence_references_tenant_access_fact'
           AND conrelid = 'evidence_references'::regclass
    ) THEN
        ALTER TABLE evidence_references
            ADD CONSTRAINT fk_evidence_references_tenant_access_fact
            FOREIGN KEY (tenant_id, access_fact_id)
            REFERENCES access_facts (tenant_id, id);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'fk_evidence_references_tenant_source_event'
           AND conrelid = 'evidence_references'::regclass
    ) THEN
        ALTER TABLE evidence_references
            ADD CONSTRAINT fk_evidence_references_tenant_source_event
            FOREIGN KEY (tenant_id, source_event_id)
            REFERENCES source_events (tenant_id, id);
    END IF;
END $$;

-- ---------------------------------------------------------------------------
-- 3. TENANT-002: every tenant-owned table has RLS ENABLED + FORCED and the
--    tenant_isolation policy. Business tables use the strict predicate;
--    event_inbox/outbox keep their legacy-compatible transport predicate.
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    target TEXT;
    business_tables TEXT[] := ARRAY[
        'source_events',
        'source_checkpoints',
        'identity_mappings',
        'access_facts',
        'findings',
        'evidence_references',
        'coverage_status',
        'review_decisions',
        'processing_records',
        'incidents',
        'workflow_state',
        'action_intents',
        'approvals',
        'audit_events',
        'erasure_requests',
        'erasure_tombstones',
        'retention_policies',
        'legal_holds',
        'finding_transitions',
        'investigation_requests',
        'investigation_proposals'
    ];
    transport_tables TEXT[] := ARRAY['event_inbox', 'outbox'];
    strict_predicate CONSTANT TEXT :=
        'tenant_id = NULLIF(current_setting(''itsm.tenant_id'', true), '''')::uuid';
    transport_predicate CONSTANT TEXT :=
        '(tenant_id = NULLIF(current_setting(''itsm.tenant_id'', true), '''')::uuid'
        ' OR (tenant_id IS NULL'
        ' AND NULLIF(current_setting(''itsm.tenant_id'', true), '''') IS NULL))';
BEGIN
    FOREACH target IN ARRAY business_tables LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', target);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', target);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', target);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (%s) WITH CHECK (%s)',
            target, strict_predicate, strict_predicate
        );
    END LOOP;

    FOREACH target IN ARRAY transport_tables LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', target);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', target);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', target);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING %s WITH CHECK %s',
            target, transport_predicate, transport_predicate
        );
    END LOOP;
END $$;

COMMIT;
