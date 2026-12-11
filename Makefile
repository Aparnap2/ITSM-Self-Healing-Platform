# =============================================================================
# ITSM self-healing platform — local quality gates & stack lifecycle (PRD §10)
#
# All gates run via `uv` (locked environment, uv.lock). Deterministic tests
# never require network, Ollama, or GROQ_API_KEY (PRD §9.3).
#
# NOTE(devops): `make` targets below were verified by running the underlying
# commands directly; see the DEVOPS slice report for evidence.
# =============================================================================

SHELL := /bin/sh

.PHONY: help format format-check lint typecheck test-unit test-contract \
        test-security test-fault-injection test-integration test-scenarios \
        test-e2e verify verify-fast verify-ci test sast audit-deps hooks-install \
        verify-pre-push act-ci compose-up compose-down \
        compose-reset demo-env demo-up demo-verify demo-down demo-reset \
        demo-run demo-evidence demo-evidence-run demo-worker-restart e2e-staging \
        guard-collect ci-stamp

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

# --- Quality gates (run in order; stop on first failure) ----------------------

format: ## Auto-format code with ruff
	uv run ruff format .

format-check: ## Check formatting (CI gate 1a)
	uv run ruff format --check .

lint: ## Lint with ruff (CI gate 1b)
	uv run ruff check .

typecheck: ## Strict typecheck with mypy (CI gate 2)
	uv run mypy src tests

# --- Test suites (single source of selection; CI invokes these targets) ------
#
# Every test target runs the `guard-collect` preflight first. The guard
# proves the marker selection collects a non-zero number of tests BEFORE the
# suite runs, and records that count next to the JUnit report so
# tools/ci_summary.py can prove the report belongs to the selection that was
# collected (a stale or mismatched report fails the CI summary).

PYTEST_OPTS ?=

# --- Anti-vacuity guard ------------------------------------------------------
#
# pytest exits 5 ("no tests collected") when a marker expression matches
# nothing. That already fails a CI step, but the reason is invisible in the
# job log. The guard makes the contract explicit and machine-checkable:
#
#   * a marker selection that collects ZERO tests fails loudly, never
#     vacuously;
#   * the collected count is written to reports/<suite>.collect.txt so the
#     summary can cross-check it against the JUnit report.
#
# PYTEST_MARKER : the `-m` expression for the suite.
# PYTEST_SUITE  : report basename, e.g. "unit-junit".

PYTEST_MARKER ?=
PYTEST_SUITE ?=

guard-collect:
	@set -eu; \
	out="reports/$(PYTEST_SUITE).collect.txt"; \
	mkdir -p reports; \
	status=0; \
	uv run pytest -m '$(PYTEST_MARKER)' --collect-only > "$$out" 2>&1 || status=$$?; \
	if [ "$$status" -eq 5 ]; then \
		echo "GUARD FAILED: pytest marker '$(PYTEST_MARKER)' collected ZERO tests."; \
		echo "A renamed marker or an emptied suite must fail, never pass vacuously."; \
		sed -n '1,40p' "$$out"; \
		exit 1; \
	fi; \
	if [ "$$status" -ne 0 ]; then \
		echo "GUARD FAILED: collection for marker '$(PYTEST_MARKER)' exited $$status."; \
		sed -n '1,40p' "$$out"; \
		exit "$$status"; \
	fi; \
	count=$$(grep -c '::' "$$out" || true); \
	summary=$$(sed -n 's/^\([0-9][0-9]*\) tests\? collected.*/\1/p' "$$out" | tail -n 1); \
	if [ -n "$$summary" ] && [ "$$summary" -gt "$$count" ]; then count="$$summary"; fi; \
	if [ "$$count" -lt 1 ]; then \
		echo "GUARD FAILED: no collected-test count for marker '$(PYTEST_MARKER)'."; \
		sed -n '1,40p' "$$out"; \
		exit 1; \
	fi; \
	{ printf 'collected=%s\n' "$$count"; cat "$$out"; } > "$$out.tmp"; \
	mv "$$out.tmp" "$$out"; \
	echo "Guard: marker '$(PYTEST_MARKER)' collected $$count test(s)."

# --- CI provenance stamp -----------------------------------------------------
#
# Writes the run identity next to a JUnit report so tools/ci_summary.py can
# prove the report belongs to THIS run and not to a stale artifact.
#
# REPORT     : report basename, e.g. "unit-junit".
# REPORT_JOB : workflow job id, e.g. "unit-tests".
# REPORT_SHA : commit SHA recorded in the stamp (defaults to $GITHUB_SHA).

REPORT ?=
REPORT_JOB ?=
REPORT_SHA ?= $(GITHUB_SHA)

ci-stamp:
	@mkdir -p reports
	@printf 'sha=%s\nrun_id=%s\nrun_attempt=%s\njob=%s\n' \
		"$(REPORT_SHA)" "$${GITHUB_RUN_ID:-unknown}" \
		"$${GITHUB_RUN_ATTEMPT:-unknown}" "$(REPORT_JOB)" \
		> "reports/$(REPORT).meta"
	@echo "Stamped reports/$(REPORT).meta (job $(REPORT_JOB))."

test-unit: ## Unit tests
	$(MAKE) --no-print-directory guard-collect PYTEST_MARKER=unit PYTEST_SUITE=unit-junit
	ITSM_TEST_STRICT=$${ITSM_TEST_STRICT:-1} uv run pytest -m unit $(PYTEST_OPTS)

test-contract: ## Adapter contract tests against simulators (offline)
	$(MAKE) --no-print-directory guard-collect PYTEST_MARKER=contract PYTEST_SUITE=contract-junit
	ITSM_TEST_STRICT=$${ITSM_TEST_STRICT:-1} uv run pytest -m contract $(PYTEST_OPTS)

test-security: ## Security invariant tests (requires PG; fail closed on missing services in CI)
	$(MAKE) --no-print-directory guard-collect PYTEST_MARKER=security PYTEST_SUITE=security-junit
	ITSM_TEST_STRICT=$${ITSM_TEST_STRICT:-1} uv run pytest -m security $(PYTEST_OPTS)

test-fault-injection: ## Deterministic fault injection tests (requires PG+NATS)
	$(MAKE) --no-print-directory guard-collect PYTEST_MARKER=fault_injection PYTEST_SUITE=fault-injection-junit
	ITSM_TEST_STRICT=$${ITSM_TEST_STRICT:-1} uv run pytest -m fault_injection $(PYTEST_OPTS)

test-integration: ## Integration tests (requires PG+NATS)
	$(MAKE) --no-print-directory guard-collect PYTEST_MARKER=integration PYTEST_SUITE=integration-junit
	ITSM_TEST_STRICT=$${ITSM_TEST_STRICT:-1} uv run pytest -m integration $(PYTEST_OPTS)

test-scenarios: ## 24-scenario evaluation harness
	$(MAKE) --no-print-directory guard-collect PYTEST_MARKER=scenarios PYTEST_SUITE=scenarios-junit
	ITSM_TEST_STRICT=$${ITSM_TEST_STRICT:-1} uv run pytest -m scenarios $(PYTEST_OPTS)

test-e2e: ## Complete end-to-end scenarios (requires PG+NATS+simulators)
	$(MAKE) --no-print-directory guard-collect PYTEST_MARKER=e2e PYTEST_SUITE=e2e-junit
	ITSM_TEST_STRICT=$${ITSM_TEST_STRICT:-1} uv run pytest -m e2e $(PYTEST_OPTS)

# Canonical verification sequence. ``verify`` and ``verify-ci`` run EXACTLY
# these targets, in this order: local verification must never report green
# while silently omitting a suite that CI requires (the fault-injection suite
# was such an omission). ``verify-ci`` only adds ITSM_TEST_STRICT=1.
VERIFY_SEQUENCE = format-check lint typecheck test-unit test-contract test-security test-fault-injection test-integration test-scenarios test-e2e sast

verify: ## Local full verification (offline + PG/NATS required) - same suites as CI
	ITSM_TEST_STRICT=$${ITSM_TEST_STRICT:-1} $(MAKE) $(VERIFY_SEQUENCE)

verify-ci: ## Strict CI-equivalent verification (identical suite set, strict mode)
	ITSM_TEST_STRICT=1 $(MAKE) $(VERIFY_SEQUENCE)

verify-fast: ## Faster development loop: static gates + unit + contract only (NOT a release gate)
	ITSM_TEST_STRICT=$${ITSM_TEST_STRICT:-1} $(MAKE) format-check lint typecheck test-unit test-contract

sast: ## SAST scan of src/ with bandit (must exit 0)
	uv run bandit -q -c pyproject.toml -r src

# Advisories suppressed because no fixed release exists. Each entry must be
# re-checked when upstream ships a fix; the trivy image/fs scans use the same
# policy (`ignore-unfixed: true`), and this keeps `audit-deps` consistent.
#
# PYSEC-2026-4403/4404/4405/4406 — orjson 3.13.0 (added 2026-12-11).
#   3.13.0 is the latest release on PyPI and every advisory lists
#   `last_affected: 3.13.0`, so no upgrade path exists. orjson is transitive
#   via langgraph-sdk/langsmith, is never imported directly, and the tracing
#   path is unconfigured. Re-check when orjson > 3.13.0 is published.
PIP_AUDIT_UNFIXED_IGNORES := \
	--ignore-vuln PYSEC-2026-4403 \
	--ignore-vuln PYSEC-2026-4404 \
	--ignore-vuln PYSEC-2026-4405 \
	--ignore-vuln PYSEC-2026-4406

audit-deps: ## Known-vulnerability audit of the locked dependency set
	uv export --frozen --format requirements-txt --no-emit-project -o .itsm-requirements.txt
	@uv run pip-audit --disable-pip -r .itsm-requirements.txt $(PIP_AUDIT_UNFIXED_IGNORES); \
	  status=$$?; rm -f .itsm-requirements.txt; exit $$status

# --- Versioned hooks & local GitHub Actions -----------------------------------

hooks-install: ## Install versioned git hooks (core.hooksPath=.githooks)
	git config core.hooksPath .githooks
	@echo "Installed: core.hooksPath=.githooks (pre-push gate enabled)."

verify-pre-push: ## Run the versioned pre-push gate without pushing
	@printf '' | .githooks/pre-push

act-ci: ## Run fast CI jobs locally via act (ACT_FULL=1 for all jobs)
	@ACT_FLAG=""; if [ "$$ACT_FULL" = "1" ]; then ACT_FLAG="--full"; fi; \
		./tools/act-ci.sh $$ACT_FLAG

test: ## Full test suite (all markers)
	uv run pytest

# --- Local stack lifecycle ------------------------------------------------------

compose-up: ## Start full local stack and wait for health
	docker compose up -d --wait

compose-down: ## Stop stack (keep volumes)
	docker compose down --remove-orphans

# Destructive: wipes postgres + nats volumes. Guarded against non-local
# DATABASE_URL values so a staging/production shell cannot be nuked by accident.
compose-reset: ## Stop stack and DELETE all volumes (local only)
	@if [ -n "$$DATABASE_URL" ] && ! echo "$$DATABASE_URL" | grep -qE '(localhost|127\.0\.0\.1)'; then \
		echo "REFUSING to reset: DATABASE_URL does not look local:"; \
		echo "  $$DATABASE_URL"; \
		echo "Unset DATABASE_URL or point it at localhost before wiping volumes."; \
		exit 1; \
	fi; \
	docker compose down -v --remove-orphans

# --- Demo (Phase 8 / WP-I) -------------------------------------------------------
#
# The demo runs a STAGING-equivalent stack: ITSM_ENV=staging, OIDC only, the
# local RS256 identity simulator as the signing authority, migrations applied
# by a one-shot gate, and the reviewer directory in PostgreSQL as the only
# authorization source.
#
# `demo-env` writes local-only secrets into .env (gitignored) and never
# overwrites a value you set. Nothing is printed — only the key names.

DEMO_TENANT := 11111111-1111-1111-1111-111111111111
# Load .env into the shell for host-side tools (docker compose reads it itself).
DEMO_ENV = set -a && . ./.env && set +a

demo-env: ## Create/complete .env for the demo stack (local secrets generated)
	uv run python tools/demo_env.py ensure

demo-up: ## Start the staging stack (OIDC + migrations + reviewers) and verify readiness
	@$(MAKE) --no-print-directory demo-env
	docker compose up -d --build --wait
	$(DEMO_ENV) && uv run python tools/provision_reviewer.py \
		--admin-dsn "$$ITSM_POSTGRES_DSN" \
		--issuer "$$ITSM_OIDC_ISSUER" \
		--subject reviewer-a --subject reviewer-b \
		--roles reviewer \
		--tenants $(DEMO_TENANT) \
		--reason "local demo stack: two independent reviewers"
	$(DEMO_ENV) && uv run python tools/demo_readiness.py

demo-verify: ## Full readiness gate (incl. expired-token wait) and write Execution-A evidence
	$(DEMO_ENV) && uv run python tools/demo_readiness.py --full \
		--out evals/reports/staging/readiness-$$(date -u +%Y%m%dT%H%M%SZ).json

demo-run: ## Execute the full E2E rehearsal against the running stack (Execution B)
	@$(MAKE) --no-print-directory demo-env
	@echo "Stopping the generic worker: the rehearsal drives the consumer in-process"
	@echo "and two processes cannot bind the same durable consumer (itsm-workflow)."
	docker compose stop worker
	@set -a; . ./.env; set +a; \
	TENANT=$$(uv run python -c 'import uuid; print(uuid.uuid4())'); \
	echo "rehearsal tenant: $$TENANT (fresh, so the run is repeatable)"; \
	echo "keeping $(DEMO_TENANT) authorized: provisioning replaces the tenant list"; \
	uv run python tools/provision_reviewer.py \
		--admin-dsn "$$ITSM_POSTGRES_DSN" \
		--issuer "$$ITSM_OIDC_ISSUER" \
		--subject reviewer-a --subject reviewer-b \
		--roles reviewer --tenants "$(DEMO_TENANT),$$TENANT" \
		--reason "rehearsal tenant $$TENANT" > /dev/null; \
	uv run python tools/e2e_staging_run.py \
		--tenant-id "$$TENANT" \
		--report-path "evals/reports/staging/staging-run-$$TENANT-$$(date -u +%Y%m%dT%H%M%SZ).json"

demo-evidence: ## Capture Execution-A evidence (raw captures + live screenshots)
	$(DEMO_ENV) && uv run python tools/demo_capture.py --phase a \
		--out-dir evals/reports/staging/evidence/readiness-$$(date -u +%Y%m%dT%H%M%SZ)

demo-worker-restart: ## Restart the generic worker stopped by demo-run
	docker compose start worker

demo-evidence-run: ## Capture Execution-B evidence after demo-run
	$(DEMO_ENV) && uv run python tools/demo_capture.py --phase b \
		--out-dir evals/reports/staging/evidence/rehearsal-$$(date -u +%Y%m%dT%H%M%SZ)

demo-down: ## Stop the demo stack (volumes preserved)
	docker compose down --remove-orphans

demo-reset: ## Wipe the demo stack state and start it clean
	$(MAKE) compose-reset
	$(MAKE) demo-up

# --- Manual staging rehearsal (NOT part of verify-ci) -------------------------
#
# WARNING: this target makes REAL, BILLED Groq model calls. It is a manual
# operator rehearsal, never a CI gate. See docs/runbooks/SOP-06-staging-e2e-run.md.

e2e-staging: ## Manual staging rehearsal (REAL billed model calls; NOT in verify-ci)
	@echo "e2e-staging makes REAL, BILLED model calls and is NOT part of verify-ci."
	@echo "Required environment:"
	@echo "  ITSM_POSTGRES_DSN | DATABASE_URL   staging database DSN"
	@echo "  ITSM_NATS_URL     | NATS_URL       staging NATS URL"
	@echo "  ITSM_WEBHOOK_SECRET                ingestion HMAC secret"
	@echo "  ITSM_AUTH_HMAC_SECRET              reviewer token HMAC secret"
	@echo "  ITSM_GROQ_API_KEY                  Groq API key (calls are billed)"
	@echo "Optional: ITSM_API_BASE_URL (default http://127.0.0.1:8000),"
	@echo "          ITSM_INVESTIGATION_LLM_BUDGET_CALLS (default 3, hard cap)."
	uv run python tools/e2e_staging_run.py
