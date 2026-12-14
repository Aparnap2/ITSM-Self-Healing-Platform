"""The recovery scenarios must judge evidence, not assume success.

Marker: ``unit``. The live run needs Compose, PostgreSQL and NATS; what is
testable offline is the decision logic: when a source event has two findings,
when an isolation probe returns the wrong status, and that a crashed run still
writes a report that says so.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TOOL_PATH = REPO_ROOT / "tools" / "e2e_recovery_run.py"


@pytest.fixture(scope="module")
def recovery_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("e2e_recovery_under_test", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_one_finding_per_event_is_the_only_passing_count(recovery_module: ModuleType) -> None:
    verdict = recovery_module.finding_counts({"a": 1, "b": 1})

    assert verdict["ok"] is True
    assert verdict["duplicates"] == {}
    assert verdict["missing"] == []


def test_a_duplicate_finding_for_one_event_fails_the_scenario(recovery_module: ModuleType) -> None:
    verdict = recovery_module.finding_counts({"a": 2, "b": 1})

    assert verdict["ok"] is False
    assert verdict["duplicates"] == {"a": 2}


def test_an_event_with_no_finding_fails_the_scenario(recovery_module: ModuleType) -> None:
    verdict = recovery_module.finding_counts({"a": 1, "b": 0})

    assert verdict["ok"] is False
    assert verdict["missing"] == ["b"]


def test_isolation_requires_the_exact_status_codes(recovery_module: ModuleType) -> None:
    observed = {
        "own_tenant": 200,
        "foreign_tenant": 403,
        "unknown_principal": 401,
        "no_credentials": 401,
    }

    verdict = recovery_module.isolation_verdict(observed)

    assert verdict["ok"] is True
    assert verdict["mismatches"] == {}


def test_a_200_for_a_foreign_tenant_is_a_failure_not_a_warning(
    recovery_module: ModuleType,
) -> None:
    observed = {
        "own_tenant": 200,
        "foreign_tenant": 200,
        "unknown_principal": 401,
        "no_credentials": 401,
    }

    verdict = recovery_module.isolation_verdict(observed)

    assert verdict["ok"] is False
    assert verdict["mismatches"]["foreign_tenant"] == {"expected": 403, "observed": 200}


def test_a_missing_probe_is_a_failure(recovery_module: ModuleType) -> None:
    verdict = recovery_module.isolation_verdict({"own_tenant": 200})

    assert verdict["ok"] is False
    assert set(verdict["mismatches"]) == {"foreign_tenant", "unknown_principal", "no_credentials"}


def test_compose_failure_is_reported_not_raised(
    recovery_module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise OSError("docker not installed")

    monkeypatch.setattr(recovery_module.subprocess, "run", boom)

    result = recovery_module._compose("stop", "worker")

    assert result["exit_code"] is None
    assert "OSError" in result["error"]


def test_a_crashed_run_writes_a_report_that_says_it_failed(
    recovery_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def crash(_options: object) -> object:
        raise recovery_module.RecoveryRunError("no database DSN is configured")

    monkeypatch.setattr(recovery_module, "run_recovery", crash)
    target = tmp_path / "recovery.json"

    code = recovery_module.main(["--report", str(target), "--no-restart"])

    assert code == 1
    report = json.loads(target.read_text(encoding="utf-8"))
    assert report["all_passed"] is False
    assert "no database DSN" in report["error"]
    assert report["scenarios"] == []
