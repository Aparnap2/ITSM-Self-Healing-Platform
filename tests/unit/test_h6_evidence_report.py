"""The JUnit projection must mirror the reports, never invent a pass.

Marker: ``unit``. The live XML is produced from the rehearsal and recovery
reports during qualification; what is testable offline is that a recorded
outcome becomes the matching testcase status, that a missing outcome fails,
that a skip is not a pass, and that a missing report fails instead of emitting
an empty green suite.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TOOL_PATH = REPO_ROOT / "tools" / "h6_evidence_report.py"


@pytest.fixture(scope="module")
def report_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("h6_evidence_report_under_test", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _passing_recovery() -> dict[str, Any]:
    return {
        "scenarios": [
            {"id": "E2E-08", "name": "consumer restart and recovery", "status": "PASS"},
            {"id": "E2E-09", "name": "tenant isolation", "status": "PASS"},
        ]
    }


def _passing_e2e() -> dict[str, Any]:
    return {
        "detection": {"finding_id": "f-1", "finding_type": "MISSING_APPROVAL"},
        "investigation": {"status": "COMPLETED", "model_calls_used": 1, "model_failure": None},
        "evidence_bundle_error": None,
        "evidence_grounding": {
            "checked": True,
            "in_snapshot": True,
            "resolves_to_persisted_evidence": True,
            "cited_evidence_ids": ["e-1"],
        },
        "audit_trail": {
            "verified": True,
            "verifier_is_distinct": True,
            "final_status": "VERIFIED",
            "transition_count": 3,
        },
        "reviewer_transitions": [
            {"accepted": True, "to_status": "ACKNOWLEDGED"},
            {"accepted": True, "to_status": "RESOLVED"},
            {"accepted": True, "to_status": "VERIFIED"},
        ],
    }


def test_a_passing_rehearsal_projects_only_passing_cases(report_module: ModuleType) -> None:
    suite = report_module.build_suite(
        reports={"e2e.json": _passing_e2e(), "recovery.json": _passing_recovery()},
        commit_sha="a" * 40,
        run_id="run-1",
    )

    failures = [case.get("name") for case in suite.findall("testcase/failure/..")]
    assert suite.get("failures") == "0", failures
    # 1 detection + 1 investigation + 1 bundle + 1 grounding + 1 audit
    # + 3 transitions + 2 recovery scenarios
    assert suite.get("tests") == "10"


def test_an_empty_recovery_report_is_a_failure_not_an_empty_suite(
    report_module: ModuleType,
) -> None:
    """No scenarios is not "everything passed": the run has no evidence."""
    suite = report_module.build_suite(
        reports={"e2e.json": _passing_e2e(), "recovery.json": {"scenarios": []}},
        commit_sha=None,
        run_id=None,
    )

    assert suite.get("failures") == "1"
    names = [case.get("name") for case in suite.findall("testcase")]
    assert "recovery scenarios recorded" in names


def test_a_refused_transition_is_a_failed_testcase(report_module: ModuleType) -> None:
    report = _passing_e2e()
    report["reviewer_transitions"] = [
        {"accepted": False, "to_status": "VERIFIED", "http_status": 409}
    ]

    suite = report_module.build_suite(
        reports={"e2e.json": report, "recovery.json": _passing_recovery()},
        commit_sha=None,
        run_id=None,
    )

    assert suite.get("failures") == "1"
    failure = suite.find("testcase/failure")
    assert failure is not None
    assert '"http_status": 409' in (failure.text or "")


def test_a_failed_grounding_check_fails_its_case(report_module: ModuleType) -> None:
    report = _passing_e2e()
    report["evidence_grounding"] = {
        "checked": True,
        "in_snapshot": False,
        "resolves_to_persisted_evidence": True,
    }

    suite = report_module.build_suite(
        reports={"e2e.json": report, "recovery.json": _passing_recovery()},
        commit_sha=None,
        run_id=None,
    )

    assert suite.get("failures") == "1"


def test_an_unverified_audit_trail_fails_even_with_transitions(report_module: ModuleType) -> None:
    report = _passing_e2e()
    report["audit_trail"] = {"verified": False, "verifier_is_distinct": True}

    suite = report_module.build_suite(
        reports={"e2e.json": report, "recovery.json": _passing_recovery()},
        commit_sha=None,
        run_id=None,
    )

    assert suite.get("failures") == "1"


def test_a_skipped_investigation_is_reported_as_skipped_not_passed(
    report_module: ModuleType,
) -> None:
    report = _passing_e2e()
    report["investigation"] = {"status": "SKIPPED"}

    suite = report_module.build_suite(
        reports={"e2e.json": report, "recovery.json": _passing_recovery()},
        commit_sha=None,
        run_id=None,
    )

    skipped = suite.findall("testcase/skipped")
    assert len(skipped) == 1


def test_a_skipped_scenario_is_never_a_pass(report_module: ModuleType) -> None:
    suite = report_module.build_suite(
        reports={
            "e2e.json": _passing_e2e(),
            "recovery.json": {
                "scenarios": [{"id": "E2E-08", "status": "SKIPPED", "reason": "no restart"}]
            },
        },
        commit_sha=None,
        run_id=None,
    )

    assert suite.get("skipped") == "1"
    assert suite.find("testcase/skipped") is not None


def test_a_failed_isolation_probe_carries_its_status_codes(report_module: ModuleType) -> None:
    suite = report_module.build_suite(
        reports={
            "e2e.json": _passing_e2e(),
            "recovery.json": {
                "scenarios": [
                    {
                        "id": "E2E-09/foreign_tenant",
                        "status": "FAIL",
                        "expected_status": 403,
                        "observed_status": 200,
                    }
                ]
            },
        },
        commit_sha=None,
        run_id=None,
    )

    failure = suite.find("testcase/failure")
    assert failure is not None
    assert '"observed_status": 200' in (failure.text or "")


def test_a_missing_report_fails_instead_of_emitting_an_empty_suite(
    report_module: ModuleType, tmp_path: Path
) -> None:
    (tmp_path / "e2e.json").write_text(json.dumps(_passing_e2e()), encoding="utf-8")

    code = report_module.main(["--run-dir", str(tmp_path), "--junit", str(tmp_path / "junit.xml")])

    assert code == 2
    assert not (tmp_path / "junit.xml").exists()


def test_a_failing_report_exits_one_and_still_writes_the_xml(
    report_module: ModuleType, tmp_path: Path
) -> None:
    report = _passing_e2e()
    report["reviewer_transitions"] = [{"accepted": False}]
    (tmp_path / "e2e.json").write_text(json.dumps(report), encoding="utf-8")
    (tmp_path / "recovery.json").write_text(json.dumps({"scenarios": []}), encoding="utf-8")

    code = report_module.main(["--run-dir", str(tmp_path), "--junit", str(tmp_path / "junit.xml")])

    assert code == 1
    assert (tmp_path / "junit.xml").exists()
