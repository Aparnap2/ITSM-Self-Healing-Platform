"""Turn the H6 rehearsal reports into JUnit XML for the evidence bundle.

The rehearsal and the recovery runner each write a JSON report; CI convention
(and any reader of the artifact bundle) expects a JUnit XML alongside the raw
logs. This is a *projection*: every testcase is derived from a field the live
run recorded. Nothing here re-evaluates the workflow, and nothing is inferred
from the mere presence of a report.

The rehearsal's ``steps`` list is narrative ("accepted", "published",
"fetched") and is deliberately *not* projected: a narrative verb is not a
verdict. The projected cases come from the report's explicit outcomes —
detection, investigation status, evidence bundle, grounding, each transition,
and the audit trail. A field that is missing is a failure, because a report
that does not state an outcome cannot support the claim.

If a required report is missing, the projection fails rather than emitting an
empty (vacuously green) suite.

Usage:
    uv run python tools/h6_evidence_report.py \
        --run-dir evals/reports/staging/h6-r10-<stamp> \
        --junit evals/reports/staging/h6-r10-<stamp>/junit.xml
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

#: Files the projection requires. A missing one is a failed run, not a gap.
REQUIRED_REPORTS = ("e2e.json", "recovery.json")


class EvidenceReportError(RuntimeError):
    """A required report is missing or unreadable."""


@dataclass(frozen=True)
class Case:
    """One projected testcase: what was checked, and what the run recorded."""

    name: str
    status: str  # pass | fail | skipped
    detail: dict[str, Any]


def _read(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EvidenceReportError(f"{path}: {type(exc).__name__}: {exc}") from exc
    if not isinstance(data, dict):
        raise EvidenceReportError(f"{path}: top level is not an object")
    return data


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _flag(value: Any) -> Case:
    return Case("", "pass" if value is True else "fail", {"observed": value})


def e2e_cases(report: dict[str, Any]) -> list[Case]:
    """Project the end-to-end rehearsal's explicit outcomes.

    Every case names a claim R10 requires, and reads the field the run wrote
    for it. A missing field fails: absence is not success.
    """
    cases: list[Case] = []

    detection = _mapping(report.get("detection"))
    cases.append(
        Case(
            "detection produced a finding",
            "pass" if detection.get("finding_id") else "fail",
            {"finding_id": detection.get("finding_id"), "type": detection.get("finding_type")},
        )
    )

    investigation = _mapping(report.get("investigation"))
    status = str(investigation.get("status") or "UNKNOWN")
    cases.append(
        Case(
            "investigation stage completed",
            {"COMPLETED": "pass", "SKIPPED": "skipped"}.get(status, "fail"),
            {
                "status": status,
                "model_calls_used": investigation.get("model_calls_used"),
                "failure": investigation.get("model_failure"),
            },
        )
    )

    cases.append(
        Case(
            "evidence bundle served",
            "fail"
            if report.get("evidence_bundle_error")
            else "pass"
            if "evidence_bundle_error" in report
            else "fail",
            {"error": report.get("evidence_bundle_error")},
        )
    )

    grounding = _mapping(report.get("evidence_grounding"))
    grounded = (
        bool(grounding.get("checked"))
        and bool(grounding.get("in_snapshot"))
        and bool(grounding.get("resolves_to_persisted_evidence"))
    )
    cases.append(
        Case(
            "proposal citations are real and in-prompt",
            "pass" if grounded else "fail",
            {
                "checked": grounding.get("checked"),
                "in_snapshot": grounding.get("in_snapshot"),
                "resolves_to_persisted_evidence": grounding.get("resolves_to_persisted_evidence"),
                "cited_evidence_ids": grounding.get("cited_evidence_ids"),
            },
        )
    )

    trail = _mapping(report.get("audit_trail"))
    verified = bool(trail.get("verified")) and bool(trail.get("verifier_is_distinct"))
    cases.append(
        Case(
            "audit trail verified by a distinct verifier",
            "pass" if verified else "fail",
            {
                "verified": trail.get("verified"),
                "verifier_is_distinct": trail.get("verifier_is_distinct"),
                "final_status": trail.get("final_status"),
                "transition_count": trail.get("transition_count"),
            },
        )
    )

    # The rehearsal stores the reviewer-driven lifecycle under
    # ``reviewer_transitions``; ``transitions`` is accepted for older reports.
    transitions = report.get("reviewer_transitions", report.get("transitions"))
    if isinstance(transitions, list) and transitions:
        for index, item in enumerate(transitions):
            entry = _mapping(item)
            cases.append(
                Case(
                    "transition "
                    f"{index + 1} accepted "
                    f"({entry.get('to_status') or entry.get('action') or '?'})",
                    "pass" if entry.get("accepted") is True else "fail",
                    {
                        "accepted": entry.get("accepted"),
                        "reviewer": entry.get("reviewer") or entry.get("principal"),
                        "http_status": entry.get("http_status"),
                        "code": entry.get("code"),
                    },
                )
            )
    else:
        cases.append(
            Case(
                "lifecycle transitions recorded",
                "fail",
                {"reviewer_transitions": transitions},
            )
        )
    return cases


def recovery_cases(report: dict[str, Any]) -> list[Case]:
    """Project the recovery runner's scenarios verbatim."""
    scenarios = report.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        return [Case("recovery scenarios recorded", "fail", {"scenarios": scenarios})]
    cases: list[Case] = []
    for index, item in enumerate(scenarios):
        entry = _mapping(item)
        raw = str(entry.get("status") or "UNKNOWN")
        cases.append(
            Case(
                str(entry.get("id") or entry.get("name") or f"scenario-{index}"),
                {"PASS": "pass", "SKIPPED": "skipped"}.get(raw, "fail"),
                entry,
            )
        )
    return cases


#: Report file -> projection. Anything not listed is not projected.
PROJECTIONS: dict[str, Callable[[dict[str, Any]], list[Case]]] = {
    "e2e.json": e2e_cases,
    "recovery.json": recovery_cases,
}


def build_suite(
    *,
    reports: dict[str, dict[str, Any]],
    commit_sha: str | None,
    run_id: str | None,
) -> ElementTree.Element:
    """Build the JUnit document from the reports that were supplied."""
    counts = {"pass": 0, "fail": 0, "skipped": 0}
    suite = ElementTree.Element(
        "testsuite",
        {
            "name": "h6-r10-end-to-end",
            "timestamp": datetime.now(tz=UTC).isoformat(),
            "hostname": "docker-compose-local",
        },
    )
    properties = ElementTree.SubElement(suite, "properties")
    for name, value in (
        ("commit_sha", commit_sha or "unknown"),
        ("ci_run_id", run_id or "not-a-ci-run"),
    ):
        ElementTree.SubElement(properties, "property", {"name": name, "value": value})

    for report_name, report in reports.items():
        projection = PROJECTIONS.get(report_name)
        if projection is None:
            continue
        for case in projection(report):
            counts[case.status] += 1
            element = ElementTree.SubElement(
                suite,
                "testcase",
                {
                    "classname": f"h6.r10.{Path(report_name).stem}",
                    "name": case.name,
                },
            )
            detail = json.dumps(case.detail, indent=2, sort_keys=True, default=str)
            if case.status == "fail":
                failure = ElementTree.SubElement(
                    element, "failure", {"message": "recorded failure"}
                )
                failure.text = detail
            elif case.status == "skipped":
                skipped = ElementTree.SubElement(element, "skipped")
                skipped.text = detail
            else:
                ElementTree.SubElement(element, "system-out").text = detail
    suite.set("tests", str(sum(counts.values())))
    suite.set("failures", str(counts["fail"]))
    suite.set("errors", "0")
    suite.set("skipped", str(counts["skipped"]))
    return suite


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--junit", required=True)
    parser.add_argument("--commit", default="")
    parser.add_argument("--run-id", default="")
    args = parser.parse_args(argv)

    run_dir = Path(args.run_dir)
    reports: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    for name in REQUIRED_REPORTS:
        path = run_dir / name
        if not path.exists():
            missing.append(name)
            continue
        reports[name] = _read(path)
    if missing:
        print(f"missing report(s) in {run_dir}: {', '.join(missing)}", file=sys.stderr)
        return 2

    suite = build_suite(
        reports=reports,
        commit_sha=args.commit or None,
        run_id=args.run_id or None,
    )
    target = Path(args.junit)
    target.parent.mkdir(parents=True, exist_ok=True)
    ElementTree.ElementTree(suite).write(target, encoding="utf-8", xml_declaration=True)
    print(
        f"junit: {target} (tests={suite.get('tests')} failures={suite.get('failures')} "
        f"skipped={suite.get('skipped')})"
    )
    return 1 if int(suite.get("failures", "0")) else 0


if __name__ == "__main__":  # pragma: no cover - process boundary
    sys.exit(main())
