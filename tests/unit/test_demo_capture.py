"""Evidence capture must bind artifacts to *this* invocation.

Marker: ``unit``. The screenshots are taken live; what is testable offline is
that a stale file cannot be reported as a fresh capture, that the documented
``--run-id`` actually reaches the index, that the auth-injecting proxy passes
the API response through unchanged, and that the manifest digest matches the
bytes it names.
"""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import os
import socketserver
import sys
import threading
import urllib.error
import urllib.request
from argparse import Namespace
from pathlib import Path
from types import ModuleType
from uuid import UUID

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TOOL_PATH = REPO_ROOT / "tools" / "demo_capture.py"


@pytest.fixture(scope="module")
def capture_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("demo_capture_under_test", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_a_leftover_screenshot_cannot_be_reported_as_fresh(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "10-shot.png"
    target.write_bytes(b"a screenshot from an earlier run")
    # A browser that exits successfully without writing anything: the exact
    # shape of the failure the existence check used to miss.
    monkeypatch.setattr(capture_module, "_chrome", lambda: "/bin/true")

    entry = capture_module._screenshot("http://127.0.0.1:8001", target, "note")

    assert entry["status"] == "FAIL"
    assert not target.exists()


def test_a_screenshot_written_during_this_call_passes(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "10-shot.png"
    monkeypatch.setattr(capture_module, "_chrome", lambda: "/bin/true")

    def fake_run(*_args: object, **_kwargs: object) -> object:
        target.write_bytes(b"fresh bytes")
        return type("Result", (), {"stderr": ""})()

    monkeypatch.setattr(capture_module.subprocess, "run", fake_run)

    entry = capture_module._screenshot("http://127.0.0.1:8001", target, "note")

    assert entry["status"] == "PASS"
    assert entry["bytes"] == len(b"fresh bytes")


def test_a_fresh_screenshot_passes_even_when_filesystem_mtime_is_coarse(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: mtime-vs-wall-clock comparison is flaky on coarse filesystems.

    The file is written during this call, but its stored mtime is coarse/old
    relative to wall-clock time (the real failure mode: second-granularity mtime
    rounded below a subsecond start time). The capture must still be accepted as
    fresh because the target was absent before the call and was written by it.
    """
    target = tmp_path / "10-shot.png"
    monkeypatch.setattr(capture_module, "_chrome", lambda: "/bin/true")

    coarse_second = 1_700_000_000

    def fake_run(*_args: object, **_kwargs: object) -> object:
        target.write_bytes(b"fresh bytes")
        # Simulate second-granularity/coarse mtime: the stored timestamp is a
        # whole second that is older than the call's wall-clock start time.
        os.utime(target, (coarse_second, coarse_second))
        return type("Result", (), {"stderr": ""})()

    monkeypatch.setattr(capture_module.subprocess, "run", fake_run)

    entry = capture_module._screenshot("http://127.0.0.1:8001", target, "note")

    assert entry["status"] == "PASS"
    assert entry["bytes"] == len(b"fresh bytes")


async def test_the_supplied_run_id_reaches_the_index(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def empty(_out: Path) -> list[object]:
        return []

    async def no_migrations(_out: Path) -> dict[str, object]:
        return {}

    monkeypatch.setattr(capture_module, "_raw_captures", empty)
    monkeypatch.setattr(capture_module, "_migrations", no_migrations)
    monkeypatch.setattr(capture_module, "_screenshots", lambda _out, _phase: [])
    monkeypatch.setattr(capture_module, "_chrome", lambda: "/bin/true")
    monkeypatch.setattr(capture_module, "_git_commit", lambda: "deadbeef")

    args = Namespace(phase="b", out_dir=str(tmp_path), run_id="run-123")
    code = await capture_module.main_async(args)

    assert code == 0
    index = json.loads((tmp_path / "index.json").read_text(encoding="utf-8"))
    assert index["run_id"] == "run-123"


async def test_an_omitted_run_id_is_recorded_as_absent(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def empty(_out: Path) -> list[object]:
        return []

    async def no_migrations(_out: Path) -> dict[str, object]:
        return {}

    monkeypatch.setattr(capture_module, "_raw_captures", empty)
    monkeypatch.setattr(capture_module, "_migrations", no_migrations)
    monkeypatch.setattr(capture_module, "_screenshots", lambda _out, _phase: [])
    monkeypatch.setattr(capture_module, "_chrome", lambda: "/bin/true")
    monkeypatch.setattr(capture_module, "_git_commit", lambda: "deadbeef")

    args = Namespace(phase="a", out_dir=str(tmp_path), run_id="")
    await capture_module.main_async(args)

    index = json.loads((tmp_path / "index.json").read_text(encoding="utf-8"))
    assert index["run_id"] is None


def test_the_auth_proxy_injects_the_bearer_header_and_forwards_the_response(
    capture_module: ModuleType,
) -> None:
    """The proxy exists only to add one header; the response must be untouched."""
    seen: list[dict[str, str]] = []
    forbidden = b'{"detail":"forbidden by policy"}'
    allowed = b'{"items":[]}'

    class Upstream(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            seen.append({k.lower(): v for k, v in self.headers.items()})
            if self.headers.get("authorization"):
                status, body = 200, allowed
            else:
                status, body = 403, forbidden
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with socketserver.TCPServer(("127.0.0.1", 0), Upstream) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            address = server.server_address
            host, port = str(address[0]), int(address[1])
            upstream = f"http://{host}:{port}"

            with (
                capture_module._authed_proxy(upstream, "token-123") as base,
                urllib.request.urlopen(f"{base}/v1/findings") as response,
            ):
                assert response.status == 200
                assert response.read() == allowed

            with capture_module._authed_proxy(upstream, None) as base:
                with pytest.raises(urllib.error.HTTPError) as caught:
                    urllib.request.urlopen(f"{base}/v1/findings")
                assert caught.value.code == 403
                assert caught.value.read() == forbidden
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

    assert seen[0]["authorization"] == "Bearer token-123"
    assert "authorization" not in seen[1]


def test_the_manifest_digest_matches_the_bytes_it_names(
    capture_module: ModuleType, tmp_path: Path
) -> None:
    (tmp_path / "20-findings-list.png").write_bytes(b"png-bytes")
    (tmp_path / "raw-capture.json").write_text('{"a": 1}', encoding="utf-8")

    path = capture_module._write_manifest(
        tmp_path,
        commit="cafe1234",
        run_id="run-9",
        tenant=UUID("11111111-1111-1111-1111-111111111111"),
        e2e_report="/tmp/report.json",
    )

    manifest = json.loads(path.read_text(encoding="utf-8"))
    assert manifest["commit_sha"] == "cafe1234"
    assert manifest["ci_run_id"] == "run-9"
    assert manifest["e2e_report"] == "/tmp/report.json"

    entries = {entry["artifact_path"]: entry for entry in manifest["artifacts"]}
    assert "manifest.json" not in entries
    assert entries["20-findings-list.png"]["sha256"] == hashlib.sha256(b"png-bytes").hexdigest()
    assert entries["20-findings-list.png"]["scenario_id"].startswith("R11-VIEW-01")
    assert entries["20-findings-list.png"]["screenshot_path"] == "20-findings-list.png"
    assert entries["raw-capture.json"]["screenshot_path"] is None


async def test_views_fail_closed_when_no_browser_is_available(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(capture_module, "_chrome", lambda: None)

    views = await capture_module._view_screenshots(
        tmp_path,
        tenant=UUID("11111111-1111-1111-1111-111111111111"),
        finding_id=None,
    )

    assert views
    assert all(entry["status"] == "NOT RUN" for entry in views)
