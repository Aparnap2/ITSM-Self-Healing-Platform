"""Evidence capture must bind artifacts to *this* invocation.

Marker: ``unit``. The screenshots are taken live; what is testable offline is
that a stale file cannot be reported as a fresh capture, that only a real PNG
counts, that the documented ``--run-id`` actually reaches the index, that the
auth-injecting proxy forwards the response unchanged without becoming a
forwarder or leaking the bearer across a redirect, that a negative-state view
is judged by its HTTP status rather than its pixels, and that the manifest
digest and provenance match what was captured.
"""

from __future__ import annotations

import hashlib
import http.client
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
from urllib.parse import urlsplit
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


def _png_bytes(width: int = 8, height: int = 6) -> bytes:
    """A PNG header the dimension parser can read (signature + IHDR)."""
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr = b"IHDR" + width.to_bytes(4, "big") + height.to_bytes(4, "big") + b"\x08\x06\x00\x00\x00"
    return signature + (13).to_bytes(4, "big") + ihdr


def _serve(
    handler: type[http.server.BaseHTTPRequestHandler],
) -> tuple[socketserver.TCPServer, threading.Thread, str]:
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = str(server.server_address[0]), int(server.server_address[1])
    return server, thread, f"http://{host}:{port}"


def _stop(server: socketserver.TCPServer, thread: threading.Thread) -> None:
    server.shutdown()
    thread.join(timeout=5)
    server.server_close()


def test_a_leftover_screenshot_cannot_be_reported_as_fresh(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "10-shot.png"
    target.write_bytes(b"a screenshot from an earlier run")
    # A browser that exits successfully without writing anything: the exact
    # shape of the failure the existence check used to miss.
    monkeypatch.setattr(capture_module, "_chrome", lambda: "/bin/true")
    monkeypatch.setattr(capture_module, "_browser_version", lambda _binary: "test 1.0")

    entry = capture_module._screenshot("http://127.0.0.1:8001", target, "note")

    assert entry["status"] == "FAIL"
    assert not target.exists()


def test_a_screenshot_written_during_this_call_passes_with_dimensions(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "10-shot.png"
    monkeypatch.setattr(capture_module, "_chrome", lambda: "/bin/true")
    monkeypatch.setattr(capture_module, "_browser_version", lambda _binary: "test 1.0")
    payload = _png_bytes(1440, 1100)

    def fake_run(*_args: object, **_kwargs: object) -> object:
        target.write_bytes(payload)
        return type("Result", (), {"stderr": ""})()

    monkeypatch.setattr(capture_module.subprocess, "run", fake_run)

    entry = capture_module._screenshot("http://127.0.0.1:8001", target, "note")

    assert entry["status"] == "PASS"
    assert entry["bytes"] == len(payload)
    assert entry["width"] == 1440
    assert entry["height"] == 1100
    assert entry["sha256"] == hashlib.sha256(payload).hexdigest()
    assert entry["browser"] == {"binary": "/bin/true", "version": "test 1.0"}
    assert entry["captured_at_utc"] is not None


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
    monkeypatch.setattr(capture_module, "_browser_version", lambda _binary: "test 1.0")
    payload = _png_bytes()

    coarse_second = 1_700_000_000

    def fake_run(*_args: object, **_kwargs: object) -> object:
        target.write_bytes(payload)
        # Simulate second-granularity/coarse mtime: the stored timestamp is a
        # whole second that is older than the call's wall-clock start time.
        os.utime(target, (coarse_second, coarse_second))
        return type("Result", (), {"stderr": ""})()

    monkeypatch.setattr(capture_module.subprocess, "run", fake_run)

    entry = capture_module._screenshot("http://127.0.0.1:8001", target, "note")

    assert entry["status"] == "PASS"


def test_a_file_that_is_not_a_png_is_not_a_screenshot(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Chrome can write an error page in place of an image; that is not evidence."""
    target = tmp_path / "10-shot.png"
    monkeypatch.setattr(capture_module, "_chrome", lambda: "/bin/true")
    monkeypatch.setattr(capture_module, "_browser_version", lambda _binary: "test 1.0")

    def fake_run(*_args: object, **_kwargs: object) -> object:
        target.write_bytes(b"<html><body>502 Bad Gateway</body></html>")
        return type("Result", (), {"stderr": ""})()

    monkeypatch.setattr(capture_module.subprocess, "run", fake_run)

    entry = capture_module._screenshot("http://127.0.0.1:8001", target, "note")

    assert entry["status"] == "FAIL"
    assert entry["width"] is None
    assert entry["sha256"] is None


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
    monkeypatch.setattr(capture_module, "_browser_version", lambda _binary: "test 1.0")
    monkeypatch.setattr(
        capture_module,
        "_git_state",
        lambda: {
            "commit_sha": "a" * 40,
            "branch": "main",
            "tree_clean": True,
            "dirty_paths": [],
            "dirty_count": 0,
        },
    )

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
    monkeypatch.setattr(capture_module, "_browser_version", lambda _binary: "test 1.0")
    monkeypatch.setattr(
        capture_module,
        "_git_state",
        lambda: {
            "commit_sha": "a" * 40,
            "branch": "main",
            "tree_clean": True,
            "dirty_paths": [],
            "dirty_count": 0,
        },
    )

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

    server, thread, upstream = _serve(Upstream)
    try:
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
        _stop(server, thread)

    assert seen[0]["authorization"] == "Bearer token-123"
    assert "authorization" not in seen[1]


def test_the_proxy_refuses_to_act_as_a_general_forwarder(capture_module: ModuleType) -> None:
    server, thread, upstream = _serve(http.server.BaseHTTPRequestHandler)
    try:
        with capture_module._authed_proxy(upstream, "token") as base:
            local = urlsplit(base)

            # Absolute-form target: the shape a forwarder is asked for.
            conn = http.client.HTTPConnection(str(local.hostname), int(local.port or 0), timeout=5)
            conn.request("GET", "http://example.com/v1/findings", headers={"host": "example.com"})
            assert conn.getresponse().status == 400
            conn.close()

            # CONNECT: the shape a tunnel is asked for.
            conn = http.client.HTTPConnection(str(local.hostname), int(local.port or 0), timeout=5)
            conn.request("CONNECT", "example.com:443")
            assert conn.getresponse().status == 405
            conn.close()
    finally:
        _stop(server, thread)


def test_the_proxy_does_not_follow_a_redirect_with_the_bearer(capture_module: ModuleType) -> None:
    """A redirect must not carry the Authorization header to another host."""
    hits: list[str] = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            hits.append(self.path)
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    target_server, target_thread, target_base = _serve(Target)

    class Redirect(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            self.send_response(302)
            self.send_header("location", f"{target_base}/stolen")
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    redirect_server, redirect_thread, redirect_base = _serve(Redirect)
    try:
        with capture_module._authed_proxy(redirect_base, "secret-token") as base:
            with pytest.raises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(f"{base}/v1/findings")
            assert caught.value.code == 302
    finally:
        _stop(redirect_server, redirect_thread)
        _stop(target_server, target_thread)

    assert hits == []


def test_a_view_with_the_wrong_http_status_is_a_failed_view(capture_module: ModuleType) -> None:
    shots = [
        {"file": "25-cross-tenant-rejected.png", "status": "PASS", "note": "rejected"},
    ]
    expectations = {
        "25-cross-tenant-rejected.png": {
            "expected_status": 403,
            "observed_status": 200,
            "match": False,
        },
    }

    result = capture_module._apply_expectations(shots, expectations)

    assert result[0]["status"] == "FAIL"
    assert "expected HTTP 403" in result[0]["note"]
    assert result[0]["expectation"]["observed_status"] == 200


def test_a_view_with_the_expected_http_status_stays_passed(capture_module: ModuleType) -> None:
    shots = [{"file": "27-no-credentials-rejected.png", "status": "PASS", "note": "rejected"}]
    expectations = {
        "27-no-credentials-rejected.png": {
            "expected_status": 401,
            "observed_status": 401,
            "match": True,
        },
    }

    result = capture_module._apply_expectations(shots, expectations)

    assert result[0]["status"] == "PASS"


def test_git_state_reports_unknown_rather_than_a_plausible_default(
    capture_module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise OSError("git unavailable")

    monkeypatch.setattr(capture_module.subprocess, "run", boom)

    state = capture_module._git_state()

    assert state["commit_sha"] is None
    assert state["tree_clean"] is None


def test_the_manifest_records_digest_mime_and_unknown_results(
    capture_module: ModuleType, tmp_path: Path
) -> None:
    payload = _png_bytes(8, 6)
    (tmp_path / "20-findings-list.png").write_bytes(payload)
    (tmp_path / "raw-capture.json").write_text('{"a": 1}', encoding="utf-8")
    (tmp_path / "unexpected.bin").write_bytes(b"\x00\x01")

    provenance = {
        "commit_sha": "a" * 40,
        "ci": {"run_id": "run-9", "workflow": "CI", "run_attempt": "1"},
        "missing": [],
    }
    path = capture_module._write_manifest(
        tmp_path,
        results={"20-findings-list.png": "PASS", "raw-capture.json": "PASS"},
        provenance=provenance,
    )

    manifest = json.loads(path.read_text(encoding="utf-8"))
    assert manifest["provenance"]["commit_sha"] == "a" * 40
    assert manifest["provenance"]["ci"]["run_id"] == "run-9"

    entries = {entry["artifact_path"]: entry for entry in manifest["artifacts"]}
    assert "manifest.json" not in entries
    assert entries["20-findings-list.png"]["sha256"] == hashlib.sha256(payload).hexdigest()
    assert entries["20-findings-list.png"]["mime_type"] == "image/png"
    assert entries["20-findings-list.png"]["dimensions"] == {"width": 8, "height": 6}
    assert entries["20-findings-list.png"]["scenario_id"].startswith("R11-VIEW-01")
    assert entries["20-findings-list.png"]["screenshot_path"] == "20-findings-list.png"
    assert entries["raw-capture.json"]["mime_type"] == "application/json"
    assert entries["raw-capture.json"]["screenshot_path"] is None
    assert entries["raw-capture.json"]["dimensions"] is None
    # No result was supplied for this file: it is unknown, not PASS.
    assert entries["unexpected.bin"]["test_result"] == "UNKNOWN"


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


async def test_a_views_capture_without_a_browser_exits_two(
    capture_module: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def empty(_out: Path) -> list[object]:
        return []

    async def no_migrations(_out: Path) -> dict[str, object]:
        return {}

    async def not_run(
        _out: Path,
        *,
        tenant: UUID,
        finding_id: str | None,
        empty_tenant: UUID | None = None,
    ) -> list[dict[str, object]]:
        return [{"file": "20-findings-list.png", "status": "NOT RUN", "note": "no browser"}]

    monkeypatch.setattr(capture_module, "_raw_captures", empty)
    monkeypatch.setattr(capture_module, "_migrations", no_migrations)
    monkeypatch.setattr(capture_module, "_screenshots", lambda _out, _phase: [])
    monkeypatch.setattr(capture_module, "_view_screenshots", not_run)
    monkeypatch.setattr(capture_module, "_chrome", lambda: None)
    monkeypatch.setattr(
        capture_module,
        "_git_state",
        lambda: {
            "commit_sha": "a" * 40,
            "branch": "main",
            "tree_clean": True,
            "dirty_paths": [],
            "dirty_count": 0,
        },
    )

    args = Namespace(phase="b", out_dir=str(tmp_path), run_id="run-1", views=True)
    code = await capture_module.main_async(args)

    assert code == 2


def test_a_non_empty_list_is_not_the_empty_state(capture_module: ModuleType) -> None:
    """200 with content is a different claim from 200 with []; pixels can't tell."""
    shots = [{"file": "29-empty-findings-list.png", "status": "PASS", "note": "empty"}]
    expectations = {
        "29-empty-findings-list.png": {
            "expected_status": 200,
            "observed_status": 200,
            "match": True,
            "empty": False,
            "detail": '[{"id": "f-1"}]',
        }
    }

    result = capture_module._apply_expectations(shots, expectations)

    assert result[0]["status"] == "FAIL"
    assert "expected an empty list" in result[0]["note"]


def test_a_200_empty_list_is_the_empty_state(capture_module: ModuleType) -> None:
    shots = [{"file": "29-empty-findings-list.png", "status": "PASS", "note": "empty"}]
    expectations = {
        "29-empty-findings-list.png": {
            "expected_status": 200,
            "observed_status": 200,
            "match": True,
            "empty": True,
            "detail": "[]",
        }
    }

    result = capture_module._apply_expectations(shots, expectations)

    assert result[0]["status"] == "PASS"
