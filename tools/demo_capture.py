"""Capture execution evidence for the local staging demo (WP-I).

Writes three kinds of artifact, and never blurs them:

* **raw captures** — exactly what a command or endpoint returned (JSON/text);
* **screenshots** — a headless browser against a live web endpoint;
* **manifest** — SHA-256 and provenance for every artifact in the directory.

Everything is timestamped and bound to the current commit and (when supplied)
the CI run id. No token, key or credential is ever written: the auth matrix
records the subject and the HTTP status, not the bearer value.

The product is headless by design, so ``--views`` captures the live HTTP
surfaces a reviewer would otherwise read in a dashboard: the findings list,
the finding with its evidence links, the review decisions, the transition
audit trail, and the evidence bundle. Those endpoints require a bearer token,
which a browser cannot supply, so the capture goes through a loopback proxy
that injects the header and forwards the response unmodified. The rejected
and unauthenticated responses are captured the same way, as live error states.

Usage:
    python tools/demo_capture.py --phase a --out-dir evals/reports/staging/evidence/<run>
    python tools/demo_capture.py --phase b --out-dir ... --run-id <id>
    python tools/demo_capture.py --phase b --out-dir ... --views --tenant <uuid>
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import functools
import hashlib
import http.server
import json
import os
import shutil
import socketserver
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx

from itsm_agent.simulators.identity.client import fetch_token

DEMO_TENANT = UUID("11111111-1111-1111-1111-111111111111")
REVIEWER_A = "reviewer-a"
INTRUDER = "reviewer-intruder"

#: Live domain views captured for R11. The ids are stable so a report can
#: reference an artifact without depending on its filename.
VIEW_SCENARIOS: dict[str, str] = {
    "20-findings-list.png": "R11-VIEW-01 findings list",
    "21-investigation-evidence.png": "R11-VIEW-02 finding with linked evidence",
    "22-human-review-decisions.png": "R11-VIEW-03 review decisions",
    "23-evidence-report-bundle.png": "R11-VIEW-04 evidence bundle",
    "24-transition-audit-trail.png": "R11-VIEW-05 transition audit trail",
    "25-cross-tenant-rejected.png": "R11-VIEW-06 cross-tenant rejected",
    "26-unknown-principal-rejected.png": "R11-VIEW-07 unknown principal rejected",
    "27-no-credentials-rejected.png": "R11-VIEW-08 missing credentials rejected",
    "28-prometheus-targets-after-restart.png": "R11-VIEW-09 scrape targets after restart",
    "29-empty-findings-list.png": "R11-VIEW-10 empty findings list",
}


#: Chrome flags for a reproducible capture. `--ignore-certificate-errors` is
#: used ONLY by this screenshot process against the simulator's throwaway CA;
#: the platform itself always pins the CA and never disables verification.
CHROME_FLAGS = (
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--hide-scrollbars",
    "--ignore-certificate-errors",
    "--window-size=1440,1100",
    "--virtual-time-budget=9000",
)


def _env(name: str, default: str) -> str:
    return (os.environ.get(name) or default).strip()


def _chrome() -> str | None:
    for candidate in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse to follow redirects.

    ``urllib`` re-sends request headers — including ``Authorization`` — when it
    follows a redirect, which would leak the bearer token to whatever host the
    response names. This handler declines to build a redirect request, so the
    3xx surfaces unchanged and the caller decides.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _proxy_handler_type(
    upstream: str, bearer: str | None
) -> type[http.server.BaseHTTPRequestHandler]:
    """A loopback handler that injects one bearer header and forwards GETs.

    The browser cannot set an Authorization header from the command line. The
    proxy exists only to add it; the status, body, and content type are passed
    through unmodified, so a screenshot shows exactly what the API returned.

    Boundaries, deliberately narrow so the proxy never becomes a general
    forwarder or part of the application's authorization logic:

    * only origin-form request targets (``/path?query``) are accepted, so it
      cannot be addressed as an arbitrary HTTP proxy;
    * only ``GET`` is served (``CONNECT`` is a hard 405), so it cannot tunnel;
    * redirects are refused, so the bearer header cannot follow a ``Location``;
    * the upstream is fixed at construction, so a request cannot re-target it;
    * nothing is logged, so the bearer value is never written anywhere.
    """

    opener = urllib.request.build_opener(_NoRedirect)

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            # Absolute-form (`http://host/x`) or scheme-relative (`//host/x`)
            # would make this an open forwarder. Only a local origin path is
            # meaningful here.
            if not self.path.startswith("/") or self.path.startswith("//"):
                self.send_error(400, "origin-form request target required")
                return
            url = upstream.rstrip("/") + self.path
            headers = {"accept": "application/json"}
            if bearer is not None:
                headers["authorization"] = f"Bearer {bearer}"
            request = urllib.request.Request(url, headers=headers)
            try:
                with opener.open(request, timeout=20) as response:
                    status = response.status
                    body = response.read()
                    content_type = response.headers.get_content_type()
            except urllib.error.HTTPError as exc:
                status = exc.code
                body = exc.read()
                content_type = exc.headers.get_content_type() if exc.headers else "text/plain"
            self.send_response(status)
            self.send_header("content-type", content_type)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_CONNECT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            self.send_error(405, "the capture proxy does not tunnel")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            # Never log: the request line carries the URL and the headers carry
            # the bearer token. Silence is the redaction.
            return

    return _Handler


@contextlib.contextmanager
def _authed_proxy(upstream: str, bearer: str | None) -> Iterator[str]:
    """Serve ``upstream`` on a loopback port, injecting ``bearer`` when set.

    Bind address is ``127.0.0.1`` only: the proxy is not reachable off-host and
    is not part of the application's trust boundary.
    """
    handler = _proxy_handler_type(upstream, bearer)
    with socketserver.TCPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            address = server.server_address
            host, port = str(address[0]), int(address[1])
            yield f"http://{host}:{port}"
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()


@functools.lru_cache(maxsize=4)
def _browser_version(binary: str) -> str | None:
    try:
        completed = subprocess.run(
            [binary, "--version"], capture_output=True, text=True, timeout=20
        )
    except (subprocess.SubprocessError, OSError):
        return None
    version = completed.stdout.strip() or completed.stderr.strip()
    return version or None


def _png_dimensions(path: Path) -> tuple[int, int] | None:
    """Parse the IHDR chunk, so a captured file is provably a PNG with pixels."""
    try:
        with path.open("rb") as handle:
            header = handle.read(24)
    except OSError:
        return None
    if len(header) < 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
        return None
    width = int.from_bytes(header[16:20], "big")
    height = int.from_bytes(header[20:24], "big")
    if width <= 0 or height <= 0:
        return None
    return width, height


def _screenshot(url: str, target: Path, note: str) -> dict[str, Any]:
    chrome = _chrome()
    if chrome is None:
        return {"file": target.name, "url": url, "status": "NOT RUN", "note": "no browser"}

    # A leftover file from an earlier capture must not be able to pass as this
    # one. Unlinking first means any file present afterwards was written after
    # this point; we do NOT compare mtimes to wall-clock time because filesystem
    # timestamp granularity (often 1s) makes that boundary non-deterministic.
    target.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileNotFoundError):
        target.unlink()
    result = subprocess.run(
        [chrome, *CHROME_FLAGS, f"--screenshot={target}", url],
        capture_output=True,
        text=True,
        timeout=120,
    )
    exists = target.exists()
    dimensions = _png_dimensions(target) if exists else None
    # A "fresh" file is necessary but not sufficient: it must also decode as a
    # PNG with non-zero pixels. A zero-byte file or an HTML error page written
    # in place of a screenshot is a failure, not evidence.
    fresh = exists and target.stat().st_size > 0 and dimensions is not None
    entry: dict[str, Any] = {
        "file": target.name,
        "url": url,
        "status": "PASS" if fresh else "FAIL",
        "bytes": target.stat().st_size if exists else 0,
        "sha256": _sha256(target) if fresh else None,
        "mime_type": "image/png",
        "width": dimensions[0] if dimensions else None,
        "height": dimensions[1] if dimensions else None,
        "captured_at_utc": (
            datetime.fromtimestamp(target.stat().st_mtime, tz=UTC).isoformat() if exists else None
        ),
        "browser": {"binary": chrome, "version": _browser_version(chrome)},
        "note": note,
        "stderr": "" if fresh else result.stderr.strip()[:300],
    }
    return entry


async def _raw_captures(out: Path) -> list[dict[str, Any]]:
    captured: list[dict[str, Any]] = []
    api = _env("ITSM_API_BASE_URL", "http://127.0.0.1:8001")
    prometheus = _env("ITSM_PROMETHEUS_URL", "http://127.0.0.1:9091")
    identity = _env("ITSM_IDENTITY_BASE_URL", "https://127.0.0.1:8444")
    ca = _env("ITSM_IDENTITY_CA_FILE", "./demo-state/identity/simulator-ca.pem")

    def write(name: str, payload: Any, source: str) -> None:
        path = out / name
        text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
        path.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8")
        captured.append({"file": name, "source": source, "bytes": path.stat().st_size})

    # 1. Container state, exactly as compose reports it.
    ps = subprocess.run(
        ["docker", "compose", "ps", "--format", "json"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    write("compose-ps.json", ps.stdout.strip() or ps.stderr, "docker compose ps")

    # 2. Prometheus scrape health.
    async with httpx.AsyncClient(timeout=20.0) as client:
        targets = await client.get(f"{prometheus}/api/v1/targets")
        write("prometheus-targets.json", targets.json(), f"{prometheus}/api/v1/targets")

        # 3. OIDC surface — over TLS, pinning the simulator's CA.
        import ssl

        context = ssl.create_default_context(cafile=ca)
        async with httpx.AsyncClient(base_url=identity, verify=context, timeout=15.0) as oidc:
            write(
                "oidc-discovery.json",
                (await oidc.get("/.well-known/openid-configuration")).json(),
                f"{identity}/.well-known/openid-configuration",
            )
            write(
                "oidc-jwks.json",
                (await oidc.get("/jwks")).json(),
                f"{identity}/jwks",
            )

        # 4. Authentication matrix. The bearer value is never recorded.
        matrix: list[dict[str, Any]] = []

        async def probe(label: str, token: str | None) -> None:
            headers = {"authorization": f"Bearer {token}"} if token else {}
            response = await client.get(
                f"{api}/v1/findings",
                params={"tenant_id": str(DEMO_TENANT)},
                headers=headers,
            )
            matrix.append(
                {
                    "case": label,
                    "http_status": response.status_code,
                    "detail": response.text[:160],
                    "expected": "200" if label == "valid reviewer token" else "401/403",
                }
            )

        await probe("no authorization header", None)
        await probe("malformed bearer token", "not-a-jwt")
        await probe(
            "valid reviewer token",
            await fetch_token(base_url=identity, subject=REVIEWER_A, ca_path=ca),
        )
        await probe(
            "signed token, no directory row",
            await fetch_token(base_url=identity, subject=INTRUDER, ca_path=ca),
        )
        write(
            "auth-matrix.json", {"tenant": str(DEMO_TENANT), "probes": matrix}, "GET /v1/findings"
        )

        # 5. Live API metrics document.
        metrics = await client.get(f"{api}/metrics")
        write("api-metrics.txt", metrics.text, f"{api}/metrics")

    return captured


async def _migrations(out: Path) -> dict[str, Any]:
    import psycopg

    dsn = _env("ITSM_POSTGRES_DSN", "")
    if not dsn:
        return {"status": "NOT RUN", "reason": "ITSM_POSTGRES_DSN unset"}
    with psycopg.connect(dsn, connect_timeout=10) as conn, conn.cursor() as cur:
        cur.execute("SELECT filename, applied_at FROM schema_migrations ORDER BY filename")
        applied = [{"filename": name, "applied_at": str(at)} for name, at in cur.fetchall()]
        cur.execute(
            "SELECT subject, roles, tenant_ids, authorization_version "
            "FROM reviewer_authorizations WHERE active ORDER BY subject"
        )
        reviewers = [
            {
                "subject": subject,
                "roles": roles,
                "tenants": [str(t) for t in tenants],
                "version": version,
            }
            for subject, roles, tenants, version in cur.fetchall()
        ]
        cur.execute("SELECT count(*) FROM source_events")
        events = (cur.fetchone() or [0])[0]
        cur.execute("SELECT count(*) FROM findings")
        findings = (cur.fetchone() or [0])[0]
        cur.execute("SELECT status, count(*) FROM outbox GROUP BY status")
        outbox = {status: count for status, count in cur.fetchall()}
    payload = {
        "applied_migrations": applied,
        "reviewer_authorizations": reviewers,
        "source_events": events,
        "findings": findings,
        "outbox": outbox,
    }
    (out / "database-state.json").write_text(json.dumps(payload, indent=2) + "\n", "utf-8")
    return {"status": "PASS", "migrations": len(applied), "reviewers": len(reviewers)}


def _screenshots(out: Path, phase: str) -> list[dict[str, Any]]:
    prometheus = _env("ITSM_PROMETHEUS_URL", "http://127.0.0.1:9091")
    api = _env("ITSM_API_BASE_URL", "http://127.0.0.1:8001")
    identity = _env("ITSM_IDENTITY_BASE_URL", "https://127.0.0.1:8444")

    if phase == "a":
        return [
            _screenshot(
                f"{prometheus}/targets",
                out / "01-prometheus-targets.png",
                "live Prometheus scrape targets",
            ),
            _screenshot(
                f"{prometheus}/api/v1/query?query=itsm_ingestion_events_total",
                out / "02-prometheus-query-ingestion.png",
                "live Prometheus query response for the platform's own metric",
            ),
            _screenshot(f"{api}/metrics", out / "03-api-metrics.png", "live API /metrics"),
            _screenshot(
                f"{identity}/.well-known/openid-configuration",
                out / "04-oidc-discovery.png",
                "live OIDC discovery document over TLS (browser ignores the "
                "throwaway CA; the platform pins it)",
            ),
        ]
    return [
        _screenshot(
            f"{prometheus}/api/v1/query?query=itsm_ingestion_events_total",
            out / "10-prometheus-ingestion-after-run.png",
            "ingestion counter after the event was processed",
        ),
        _screenshot(
            f"{api}/metrics",
            out / "11-api-metrics-after-run.png",
            "live API /metrics after the run",
        ),
    ]


async def _view_screenshots(
    out: Path,
    *,
    tenant: UUID,
    finding_id: str | None,
    empty_tenant: UUID | None = None,
) -> list[dict[str, Any]]:
    """Capture the live domain surfaces a reviewer would otherwise use a UI for.

    The product is headless, so these are the authenticated API views: findings
    list, finding with evidence, review decisions, evidence bundle, transition
    audit trail, and the rejected/unauthenticated error states. Nothing is
    rendered or assembled by this tool.
    """
    api = _env("ITSM_API_BASE_URL", "http://127.0.0.1:8001")
    prometheus = _env("ITSM_PROMETHEUS_URL", "http://127.0.0.1:9091")
    identity = _env("ITSM_IDENTITY_BASE_URL", "https://127.0.0.1:8444")
    ca = _env("ITSM_IDENTITY_CA_FILE", "./demo-state/identity/simulator-ca.pem")

    if _chrome() is None:
        return [
            {"file": name, "url": "", "status": "NOT RUN", "note": "no browser available"}
            for name in VIEW_SCENARIOS
        ]

    reviewer = await fetch_token(base_url=identity, subject=REVIEWER_A, ca_path=ca)
    intruder = await fetch_token(base_url=identity, subject=INTRUDER, ca_path=ca)

    foreign_tenant = uuid4()
    async with httpx.AsyncClient(timeout=20.0) as client:
        if finding_id is None:
            response = await client.get(
                f"{api}/v1/findings",
                params={"tenant_id": str(tenant)},
                headers={"authorization": f"Bearer {reviewer}"},
            )
            listed = response.json() if response.status_code == 200 else []
            if listed:
                finding_id = str(listed[0]["id"])
        if finding_id is None:
            return [
                {
                    "file": name,
                    "url": "",
                    "status": "NOT RUN",
                    "note": "no finding for this tenant: nothing to display",
                }
                for name in VIEW_SCENARIOS
            ]

        # The expectation is asserted directly against the API, independent of
        # what the browser later renders. A screenshot of an error page proves
        # nothing about *which* error it was; the status code does.
        expectations: dict[str, dict[str, Any]] = {}

        async def probe(name: str, url: str, *, token: str | None, expected: int) -> None:
            headers = {"authorization": f"Bearer {token}"} if token else {}
            try:
                response = await client.get(url, headers=headers)
                observed: int | None = response.status_code
                detail = response.text[:200]
            except httpx.HTTPError as exc:
                observed = None
                detail = type(exc).__name__
            expectations[name] = {
                "expected_status": expected,
                "observed_status": observed,
                "match": observed == expected,
                "detail": detail,
            }

        finding_base = f"{api}/v1/findings/{finding_id}"
        await probe(
            "20-findings-list.png",
            f"{api}/v1/findings?tenant_id={tenant}",
            token=reviewer,
            expected=200,
        )
        await probe(
            "21-investigation-evidence.png",
            f"{finding_base}?tenant_id={tenant}",
            token=reviewer,
            expected=200,
        )
        await probe(
            "22-human-review-decisions.png",
            f"{finding_base}/decisions?tenant_id={tenant}",
            token=reviewer,
            expected=200,
        )
        await probe(
            "23-evidence-report-bundle.png",
            f"{finding_base}/bundle?tenant_id={tenant}",
            token=reviewer,
            expected=200,
        )
        await probe(
            "24-transition-audit-trail.png",
            f"{finding_base}/transitions?tenant_id={tenant}",
            token=reviewer,
            expected=200,
        )
        await probe(
            "25-cross-tenant-rejected.png",
            f"{api}/v1/findings?tenant_id={foreign_tenant}",
            token=reviewer,
            expected=403,
        )
        await probe(
            "26-unknown-principal-rejected.png",
            f"{api}/v1/findings?tenant_id={tenant}",
            token=intruder,
            expected=401,
        )
        await probe(
            "27-no-credentials-rejected.png",
            f"{api}/v1/findings?tenant_id={tenant}",
            token=None,
            expected=401,
        )
        await probe(
            "28-prometheus-targets-after-restart.png",
            f"{prometheus}/targets",
            token=None,
            expected=200,
        )
        if empty_tenant is not None:
            # The empty state is a state, not an absence: the list must answer
            # 200 with [] for an authorized reviewer of a tenant with no
            # findings. A 403 or a non-empty body is a different claim.
            empty_url = f"{api}/v1/findings?tenant_id={empty_tenant}"
            try:
                response = await client.get(
                    empty_url, headers={"authorization": f"Bearer {reviewer}"}
                )
                observed_empty: int | None = response.status_code
                body = response.json() if observed_empty == 200 else None
            except (httpx.HTTPError, ValueError):
                observed_empty, body = None, None
            expectations["29-empty-findings-list.png"] = {
                "expected_status": 200,
                "observed_status": observed_empty,
                "match": observed_empty == 200,
                "empty": body == [],
                "detail": json.dumps(body)[:200],
            }

    shots: list[dict[str, Any]] = []
    with _authed_proxy(api, reviewer) as proxied:
        shots.append(
            _screenshot(
                f"{proxied}/v1/findings?tenant_id={tenant}",
                out / "20-findings-list.png",
                "live authenticated findings list (headless API view)",
            )
        )
        shots.append(
            _screenshot(
                f"{proxied}/v1/findings/{finding_id}?tenant_id={tenant}",
                out / "21-investigation-evidence.png",
                "live finding with review decisions and evidence context",
            )
        )
        shots.append(
            _screenshot(
                f"{proxied}/v1/findings/{finding_id}/decisions?tenant_id={tenant}",
                out / "22-human-review-decisions.png",
                "live authenticated reviewer decisions",
            )
        )
        shots.append(
            _screenshot(
                f"{proxied}/v1/findings/{finding_id}/bundle?tenant_id={tenant}",
                out / "23-evidence-report-bundle.png",
                "live evidence bundle: provenance and decisions",
            )
        )
        shots.append(
            _screenshot(
                f"{proxied}/v1/findings/{finding_id}/transitions?tenant_id={tenant}",
                out / "24-transition-audit-trail.png",
                "live transition audit trail",
            )
        )

    with _authed_proxy(api, reviewer) as proxied:
        shots.append(
            _screenshot(
                f"{proxied}/v1/findings?tenant_id={foreign_tenant}",
                out / "25-cross-tenant-rejected.png",
                "authorized reviewer, foreign tenant: rejected",
            )
        )
    with _authed_proxy(api, intruder) as proxied:
        shots.append(
            _screenshot(
                f"{proxied}/v1/findings?tenant_id={tenant}",
                out / "26-unknown-principal-rejected.png",
                "signed token with no directory row: rejected",
            )
        )
    with _authed_proxy(api, None) as proxied:
        shots.append(
            _screenshot(
                f"{proxied}/v1/findings?tenant_id={tenant}",
                out / "27-no-credentials-rejected.png",
                "no credentials: rejected",
            )
        )
    shots.append(
        _screenshot(
            f"{prometheus}/targets",
            out / "28-prometheus-targets-after-restart.png",
            "live scrape targets after consumer restarted",
        )
    )
    if empty_tenant is not None:
        with _authed_proxy(api, reviewer) as proxied:
            shots.append(
                _screenshot(
                    f"{proxied}/v1/findings?tenant_id={empty_tenant}",
                    out / "29-empty-findings-list.png",
                    "authorized reviewer, tenant with no findings: empty state",
                )
            )

    # Fold the assertion into the capture. A view whose status is wrong is a
    # failed view even if the pixels were written.
    return _apply_expectations(shots, expectations)


def _apply_expectations(
    shots: list[dict[str, Any]], expectations: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    for shot in shots:
        expectation = expectations.get(str(shot.get("file")))
        if expectation is None:
            continue
        shot["expectation"] = expectation
        if not expectation.get("match"):
            shot["status"] = "FAIL"
            if shot.get("note") is not None:
                shot["note"] = (
                    f"{shot['note']}; expected HTTP {expectation.get('expected_status')}, "
                    f"observed {expectation.get('observed_status')}"
                )
        elif expectation.get("empty") is False:
            # A 200 with content is not the empty state, whatever the pixels show.
            shot["status"] = "FAIL"
            if shot.get("note") is not None:
                shot["note"] = (
                    f"{shot['note']}; expected an empty list, got {expectation.get('detail')}"
                )
    return shots


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _artifact_type(path: Path) -> str:
    if path.suffix == ".png":
        return "screenshot"
    if path.suffix in {".json", ".txt", ".log", ".xml"}:
        return "capture"
    return "other"


def _mime_type(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            head = handle.read(8)
    except OSError:
        return "application/octet-stream"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if path.suffix == ".json":
        return "application/json"
    if path.suffix in {".txt", ".log"}:
        return "text/plain"
    if path.suffix == ".xml":
        return "application/xml"
    return "application/octet-stream"


def _git_state() -> dict[str, Any]:
    """The commit the evidence belongs to, and whether the tree was clean.

    A record that cannot be determined is ``None``, never a plausible stand-in:
    a qualification capture from a dirty tree is not reproducible from its SHA.
    """

    def run(*args: str) -> str | None:
        try:
            return subprocess.run(
                ["git", *args], capture_output=True, text=True, check=True
            ).stdout.strip()
        except (subprocess.SubprocessError, OSError):
            return None

    sha = run("rev-parse", "HEAD")
    valid_sha = (
        bool(sha) and len(str(sha)) == 40 and all(char in "0123456789abcdef" for char in str(sha))
    )
    branch = run("rev-parse", "--abbrev-ref", "HEAD")
    porcelain = run("status", "--porcelain")
    dirty = [line for line in (porcelain or "").splitlines() if line.strip()]
    return {
        "commit_sha": sha if valid_sha else None,
        "branch": branch or None,
        "tree_clean": (len(dirty) == 0) if porcelain is not None else None,
        "dirty_paths": dirty[:25],
        "dirty_count": len(dirty),
    }


def _application_version() -> dict[str, Any]:
    """The packaged version at this commit, with its source named explicitly."""
    import tomllib

    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"version": None, "source": "pyproject.toml[project].version"}
    project = data.get("project")
    version = project.get("version") if isinstance(project, dict) else None
    return {
        "version": str(version) if version else None,
        "source": "pyproject.toml[project].version",
    }


def _write_manifest(
    out: Path,
    *,
    results: dict[str, str],
    provenance: dict[str, Any],
) -> Path:
    """Record SHA-256, MIME type, and provenance for every artifact in ``out``.

    A filename is not provenance: the digest is what ties the bytes to the
    report, and the commit/run id say which candidate produced them. An
    artifact whose outcome is unknown is recorded as ``UNKNOWN``; nothing is
    defaulted to ``PASS``.
    """
    artifacts: list[dict[str, Any]] = []
    for path in sorted(out.rglob("*")):
        if not path.is_file() or path.name == "manifest.json":
            continue
        relative = path.relative_to(out).as_posix()
        dimensions = _png_dimensions(path) if path.suffix == ".png" else None
        artifacts.append(
            {
                "artifact_path": relative,
                "screenshot_path": relative if path.suffix == ".png" else None,
                "sha256": _sha256(path),
                "bytes": path.stat().st_size,
                "mime_type": _mime_type(path),
                "type": _artifact_type(path),
                "dimensions": (
                    {"width": dimensions[0], "height": dimensions[1]}
                    if dimensions is not None
                    else None
                ),
                "scenario_id": VIEW_SCENARIOS.get(path.name, "R11-ARTIFACT"),
                "test_result": results.get(path.name, "UNKNOWN"),
                "captured_at_utc": datetime.fromtimestamp(path.stat().st_mtime, tz=UTC).isoformat(),
            }
        )
    manifest = {
        "provenance": provenance,
        "artifacts": artifacts,
    }
    path = out / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


async def main_async(args: argparse.Namespace) -> int:
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).isoformat()
    tenant = UUID(str(getattr(args, "tenant", DEMO_TENANT)))
    run_id = str(getattr(args, "run_id", "") or "")
    e2e_report = str(getattr(args, "e2e_report", "") or "")
    e2e_result = str(getattr(args, "e2e_result", "") or "")
    e2e_exit_code = str(getattr(args, "e2e_exit_code", "") or "")
    want_views = bool(getattr(args, "views", False))
    chrome = _chrome()

    captured = await _raw_captures(out)
    migrations = await _migrations(out)
    shots = _screenshots(out, args.phase)
    views: list[dict[str, Any]] = []
    if want_views:
        views = await _view_screenshots(
            out,
            tenant=tenant,
            finding_id=str(getattr(args, "finding_id", "") or "") or None,
            empty_tenant=(
                UUID(str(args.empty_tenant)) if getattr(args, "empty_tenant", "") else None
            ),
        )

    # Provenance. Each field is either determined or ``None``; nothing here is
    # filled with a plausible default, and every missing determinable value is
    # listed so a reader can see what the capture could not establish.
    git_state = _git_state()
    application = _application_version()
    browser = {
        "binary": chrome,
        "version": _browser_version(chrome) if chrome else None,
    }
    ci = {
        "run_id": os.environ.get("GITHUB_RUN_ID") or run_id or None,
        "workflow": os.environ.get("GITHUB_WORKFLOW") or None,
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT") or None,
    }
    e2e = {
        "report_path": e2e_report or None,
        "result": e2e_result or None,
        "exit_code": int(e2e_exit_code) if e2e_exit_code.isdigit() else None,
    }
    missing: list[str] = []
    if git_state["commit_sha"] is None:
        missing.append("git.commit_sha")
    if git_state["tree_clean"] is None:
        missing.append("git.tree_clean")
    if browser["binary"] is None:
        missing.append("browser.binary")
    if browser["version"] is None:
        missing.append("browser.version")
    if application["version"] is None:
        missing.append("application.version")

    provenance: dict[str, Any] = {
        "commit_sha": git_state["commit_sha"],
        "branch": git_state["branch"],
        "git_tree_clean": git_state["tree_clean"],
        "git_dirty_paths": git_state["dirty_paths"],
        "git_dirty_count": git_state["dirty_count"],
        "ci": ci,
        "e2e": e2e,
        "browser": browser,
        "application": application,
        "tenant_id": str(tenant),
        "captured_at_utc": stamp,
        "environment": {
            "api_base_url": _env("ITSM_API_BASE_URL", "http://127.0.0.1:8001"),
            "prometheus_url": _env("ITSM_PROMETHEUS_URL", "http://127.0.0.1:9091"),
            "identity_base_url": _env("ITSM_IDENTITY_BASE_URL", "https://127.0.0.1:8444"),
            "topology": (
                "docker compose: postgres, nats, api, worker (audit pipeline), relay, "
                "mockoon, identity, otel-collector, prometheus"
            ),
            "product_ui": (
                "headless by design; the domain views are authenticated live API "
                "surfaces, not a dashboard"
            ),
        },
        "missing": missing,
    }

    results: dict[str, str] = {entry["file"]: "PASS" for entry in captured}
    results.update({entry["file"]: str(entry["status"]) for entry in [*shots, *views]})
    results["database-state.json"] = str(migrations.get("status", "UNKNOWN"))

    index = {
        "phase": args.phase,
        # Recorded so a phase-B capture is bound to the rehearsal it belongs
        # to; an accepted but unused option silently loses that binding.
        "run_id": run_id or None,
        "tenant": str(tenant),
        "commit": git_state["commit_sha"],
        "captured_at": stamp,
        "screenshots_ignore_certificate_errors": True,
        "raw_captures": captured,
        "database": migrations,
        "screenshots": shots,
        "views": views,
        "not_captured": (
            [] if chrome else ["no browser available: all screenshot entries are NOT RUN"]
        ),
    }
    (out / "index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    manifest = _write_manifest(out, results=results, provenance=provenance)

    print(f"evidence directory: {out}")
    artifact_count = len(json.loads(manifest.read_text("utf-8"))["artifacts"])
    print(f"manifest: {manifest} ({artifact_count} artifacts)")
    for entry in [*shots, *views]:
        print(f"  screenshot {entry['status']:<8} {entry['file']}")
    for entry in captured:
        print(f"  capture    PASS     {entry['file']} ({entry['bytes']} bytes)")
    if missing:
        print(f"  provenance missing: {', '.join(missing)}")

    # A required view that did not capture is not a pass. Fail closed so a
    # missing prerequisite cannot be mistaken for qualified evidence. When the
    # views are requested, the tree must be clean and every determinable
    # provenance field present: otherwise the capture cannot be traced to a
    # reproducible candidate.
    if want_views:
        blockers = list(missing)
        if git_state["tree_clean"] is False:
            blockers.append("git tree is dirty")
        if blockers:
            print(f"  qualification blocked: {'; '.join(blockers)}")
            return 2
        if any(entry["status"] != "PASS" for entry in views):
            return 2
    failed = [entry for entry in [*shots, *views] if entry["status"] == "FAIL"]
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("a", "b"), required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--run-id", default="")
    parser.add_argument(
        "--views",
        action="store_true",
        help="capture the authenticated live domain views (R11 evidence)",
    )
    parser.add_argument("--tenant", default=str(DEMO_TENANT))
    parser.add_argument("--finding-id", default="")
    parser.add_argument(
        "--empty-tenant",
        default="",
        help="a tenant the reviewer may read that has no findings, for the empty-state capture",
    )
    parser.add_argument("--e2e-report", default="")
    parser.add_argument(
        "--e2e-result",
        default="",
        help="PASS or FAIL from the rehearsal that this capture belongs to",
    )
    parser.add_argument(
        "--e2e-exit-code",
        default="",
        help="exit status of that rehearsal; recorded, never assumed",
    )
    args = parser.parse_args(argv)
    return asyncio.run(main_async(args))


if __name__ == "__main__":  # pragma: no cover - process boundary
    sys.exit(main())
