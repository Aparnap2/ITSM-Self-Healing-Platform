FROM python:3.12-slim

# Security patches: the python:3.12-slim tag lags the Debian security archive,
# so the image inherits HIGH findings in OS packages that already have fixed
# versions published. Upgrade in place rather than weakening the trivy gate.
#
# Targeted per-package installs do not scale: they were used for zlib1g
# (CVE-2026-76844 / CVE-2026-85091) and then the image failed again on
# libc6/libc-bin (CVE-2026-136270) and libssl3t64 (CVE-2026-107494). A full
# upgrade keeps the OS layer current, so a newly published Debian CVE in an
# unrelated package does not silently turn every CI run red.
#
# Trade-off: the OS layer is no longer byte-identical over time. That is
# deliberate — the trivy gate is the deterministic check on image contents and
# fails on CRITICAL/HIGH OS/library findings that already have a fixed version.
# Findings with no upstream fix are suppressed by `ignore-unfixed: true`: they
# are an accepted, documented risk, not evidence that the image is free of them.
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN pip install --no-cache-dir uv \
    && useradd --system --create-home --uid 10001 --shell /usr/sbin/nologin itsm \
    && mkdir -p /app && chown itsm:itsm /app

WORKDIR /app
USER root

# Project metadata first, so dependency resolution is cached separately from
# source changes. README.md is required because pyproject.toml declares it as
# the project readme (hatchling reads it during the build).
COPY pyproject.toml uv.lock README.md ./

# Install only third-party dependencies (no project build yet).
RUN uv sync --frozen --no-dev --no-install-project

# Application source + migrations (needed to build/install the project itself).
COPY src ./src
COPY migrations ./migrations

# Install the project (editable-free) into the system site-packages.
RUN uv sync --frozen --no-dev

ENV PYTHONPATH=/app/src \
    PATH="/app/.venv/bin:$PATH"

USER itsm

CMD ["python", "-m", "itsm_agent.workers.consumer"]
