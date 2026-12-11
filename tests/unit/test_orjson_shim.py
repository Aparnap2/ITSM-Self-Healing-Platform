"""The runtime must replace, not merely tolerate, the vulnerable `orjson`.

Upstream `orjson 3.13.0` is the latest PyPI release and carries four unfixed
advisories (PYSEC-2026-4403/4404/4405/4406). The mitigation has two halves, and
losing either one reinstalls the vulnerable native extension:

* ``meteorjson[orjson]`` provides ``meteorjson-orjson``, whose ``.pth`` import
  hook aliases ``import orjson`` to the fork;
* ``[tool.uv] exclude-dependencies = ["orjson"]`` stops ``langgraph-sdk`` and
  ``langsmith`` from pulling upstream back in.

These tests are offline. They fail if the dependency, the exclusion, or the
installed replacement disappears, which is what makes the mitigation
reviewable rather than a claim in a comment.
"""

from __future__ import annotations

import importlib.metadata as metadata
import tomllib
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = REPO_ROOT / "uv.lock"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"


def _installed_distributions() -> dict[str, str]:
    """Installed distribution names (normalised to lower case) and versions."""
    installed: dict[str, str] = {}
    for dist in metadata.distributions():
        name = dist.metadata["Name"]
        if name:
            installed[name.lower()] = dist.version
    return installed


def test_upstream_orjson_is_not_installed() -> None:
    installed = _installed_distributions()
    assert "orjson" not in installed, (
        f"upstream orjson {installed.get('orjson')} is installed; "
        "the meteorjson replacement is not in effect"
    )


def test_meteorjson_replacement_is_installed() -> None:
    installed = _installed_distributions()
    assert "meteorjson" in installed
    assert "meteorjson-orjson" in installed


def test_import_orjson_resolves_to_the_fork() -> None:
    import orjson

    assert orjson.__name__ == "meteorjson", (
        f"import orjson resolved to {orjson.__name__!r}, not the meteorjson fork"
    )
    assert orjson.__file__ is not None
    assert "meteorjson" in Path(orjson.__file__).parts
    assert orjson.loads(orjson.dumps({"a": 1})) == {"a": 1}
    assert hasattr(orjson, "OPT_NON_STR_KEYS")


def test_lockfile_pins_the_replacement_and_not_upstream() -> None:
    lock = tomllib.loads(LOCK_PATH.read_text(encoding="utf-8"))
    names = {package["name"] for package in lock.get("package", [])}
    assert "orjson" not in names, "uv.lock still resolves upstream orjson"
    assert "meteorjson" in names
    assert "meteorjson-orjson" in names


def test_pyproject_declares_the_replacement_and_the_exclusion() -> None:
    project = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    dependencies = project["project"]["dependencies"]
    assert any(str(dep).startswith("meteorjson[orjson]") for dep in dependencies)
    assert project["tool"]["uv"]["exclude-dependencies"] == ["orjson"]
