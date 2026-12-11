"""Third-party consumers of ``orjson`` must work against the meteorjson fork.

``tests/unit/test_orjson_shim.py`` proves the *import* is redirected. This file
proves the *call paths* that actually run in this application's dependency
graph still behave: ``langgraph_sdk`` parses SSE streams and HTTP error bodies
with ``orjson``, and ``langsmith`` uses ``orjson.Fragment`` to embed raw JSON.
An import-level guarantee alone would not catch a missing ``Fragment`` or a
semantic change in ``loads``.

Everything here is offline and deterministic: the inputs are bytes we build
ourselves, and no client is constructed or network call made.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

pytestmark = pytest.mark.unit


def test_consumers_bind_orjson_to_the_fork() -> None:
    """Every third-party module that imports orjson got the fork, not upstream."""
    import sys
    from typing import Any, cast

    import langgraph_sdk.errors  # noqa: F401  (import registers the module)
    import langgraph_sdk.sse  # noqa: F401
    from langsmith._internal import _orjson as langsmith_orjson

    # The consumers bind `orjson` as a module-global; read it dynamically so
    # this test asserts the installed binding, not mypy's re-export view.
    sse_module = cast(Any, sys.modules["langgraph_sdk.sse"])
    errors_module = cast(Any, sys.modules["langgraph_sdk.errors"])
    assert sse_module.orjson.__name__ == "meteorjson"
    assert errors_module.orjson.__name__ == "meteorjson"
    # langsmith re-exports orjson's symbols from its own shim module, so check
    # the implementing module rather than the module that holds the name.
    assert langsmith_orjson.loads.__module__ == "meteorjson"
    assert langsmith_orjson.dumps.__module__ == "meteorjson"


def test_no_upstream_orjson_package_directory_exists() -> None:
    """The vulnerable distribution is absent, not merely shadowed on sys.path."""
    import orjson

    # `import orjson` resolves inside the meteorjson package; the sibling
    # `orjson/` directory (upstream's compiled extension) must not exist.
    meteorjson_dir = Path(orjson.__file__).parent
    site_packages = meteorjson_dir.parent
    assert not (site_packages / "orjson").exists(), (
        "an upstream orjson package directory is still installed"
    )
    assert not list(meteorjson_dir.glob("orjson*.so"))


def test_langgraph_sdk_sse_decoder_parses_an_event_stream() -> None:
    """Drive langgraph_sdk's real SSE parser, which calls orjson.loads."""
    from langgraph_sdk.sse import SSEDecoder

    decoder = SSEDecoder()
    parts = [
        part
        for line in (b"event: values", b'data: {"messages": ["hi"], "n": 1}', b"", b"")
        if (part := decoder.decode(line)) is not None
    ]

    assert len(parts) == 1
    assert parts[0].event == "values"
    assert parts[0].data == {"messages": ["hi"], "n": 1}


def test_langgraph_sdk_error_body_decoding_parses_json() -> None:
    """Drive langgraph_sdk's error-body parser, the other orjson.loads call site."""
    from langgraph_sdk.errors import _decode_error_body

    response = httpx.Response(400, content=b'{"detail": "bad request"}')
    assert _decode_error_body(response) == {"detail": "bad request"}


def test_langsmith_fragment_embedding_still_works() -> None:
    """langsmith embeds already-serialised payloads with orjson.Fragment."""
    from langsmith._internal import _orjson as langsmith_orjson

    wrapped = {"inputs": langsmith_orjson.Fragment(b'{"raw": true}'), "extra": {"a": 1}}
    encoded = langsmith_orjson.dumps(wrapped)

    assert b'"inputs":{"raw": true}' in encoded
    assert langsmith_orjson.loads(encoded) == {"inputs": {"raw": True}, "extra": {"a": 1}}


def test_orjson_semantics_match_upstream_contract() -> None:
    """Guard the behaviours callers rely on: bytes output, strict types, errors."""
    import orjson

    assert orjson.dumps({"b": 2, "a": 1}, option=orjson.OPT_SORT_KEYS) == b'{"a":1,"b":2}'
    assert orjson.loads(b'{"x": null}') == {"x": None}
    assert orjson.loads(b'{"x": 1}') == {"x": 1}
    with pytest.raises(orjson.JSONDecodeError):
        orjson.loads(b"{not json")
    with pytest.raises(TypeError):
        orjson.dumps({"k": object()})
