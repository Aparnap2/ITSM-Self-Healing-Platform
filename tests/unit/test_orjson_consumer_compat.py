"""Third-party consumers of ``orjson`` must work against the meteorjson fork.

``tests/unit/test_orjson_shim.py`` proves the *import* is redirected. This file
proves the *behaviour* survives: which symbols exist, how they serialise, how
they fail, and — most importantly — that the code paths which actually run in
this dependency graph still work.

``langgraph_sdk`` parses SSE frames and HTTP error bodies with ``orjson``;
``langsmith`` uses ``orjson.Fragment`` to embed pre-serialised JSON. A
symbol-existence check alone would not catch a semantic change, so each
assertion below was measured against the installed package rather than copied
from upstream's documentation.

Everything here is offline and deterministic: inputs are built locally, no
client is constructed, and no network call is made.
"""

from __future__ import annotations

import datetime
import json
import sys
import uuid
from pathlib import Path
from typing import Any, cast

import httpx
import pytest

pytestmark = pytest.mark.unit

# The public surface upstream orjson 3.13.0 exposes, and therefore the surface a
# dependency may use. `meteorjson[orjson]` is pinned `>=3.13,<4`, so a future
# 3.13.x could in principle drop a symbol; this fails loudly if it does instead
# of surfacing as an AttributeError inside langsmith at runtime.
EXPECTED_PUBLIC_SURFACE = {
    "Fragment",
    "JSONDecodeError",
    "JSONEncodeError",
    "dumps",
    "loads",
    "OPT_APPEND_NEWLINE",
    "OPT_INDENT_2",
    "OPT_NAIVE_UTC",
    "OPT_NON_STR_KEYS",
    "OPT_OMIT_MICROSECONDS",
    "OPT_PASSTHROUGH_DATACLASS",
    "OPT_PASSTHROUGH_DATETIME",
    "OPT_PASSTHROUGH_SUBCLASS",
    "OPT_SERIALIZE_DATACLASS",
    "OPT_SERIALIZE_NUMPY",
    "OPT_SERIALIZE_UUID",
    "OPT_SORT_KEYS",
    "OPT_STRICT_INTEGER",
    "OPT_UTC_Z",
}


def test_consumers_bind_orjson_to_the_fork() -> None:
    """Every third-party module that imports orjson got the fork, not upstream."""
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
    # `orjson/` directory (upstream's package) must not exist, and upstream's
    # native extension must not be present as a top-level module either.
    meteorjson_dir = Path(orjson.__file__).parent
    site_packages = meteorjson_dir.parent
    assert not (site_packages / "orjson").exists(), (
        "an upstream orjson package directory is still installed"
    )
    assert not list(site_packages.glob("orjson*.so")), (
        "an upstream orjson native extension is installed at the top level"
    )


def test_fork_exposes_the_full_orjson_api_surface() -> None:
    import orjson

    missing = sorted(symbol for symbol in EXPECTED_PUBLIC_SURFACE if not hasattr(orjson, symbol))
    assert not missing, f"the meteorjson fork is missing orjson symbols: {missing}"


def test_serialization_contract_matches_upstream() -> None:
    """Options, scalar types, and Fragment embedding behave as callers expect."""
    import orjson

    assert orjson.dumps({"b": 2, "a": 1}, option=orjson.OPT_SORT_KEYS) == b'{"a":1,"b":2}'
    assert orjson.dumps({"a": 1}, option=orjson.OPT_INDENT_2) == b'{\n  "a": 1\n}'
    assert orjson.dumps({"a": 1}, option=orjson.OPT_APPEND_NEWLINE) == b'{"a":1}\n'

    # Temporal and identifier types serialise natively, as upstream does.
    assert orjson.dumps({"t": datetime.datetime(2020, 1, 1)}) == b'{"t":"2020-01-01T00:00:00"}'
    assert (
        orjson.dumps({"t": datetime.datetime(2020, 1, 1)}, option=orjson.OPT_NAIVE_UTC)
        == b'{"t":"2020-01-01T00:00:00+00:00"}'
    )
    assert (
        orjson.dumps(
            {"t": datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)},
            option=orjson.OPT_UTC_Z,
        )
        == b'{"t":"2020-01-01T00:00:00Z"}'
    )
    assert orjson.dumps({"d": datetime.date(2020, 1, 2)}) == b'{"d":"2020-01-02"}'
    assert orjson.dumps({"u": uuid.UUID(int=1)}) == b'{"u":"00000000-0000-0000-0000-000000000001"}'

    # Non-string keys require the opt-in flag; a `default` hook handles the rest.
    with pytest.raises(TypeError):
        orjson.dumps({1: "a"})
    assert orjson.dumps({1: "a"}, option=orjson.OPT_NON_STR_KEYS) == b'{"1":"a"}'
    assert orjson.dumps({"x": {1, 2}}, default=lambda o: sorted(o)) == b'{"x":[1,2]}'

    # Non-finite floats become `null` on encode (upstream behaviour).
    assert orjson.dumps({"nan": float("nan"), "inf": float("inf")}) == b'{"nan":null,"inf":null}'

    # Fragment embeds raw JSON, both standalone and nested (langsmith's usage).
    assert orjson.dumps(orjson.Fragment(b'{"raw":1}')) == b'{"raw":1}'
    assert b'"inputs":{"raw": true}' in orjson.dumps({"inputs": orjson.Fragment(b'{"raw": true}')})


def test_deserialization_inputs_and_errors_match_upstream() -> None:
    import orjson

    assert orjson.loads(b'{"x": 1}') == {"x": 1}
    assert orjson.loads(bytearray(b'{"x": 1}')) == {"x": 1}
    assert orjson.loads(memoryview(b'{"x": 1}')) == {"x": 1}
    assert orjson.loads('{"x": 1}') == {"x": 1}

    with pytest.raises(orjson.JSONDecodeError):
        orjson.loads(b"{not json")
    with pytest.raises(orjson.JSONDecodeError):
        orjson.loads(b"1 2")  # trailing content is rejected
    with pytest.raises(orjson.JSONDecodeError):
        orjson.loads(b"NaN")  # upstream refuses non-standard constants


def test_exception_hierarchy_is_preserved() -> None:
    """Callers catch these as ValueError/TypeError, so the bases must not change."""
    import orjson

    assert issubclass(orjson.JSONDecodeError, ValueError)
    assert issubclass(orjson.JSONDecodeError, json.JSONDecodeError)
    assert issubclass(orjson.JSONEncodeError, TypeError)

    with pytest.raises(TypeError):
        orjson.dumps({"k": object()})


def test_released_memoryview_raises_instead_of_crashing() -> None:
    """PYSEC-2026-4405 (use-after-free) must stay fixed in the fork.

    A released ``memoryview`` previously reached the decoder's buffer path and
    could be used after free. The fork checks ``PyMemoryView_IsReleased`` and
    rejects the input. If that check regressed, this would not merely fail an
    assertion: the interpreter would abort or read freed memory.
    """
    import orjson

    view = memoryview(b'{"a": 1}')
    assert orjson.loads(view) == {"a": 1}
    view.release()

    with pytest.raises(orjson.JSONDecodeError):
        orjson.loads(view)

    # The process is still healthy after handling the released buffer.
    assert orjson.loads(b'{"ok": true}') == {"ok": True}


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


def test_dumps_returns_exact_bytes_not_bytearray() -> None:
    """HTTP bodies and length math assume bytes; bytearray would be a silent change."""
    import orjson

    assert type(orjson.dumps({"a": 1})) is bytes


def test_langgraph_sdk_encode_path_calls_dumps_positionally() -> None:
    """The busiest consumer path passes `default` and `option` positionally.

    ``langgraph_sdk/_sync/http.py`` calls
    ``orjson.dumps(json, _orjson_default, OPT_SERIALIZE_NUMPY | OPT_NON_STR_KEYS)``.
    A fork that made those parameters keyword-only would raise ``TypeError`` on
    every LangGraph API request while every keyword-based test above still
    passed, so this drives the real helper.
    """
    from langgraph_sdk._sync.http import _decode_json, _encode_json
    from pydantic import BaseModel

    class Model(BaseModel):
        a: int

    headers, body = _encode_json({"m": Model(a=1), "tags": {1, 2}, 7: "x"})

    assert body is not None
    assert type(body) is bytes
    assert headers["Content-Type"] == "application/json"
    assert headers["Content-Length"] == str(len(body))
    assert json.loads(body) == {"m": {"a": 1}, "tags": [1, 2], "7": "x"}
    assert _decode_json(httpx.Response(200, content=body)) == json.loads(body)


def test_opt_passthrough_subclass_routes_subclass_to_default() -> None:
    """langsmith depends on this flag to redact secrets held in str subclasses.

    ``langsmith/_internal/_serde.py`` composes ``OPT_PASSTHROUGH_SUBCLASS`` so
    that builtin subclasses are routed through ``default``, which is the only
    place secret redaction can see them. If the fork ignored the flag, secrets
    in a ``str`` subclass would be serialised verbatim.
    """

    import orjson

    class SecretStr(str):
        pass

    seen: list[str] = []

    def default(obj: object) -> str:
        seen.append(str(obj))
        return "REDACTED"

    encoded = orjson.dumps(SecretStr("hunter2"), default, orjson.OPT_PASSTHROUGH_SUBCLASS)

    assert encoded == b'"REDACTED"'
    assert seen == ["hunter2"]


def test_combined_option_mask_serializes_dataclass_and_uuid() -> None:
    """langsmith ORs several OPT_* flags together; the combined mask must work."""
    import dataclasses

    import orjson

    @dataclasses.dataclass
    class Payload:
        u: uuid.UUID

    mask = orjson.OPT_SERIALIZE_DATACLASS | orjson.OPT_SERIALIZE_UUID | orjson.OPT_NON_STR_KEYS
    encoded = orjson.dumps({"d": Payload(uuid.UUID(int=1)), 2: "k"}, option=mask)

    assert json.loads(encoded) == {
        "d": {"u": "00000000-0000-0000-0000-000000000001"},
        "2": "k",
    }


def test_surrogate_and_large_integer_behaviour_matches_langsmith_assumptions() -> None:
    """langsmith's serde fallback branches on exactly these two behaviours."""
    import orjson

    # Lone surrogates must raise TypeError on encode, which is how langsmith
    # decides to fall back to a redacting stdlib-json path.
    with pytest.raises(TypeError):
        orjson.dumps("\ud800")
    with pytest.raises(orjson.JSONDecodeError):
        orjson.loads('"\ud800"')

    # Integers above 64-bit decode to float; langsmith routes those fields
    # through stdlib json precisely because orjson does this.
    assert isinstance(orjson.loads(b"18446744073709551616"), float)
    assert orjson.loads(b"9223372036854775807") == 9223372036854775807
