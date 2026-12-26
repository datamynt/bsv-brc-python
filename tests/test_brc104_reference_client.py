"""BRC-104 interop: the reference TypeScript client against the ASGI adapter.

The other BRC-104 tests play both sides in Python, so a mistake shared by
both sides passes. These run the real ``AuthFetch`` from published
``@bsv/sdk`` releases against the middleware behind a real HTTP server.

    npm ci --prefix tests/interop
    pytest tests/test_brc104_reference_client.py

Without Node or the packages the tests are skipped, unless
``BSV_BRC_REQUIRE_INTEROP=1`` is set (as in CI), which makes that a failure.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from bsv.keys import PrivateKey
from bsv.wallet.wallet_impl import ProtoWallet

from bsv_brc.brc104.adapters.asgi import AuthMiddleware

INTEROP_DIR = Path(__file__).parent / "interop"
SDK_VERSIONS = ["2.0.13", "2.8.11", "4.3.0"]
REQUIRED = os.environ.get("BSV_BRC_REQUIRE_INTEROP") == "1"


def _unavailable(reason: str) -> None:
    if REQUIRED:
        pytest.fail(reason)
    pytest.skip(reason)


async def _echo(request: Request) -> Response:
    return JSONResponse(
        {
            "identity": request.scope["bsv_auth"]["identity_key"],
            "method": request.method,
            "path": request.scope["path"],
            "query": request.scope["query_string"].decode("latin-1"),
            "body": (await request.body()).decode("utf-8"),
        },
        status_code=int(request.query_params.get("status", "200")),
        headers={"x-bsv-example": "signed"},
    )


async def _untyped(_request: Request) -> Response:
    return Response(b"raw", media_type=None)


async def _empty(_request: Request) -> Response:
    return Response(status_code=204)


@pytest.fixture(scope="module")
def base_url():
    uvicorn = pytest.importorskip("uvicorn")
    app = AuthMiddleware(
        Starlette(
            routes=[
                Route("/untyped", _untyped),
                Route("/empty", _empty),
                Route("/{rest:path}", _echo, methods=["GET", "POST", "PUT"]),
            ]
        ),
        wallet=ProtoWallet(PrivateKey()),
    )
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            pytest.fail("test server did not start")
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def _run_client(version: str, base_url: str, *groups: list[dict]) -> list[dict]:
    node = shutil.which("node")
    if node is None:
        _unavailable("node is not installed")
    package = INTEROP_DIR / "node_modules" / f"sdk-{version}" / "package.json"
    if not package.exists():
        _unavailable("run `npm ci --prefix tests/interop` first")
    assert json.loads(package.read_text())["version"] == version
    result = subprocess.run(
        [node, "client.mjs", f"sdk-{version}", base_url, json.dumps(groups)],
        cwd=INTEROP_DIR,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


def _get(path: str) -> dict:
    return {"path": path, "options": {"method": "GET"}}


def _send(method: str, path: str, body: str, content_type: str) -> dict:
    return {
        "path": path,
        "options": {
            "method": method,
            "body": body,
            "headers": {"content-type": content_type, "x-bsv-note": "hello"},
        },
    }


# (id, request, expected status, expected fields of the echoed request)
CASES = [
    ("plain", _get("/hello"), 200, {"path": "/hello", "query": ""}),
    ("query", _get("/hello?a=1&b=x%20y"), 200, {"query": "a=1&b=x%20y"}),
    ("encoded-space", _get("/a%20b"), 200, {"path": "/a b"}),
    ("encoded-slash", _get("/a%2Fb"), 200, {"path": "/a/b"}),
    ("encoded-question-mark", _get("/a%3Fb?c=1"), 200, {"path": "/a?b", "query": "c=1"}),
    ("non-ascii", _get("/bl%C3%A5b%C3%A6r"), 200, {"path": "/blåbær"}),
    ("error-status", _get("/hello?status=418"), 418, {}),
    (
        "post-json",
        _send("POST", "/hello", '{"a":1}', "application/json; charset=utf-8"),
        200,
        {"method": "POST", "body": '{"a":1}'},
    ),
    (
        "put-text",
        _send("PUT", "/a%20b", "hei på deg", "text/plain"),
        200,
        {"method": "PUT", "body": "hei på deg"},
    ),
]


@pytest.mark.parametrize("version", SDK_VERSIONS)
def test_requests_round_trip(version: str, base_url: str) -> None:
    """Each case with its own client, then all of them in one session."""
    requests = [case[1] for case in CASES]
    results = _run_client(version, base_url, *([r] for r in requests), requests)

    problems = []
    for (name, _request, status, expected), result in zip(CASES * 2, results, strict=True):
        if not result["ok"]:
            problems.append(f"{name}: {result['error']}")
            continue
        echoed = json.loads(result["body"])
        assert echoed["identity"], name
        got = {key: echoed[key] for key in expected}
        if (result["status"], result["header"], got) != (status, "signed", expected):
            problems.append(f"{name}: {result}")
    assert not problems, "\n".join(problems)


@pytest.mark.parametrize("version", SDK_VERSIONS)
def test_reply_without_content_type(version: str, base_url: str) -> None:
    (result,) = _run_client(version, base_url, [_get("/untyped")])
    assert result["ok"], result
    assert (result["status"], result["body"]) == (200, "raw")


@pytest.mark.parametrize("version", ["2.8.11", "4.3.0"])
def test_empty_reply(version: str, base_url: str) -> None:
    (result,) = _run_client(version, base_url, [_get("/empty")])
    assert result["ok"], result
    assert (result["status"], result["body"]) == (204, "")


def test_empty_reply_is_not_accepted_by_2_0_13(base_url: str) -> None:
    """Known limit: one encoding cannot satisfy both client generations.

    2.0.13 verifies an empty reply with body length ``0``, newer releases
    with ``-1``. The adapter follows the newer ones.
    """
    (result,) = _run_client("2.0.13", base_url, [_get("/empty")])
    assert not result["ok"], result
