# SPDX-License-Identifier: Apache-2.0
"""Articles 2 and 13: the fake reads a request's body before it refuses it, as the daemon does.

The fake answers HTTP/1.0 and closes after every answer. It refused an
operation it does not define on the strength of the request line alone, so a
client still writing the body — one whose body is larger than its send buffer —
had that write fail with a broken pipe, and a plain HTTP/1.1 client reports
that no server answered when one did. The daemon reads the body first, within
its bound, and ends a connection it answered unread in stages.

It also stamped that refusal with the generation of the query alone. The
daemon reads the body before it routes, so a request that declares its
generation in its body only is refused in that generation when it is one it
serves.
"""

from __future__ import annotations

import http.client
import json
import socket
from collections.abc import Iterator
from pathlib import Path

import pytest
from sayfirst_contract.generation import UNREAD_REQUEST_GENERATION
from sayfirst_contract_stub.stub import Stub
from sayfirst_contract_stub.stub_http import serve

#: A send buffer a few kilobytes long: far less than the bodies below, so the
#: client is still writing when the fake has answered.
SMALL_SEND_BUFFER = 4096
#: Within the bound the daemon reads, so the body is read before the refusal.
WITHIN_BOUND = 60000
#: Past the bound the daemon reads, and within what it drains after answering.
PAST_BOUND = 200000
#: The generation of a refusal given before the request's own was read.
UNREAD = UNREAD_REQUEST_GENERATION


@pytest.fixture
def fake(tmp_path: Path) -> Iterator[Path]:
    with serve(Stub("allow"), tmp_path / "f.sock") as socket_path:
        yield socket_path


def _plain_client(socket_path: Path) -> http.client.HTTPConnection:
    connection = http.client.HTTPConnection("sayfirst")
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SMALL_SEND_BUFFER)
    connection.sock.settimeout(10)
    connection.sock.connect(str(socket_path))
    return connection


def _ask(socket_path: Path, method: str, target: str, body: bytes) -> tuple[int, dict[str, object]]:
    """A plain HTTP/1.1 client: it writes the whole request, then reads the answer."""
    connection = _plain_client(socket_path)
    try:
        connection.request(method, target, body=body, headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def _padded(size: int, **members: object) -> bytes:
    document = json.dumps({**members, "padding": ""}).encode()
    padding = b"a" * (size - len(document))
    return document.replace(b'"padding": ""', b'"padding": "' + padding + b'"')


# -- the body is read, or drained, before the connection ends ------------------------

REACHES = {
    "post-unknown-path": ("POST", "/nowhere", WITHIN_BOUND, 404, "operation_unknown"),
    "post-read-only-path": ("POST", "/status", WITHIN_BOUND, 405, "operation_unknown"),
    "get-unknown-path": ("GET", "/nowhere", WITHIN_BOUND, 404, "operation_unknown"),
    "unknown-method": ("DELETE", "/decisions", WITHIN_BOUND, 405, "operation_unknown"),
    "post-past-bound": ("POST", "/nowhere", PAST_BOUND, 400, "request_malformed"),
    "ask-past-bound": ("POST", "/decisions", PAST_BOUND, 400, "request_malformed"),
    "get-past-bound": ("GET", "/status", PAST_BOUND, 400, "request_malformed"),
    "unknown-method-past-bound": ("DELETE", "/decisions", PAST_BOUND, 400, "request_malformed"),
}


@pytest.mark.parametrize("case", sorted(REACHES))
def test_a_refusal_reaches_a_client_still_writing_its_body(fake: Path, case: str) -> None:
    method, target, size, status, code = REACHES[case]
    body = _padded(size, contract_generation=2)
    assert len(body) == size
    for _ in range(3):
        answered, problem = _ask(fake, method, target, body)
        assert (answered, problem["code"]) == (status, code), problem


def test_a_body_past_the_bound_is_refused_as_the_daemon_refuses_it(fake: Path) -> None:
    answered, problem = _ask(fake, "POST", "/decisions", _padded(PAST_BOUND, contract_generation=2))
    assert (answered, problem["code"], problem["contract_generation"]) == (
        400,
        "request_malformed",
        UNREAD_REQUEST_GENERATION,
    ), problem
    assert problem["message"] == (
        f"Content-Length '{PAST_BOUND}' is past the 65536 bytes this daemon reads"
    )


# -- the refusal is in the generation the daemon answers it in -----------------------

#: (method, target, body) -> the generation of the refusal. The query is read
#: first; the body's generation counts only where the query declared none
#: served, only in a body read within the bound, only as a JSON integer, and
#: only on a method the binding defines — as the daemon reads them.
STAMPS: dict[str, tuple[str, str, bytes, int]] = {
    "body-2": ("POST", "/nowhere", b'{"contract_generation": 2}', 2),
    "body-1": ("POST", "/nowhere", b'{"contract_generation": 1}', 1),
    "body-2.0": ("POST", "/nowhere", b'{"contract_generation": 2.0}', 2),
    "body-text": ("POST", "/nowhere", b'{"contract_generation": "2"}', UNREAD),
    "body-true": ("POST", "/nowhere", b'{"contract_generation": true}', UNREAD),
    "body-unserved": ("POST", "/nowhere", b'{"contract_generation": 99}', UNREAD),
    "body-not-an-object": ("POST", "/nowhere", b"[2]", UNREAD),
    "body-unreadable": ("POST", "/nowhere", b"{", UNREAD),
    "query-first": ("POST", "/nowhere?contract_generation=1", b'{"contract_generation": 2}', 1),
    "query-unserved": ("POST", "/nowhere?contract_generation=9", b'{"contract_generation": 2}', 2),
    "read-only-path": ("POST", "/status", b'{"contract_generation": 2}', 2),
    "unknown-method": ("DELETE", "/nowhere", b'{"contract_generation": 2}', UNREAD),
    "past-bound": ("POST", "/nowhere", _padded(PAST_BOUND, contract_generation=2), UNREAD),
    "past-bound-query": (
        "POST",
        "/nowhere?contract_generation=2",
        _padded(PAST_BOUND, contract_generation=1),
        2,
    ),
}


@pytest.mark.parametrize("case", sorted(STAMPS))
def test_a_refusal_before_the_route_is_in_the_generation_the_daemon_reads(
    fake: Path, case: str
) -> None:
    method, target, body, generation = STAMPS[case]
    _, problem = _ask(fake, method, target, body)
    assert problem["contract_generation"] == generation, (case, problem)
