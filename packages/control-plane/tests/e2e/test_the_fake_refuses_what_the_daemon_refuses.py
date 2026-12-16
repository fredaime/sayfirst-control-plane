# SPDX-License-Identifier: Apache-2.0
"""Article 13: the published fake answers these requests as the daemon does.

Each request is sent to a daemon of this tree and to the fake, and the two
answers are compared by status and problem code: a delegation status that is
empty or not text, a member the schema types as text sent as `null`, a read
whose query names its generation twice, and a generation written as the JSON
numbers `2.0` and `1e0`, which the schema reads as the integers 2 and 1.
"""

from __future__ import annotations

import http.client
import json
import socket
from pathlib import Path

import pytest
from sayfirst_contract_stub.stub import Stub
from sayfirst_contract_stub.stub_http import serve

RULES = [("allow", "example.effect"), ("suspend", "example.waits")]
LINK = {"kind": "user", "name": "alice", "uid": 1000, "via": "scheduler"}


def _ask(**members: object) -> str:
    return json.dumps(
        {"contract_generation": 2, "capability": "example.effect", "scope": "local", **members}
    )


#: (method, target, raw body) — a raw body, so `2.0` and `1e0` reach the wire as written.
CASES: dict[str, tuple[str, str, str | None]] = {
    "status-empty": ("POST", "/decisions", _ask(delegation={"status": "", "chain": [LINK]})),
    "status-number": ("POST", "/decisions", _ask(delegation={"status": 7, "chain": [LINK]})),
    "correlation-null": ("POST", "/decisions", _ask(correlation=None)),
    "delegation-null": ("POST", "/decisions", _ask(delegation=None)),
    "generation-2.0": (
        "POST",
        "/decisions",
        '{"contract_generation": 2.0, "capability": "example.effect", "scope": "local"}',
    ),
    "generation-1e0": (
        "POST",
        "/decisions",
        '{"contract_generation": 1e0, "capability": "example.effect", "scope": "local"}',
    ),
    "query-twice": ("GET", "/policy/status?contract_generation=2&contract_generation=2", None),
}


class _Unix(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("sayfirst", timeout=20)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self._path)


def _send(path: str, method: str, target: str, body: str | None) -> tuple[int, object]:
    connection = _Unix(path)
    try:
        headers = {} if body is None else {"Content-Type": "application/json"}
        connection.request(method, target, body=body, headers=headers)
        response = connection.getresponse()
        document = json.loads(response.read() or b"{}")
        return response.status, document.get("code") if response.status != 200 else None
    finally:
        connection.close()


@pytest.mark.parametrize("case", sorted(CASES))
def test_the_fake_answers_as_the_daemon_does(composed, tmp_path: Path, case: str) -> None:  # type: ignore[no-untyped-def]
    method, target, body = CASES[case]
    session = composed(rules=RULES)
    daemon = _send(str(session.daemon.settings.socket_path), method, target, body)
    with serve(Stub("allow"), tmp_path / "f.sock") as fake_path:
        fake = _send(str(fake_path), method, target, body)
    assert fake == daemon, (case, daemon, fake)


def _waiting(path: str) -> str:
    connection = _Unix(path)
    try:
        connection.request(
            "POST",
            "/decisions",
            body=_ask(capability="example.waits"),
            headers={"Content-Type": "application/json"},
        )
        document = json.loads(connection.getresponse().read())
    finally:
        connection.close()
    assert document["outcome"] == "suspend", document
    return str(document["approval_ref"])


def _null_reason(reference: str) -> str:
    return json.dumps(
        {
            "contract_generation": 2,
            "scope": "local",
            "approval_ref": reference,
            "resolution": "approve",
            "reason": None,
        }
    )


def test_a_null_reason_is_answered_as_the_daemon_does(composed, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    path = str(session.daemon.settings.socket_path)
    reference = _waiting(path)
    daemon = _send(path, "POST", f"/approvals/{reference}/resolution", _null_reason(reference))
    with serve(Stub("review_approve"), tmp_path / "f.sock") as fake_path:
        held = _waiting(str(fake_path))
        fake = _send(str(fake_path), "POST", f"/approvals/{held}/resolution", _null_reason(held))
    assert fake == daemon, (daemon, fake)


# -- a refusal given before the route, in the generation the request declared ---------

#: Past the bound the daemon reads.
_PAST_BOUND = '{"contract_generation": 2, "padding": "' + "a" * 70000 + '"}'

#: (method, target, raw body, extra headers): an operation neither side defines,
#: refused before any route reads the generation, so the generation of the
#: refusal is the one the daemon reads off the query, then off the body.
EARLY: dict[str, tuple[str, str, str, dict[str, str]]] = {
    "body-2": ("POST", "/nowhere", '{"contract_generation": 2}', {}),
    "body-1": ("POST", "/nowhere", '{"contract_generation": 1}', {}),
    "body-2.0": ("POST", "/nowhere", '{"contract_generation": 2.0}', {}),
    "body-text": ("POST", "/nowhere", '{"contract_generation": "2"}', {}),
    "body-unserved": ("POST", "/nowhere", '{"contract_generation": 99}', {}),
    "query-first": ("POST", "/nowhere?contract_generation=1", '{"contract_generation": 2}', {}),
    "query-unserved": ("POST", "/nowhere?contract_generation=9", '{"contract_generation": 2}', {}),
    "unknown-method": ("DELETE", "/nowhere", '{"contract_generation": 2}', {}),
    "get-with-a-body": ("GET", "/nowhere", '{"contract_generation": 2}', {}),
    "past-bound": ("POST", "/nowhere", _PAST_BOUND, {}),
    "past-bound-ask": ("POST", "/decisions?contract_generation=2", _PAST_BOUND, {}),
    "past-bound-unknown-method": ("DELETE", "/nowhere?contract_generation=2", _PAST_BOUND, {}),
    "past-bound-get": ("GET", "/nowhere", _PAST_BOUND, {}),
    "framing": ("POST", "/nowhere", '{"contract_generation": 2}', {"Transfer-Encoding": "gzip"}),
}


def _send_early(
    path: str, method: str, target: str, body: str, headers: dict[str, str]
) -> tuple[int, object, object]:
    connection = _Unix(path)
    try:
        connection.request(
            method, target, body=body, headers={"Content-Type": "application/json", **headers}
        )
        response = connection.getresponse()
        document = json.loads(response.read())
        return response.status, document.get("code"), document.get("contract_generation")
    finally:
        connection.close()


@pytest.mark.parametrize("case", sorted(EARLY))
def test_an_early_refusal_is_in_the_generation_the_daemon_answers_it_in(  # type: ignore[no-untyped-def]
    composed, tmp_path: Path, case: str
) -> None:
    method, target, body, headers = EARLY[case]
    session = composed(rules=RULES)
    daemon = _send_early(str(session.daemon.settings.socket_path), method, target, body, headers)
    with serve(Stub("allow"), tmp_path / "f.sock") as fake_path:
        fake = _send_early(str(fake_path), method, target, body, headers)
    assert fake == daemon, (case, daemon, fake)
