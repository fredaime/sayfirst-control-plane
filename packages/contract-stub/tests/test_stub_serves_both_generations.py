# SPDX-License-Identifier: Apache-2.0
"""Article 13: the fake serves each published generation as that generation publishes it.

Generation 2 refuses invisible characters in `correlation`, in `reason` and in
the strings of a declared delegation; generation 1, still served, does not.
The fake reads the pattern from the schema of the generation a request
declared, and answers in that generation.
"""

from __future__ import annotations

import http.client
import json
import socket
from pathlib import Path

import pytest
from sayfirst_contract.golden import load_scenarios
from sayfirst_contract.replay import Side, compare, replay
from sayfirst_contract_stub.stub import Stub, StubHarness
from sayfirst_contract_stub.stub_http import SocketStubHarness, serve

MARK = "QZXV"
VECTORS = (
    "\x1b[31m",
    "\x9b31m",
    "\x00",
    "\t",
    "\r",
    "\n",
    "\x7f",
    "\u061c",
    "\u200e",
    "\u202e",
    "\u2066",
    "\u206a",
    "\u206f",
    "\u2028",
    "\u2029",
    "\ud800",
)


class _Unix(http.client.HTTPConnection):
    def __init__(self, path: Path) -> None:
        super().__init__("sayfirst")
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(str(self._path))


def _post(path: Path, target: str, document: dict[str, object]) -> tuple[int, dict]:
    connection = _Unix(path)
    connection.request(
        "POST", target, body=json.dumps(document), headers={"Content-Type": "application/json"}
    )
    response = connection.getresponse()
    answer = json.loads(response.read())
    connection.close()
    return response.status, answer


def _delegation(member: str, value: str) -> dict[str, object]:
    link: dict[str, object] = {"kind": "user", "name": "alice", "uid": 1000, "via": "scheduler"}
    if member == "status":
        return {"status": value, "chain": [link]}
    link[member] = value
    return {"chain": [link]}


@pytest.mark.parametrize("character", VECTORS, ids=lambda item: f"U+{ord(item[0]):04X}")
def test_the_fake_refuses_in_generation_two_and_accepts_in_generation_one(
    tmp_path: Path, character: str
) -> None:
    value = MARK + character + MARK
    with serve(Stub("allow"), tmp_path / "s.sock") as path:
        for body in (
            {"correlation": value},
            {"delegation": _delegation("kind", value)},
            {"delegation": _delegation("via", value)},
            {"delegation": _delegation("name", value)},
            {"delegation": _delegation("status", value)},
        ):
            ask = {"capability": "example.effect", "scope": "local", **body}
            status, document = _post(path, "/decisions", {"contract_generation": 2, **ask})
            assert status == 400, (body, document)
            assert document["code"] in {"request_malformed", "delegation_invalid"}, document
            assert document["contract_generation"] == 2
            assert MARK not in json.dumps(document, ensure_ascii=False)
            status, document = _post(path, "/decisions", {"contract_generation": 1, **ask})
            in_a_chain = "delegation" in body and "status" not in body["delegation"]
            if character == "\ud800" and in_a_chain:
                assert status == 400, document  # generation 1's byte bound refuses it
                continue
            assert status == 200, (body, document)
            assert document["contract_generation"] == 1


@pytest.mark.parametrize("character", VECTORS, ids=lambda item: f"U+{ord(item[0]):04X}")
def test_the_fake_refuses_a_reason_in_generation_two(tmp_path: Path, character: str) -> None:
    value = MARK + character + MARK
    with serve(Stub("review_approve"), tmp_path / "s.sock") as path:
        for generation, expected in ((2, 400), (1, 200)):
            status, asked = _post(
                path,
                "/decisions",
                {
                    "contract_generation": generation,
                    "capability": "example.effect",
                    "scope": "local",
                },
            )
            assert status == 200, asked
            reference = asked["approval_ref"]
            status, document = _post(
                path,
                f"/approvals/{reference}/resolution",
                {
                    "contract_generation": generation,
                    "scope": "local",
                    "approval_ref": reference,
                    "resolution": "approve",
                    "reason": value,
                },
            )
            assert status == expected, document
            assert document["contract_generation"] == generation
            if expected == 400:
                assert MARK not in json.dumps(document, ensure_ascii=False)


def test_the_fake_names_an_unknown_member_without_its_raw_characters(tmp_path: Path) -> None:
    with serve(Stub("allow"), tmp_path / "s.sock") as path:
        name = "x\x1b[2J\u202e"
        status, document = _post(
            path,
            "/decisions",
            {"contract_generation": 2, "capability": "example.effect", name: 1},
        )
    assert (status, document["code"]) == (400, "member_unknown"), document
    assert "\x1b" not in json.dumps(document, ensure_ascii=False)
    assert "\u202e" not in json.dumps(document, ensure_ascii=False)


@pytest.mark.parametrize("generation", [1, 2])
def test_both_faces_of_the_fake_replay_each_generation(tmp_path: Path, generation: int) -> None:
    scenarios = load_scenarios(generation=generation)
    direct = replay(scenarios, StubHarness(), Side.SERVER)
    bound = replay(scenarios, SocketStubHarness(tmp_path), Side.SERVER)
    assert direct.failures() == (), [(item.name, item.detail) for item in direct.failures()]
    assert bound.failures() == (), [(item.name, item.detail) for item in bound.failures()]
    assert compare(direct, bound) == ()
    if generation == 2:
        assert "correlation_refused" in {item.name for item in bound.proven()}


def test_the_fake_refuses_a_body_nested_past_the_parser_by_name(tmp_path: Path) -> None:
    """A body the parser will not descend is answered with a published problem."""
    body = b"[" * 30000 + b"]" * 30000
    with serve(Stub("allow"), tmp_path / "s.sock") as path:
        for target in ("/decisions", "/nowhere"):
            connection = _Unix(path)
            connection.request(
                "POST", target, body=body, headers={"Content-Type": "application/json"}
            )
            response = connection.getresponse()
            document = json.loads(response.read())
            connection.close()
            assert response.status < 500, document
            assert document["code"] != "internal", document
