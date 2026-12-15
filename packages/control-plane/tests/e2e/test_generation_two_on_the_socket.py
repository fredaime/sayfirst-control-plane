# SPDX-License-Identifier: Apache-2.0
"""Article 13 on the daemon's own socket: two generations served, each as published.

Generation 2 refuses a control character, a bidirectional mark or a lone
surrogate in `correlation`, in `reason` and in the strings of a declared
delegation; the refusal names the member and never repeats the value, and
nothing is written. Generation 1 is served beside it, unchanged: the same
request in generation 1 is decided and recorded, stamped with generation 1.
Every answer is in the generation its request declared.
"""

from __future__ import annotations

import json
import os
import socket
import time
from datetime import UTC, datetime

import pytest
from composed_daemon import policy_document
from sayfirst_contract.decisions import DecisionAsk
from sayfirst_contract.generation import UNREAD_REQUEST_GENERATION
from sayfirst_control_plane.adapters.api.decision_routes import _SignalWriter
from sayfirst_control_plane.application.decisions import DecisionProblem
from sayfirst_control_plane.application.grants import GrantEndReason, GrantSignal, SignalKind
from sayfirst_control_plane.domain.policy import DecisionQuestion, Principal
from sayfirst_control_plane.domain.published_schema import refused_by
from sayfirst_testing.schemas import document_is_valid

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

MARK = "QZXV"
VECTORS: dict[str, str] = {
    "esc": "\x1b[31m",
    "csi_c1": "\x9b31m",
    "nul": "\x00",
    "tab": "\t",
    "cr": "\r",
    "lf_inside": "\n",
    "lf_final": "\n",
    "del": "\x7f",
    "u061c": "\u061c",
    "u200e": "\u200e",
    "u202e": "\u202e",
    "u2066": "\u2066",
    "u206a": "\u206a",
    "u206f": "\u206f",
    "u2028": "\u2028",
    "u2029": "\u2029",
    "lone_surrogate": "\ud800",
}
RULES = [("allow", "example.effect"), ("suspend", "example.waits"), ("deny", "example.refused")]


def hostile(name: str) -> str:
    if name == "lf_final":
        return MARK + VECTORS[name]
    return MARK + VECTORS[name] + MARK


def _params() -> list[object]:
    return list(VECTORS)


def _ask(generation: int, capability: str = "example.effect", **members: object) -> dict:
    return {
        "contract_generation": generation,
        "capability": capability,
        "scope": "local",
        **members,
    }


def _delegation(member: str, value: str) -> dict[str, object]:
    link: dict[str, object] = {"kind": "user", "name": "alice", "uid": 1000, "via": "scheduler"}
    if member == "status":
        return {"status": value, "chain": [link]}
    link[member] = value
    return {"chain": [link]}


def _files(session) -> dict[str, bytes]:  # type: ignore[no-untyped-def]
    session.flush()
    found: dict[str, bytes] = {}
    for path in sorted(session.root.rglob("*")):
        if path.is_file() and not path.is_socket():
            found[path.relative_to(session.root).as_posix()] = path.read_bytes()
    return found


def _written(session) -> dict[str, bytes]:  # type: ignore[no-untyped-def]
    """Every file the daemon keeps under its root, but the socket, once it is settled.

    The entry of an answered decision is written after the answer on this
    tree, so an earlier request's entry may still be on its way; the snapshot
    is taken once two readings a moment apart agree.
    """
    deadline = time.monotonic() + 10
    previous = _files(session)
    while True:
        time.sleep(0.3)
        current = _files(session)
        if current == previous or time.monotonic() > deadline:
            return current
        previous = current


def _assert_refused_without_echo(status: int, document: dict, value: str, codes: set[str]) -> None:
    assert status == 400, document
    assert document["code"] in codes, document
    assert document["contract_generation"] == 2, document
    message = json.dumps(document, ensure_ascii=False)
    assert MARK not in message, document
    special = value.replace(MARK, "")
    assert special not in message, document
    assert document_is_valid(document, "problem-document"), document


def _suspended(session, generation: int) -> str:  # type: ignore[no-untyped-def]
    status, document = session.request("POST", "/decisions", _ask(generation, "example.waits"))
    assert status == 200, document
    assert document["outcome"] == "suspend", document
    return document["approval_ref"]


def _resolve(session, reference: str, generation: int, **members: object):  # type: ignore[no-untyped-def]
    body: dict[str, object] = {
        "contract_generation": generation,
        "scope": "local",
        "approval_ref": reference,
        "resolution": "approve",
        **members,
    }
    return session.request("POST", f"/approvals/{reference}/resolution", body)


def _read_back(session, reference: str, generation: int) -> tuple[int, dict]:  # type: ignore[no-untyped-def]
    """A decision read, polled: the record lands just after the answer is written."""
    deadline = time.monotonic() + 10
    while True:
        status, document = session.request(
            "GET", f"/decisions/{reference}?contract_generation={generation}&scope=local"
        )
        if status != 404 or time.monotonic() > deadline:
            return status, document
        time.sleep(0.02)


# -- generation 2 refuses -------------------------------------------------------


@pytest.mark.parametrize("vector", _params())
def test_generation_two_refuses_a_correlation_and_writes_nothing(composed, vector: str) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    session.request("POST", "/decisions", _ask(2))  # the scope exists before the snapshot
    before = _written(session)
    value = hostile(vector)

    status, document = session.request("POST", "/decisions", _ask(2, correlation=value))

    _assert_refused_without_echo(status, document, value, {"request_malformed"})
    assert "correlation" in document["message"]
    assert _written(session) == before


@pytest.mark.parametrize("vector", _params())
def test_generation_two_refuses_a_reason_and_applies_nothing(composed, vector: str) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    reference = _suspended(session, 2)
    before = _written(session)
    value = hostile(vector)

    status, document = _resolve(session, reference, 2, reason=value)

    _assert_refused_without_echo(status, document, value, {"request_malformed"})
    assert "reason" in document["message"]
    assert session.services.decisions.approvals.read("local", reference).state.value == "pending"
    assert _written(session) == before


@pytest.mark.parametrize("member", ["kind", "via", "name", "status"])
@pytest.mark.parametrize("vector", _params())
def test_generation_two_refuses_a_delegation_string(composed, vector: str, member: str) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    session.request("POST", "/decisions", _ask(2))
    before = _written(session)
    value = hostile(vector)

    status, document = session.request(
        "POST", "/decisions", _ask(2, delegation=_delegation(member, value))
    )

    _assert_refused_without_echo(
        status, document, value, {"request_malformed", "delegation_invalid"}
    )
    assert _written(session) == before


def test_a_resolution_nested_past_the_parser_is_refused_by_name(composed) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    reference = _suspended(session, 2)
    body = b"[" * 30000 + b"]" * 30000
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    peer.settimeout(20)
    peer.connect(session.daemon.settings.socket_path)
    with peer:
        peer.sendall(
            f"POST /approvals/{reference}/resolution HTTP/1.1\r\nHost: sayfirst\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode()
            + body
        )
        answer = b""
        while chunk := peer.recv(65536):
            answer += chunk
            if b"\r\n\r\n" in answer and answer.rstrip().endswith(b"}"):
                break
    head, _, payload = answer.partition(b"\r\n\r\n")
    assert not head.startswith(b"HTTP/1.1 5"), head
    document = json.loads(payload)
    assert document["code"] != "internal", document
    assert session.services.decisions.approvals.read("local", reference).state.value == "pending"


def test_generation_two_bounds_the_delegation_status(composed) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    delegation = _delegation("kind", "user")
    delegation["status"] = "d" * 65
    status, document = session.request("POST", "/decisions", _ask(2, delegation=delegation))
    assert (status, document["code"]) == (400, "request_malformed"), document
    delegation["status"] = "d" * 65
    status, document = session.request("POST", "/decisions", _ask(1, delegation=delegation))
    assert status == 200, document


# -- generation 1 is served as it was -------------------------------------------


@pytest.mark.parametrize("vector", list(VECTORS))
def test_generation_one_records_a_correlation_stamped_one(composed, vector: str) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    value = hostile(vector)

    status, document = session.request("POST", "/decisions", _ask(1, correlation=value))

    assert status == 200, document
    assert document["contract_generation"] == 1
    assert document["correlation"] == value
    status, record = _read_back(session, document["decision_ref"], 1)
    assert status == 200, record
    assert (record["contract_generation"], record["correlation"]) == (1, value)
    stored = session.services.decisions.decisions.get("local", document["decision_ref"])
    assert stored.contract_generation == 1


@pytest.mark.parametrize("vector", list(VECTORS))
def test_generation_one_applies_a_reason_as_it_did(composed, vector: str) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    reference = _suspended(session, 1)
    value = hostile(vector)

    status, document = _resolve(session, reference, 1, reason=value)

    assert status == 200, document
    assert document["contract_generation"] == 1
    assert document["resolution_reason"] == value


@pytest.mark.parametrize("member", ["kind", "via", "name"])
@pytest.mark.parametrize("vector", [name for name in VECTORS if name != "lone_surrogate"])
def test_generation_one_accepts_a_delegation_string(composed, vector: str, member: str) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    status, document = session.request(
        "POST", "/decisions", _ask(1, delegation=_delegation(member, hostile(vector)))
    )
    assert status == 200, document
    assert document["contract_generation"] == 1


@pytest.mark.parametrize("generation", [1, 2])
@pytest.mark.parametrize("member", ["kind", "via", "name"])
def test_a_lone_surrogate_in_a_delegation_is_refused_by_name(  # type: ignore[no-untyped-def]
    composed, generation: int, member: str
) -> None:
    """Generation 1's byte bound already refused it; it must not be a defect of the daemon."""
    session = composed(rules=RULES)
    status, document = session.request(
        "POST",
        "/decisions",
        _ask(generation, delegation=_delegation(member, hostile("lone_surrogate"))),
    )
    assert status == 400, document
    assert document["code"] in {"delegation_invalid", "request_malformed"}, document
    assert document["contract_generation"] == generation


# -- every answer in the generation asked ---------------------------------------


@pytest.mark.parametrize("generation", [1, 2])
def test_every_operation_answers_in_the_generation_it_was_asked_in(
    composed, generation: int
) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    other = 3 - generation
    status, asked = session.request("POST", "/decisions", _ask(generation))
    assert (status, asked["contract_generation"]) == (200, generation), asked
    status, asked_other = session.request("POST", "/decisions", _ask(other))
    assert (status, asked_other["contract_generation"]) == (200, other), asked_other

    # A record keeps the generation of its ask; a read answers in its own.
    for reference in (asked["decision_ref"], asked_other["decision_ref"]):
        status, record = _read_back(session, reference, generation)
        assert (status, record["contract_generation"]) == (200, generation), record
        assert document_is_valid(record, "decision-record", generation), record

    status, policy = session.request("GET", f"/policy/status?contract_generation={generation}")
    assert (status, policy["contract_generation"]) == (200, generation), policy

    reference = _suspended(session, generation)
    status, approval = session.request(
        "GET", f"/approvals/{reference}?contract_generation={generation}&scope=local"
    )
    assert (status, approval["contract_generation"]) == (200, generation), approval
    status, resolved = _resolve(session, reference, generation, reason="fine")
    assert (status, resolved["contract_generation"]) == (200, generation), resolved

    session.flush()
    status, page = session.request(
        "GET", f"/scopes/local/evidence?contract_generation={generation}&from_sequence=1"
    )
    assert (status, page["contract_version"]) == (200, str(generation)), page
    assert document_is_valid(page, "evidence-page-result", generation), page["contract_version"]
    status, bundle = session.request(
        "GET", f"/scopes/local/evidence/export?contract_generation={generation}&from_sequence=1"
    )
    assert (status, bundle["contract_version"]) == (200, str(generation)), bundle
    assert document_is_valid(bundle, "evidence-export-result", generation)

    status, problem = session.request(
        "GET", f"/decisions/nothing-here?contract_generation={generation}&scope=local"
    )
    assert (status, problem["code"], problem["contract_generation"]) == (
        404,
        "decision_not_found",
        generation,
    ), problem
    status, problem = session.request("POST", "/decisions", _ask(generation, unknown_member=True))
    assert (status, problem["contract_generation"]) == (400, generation), problem


@pytest.mark.parametrize("generation", [1, 2])
def test_a_decision_stream_speaks_the_generation_it_was_asked_in(composed, generation: int) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    connection = session.connect()
    connection.request(
        "POST",
        "/decisions",
        body=json.dumps(_ask(generation, "example.refused")),
        headers={"Content-Type": "application/json", "Accept": "text/event-stream"},
    )
    response = connection.getresponse()
    assert response.headers.get_content_type() == "text/event-stream"
    frame = response.read().decode()
    connection.close()
    data = next(line for line in frame.splitlines() if line.startswith("data: "))
    assert json.loads(data.removeprefix("data: "))["contract_generation"] == generation


@pytest.mark.parametrize("generation", [1, 2])
def test_a_grant_signal_speaks_the_generation_of_the_ask(generation: int) -> None:
    ours, theirs = socket.socketpair()
    try:
        writer = _SignalWriter(ours, generation)
        writer.start_stream()
        writer.signal(
            GrantSignal(
                SignalKind.GRANT_ENDED,
                "grant-1",
                "sha256:" + "0" * 64,
                datetime(2026, 12, 9, tzinfo=UTC),
                GrantEndReason.POLICY_VERSION_CHANGED,
            )
        )
        received = b""
        theirs.settimeout(5)
        while chunk := theirs.recv(65536):
            received += chunk
    finally:
        ours.close()
        theirs.close()
    data = next(line for line in received.decode().splitlines() if line.startswith("data: "))
    document = json.loads(data.removeprefix("data: "))
    assert document["contract_generation"] == generation
    assert document_is_valid(document, "grant-signal", generation)


def test_a_generation_neither_published_is_refused_on_every_operation(composed) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    reference = _suspended(session, 2)
    for method, target, body in (
        ("POST", "/decisions", _ask(3)),
        (
            "POST",
            f"/approvals/{reference}/resolution",
            {
                "contract_generation": 3,
                "scope": "local",
                "approval_ref": reference,
                "resolution": "approve",
            },
        ),
        ("GET", f"/approvals/{reference}?contract_generation=3&scope=local", None),
        ("GET", "/decisions/x?contract_generation=3&scope=local", None),
        ("GET", "/policy/status?contract_generation=3", None),
        ("GET", "/scopes/local/evidence?contract_generation=3&from_sequence=1", None),
        ("GET", "/scopes/local/evidence/export?contract_generation=3&from_sequence=1", None),
    ):
        status, problem = session.request(method, target, body)
        assert (status, problem["code"]) == (409, "generation_unsupported"), (target, problem)


def test_status_and_whoami_answer_in_the_current_generation(composed) -> None:  # type: ignore[no-untyped-def]
    """The accepted limit: these two reads declare no generation."""
    session = composed(rules=RULES)
    status, document = session.request("GET", "/status")
    assert (status, document["contract_generation"]) == (200, 2), document
    assert document["supported_generations"] == [2, 1]
    status, document = session.request("GET", "/whoami")
    assert (status, document["contract_generation"]) == (200, 2), document


# -- the reflected member name ---------------------------------------------------


@pytest.mark.parametrize("generation", [1, 2])
def test_an_unknown_member_is_named_without_its_raw_characters(composed, generation: int) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    name = "x\x1b[2J\u202e" + MARK
    status, document = session.request("POST", "/decisions", {**_ask(generation), name: 1})
    assert (status, document["code"]) == (400, "member_unknown"), document
    message = document["message"]
    assert "\x1b" not in message and "\u202e" not in message, message
    assert MARK in message, "the member is still named, escaped"
    status, document = session.request("POST", "/decisions", {**_ask(generation), "person": 1})
    assert document["message"] == "person is not a request member", document


# -- the path in process, and the two readers --------------------------------------


def test_a_question_composed_in_process_is_held_to_its_generation(composed) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    principal = Principal("user", os.geteuid(), "alice", (os.getegid(),), ("alice",))
    ask = DecisionAsk("example.effect", "local", None, hostile("esc"))
    refused = session.services.decisions.ask(DecisionQuestion(ask, principal, 2))
    assert isinstance(refused, DecisionProblem), refused
    assert refused.problem.code.value == "request_malformed"
    assert refused.problem.contract_generation == 2
    assert MARK not in refused.problem.message
    by_default = session.services.decisions.ask(DecisionQuestion(ask, principal))
    assert isinstance(by_default, DecisionProblem), "an in-process question speaks generation 2"
    decided = session.services.decisions.ask(DecisionQuestion(ask, principal, 1))
    assert not isinstance(decided, DecisionProblem), decided
    assert decided.decision.contract_generation == 1


def _documents(vector: str) -> list[tuple[dict[str, object], str]]:
    value = hostile(vector)
    resolution = {
        "scope": "local",
        "approval_ref": "approval-1",
        "resolution": "approve",
        "reason": value,
    }
    return [
        ({"capability": "example.effect", "correlation": value}, "decision-ask-request"),
        (resolution, "approval-resolve-request"),
        *(
            (
                {"capability": "example.effect", "delegation": _delegation(member, value)},
                "decision-ask-request",
            )
            for member in ("kind", "via", "name", "status")
        ),
    ]


@pytest.mark.parametrize("generation", [1, 2])
@pytest.mark.parametrize("vector", list(VECTORS))
def test_the_daemon_and_the_kit_agree_on_every_vector(vector: str, generation: int) -> None:
    for document, schema in _documents(vector):
        document = {"contract_generation": generation, **document}
        daemon_accepts = refused_by(document, schema, generation) is None
        assert daemon_accepts is document_is_valid(document, schema, generation), (
            vector,
            schema,
            generation,
        )


@pytest.mark.parametrize("vector", _params())
def test_the_daemon_checker_refuses_every_vector_in_generation_two(vector: str) -> None:
    for document, schema in _documents(vector):
        complaint = refused_by({"contract_generation": 2, **document}, schema, 2)
        assert complaint is not None, (vector, schema)
        assert MARK not in complaint


# -- the route itself, end to end -------------------------------------------------


@pytest.mark.parametrize("generation", [1, 2])
def test_the_grant_signal_on_the_route_speaks_the_generation_of_the_ask(  # type: ignore[no-untyped-def]
    composed, generation: int
) -> None:
    """The writer the route builds for a stream carries the ask's generation to its signals."""
    session = composed(rules=[("allow", "example.effect")])
    boundary = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    boundary.settimeout(20)
    boundary.connect(session.daemon.settings.socket_path)
    body = json.dumps(_ask(generation))
    boundary.sendall(
        (
            "POST /decisions HTTP/1.1\r\nHost: sayfirst\r\nAccept: text/event-stream\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n{body}"
        ).encode()
    )
    try:
        frames = b""
        while b"event: decision" not in frames or not frames.endswith(b"\n\n"):
            chunk = boundary.recv(65536)
            assert chunk, frames
            frames += chunk
        decision = json.loads(frames.split(b"event: decision\ndata: ", 1)[1].split(b"\n\n", 1)[0])
        assert decision["contract_generation"] == generation
        assert decision["grant"] is not None
        grants = session.services.decisions.grants
        deadline = time.monotonic() + 5.0
        while grants.connection_count != 1 and time.monotonic() < deadline:
            time.sleep(0.005)
        assert grants.connection_count == 1
        session.policy_path.write_text(
            policy_document([("deny", "example.effect")], reason="withdrawn"), encoding="utf-8"
        )
        ended = frames
        while b"event: grant_ended" not in ended:
            chunk = boundary.recv(65536)
            assert chunk, ended
            ended += chunk
    finally:
        boundary.close()
    signal = json.loads(ended.split(b"event: grant_ended\ndata: ", 1)[1].split(b"\n\n")[0])
    assert signal["contract_generation"] == generation
    assert document_is_valid(signal, "grant-signal", generation)


def test_the_generation_of_one_request_is_not_the_next_ones(composed) -> None:  # type: ignore[no-untyped-def]
    """Two requests on one connection: a refusal given before the second declares a
    generation is in the oldest served, never in the generation of the first."""
    session = composed(rules=RULES)
    connection = session.connect()
    try:
        status, policy = session.request(
            "GET", "/policy/status?contract_generation=2", connection=connection
        )
        assert (status, policy["contract_generation"]) == (200, 2), policy
        status, problem = session.request("GET", "/policy/status", connection=connection)
        assert (status, problem["code"]) == (400, "generation_missing"), problem
        assert problem["contract_generation"] == UNREAD_REQUEST_GENERATION == 1
        status, problem = session.request(
            "POST", "/decisions", {"capability": "example.effect"}, connection=connection
        )
        assert (status, problem["code"]) == (400, "generation_missing"), problem
        assert problem["contract_generation"] == 1
    finally:
        connection.close()


def test_a_question_in_an_unpublished_generation_is_refused_clearly() -> None:
    principal = Principal("user", os.geteuid(), "alice", (os.getegid(),), ("alice",))
    ask = DecisionAsk("example.effect", "local")
    for generation in (0, 3):
        with pytest.raises(ValueError, match="not one this distribution serves"):
            DecisionQuestion(ask, principal, generation)
    for wrong in (True, "2", 2.0, None):
        with pytest.raises(TypeError, match="is an integer"):
            DecisionQuestion(ask, principal, wrong)  # type: ignore[arg-type]
