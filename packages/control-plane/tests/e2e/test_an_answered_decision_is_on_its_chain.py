# SPDX-License-Identifier: Apache-2.0
"""Article 10: a decision the daemon answers is on its chain, or the chain says it is not.

The decision authority and the evidence chain are two records of one act. An
answer the caller acts on, and a committed decision a reader can fetch, with no
effect entry and nothing on the chain declaring one missing, is the one state
article 10 forbids: the chain verifies `intact` over a history it does not
hold, and the status says the pipeline is delivering.

Three halves, each against the composed daemon:

- a request the published schema refuses is refused, whatever regular
  expression engine reads its patterns (article 13);
- an effect entry that cannot be built is known before the answer leaves, and
  the ask is answered as a decision that could not be recorded — the problem
  the binding already publishes for that — rather than as an `allow`;
- an effect that fails to reach the pipeline after the answer has gone out is
  declared on the chain, by the decision's identity and position, as recovery
  declares the decisions an unclean stop lost (C4);
- a committed decision whose answer could not be written is recorded all the
  same: the entry records the decision, not its delivery;
- a stop that lands while decisions are in flight records them before it says
  the epoch closed cleanly, or does not say so, and the next start names them.

Each half is held on the document answer and on the stream that carries a
grant.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from foreign_doubles import (
    DIGEST_WITH_A_TRAILING_LINE_FEED,
    answers_find_the_peer_gone,
    answers_wait_for,
    decisions_off_the_chain,
    read_patterns_as_python_does,
    refuse_effect_units,
)
from sayfirst_contract.binding.http_unix_socket.routes import STREAM_MEDIA_TYPE

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


def _body(**members: object) -> dict[str, object]:
    return {"contract_generation": 1, "capability": "example.effect", "scope": "local", **members}


def _chain(session: Any) -> list[dict]:
    path = Path(session.daemon.settings.socket_path).parent / "evidence" / "local.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _settled_chain(session: Any) -> list[dict]:
    """The chain once the pipeline has drained what this case caused."""
    session.flush()
    return _chain(session)


def _audit(session: Any) -> dict:
    status, document = session.request(
        "GET", "/scopes/local/evidence?contract_generation=1&from_sequence=1"
    )
    assert status == 200, document
    return document["verification"]


def _ask(session: Any, body: dict[str, object], *, stream: bool) -> tuple[int, dict, bool]:
    """Ask on a raw connection; the status, the decision or problem, and whether it streamed.

    A stream that carries a grant is held open by the daemon for the grant's
    lifetime, so the read stops at the first frame and the connection is
    closed here, the way a boundary that has what it needs lets go.
    """
    held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    held.settimeout(10)
    held.connect(session.daemon.settings.socket_path)
    raw = json.dumps(body)
    accept = f"Accept: {STREAM_MEDIA_TYPE}\r\n" if stream else ""
    held.sendall(
        (
            f"POST /decisions HTTP/1.1\r\nHost: sayfirst\r\n{accept}"
            f"Content-Type: application/json\r\nContent-Length: {len(raw)}\r\n\r\n{raw}"
        ).encode()
    )
    data = b""
    try:
        while b"\r\n\r\n" not in data:
            chunk = held.recv(65536)
            assert chunk, data
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        code = int(head.split(b" ", 2)[1])
        if b"text/event-stream" in head:
            while b"event: decision" not in rest or not rest.endswith(b"\n\n"):
                chunk = held.recv(65536)
                assert chunk, rest
                rest += chunk
            frame = rest.split(b"event: decision\ndata: ", 1)[1].split(b"\n\n", 1)[0]
            return code, json.loads(frame), True
        length = next(
            int(line.split(b":", 1)[1])
            for line in head.split(b"\r\n")
            if line.lower().startswith(b"content-length:")
        )
        while len(rest) < length:
            chunk = held.recv(65536)
            assert chunk, rest
            rest += chunk
        return code, json.loads(rest[:length]), False
    finally:
        held.close()


def _decision_store(session: Any) -> Any:
    store = session.services.decision_store
    assert store is not None
    return store


# -- a request the published schema refuses -------------------------------------


@pytest.mark.parametrize("stream", (False, True), ids=("document", "stream"))
def test_a_digest_past_the_published_pattern_is_refused_and_nothing_is_recorded(
    composed, stream
) -> None:  # type: ignore[no-untyped-def]
    """Article 13: JSON Schema's `$` is ECMA-262's, and it does not end before a line feed."""
    session = composed()

    code, document, streamed = _ask(
        session, _body(arguments_digest=DIGEST_WITH_A_TRAILING_LINE_FEED), stream=stream
    )
    entries = _settled_chain(session)
    verification = _audit(session)
    _, status = session.request("GET", "/status")

    assert decisions_off_the_chain(_decision_store(session), entries, "local") == [], (
        "a decision is held by the authority and neither recorded nor declared on the chain: "
        f"answered {code} {document.get('outcome') or document.get('code')}, "
        f"audit {verification['condition']} with {len(verification['declared_gaps'])} "
        f"declared gaps, status {status['evidence_emission']}"
    )
    assert (code, document.get("code"), streamed) == (400, "request_malformed", False), document
    assert [entry for entry in entries if entry["kind"] == "effect"] == []
    assert session.services.decisions.grants.connection_count == 0
    assert list(_decision_store(session).scan("local")) == []


# -- an effect entry that cannot be built -----------------------------------------


@pytest.mark.parametrize("stream", (False, True), ids=("document", "stream"))
def test_an_effect_entry_that_cannot_be_built_is_not_answered_as_an_allow(
    composed, monkeypatch, stream
) -> None:  # type: ignore[no-untyped-def]
    """Article 3, fail closed: the entry is built before the answer leaves, or nothing is.

    The request checker is put back to the reading that let such a value
    through, so the ask reaches the decision with a value its own chain
    refuses. The answer is the one the binding publishes for a decision that
    could not be recorded, nothing is committed, and no grant is minted.
    """
    read_patterns_as_python_does(monkeypatch)
    session = composed()

    code, document, streamed = _ask(
        session, _body(arguments_digest=DIGEST_WITH_A_TRAILING_LINE_FEED), stream=stream
    )
    entries = _settled_chain(session)

    assert decisions_off_the_chain(_decision_store(session), entries, "local") == []
    assert document.get("outcome") != "allow", document
    assert (code, document.get("code"), streamed) == (503, "decision_store_unavailable", False)
    assert document["retryable"] is True
    assert list(_decision_store(session).scan("local")) == []
    assert session.services.decisions.grants.connection_count == 0
    # The ask that comes next is answered as before: nothing was left behind.
    code, document, _ = _ask(session, _body(), stream=False)
    assert (code, document["outcome"]) == (200, "allow"), document


# -- an effect that fails after the answer ------------------------------------------


@pytest.mark.parametrize("stream", (False, True), ids=("document", "stream"))
def test_an_effect_lost_after_the_answer_is_declared_on_the_chain(
    composed, monkeypatch, stream
) -> None:  # type: ignore[no-untyped-def]
    """Article 10 and C4: the loss is a declared gap naming the decision, never a log line.

    The answer has gone out, so it cannot be taken back; what the daemon owes
    is the chain saying which decision it does not record. That is the gap
    recovery writes for the decisions an unclean stop lost — `unflushed`, by
    identity and position — and the audit reads it as a declared gap rather
    than as an intact chain over a history it does not hold.
    """
    session = composed()
    refused = refuse_effect_units(monkeypatch, session.services.emitter)

    code, document, streamed = _ask(session, _body(), stream=stream)

    assert (code, document["outcome"], streamed) == (200, "allow", stream), document
    # The answer is written before the effect is handed to the pipeline, so the
    # fault lands an instant after the answer is read here.
    deadline = time.monotonic() + 5.0
    while not refused and time.monotonic() < deadline:
        time.sleep(0.01)
    assert refused == [document["decision_ref"]]
    entries = _settled_chain(session)
    while not any(entry["kind"] == "gap" for entry in entries) and time.monotonic() < deadline:
        time.sleep(0.01)
        entries = _settled_chain(session)
    assert decisions_off_the_chain(_decision_store(session), entries, "local") == [], (
        "a decision is held by the authority and neither recorded nor declared on the chain"
    )
    (gap,) = [entry for entry in entries if entry["kind"] == "gap"]
    (envelope,) = list(_decision_store(session).scan("local"))
    assert gap["body"]["reason"] == "unflushed"
    assert gap["body"]["accounting"] == "decision"
    assert gap["body"]["decision_ids"] == [document["decision_ref"]]
    assert gap["body"]["decision_positions"] == [
        {"store_id": envelope.store_id, "position": envelope.position}
    ]
    verification = _audit(session)
    assert [item["reason"] for item in verification["declared_gaps"]] == ["unflushed"]


@pytest.mark.parametrize("stream", (False, True), ids=("document", "stream"))
def test_a_decision_whose_answer_could_not_be_written_is_still_on_its_chain(
    composed, monkeypatch, stream
) -> None:  # type: ignore[no-untyped-def]
    """Article 10: the entry records the decision the authority committed, not its delivery."""
    answers_find_the_peer_gone(monkeypatch)
    session = composed()

    held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    held.settimeout(10)
    held.connect(session.daemon.settings.socket_path)
    raw = json.dumps(_body())
    accept = f"Accept: {STREAM_MEDIA_TYPE}\r\n" if stream else ""
    held.sendall(
        (
            f"POST /decisions HTTP/1.1\r\nHost: sayfirst\r\n{accept}"
            f"Content-Type: application/json\r\nContent-Length: {len(raw)}\r\n\r\n{raw}"
        ).encode()
    )
    received = b""
    while chunk := held.recv(65536):
        received += chunk
    held.close()
    assert b"decision_ref" not in received, received

    (envelope,) = list(_decision_store(session).scan("local"))
    deadline = time.monotonic() + 5.0
    entries = _settled_chain(session)
    while not any(entry["kind"] == "effect" for entry in entries) and time.monotonic() < deadline:
        time.sleep(0.01)
        entries = _settled_chain(session)
    assert decisions_off_the_chain(_decision_store(session), entries, "local") == [], (
        "a decision is held by the authority and neither recorded nor declared on the chain"
    )
    (effect,) = [entry for entry in entries if entry["kind"] == "effect"]
    assert effect["body"]["decision_id"] == envelope.decision.decision_ref
    assert session.services.decisions.grants.connection_count == 0


# -- a stop with decisions in flight ---------------------------------------------------


def _ask_in_background(session: Any, stream: bool, answers: list[object]) -> threading.Thread:
    def ask() -> None:
        try:
            answers.append(_ask(session, _body(), stream=stream))
        except (AssertionError, OSError) as failure:
            answers.append(failure)

    thread = threading.Thread(target=ask, daemon=True)
    thread.start()
    return thread


def _wait_until(condition: Any, seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert condition()


def _restarted_chain(composed: Any, first: Any) -> tuple[Any, list[dict]]:
    second = composed(root=first.root, rewrite_policy=False)
    return second, _chain(second)


@pytest.mark.parametrize("stream", (False, True), ids=("document", "stream"))
def test_a_clean_stop_records_the_decisions_in_flight_before_it_says_so(
    composed, monkeypatch, stream
) -> None:  # type: ignore[no-untyped-def]
    """Article 10, C3: `clean_stop` covers every decision this life answered.

    The answers are held at the instant they are written — decided, committed,
    entry built — while the daemon is told to stop. They are released a moment
    later, as a slow peer would read them. A stop that closed the pipeline
    and marked the epoch clean without waiting left each of them answered,
    held by the authority, and on no chain entry and in no gap, and the next
    start had nothing to reconcile.
    """
    release = threading.Event()
    held = answers_wait_for(monkeypatch, release)
    first = composed()
    answers: list[object] = []
    askers = [_ask_in_background(first, stream, answers) for _ in range(3)]
    _wait_until(lambda: len(held) == 3)

    stopping = threading.Thread(target=first.close, daemon=True)
    stopping.start()
    stopping.join(1.0)  # a stop that does not wait is over by now
    release.set()
    stopping.join(15)
    assert not stopping.is_alive()
    for asker in askers:
        asker.join(10)

    answered = [item for item in answers if isinstance(item, tuple) and item[0] == 200]
    assert len(answered) == 3, answers
    second, entries = _restarted_chain(composed, first)
    assert decisions_off_the_chain(_decision_store(second), entries, "local") == [], (
        "a decision answered before a clean stop is neither recorded nor declared"
    )
    recorded = {entry["body"]["decision_id"] for entry in entries if entry["kind"] == "effect"}
    assert set(held) <= recorded


def test_a_stop_that_cannot_wait_for_a_decision_does_not_call_its_epoch_clean(
    composed, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """C3, C4: past the stop's own bound, the epoch stays open and the next start names it.

    The answer is held past the bound the stop waits for, so the decision's
    entry reaches a pipeline that is already closed. The stop must not then
    write `clean_stop`: the next start declares the epoch unclean and names the
    decision in an `unflushed` gap, exactly as after a process that died.
    """
    from sayfirst_control_plane import bootstrap

    monkeypatch.setattr(bootstrap, "STOP_GRACE_SECONDS", 0.2, raising=False)
    release = threading.Event()
    held = answers_wait_for(monkeypatch, release)
    first = composed()
    answers: list[object] = []
    asker = _ask_in_background(first, False, answers)
    _wait_until(lambda: len(held) == 1)

    first.close()
    release.set()
    asker.join(10)

    second, entries = _restarted_chain(composed, first)
    assert decisions_off_the_chain(_decision_store(second), entries, "local") == []
    assert not [
        entry
        for entry in entries
        if entry["kind"] == "recovery" and entry["body"].get("event") == "clean_stop"
    ]
    (gap,) = [
        entry
        for entry in entries
        if entry["kind"] == "gap" and entry["body"]["reason"] == "unflushed"
    ]
    assert gap["body"]["decision_ids"] == held


def test_an_ask_that_arrives_once_the_stop_has_begun_is_refused_with_nothing_recorded(
    composed, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """Article 3: no decision is taken that the stop could not wait for."""
    release = threading.Event()
    held = answers_wait_for(monkeypatch, release)
    first = composed()
    kept = first.connect()  # a connection opened before the stop, used after it
    answers: list[object] = []
    asker = _ask_in_background(first, False, answers)
    _wait_until(lambda: len(held) == 1)

    stopping = threading.Thread(target=first.close, daemon=True)
    stopping.start()
    _wait_until(lambda: first.services.decisions.in_flight.closed)
    status, document = first.request("POST", "/decisions", _body(), connection=kept)
    release.set()
    stopping.join(15)
    asker.join(10)

    assert (status, document["code"]) == (503, "decision_store_unavailable"), document
    assert [
        envelope.decision.decision_ref for envelope in _decision_store(first).scan("local")
    ] == held


# -- the first decision of a scope no decision was ever taken in ---------------------


FRESH_SCOPE = "neverdecided"


def _fresh_scope_root(tmp_path: Path) -> Path:
    """A root whose policy allows the ask in a scope nothing was ever decided in."""
    from composed_daemon import policy_document

    root = tmp_path / "fresh"
    root.mkdir(mode=0o700)
    policy = root / "policy.toml"
    policy.write_text(
        policy_document([("allow", "example.effect")]).replace(
            'scope = "local"', f'scope = "{FRESH_SCOPE}"'
        ),
        encoding="utf-8",
    )
    policy.chmod(0o600)
    return root


def _held_in_a_fresh_scope(composed: Any, monkeypatch: Any, tmp_path: Path) -> tuple:
    release = threading.Event()
    held = answers_wait_for(monkeypatch, release)
    first = composed(root=_fresh_scope_root(tmp_path), rewrite_policy=False)
    answers: list[object] = []

    def ask() -> None:
        try:
            answers.append(_ask(first, _body(scope=FRESH_SCOPE), stream=False))
        except (AssertionError, OSError) as failure:
            answers.append(failure)

    asker = threading.Thread(target=ask, daemon=True)
    asker.start()
    _wait_until(lambda: len(held) == 1)
    return first, release, held, asker


def _fresh_chain(session: Any) -> list[dict]:
    path = Path(session.daemon.settings.socket_path).parent / "evidence" / f"{FRESH_SCOPE}.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _named_at_the_next_start(composed: Any, first: Any, held: list[str]) -> Any:
    second = composed(root=first.root, rewrite_policy=False)
    entries = _fresh_chain(second)
    assert decisions_off_the_chain(_decision_store(second), entries, FRESH_SCOPE) == [], (
        "the first decision of a scope is neither recorded nor declared after the stop"
    )
    (gap,) = [
        entry
        for entry in entries
        if entry["kind"] == "gap" and entry["body"]["reason"] == "unflushed"
    ]
    assert gap["body"]["decision_ids"] == held
    return second


def test_the_first_decision_of_a_scope_is_named_after_the_process_dies(
    composed, monkeypatch, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """C3, C4: a scope's epoch is open before its first decision is committed.

    The daemon dies — no drain, no marker — while the first decision ever
    taken in a scope is committed and its answer is being written. The epoch
    was opened only by the scope's first evidence event, which had not
    happened, so the next start found no epoch to reconcile and the decision
    was on no entry and in no gap.
    """
    first, release, held, asker = _held_in_a_fresh_scope(composed, monkeypatch, tmp_path)
    # What a process that dies leaves: the listener and the root's writer lock
    # released by the kernel, nothing drained, nothing marked.
    services, first.daemon.services = first.daemon.services, None
    first.daemon.stop()
    services.decision_store.close()
    second = None
    try:
        second = _named_at_the_next_start(composed, first, held)
    finally:
        # The dead life's threads are this process's: the next life stops
        # first, so the held answer it releases writes into no chain in use.
        if second is not None:
            second.close()
        release.set()
        asker.join(10)
        services.decisions.grants.shutdown()
        services.emitter.close()


def test_the_first_decision_of_a_scope_is_named_after_a_stop_that_could_not_wait(
    composed, monkeypatch, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """C3, C4: past the stop's bound, the first decision of a scope is named, not lost."""
    from sayfirst_control_plane import bootstrap

    monkeypatch.setattr(bootstrap, "STOP_GRACE_SECONDS", 0.2, raising=False)
    first, release, held, asker = _held_in_a_fresh_scope(composed, monkeypatch, tmp_path)
    first.close()
    try:
        _named_at_the_next_start(composed, first, held)
    finally:
        release.set()
        asker.join(10)
