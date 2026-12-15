# SPDX-License-Identifier: Apache-2.0
"""Article 2: an answer the far end gave before it read the whole request is still read.

A daemon refuses a body past the bound it reads without reading it: it answers
on the strength of the declared length and hangs up. A client still writing
that body is then writing to a closed stream, and the write fails — but the
answer is already on this side of the socket. Reading it is the only honest
report: « unreachable » would say no daemon answered, when one did.

The body here is far larger than a socket buffer, so the far end has closed
before the client is done writing on every run, not on some of them.
"""

from __future__ import annotations

import json
import os
import socket
import threading
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from pathlib import Path

from sayfirst_contract.binding.http_unix_socket.client import SocketClient
from sayfirst_contract.client import CouldNotAsk
from sayfirst_contract.decisions import DecisionAsk
from sayfirst_contract.problems import ProblemCode
from sayfirst_contract.transport.socket_client import SocketClientProblem, SocketProfile, connect

#: What a daemon of this release answers a body past its bound, before reading it.
REFUSAL = {
    "code": "request_malformed",
    "contract_generation": 1,
    "message": "the body is past the bound this daemon reads",
    "retryable": False,
}
#: Far past any socket buffer, so the write cannot finish before the far end closes.
LONG = "a" * 4_000_000


#: An allow given without reading the question: no daemon decides an ask it
#: has not read, so whatever wrote this is not one to act on.
ALLOW = {
    "contract_generation": 2,
    "authority": "authoritative",
    "decision_ref": "decision-1",
    "scope": "local",
    "capability": "example.effect",
    "outcome": "allow",
    "reason": "policy_allows",
    "policy_version": None,
    "approval_ref": None,
    "decided_at": "2026-09-04T00:00:00+00:00",
    "correlation": None,
}


@contextmanager
def _answering_before_reading(
    path: Path, answer: dict[str, object] = REFUSAL, status: bytes = b"400 Bad Request"
) -> Iterator[None]:
    """A peer that reads a request's head, answers, and hangs up without the body."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(4)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                peer, _ = listener.accept()
            except OSError:
                return
            with peer, suppress(OSError):
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = peer.recv(4096)
                    if not chunk:
                        break
                    head += chunk
                if b"\r\n\r\n" not in head:
                    continue  # a connection closed before it asked anything
                body = json.dumps(answer).encode()
                peer.sendall(
                    b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\n"
                    b"Connection: close\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\n\r\n"
                    + body
                )

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=5)


def _assert_the_refusal_was_read(result: object) -> None:
    assert isinstance(result, CouldNotAsk), result
    # Not `unreachable`: a daemon answered, in a generation this client did
    # not ask in, and the answer names what it carried.
    assert result.problem.code is ProblemCode.GENERATION_UNSUPPORTED, result
    assert result.problem.message.endswith("; it carried the problem request_malformed"), result


def test_the_transport_reads_an_answer_given_before_its_body_was_read(tmp_path: Path) -> None:
    address = tmp_path / "d.sock"
    profile = SocketProfile(str(address), mode="system", daemon_user="daemon")
    with (
        _answering_before_reading(address),
        closing(connect(profile, account_uid=lambda _: os.geteuid())) as transport,
    ):
        for _ in range(3):
            _assert_the_refusal_was_read(
                transport.ask_decision(DecisionAsk("example.effect", correlation=LONG))
            )
            transport.reconnect()


def test_the_binding_client_reads_an_answer_given_before_its_body_was_read(tmp_path: Path) -> None:
    address = tmp_path / "d.sock"
    with _answering_before_reading(address):
        client = SocketClient(address, expected_uid=os.geteuid())
        for _ in range(3):
            _assert_the_refusal_was_read(
                client.ask_decision(DecisionAsk("example.effect", correlation=LONG))
            )
            held, channel = client.hold_decision(DecisionAsk("example.effect", correlation=LONG))
            assert channel is None
            _assert_the_refusal_was_read(held)


def test_an_allow_left_behind_a_cut_write_is_not_acted_on(tmp_path: Path) -> None:
    """Only a refusal is read this way: an answer to a question never received whole is none."""
    address = tmp_path / "d.sock"
    profile = SocketProfile(str(address), mode="system", daemon_user="daemon")
    ask = DecisionAsk("example.effect", correlation=LONG)
    with (
        _answering_before_reading(address, ALLOW, b"200 OK"),
        closing(connect(profile, account_uid=lambda _: os.geteuid())) as transport,
    ):
        client = SocketClient(address, expected_uid=os.geteuid())
        held, channel = client.hold_decision(ask)
        assert channel is None
        results = [client.ask_decision(ask), held]
        try:
            results.append(transport.ask_decision(ask))
        except SocketClientProblem as raised:
            results.append(CouldNotAsk(raised.problem))
    for result in results:
        assert isinstance(result, CouldNotAsk), result
        assert result.problem.code is ProblemCode.UNREACHABLE, result
