# SPDX-License-Identifier: Apache-2.0
"""Articles 1 and 2: an answer holding an integer the client cannot convert is unreadable.

Python converts at most 4 300 digits to an integer. A far end that answers
with a longer one has given an answer this client cannot read: that is
`answer_unreadable`, a « could not ask », on every path a client reads — the
boundary's held ask included, whose outcomes are four and closed. A
generation that IS converted but runs to thousands of digits is named in a
message of bounded length.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

import pytest
from canned_daemon import answering
from sayfirst_contract.binding.http_unix_socket.client import SocketClient
from sayfirst_contract.client import CouldNotAsk
from sayfirst_contract.decisions import DecisionAsk
from sayfirst_contract.problems import ProblemCode
from sayfirst_contract.transport.socket_client import (
    SocketClientProblem,
    SocketProfile,
    connect,
    declared_delegation,
)

PAST = "9" * 5000
WITHIN = "7" * 4000


def _allow(generation: str) -> bytes:
    return (
        '{"authority": "authoritative", "decision_ref": "decision-1", "scope": "local",'
        ' "capability": "example.effect", "outcome": "allow", "reason": "policy_allows",'
        ' "policy_version": null, "approval_ref": null,'
        ' "decided_at": "2026-09-04T00:00:00+00:00", "correlation": null,'
        f' "contract_generation": {generation}}}'
    ).encode()


@contextmanager
def _both(tmp_path: Path, status: int, raw: bytes) -> Iterator[tuple[SocketClient, object]]:
    address = tmp_path / "d.sock"
    profile = SocketProfile(str(address), mode="system", daemon_user="daemon")
    with (
        answering(address, status, {}, raw_body=raw),
        closing(connect(profile, account_uid=lambda _: os.geteuid())) as transport,
    ):
        yield SocketClient(address, expected_uid=os.geteuid()), transport


def _results(binding: SocketClient, transport: object) -> Iterator[tuple[str, object]]:
    ask = DecisionAsk("example.effect")
    yield "binding.ask_decision", binding.ask_decision(ask)
    held, channel = binding.hold_decision(ask)
    assert channel is None
    yield "binding.hold_decision", held
    try:
        yield "transport.ask_decision", transport.ask_decision(ask)  # type: ignore[attr-defined]
    except SocketClientProblem as raised:
        # The transport reports an answer it cannot read by raising the
        # published problem, which its callers render as « could not ask ».
        yield "transport.ask_decision", CouldNotAsk(raised.problem)


@pytest.mark.parametrize("status", [200, 409])
def test_an_integer_past_the_parser_is_an_unreadable_answer(tmp_path: Path, status: int) -> None:
    with _both(tmp_path, status, _allow(PAST)) as (binding, transport):
        for path, result in _results(binding, transport):
            assert isinstance(result, CouldNotAsk), (path, result)
            assert result.problem.code is ProblemCode.ANSWER_UNREADABLE, (path, result)
            assert len(result.problem.message) < 400, path


@pytest.mark.parametrize("status", [200, 409])
def test_a_generation_of_thousands_of_digits_is_named_briefly(tmp_path: Path, status: int) -> None:
    with _both(tmp_path, status, _allow(WITHIN)) as (binding, transport):
        for path, result in _results(binding, transport):
            assert isinstance(result, CouldNotAsk), (path, result)
            assert result.problem.code is ProblemCode.GENERATION_UNSUPPORTED, (path, result)
            assert len(result.problem.message) < 400, (path, len(result.problem.message))


@pytest.mark.parametrize("raw", ["1" * 11, "9" * 5000, "0" * 4400 + "1"])
def test_a_delegated_uid_past_any_account_is_no_uid(raw: str) -> None:
    declared = declared_delegation({"SUDO_USER": "alice", "SUDO_UID": raw})
    assert declared is not None
    assert declared.chain[0].uid is None
