# SPDX-License-Identifier: Apache-2.0
"""Article 13: a daemon that does not speak this generation is a question not asked.

A daemon of 0.3.3 answers a request of generation 2 with `generation_unsupported`
in its own generation, 1. That answer is not in the generation the request
spoke, so neither client of this distribution reads it as a refusal of the
question: it is `generation_unsupported` of the client's own, a « could not
ask », naming the problem the answer carried. The binding client — the one a
boundary holds — reads it exactly as the transport the reads use.

The far end's own `generation_unsupported` is still its answer when it comes in
the generation asked in; its message is repeated escaped and bounded, since it
is the far end's prose.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

import pytest
from canned_daemon import answering
from sayfirst_contract.binding.http_unix_socket.client import SocketClient
from sayfirst_contract.client import CouldNotAsk, Refused
from sayfirst_contract.decisions import DecisionAsk
from sayfirst_contract.problems import ProblemCode
from sayfirst_contract.transport.socket_client import SocketProfile, connect

#: What a daemon of 0.3.3 answers a request declaring generation 2.
OLDER = {
    "code": "generation_unsupported",
    "contract_generation": 1,
    "message": "contract_generation is not supported",
    "retryable": False,
    "supported_generations": [1],
}


@contextmanager
def _both_clients(tmp_path: Path, status: int, document: object) -> Iterator[tuple[object, object]]:
    address = tmp_path / "d.sock"
    profile = SocketProfile(str(address), mode="system", daemon_user="daemon")
    with (
        answering(address, status, document),
        closing(connect(profile, account_uid=lambda _: os.geteuid())) as transport,
    ):
        yield SocketClient(address, expected_uid=os.geteuid()), transport


def _asks(binding: SocketClient, transport: object) -> Iterator[tuple[str, object]]:
    ask = DecisionAsk("example.effect")
    yield "binding.ask_decision", binding.ask_decision(ask)
    held, channel = binding.hold_decision(ask)
    assert channel is None
    yield "binding.hold_decision", held
    yield "transport.ask_decision", transport.ask_decision(ask)  # type: ignore[attr-defined]


def test_an_older_daemon_is_could_not_ask_on_every_path(tmp_path: Path) -> None:
    with _both_clients(tmp_path, 409, OLDER) as (binding, transport):
        for path, result in _asks(binding, transport):  # type: ignore[arg-type]
            assert isinstance(result, CouldNotAsk), (path, result)
            assert not isinstance(result, Refused)
            assert result.problem.code is ProblemCode.GENERATION_UNSUPPORTED, path
            # The client's own problem, about the generation: no control plane
            # answered the question that was asked.
            assert result.problem.control_plane_answered is False, path
            assert "generation_unsupported" in result.problem.message, path
            assert "1" in result.problem.message and "2" in result.problem.message, path


HOSTILE = "QZXV\x1b[2J‮" + "x" * 5000


def test_the_far_ends_own_refusal_is_repeated_escaped_and_bounded(tmp_path: Path) -> None:
    own = {**OLDER, "contract_generation": 2, "message": HOSTILE, "supported_generations": [2]}
    with _both_clients(tmp_path, 409, own) as (binding, transport):
        for path, result in _asks(binding, transport):  # type: ignore[arg-type]
            assert result.problem.code is ProblemCode.GENERATION_UNSUPPORTED, path  # type: ignore[attr-defined]
            message = result.problem.message  # type: ignore[attr-defined]
            assert "\x1b" not in message and "‮" not in message, path
            assert len(message) < 400, (path, len(message))


@pytest.mark.parametrize("generation", [1, 3])
def test_the_far_ends_refusal_in_another_generation_is_not_its_answer(
    tmp_path: Path, generation: int
) -> None:
    other = {**OLDER, "contract_generation": generation, "message": HOSTILE}
    with _both_clients(tmp_path, 409, other) as (binding, transport):
        for path, result in _asks(binding, transport):  # type: ignore[arg-type]
            assert isinstance(result, CouldNotAsk), (path, result)
            assert result.problem.control_plane_answered is False, path
            assert "QZXV" not in result.problem.message, path
