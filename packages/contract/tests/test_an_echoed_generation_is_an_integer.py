# SPDX-License-Identifier: Apache-2.0
"""Article 13: a generation echoed as anything but an integer is no generation at all.

Both clients of this distribution compare the generation an answer echoes with
the one the request spoke. An echo that is absent, a string, a float or a
boolean names no generation, so nothing was agreed: the answer is
`generation_unsupported`, a « could not ask », and never a verdict — whatever
the answer says, an `allow` included. No reader turns `"2"`, `2.0` or `true`
into a generation by coercing it.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

import pytest
from canned_daemon import answering
from sayfirst_contract.approvals import Approval
from sayfirst_contract.binding.http_unix_socket.client import SocketClient
from sayfirst_contract.client import CouldNotAsk
from sayfirst_contract.decisions import Decision, DecisionAsk
from sayfirst_contract.grants import GrantSignal
from sayfirst_contract.problems import ProblemCode
from sayfirst_contract.transport.socket_client import SocketProfile, connect

#: Every spelling of a generation that is not one. `"2"` and `2.0` are the
#: current generation's number in another type; `"99"` is a number no
#: generation has; `True` is the integer 1 to Python.
NOT_A_GENERATION = {
    "absent": None,
    "string-current": "2",
    "string-oldest": "1",
    "string-unknown": "99",
    "float-current": 2.0,
    "float-oldest": 1.0,
    "true": True,
    "false": False,
}
_ABSENT = NOT_A_GENERATION["absent"]


def _stamped(document: dict[str, object], echoed: object) -> dict[str, object]:
    stamped = {key: value for key, value in document.items() if key != "contract_generation"}
    if echoed is not _ABSENT:
        stamped["contract_generation"] = echoed
    return stamped


def _allow() -> dict[str, object]:
    return {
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
def _both_clients(tmp_path: Path, status: int, document: object) -> Iterator[tuple[object, object]]:
    address = tmp_path / "d.sock"
    profile = SocketProfile(str(address), mode="system", daemon_user="daemon")
    with (
        answering(address, status, document),
        closing(connect(profile, account_uid=lambda _: os.geteuid())) as transport,
    ):
        yield SocketClient(address, expected_uid=os.geteuid()), transport


def _assert_not_a_generation(client: object, result: object) -> None:
    assert isinstance(result, CouldNotAsk), (client, result)
    assert result.problem.code is ProblemCode.GENERATION_UNSUPPORTED, (client, result)
    assert result.problem.contract_generation is None, (client, result)


@pytest.mark.parametrize("echoed", NOT_A_GENERATION.values(), ids=NOT_A_GENERATION.keys())
def test_an_allow_echoing_no_generation_is_not_an_allow(tmp_path: Path, echoed: object) -> None:
    with _both_clients(tmp_path, 200, _stamped(_allow(), echoed)) as (binding, transport):
        for client in (binding, transport):
            result = client.ask_decision(DecisionAsk("example.effect"))  # type: ignore[attr-defined]
            _assert_not_a_generation(client, result)


@pytest.mark.parametrize("echoed", NOT_A_GENERATION.values(), ids=NOT_A_GENERATION.keys())
def test_a_decision_read_echoing_no_generation_is_not_a_record(
    tmp_path: Path, echoed: object
) -> None:
    with _both_clients(tmp_path, 200, _stamped(_allow(), echoed)) as (binding, transport):
        for client in (binding, transport):
            result = client.read_decision("local", "decision-1")  # type: ignore[attr-defined]
            _assert_not_a_generation(client, result)


@pytest.mark.parametrize("echoed", NOT_A_GENERATION.values(), ids=NOT_A_GENERATION.keys())
@pytest.mark.parametrize(
    ("status", "code"),
    [(403, "peer_not_admitted"), (400, "request_malformed"), (409, "generation_unsupported")],
)
def test_a_refusal_echoing_no_generation_is_not_read_as_its_code(
    tmp_path: Path, echoed: object, status: int, code: str
) -> None:
    """An admission refusal stands under a generation the client knows, not under `"1"`."""
    refusal = {"code": code, "message": "the reason", "retryable": False}
    with _both_clients(tmp_path, status, _stamped(refusal, echoed)) as (binding, transport):
        for client in (binding, transport):
            result = client.ask_decision(DecisionAsk("example.effect"))  # type: ignore[attr-defined]
            _assert_not_a_generation(client, result)


@pytest.mark.parametrize("echoed", ["2", 2.0, True])
def test_no_reader_coerces_a_generation(echoed: object) -> None:
    """The readers a client hands an answer to refuse what they cannot read as an integer."""
    decision = _stamped(_allow(), echoed)
    with pytest.raises((TypeError, ValueError)):
        Decision.from_document(decision)
    approval = {
        "contract_generation": echoed,
        "approval_ref": "approval-1",
        "decision_ref": "decision-1",
        "scope": "local",
        "capability": "example.effect",
        "state": "pending",
        "requested_at": "2026-09-04T00:00:00+00:00",
        "deadline": "2026-09-04T00:05:00+00:00",
        "resolved_at": None,
        "resolution_reason": None,
    }
    with pytest.raises((TypeError, ValueError)):
        Approval.from_document(approval)
    signal = {
        "contract_generation": echoed,
        "kind": "end",
        "grant_id": "grant-1",
        "policy_version": "v1",
        "at": "2026-09-04T00:00:00+00:00",
        "reason": "connection_lost",
    }
    with pytest.raises((TypeError, ValueError)):
        GrantSignal.from_document(signal)
