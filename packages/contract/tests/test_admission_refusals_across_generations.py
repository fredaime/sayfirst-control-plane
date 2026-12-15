# SPDX-License-Identifier: Apache-2.0
"""Article 13: an admission refusal stands under any served generation, and nothing else does.

A daemon refuses a peer it does not admit before it reads the request, so it
stamps the refusal with the oldest generation it serves. Both clients of this
distribution accept such a refusal under any generation they know and report
it with its own reason. Every other answer — a refusal of another kind, or an
answer — echoing a generation other than the one asked in is still
`generation_unsupported`.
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
from sayfirst_contract.generation import CONTRACT_GENERATION, UNREAD_REQUEST_GENERATION
from sayfirst_contract.problems import ADMISSION_REFUSALS, ProblemCode
from sayfirst_contract.transport.socket_client import SocketProfile, connect

#: Each admission refusal, with its status and the class the registry gives it.
ADMISSION = {
    "peer_not_admitted": (403, Refused),
    "peer_uid_unmapped": (403, Refused),
    "peer_credential_unavailable": (503, CouldNotAsk),
    "principal_groups_unavailable": (503, CouldNotAsk),
}


def _problem(code: str, generation: int) -> dict[str, object]:
    return {
        "code": code,
        "contract_generation": generation,
        "message": f"the reason for {code}",
        "retryable": False,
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


def test_the_set_is_the_refusals_a_daemon_gives_before_reading() -> None:
    assert {code.value for code in ADMISSION_REFUSALS} == set(ADMISSION)
    assert UNREAD_REQUEST_GENERATION == 1 != CONTRACT_GENERATION


@pytest.mark.parametrize("generation", [1, 2])
@pytest.mark.parametrize("code", sorted(ADMISSION))
def test_an_admission_refusal_stands_under_any_served_generation(
    tmp_path: Path, code: str, generation: int
) -> None:
    status, kind = ADMISSION[code]
    with _both_clients(tmp_path, status, _problem(code, generation)) as (binding, transport):
        for client in (binding, transport):
            result = client.ask_decision(DecisionAsk("example.effect"))  # type: ignore[attr-defined]
            assert isinstance(result, kind), (client, result)
            assert result.problem.code is ProblemCode(code)
            assert result.problem.message == f"the reason for {code}"


@pytest.mark.parametrize(
    ("status", "document"),
    [
        # An admission code under a generation this distribution does not know.
        (403, _problem("peer_not_admitted", 3)),
        # Refusals that are not about admission, under the other generation.
        (400, _problem("request_malformed", 1)),
        (404, _problem("operation_unknown", 1)),
        (503, _problem("policy_unavailable", 1)),
        # An answer, never a refusal, under the other generation; one carrying
        # an admission code as a member is still an answer.
        (
            200,
            {
                "contract_generation": 1,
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
                "code": "peer_not_admitted",
            },
        ),
    ],
    ids=["admission-unknown-generation", "malformed", "operation", "policy", "answer"],
)
def test_any_other_echo_of_another_generation_is_still_refused(
    tmp_path: Path, status: int, document: dict[str, object]
) -> None:
    with _both_clients(tmp_path, status, document) as (binding, transport):
        for client in (binding, transport):
            result = client.ask_decision(DecisionAsk("example.effect"))  # type: ignore[attr-defined]
            assert isinstance(result, CouldNotAsk), (client, result)
            assert result.problem.code is ProblemCode.GENERATION_UNSUPPORTED, (client, result)
