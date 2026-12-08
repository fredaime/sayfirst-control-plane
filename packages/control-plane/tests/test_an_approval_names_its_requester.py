# SPDX-License-Identifier: Apache-2.0
"""The approval document names who asked, what about, and which rule suspended it.

Article 12: one person answers one suspended effect. Two waits on one
capability, asked by two principals about two sets of arguments, are two
effects, and a person reading either document must be able to tell which one it
is. The members are the suspended decision's own — `principal`,
`arguments_digest`, `rule_id`, spelled and shaped as the decision record
publishes them — and they are taken from what the daemon kept when the ask was
decided, never from the act that resolves the wait (articles 3 and 6).

The end-to-end walk of the same finding over a real daemon is
`packages/control-plane/tests/e2e/test_an_approval_names_what_it_waits_on.py`;
this module holds what one process can vary and a per-user daemon cannot: two
different requesters.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sayfirst_contract.decisions import DecisionAsk, Outcome
from sayfirst_contract.generation import CONTRACT_GENERATION
from sayfirst_control_plane.adapters.api.approval_routes import ApprovalRoutes
from sayfirst_control_plane.adapters.file.policy_store import FilePolicyStore
from sayfirst_control_plane.adapters.memory.decision_store import MemoryDecisionStore
from sayfirst_control_plane.adapters.memory.policy_projection import MemoryPolicyProjection
from sayfirst_control_plane.application.approvals import ApprovalStore, SimpleApprovalProvider
from sayfirst_control_plane.application.decisions import (
    DecisionAnswer,
    DecisionService,
    GrantSettings,
)
from sayfirst_control_plane.application.grants import GrantConnections
from sayfirst_control_plane.application.policy import PolicyService
from sayfirst_control_plane.domain.approval import Approval, Question, Requester
from sayfirst_control_plane.domain.policy import DecisionQuestion, Principal
from sayfirst_control_plane.ports.policy_store import (
    ProtectionExpectation,
    ProtectionState,
    ProtectionVerdict,
)
from sayfirst_testing.schemas import validate_document

START = datetime(2026, 9, 15, 12, tzinfo=UTC)
EXPECTED_DIGEST = "sha256:" + "1" * 64
UNEXPECTED_DIGEST = "sha256:" + "2" * 64
BUILD = Principal("process", 1001, "build", (2001,), ("ci",))
INTRUDER = Principal("process", 1002, "intruder", (2001,), ("ci",))
PERSON = "user:reviewer"

_POLICY = (
    b"format = 1\n"
    b"[revision]\n"
    b'reason = "a reviewed change"\n'
    b"[[rule]]\n"
    b'id = "payments-wait"\n'
    b'capability = "example.waits"\n'
    b'principals = ["user:build", "user:intruder"]\n'
    b'outcome = "suspend"\n'
    b'reason = "one person reviews this effect"\n'
    b"review_deadline_seconds = 60\n"
)


class _Clock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += timedelta(seconds=seconds)


class _ProtectedStore(FilePolicyStore):
    def protection_at_start(self, expectation):  # type: ignore[no-untyped-def]
        return ProtectionVerdict(ProtectionState.PROTECTED)


def _service(tmp_path):  # type: ignore[no-untyped-def]
    path = tmp_path / "policy.toml"
    path.write_bytes(_POLICY)
    clock = _Clock()
    authority = _ProtectedStore(path, max_lifetime_seconds=3600, clock=clock)
    policy = PolicyService(authority, (MemoryPolicyProjection(),), clock=clock)
    policy.start(ProtectionExpectation.per_user(1000))
    decisions = MemoryDecisionStore()
    approvals = ApprovalStore(clock=clock)
    service = DecisionService(
        policy,
        authority,
        decisions,
        GrantConnections(clock=clock),
        settings=GrantSettings(),
        clock=clock,
        id_factory=iter(f"id-{index}" for index in range(100)).__next__,
        approvals=approvals,
        approval_provider=SimpleApprovalProvider(approvals),
    )
    return service, decisions, clock


def _suspend(service: DecisionService, principal: Principal, digest: str | None):  # type: ignore[no-untyped-def]
    answer = service.ask(
        DecisionQuestion(DecisionAsk("example.waits", arguments_digest=digest), principal)
    )
    assert isinstance(answer, DecisionAnswer), answer
    assert answer.decision.outcome is Outcome.SUSPEND
    assert answer.decision.approval_ref is not None
    return answer.decision


def _recorded(decisions: MemoryDecisionStore, decision_ref: str) -> dict[str, object]:
    record = decisions.get("local", decision_ref)
    assert record is not None
    return dict(record.extra)


def test_two_waits_on_one_capability_name_two_requesters_and_two_digests(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service, decisions, _ = _service(tmp_path)
    expected = _suspend(service, BUILD, EXPECTED_DIGEST)
    unexpected = _suspend(service, INTRUDER, UNEXPECTED_DIGEST)
    routes = ApprovalRoutes(service)

    read = {
        decision.approval_ref: routes.read("local", decision.approval_ref)
        for decision in (expected, unexpected)
    }

    for decision, principal, digest in (
        (expected, BUILD, EXPECTED_DIGEST),
        (unexpected, INTRUDER, UNEXPECTED_DIGEST),
    ):
        document = read[decision.approval_ref]
        validate_document(document, "approval-result")
        assert document["principal"] == {
            "kind": principal.kind,
            "uid": principal.uid,
            "name": principal.user_name,
        }
        assert document["arguments_digest"] == digest
        assert document["rule_id"] == "payments-wait"
        recorded = _recorded(decisions, decision.decision_ref)
        for member in ("principal", "arguments_digest", "rule_id"):
            assert document[member] == recorded[member], member
    first, second = read.values()
    assert first["principal"] != second["principal"]
    assert first["arguments_digest"] != second["arguments_digest"]


def test_the_resolution_names_the_suspended_question_and_not_the_act(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service, decisions, clock = _service(tmp_path)
    suspended = _suspend(service, INTRUDER, UNEXPECTED_DIGEST)
    clock.advance(5)
    assert suspended.approval_ref is not None

    resolved = ApprovalRoutes(service).resolve(
        suspended.approval_ref,
        {
            "contract_generation": CONTRACT_GENERATION,
            "scope": "local",
            "approval_ref": suspended.approval_ref,
            "resolution": "reject",
            "reason": "not this payee",
        },
        person=PERSON,
    )

    validate_document(resolved, "approval-result")
    assert resolved["state"] == "rejected"
    assert resolved["person"] == PERSON
    recorded = _recorded(decisions, suspended.decision_ref)
    assert resolved["principal"] == recorded["principal"]
    assert resolved["principal"] != {"kind": "user", "uid": 0, "name": "reviewer"}
    assert resolved["arguments_digest"] == UNEXPECTED_DIGEST == recorded["arguments_digest"]
    assert resolved["rule_id"] == "payments-wait" == recorded["rule_id"]


def test_an_ask_that_pinned_no_digest_reads_null_as_its_decision_does(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """Article 2: no digest was asked about, so none is named — not the store's sentinel."""
    service, decisions, _ = _service(tmp_path)
    suspended = _suspend(service, BUILD, None)
    assert suspended.approval_ref is not None

    document = ApprovalRoutes(service).read("local", suspended.approval_ref)

    validate_document(document, "approval-result")
    assert document["arguments_digest"] is None
    assert _recorded(decisions, suspended.decision_ref)["arguments_digest"] is None


def test_a_record_cannot_name_a_requester_its_question_does_not() -> None:
    """Article 3: the principal a person reads is the one a re-ask is matched by."""
    question = Question("local", "user:build", "example.waits", EXPECTED_DIGEST)
    with pytest.raises(ValueError, match="requester is the principal its question names"):
        Approval(
            approval_ref="approval-1",
            decision_ref="decision-1",
            question=question,
            requested_at=START,
            deadline=START + timedelta(seconds=60),
            requester=Requester("process", 1002, "intruder"),
        )
