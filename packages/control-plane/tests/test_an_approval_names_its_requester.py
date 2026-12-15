# SPDX-License-Identifier: Apache-2.0
"""The approval document names who asked, what about, and which rule suspended it.

Article 12: one person answers one suspended effect. Two waits on one
capability, asked by two principals about two sets of arguments, are two
effects, and a person reading either document must be able to tell which one it
is. The members are the suspended decision's own — `principal`,
`arguments_digest`, `rule_id`, spelled and shaped as the decision record
publishes them — and they are taken from what the daemon kept when the ask was
decided, never from the act that resolves the wait (articles 3 and 6).

The end-to-end walk of the same property over a real daemon is
`packages/control-plane/tests/e2e/test_an_approval_names_what_it_waits_on.py`;
this module holds what one process can vary and a per-user daemon cannot: two
different requesters.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sayfirst_contract.approvals import APPROVAL_SUBJECT_MEMBERS, approval_subject_published
from sayfirst_contract.artifacts import domain_schema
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
FIRST_DIGEST = "sha256:" + "1" * 64
SECOND_DIGEST = "sha256:" + "2" * 64
BUILD = Principal("process", 1001, "build", (2001,), ("ci",))
DEPLOY = Principal("process", 1002, "deploy", (2001,), ("ci",))
PERSON = "user:reviewer"

_POLICY = (
    b"format = 1\n"
    b"[revision]\n"
    b'reason = "a reviewed change"\n'
    b"[[rule]]\n"
    b'id = "review-wait"\n'
    b'capability = "example.waits"\n'
    b'principals = ["user:build", "user:deploy"]\n'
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
    first_ask = _suspend(service, BUILD, FIRST_DIGEST)
    second_ask = _suspend(service, DEPLOY, SECOND_DIGEST)
    routes = ApprovalRoutes(service)

    read = {
        decision.approval_ref: routes.read("local", decision.approval_ref)
        for decision in (first_ask, second_ask)
    }

    for decision, principal, digest in (
        (first_ask, BUILD, FIRST_DIGEST),
        (second_ask, DEPLOY, SECOND_DIGEST),
    ):
        document = read[decision.approval_ref]
        validate_document(document, "approval-result")
        assert document["principal"] == {
            "kind": principal.kind,
            "uid": principal.uid,
            "name": principal.user_name,
        }
        assert document["arguments_digest"] == digest
        assert document["rule_id"] == "review-wait"
        recorded = _recorded(decisions, decision.decision_ref)
        for member in ("principal", "arguments_digest", "rule_id"):
            assert document[member] == recorded[member], member
    first, second = read.values()
    assert first["principal"] != second["principal"]
    assert first["arguments_digest"] != second["arguments_digest"]


def test_the_resolution_names_the_suspended_question_and_not_the_act(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service, decisions, clock = _service(tmp_path)
    suspended = _suspend(service, DEPLOY, SECOND_DIGEST)
    clock.advance(5)
    assert suspended.approval_ref is not None

    resolved = ApprovalRoutes(service).resolve(
        suspended.approval_ref,
        {
            "contract_generation": CONTRACT_GENERATION,
            "scope": "local",
            "approval_ref": suspended.approval_ref,
            "resolution": "reject",
            "reason": "not now",
        },
        person=PERSON,
    )

    validate_document(resolved, "approval-result")
    assert resolved["state"] == "rejected"
    assert resolved["person"] == PERSON
    recorded = _recorded(decisions, suspended.decision_ref)
    assert resolved["principal"] == recorded["principal"]
    assert resolved["principal"] != {"kind": "user", "uid": 0, "name": "reviewer"}
    assert resolved["arguments_digest"] == SECOND_DIGEST == recorded["arguments_digest"]
    assert resolved["rule_id"] == "review-wait" == recorded["rule_id"]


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
    question = Question("local", "user:build", "example.waits", FIRST_DIGEST)
    with pytest.raises(ValueError, match="requester is the principal its question names"):
        Approval(
            approval_ref="approval-1",
            decision_ref="decision-1",
            question=question,
            requested_at=START,
            deadline=START + timedelta(seconds=60),
            requester=Requester("process", 1002, "deploy"),
        )


def _published_members(generation: int) -> set[str]:
    properties = domain_schema("approval-result", generation)["properties"]
    assert isinstance(properties, dict)
    return set(properties)


def test_an_answer_in_generation_one_is_the_frozen_document_and_names_none_of_the_three(
    tmp_path,  # type: ignore[no-untyped-def]
) -> None:
    """Article 13: generation 1 is answered as 0.3.3 published it, not one member more.

    The three members are published by generation 2 only. The schema of
    generation 1 keeps further members open, so validating an answer against it
    is not enough: the answer must carry only members that schema publishes.
    """
    service, _, _ = _service(tmp_path)
    suspended = _suspend(service, BUILD, FIRST_DIGEST)
    assert suspended.approval_ref is not None
    routes = ApprovalRoutes(service)

    read = routes.read("local", suspended.approval_ref, 1)
    resolved = routes.resolve(
        suspended.approval_ref,
        {
            "contract_generation": 1,
            "scope": "local",
            "approval_ref": suspended.approval_ref,
            "resolution": "approve",
        },
        person=PERSON,
    )

    assert not approval_subject_published(1)
    for document in (read, resolved):
        assert document["contract_generation"] == 1
        validate_document(document, "approval-result", 1)
        assert set(document) <= _published_members(1), set(document) - _published_members(1)
        for member in APPROVAL_SUBJECT_MEMBERS:
            assert member not in document, member


def test_an_answer_in_generation_two_names_the_three_and_validates() -> None:
    """Article 13: generation 2 publishes the three members, and its answers carry them."""
    assert approval_subject_published(2)
    assert set(APPROVAL_SUBJECT_MEMBERS) <= _published_members(2)
    assert not set(APPROVAL_SUBJECT_MEMBERS) & _published_members(1)


def test_the_same_wait_read_in_each_generation_differs_by_the_three_members_only(
    tmp_path,  # type: ignore[no-untyped-def]
) -> None:
    service, _, _ = _service(tmp_path)
    suspended = _suspend(service, DEPLOY, None)
    assert suspended.approval_ref is not None
    routes = ApprovalRoutes(service)

    first = routes.read("local", suspended.approval_ref, 1)
    second = routes.read("local", suspended.approval_ref, 2)

    validate_document(second, "approval-result", 2)
    assert set(second) - set(first) == set(APPROVAL_SUBJECT_MEMBERS)
    assert second["arguments_digest"] is None
    for member in set(first) - {"contract_generation"}:
        assert first[member] == second[member], member
