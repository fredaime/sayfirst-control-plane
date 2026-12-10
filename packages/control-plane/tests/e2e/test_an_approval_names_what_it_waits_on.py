# SPDX-License-Identifier: Apache-2.0
"""Two waits on one capability read as two different questions, from a real daemon.

Article 12 asks one person to answer one suspended effect, and a person can
only answer the effect the document they read describes. Two asks of the same
capability by the same program, with different arguments, open two waits: the
store already tells them apart by the four facts of the question. What a reader
is served must tell them apart too, so that a person answers an effect and
not only a reference.

So the approval document names what the suspended decision recorded: the
principal that asked, in the shape the decision record publishes for it; the
digest of the arguments it asked about; and the rule that suspended it. Those
come from the record the daemon kept when the ask was decided, and the case
checks them against the decision read of the same wait rather than against
anything the reader sent.

Everything here goes over the socket, through the published client, as an
operator's reads and acts would.
"""

from __future__ import annotations

import os
from contextlib import closing

import pytest
from _daemon import ME, SUSPEND, _Daemon
from sayfirst_boundary import Suspended
from sayfirst_boundary.digest import arguments_digest
from sayfirst_contract.approvals import ApprovalResolution, Resolution
from sayfirst_contract.client import Answered

#: Two sets of arguments for one capability, so two questions and two waits.
FIRST = {"item": "a", "count": 1}
SECOND = {"item": "b", "count": 2}

#: The members of a document that differ between any two waits whatever they
#: wait on: their own references and the instants they were opened at.
_IDENTIFYING = frozenset({"approval_ref", "decision_ref", "requested_at", "deadline"})


def _suspends(running: _Daemon, arguments: dict[str, object]) -> Suspended:
    boundary, _, _ = running.boundary()
    with (
        closing(boundary),
        pytest.raises(Suspended) as raised,
        boundary.request("example.waits", arguments),
    ):
        pytest.fail("a suspended effect ran its body")
    return raised.value


def _what_it_waits_on(document: dict[str, object]) -> dict[str, object]:
    return {key: value for key, value in document.items() if key not in _IDENTIFYING}


def test_two_waits_on_one_capability_name_their_requester_digest_and_rule(daemon) -> None:  # type: ignore[no-untyped-def]
    running = daemon(SUSPEND)
    reader = running.client()
    first_wait = _suspends(running, FIRST)
    second_wait = _suspends(running, SECOND)
    assert first_wait.approval_ref != second_wait.approval_ref, "two questions, two waits"

    documents = {}
    for suspended in (first_wait, second_wait):
        read = reader.read_approval("local", suspended.approval_ref)
        assert isinstance(read, Answered), read
        documents[suspended.approval_ref] = read.value.to_document()
    first, second = documents.values()
    # Once its own references and instants are set aside,
    # a document must still say which effect the person is answering.
    assert _what_it_waits_on(first) != _what_it_waits_on(second), (
        "two waits on different arguments are served as the same question"
    )

    for suspended, arguments in ((first_wait, FIRST), (second_wait, SECOND)):
        document = documents[suspended.approval_ref]
        decision = reader.read_decision("local", suspended.decision_ref)
        assert isinstance(decision, Answered), decision
        recorded = decision.value.extra
        # Who asked, in the shape the decision record publishes for a principal,
        # and the very value the daemon recorded for the suspended decision.
        assert document.get("principal") == {"kind": "user", "uid": os.geteuid(), "name": ME}
        assert document.get("principal") == recorded["principal"]
        # What was asked about: the digest the boundary computed and the
        # suspended decision recorded, not one the reader could supply.
        assert document.get("arguments_digest") == arguments_digest(arguments)
        assert document.get("arguments_digest") == recorded["arguments_digest"]
        # And which rule suspended it.
        assert document.get("rule_id") == "suspend-one"
        assert document.get("rule_id") == recorded["rule_id"]
    assert first["arguments_digest"] != second["arguments_digest"]

    # The resolution answers the same document: what the person approved is
    # named on the record of the act, and the act names none of it.
    approved = reader.resolve_approval(
        ApprovalResolution("local", first_wait.approval_ref, Resolution.APPROVE, "the first one")
    )
    assert isinstance(approved, Answered), approved
    resolved = approved.value.to_document()
    for member in ("principal", "arguments_digest", "rule_id"):
        assert resolved.get(member) == first[member], member
