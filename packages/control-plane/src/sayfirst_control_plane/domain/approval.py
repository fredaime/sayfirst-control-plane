# SPDX-License-Identifier: Apache-2.0
"""The one-person approval this core holds, and the state a reader reads.

Article 12: the simple form of an approval is one person approving or rejecting
one suspended effect, and the three outcomes of article 1 stay closed — nothing
here is a fourth answer, only the state of a suspension that has not yet
become one. Article 3 puts the authority for that state here: the record owns
its invariants, so a state it could not have reached — approved by nobody,
consumed without an approval, resolved while still pending — is refused at
construction instead of rendered to a reader.

Two instants and one clock, which is why `state_at` exists. The wait is bounded
by a `deadline` its caller computed; a sweep ends the ones that ran out, and a
sweep runs when it runs. A read must not depend on it having run, so a read
renders the state AS OF the instant it is taken (article 2: what is rendered is
what is held, and « nobody has swept yet » is not permission to wait longer).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from sayfirst_contract.approvals import approval_subject_published


class ApprovalState(StrEnum):
    """The states the published `approval-result` spells, spelled the same.

    The contract carries an `unknown` a client reads for a state this
    generation does not name (article 2). It is not here: this is the
    authority, and an authority that does not know its own record's state has
    no record.
    """

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


#: The states no later act can change: the wait is over, one way or another.
TERMINAL: frozenset[ApprovalState] = frozenset(
    {ApprovalState.APPROVED, ApprovalState.REJECTED, ApprovalState.EXPIRED}
)

#: The states a person's act produced, and which therefore carry that person.
ACTED: frozenset[ApprovalState] = frozenset({ApprovalState.APPROVED, ApprovalState.REJECTED})

#: What a question that pinned no arguments digest spells for its digest. Every
#: member of a `Question` must be there, and an absent digest is one question,
#: so the absence is written as a value no digest can take — the published
#: grammar is `sha256:` and sixty-four hexadecimal characters. A reader is told
#: the absence (`null`, as the suspended decision records it), never this value.
NO_ARGUMENTS_DIGEST = "-"


@dataclass(frozen=True)
class Question:
    """The thing an approval answers: the same question asked again finds the same approval.

    Every member is part of the question, so every member must be there: a
    question with an empty member is a question that matches whatever it is
    compared against, and a match is what lets one person's act authorise an
    execution (article 3 — a decision is pinned to what the policy names).
    """

    scope: str
    principal_reference: str
    capability: str
    arguments_digest: str

    def __post_init__(self) -> None:
        for member in ("scope", "principal_reference", "capability", "arguments_digest"):
            value = getattr(self, member)
            if not isinstance(value, str) or not value:
                raise ValueError(f"an approval question needs a non-empty {member}")


@dataclass(frozen=True)
class Requester:
    """The principal whose ask was suspended, as the suspended decision records it.

    The shape is the decision record's own `principal` — kind, uid and name —
    so a reader holds one spelling of who asked, whichever record it reads. It
    is established from the connection of the ask that opened the wait, the
    same value the core writes into that decision, and never from the act
    that resolves it (articles 3 and 6).
    """

    kind: str
    uid: int
    name: str

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or not self.kind:
            raise ValueError("a requester needs a non-empty kind")
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("a requester needs a non-empty name")
        if isinstance(self.uid, bool) or not isinstance(self.uid, int) or self.uid < 0:
            raise ValueError("a requester's uid is a non-negative integer")

    def to_document(self) -> dict[str, object]:
        return {"kind": self.kind, "uid": self.uid, "name": self.name}


@dataclass(frozen=True)
class Approval:
    """One suspended effect, the question it suspends, and how its wait ended."""

    approval_ref: str
    decision_ref: str
    question: Question
    requested_at: datetime
    deadline: datetime
    state: ApprovalState = ApprovalState.PENDING
    resolved_at: datetime | None = None
    person: str | None = None
    resolution_reason: str | None = None
    consumed: bool = False
    #: When the one execution this approval authorises was spent. A member and
    #: not a derivation, because nothing else in this record holds it: an
    #: approved approval nobody has spent is kept for the life of the process,
    #: so the spend can be an hour after the act, and how long the record is
    #: then kept is measured from the spend and not from the act. It was
    #: measured from the act, and the first sweep after such a spend forgot the
    #: record the caller had just been granted.
    consumed_at: datetime | None = None
    #: Taken by one ask, before the decision that spends it is recorded. The
    #: claim is what makes « one resolution authorises one execution » hold
    #: between two asks running at once: a claimed approval answers no other
    #: question, and the ask that claimed it either spends it or gives it back.
    claimed: bool = False
    #: Whether anybody outside the ask that minted this wait has been told it
    #: exists. A wait is *opened* before its provider has taken it up and
    #: before the suspended decision naming it is committed, and in that window
    #: it belongs to that one ask: no other ask may be answered with it, and the
    #: ask that opened it may still withdraw it. It becomes published when both
    #: of those have happened — or when a person acts on it, because an act is
    #: itself somebody outside having been told (`ApprovalStore.publish` and
    #: `ApprovalStore.resolve`). The distinction is not decoration: answering a
    #: second ask with a wait still being opened published a reference to a wait
    #: the first ask then abandoned, behind a decision that stayed committed.
    published: bool = False
    #: Who asked, as the suspended decision records it. `None` only on a record
    #: built without one — the core opens every wait with it — and then the
    #: document names nobody rather than somebody it does not hold (article 2),
    #: and names no arguments digest either: the two are rendered together.
    requester: Requester | None = None
    #: The rule that suspended the ask this wait answers, as the suspended
    #: decision records it. Same rule as `requester` for its absence.
    rule_id: str | None = None

    def __post_init__(self) -> None:
        for member in ("requested_at", "deadline"):
            instant = getattr(self, member)
            if instant.tzinfo is None or instant.utcoffset() is None:
                raise ValueError(f"an approval's {member} must be offset-aware")
        if self.deadline <= self.requested_at:
            raise ValueError("an approval's deadline must follow its requested_at")
        self._hold_the_end_of_the_wait()
        self._hold_the_one_person()
        if self.state is ApprovalState.PENDING and self.resolution_reason is not None:
            raise ValueError("a pending approval carries no resolution_reason: there is no verdict")
        if self.state is ApprovalState.EXPIRED and self.resolution_reason is not None:
            raise ValueError("an expired approval carries no resolution_reason: nobody gave one")
        if self.consumed and self.state is not ApprovalState.APPROVED:
            raise ValueError(
                f"a {self.state.value} approval cannot be consumed: it authorises nothing"
            )
        if self.claimed and self.state is not ApprovalState.APPROVED:
            raise ValueError(
                f"a {self.state.value} approval cannot be claimed: it authorises nothing"
            )
        if self.consumed and not self.claimed:
            raise ValueError(
                "a consumed approval was claimed first: the one execution is taken before "
                "it is spent, so a record that was spent and never claimed is one no ask made"
            )
        self._hold_the_spend()
        self._hold_the_requester()

    def _hold_the_requester(self) -> None:
        """The requester named is the one the question is matched by, and a rule has a name.

        The question is what a re-ask is matched by and the requester is what a
        person reads; if they could name two principals, a person would approve
        one principal's effect and another's would be answered by it.
        """
        requester = self.requester
        if requester is not None and (
            f"user:{requester.name}" != self.question.principal_reference
        ):
            raise ValueError(
                "an approval's requester is the principal its question names: "
                f"{requester.name!r} against {self.question.principal_reference!r}"
            )
        if self.rule_id is not None and (not isinstance(self.rule_id, str) or not self.rule_id):
            raise ValueError("an approval's rule_id, where it has one, is a non-empty string")

    def _hold_the_spend(self) -> None:
        """`consumed_at` is there exactly when the execution was taken, and never before the act.

        Article 2 on both sides: a spend with no instant is a fact the record
        cannot date, and an instant with no spend dates something that did not
        happen. The lower bound is the resolution, because the execution an
        approval authorises is taken after the person authorised it; there is
        no upper bound, and that is the point — an approved approval nobody has
        spent is kept past its deadline on purpose.
        """
        consumed_at = self.consumed_at
        if not self.consumed:
            if consumed_at is not None:
                raise ValueError(
                    "an unspent approval carries no consumed_at: nothing took its execution"
                )
            return
        if consumed_at is None:
            raise ValueError("a consumed approval carries the instant its execution was taken")
        if consumed_at.tzinfo is None or consumed_at.utcoffset() is None:
            raise ValueError("an approval's consumed_at must be offset-aware")
        if self.resolved_at is not None and consumed_at < self.resolved_at:
            raise ValueError(
                "an approval's consumed_at cannot precede its resolved_at: "
                "the execution is taken after the act that authorised it"
            )

    def _hold_the_end_of_the_wait(self) -> None:
        """`resolved_at` is inside the wait it ended, and for a lapse it *is* the deadline.

        The bounds are not decoration. An act recorded after the deadline is an
        act that could not have happened — the store ends a wait that ran out
        before it will hear one (article 2) — and a lapse that does not name the
        deadline names an instant nothing decided.
        """
        resolved_at = self.resolved_at
        if self.state is ApprovalState.PENDING:
            if resolved_at is not None:
                raise ValueError("a pending approval carries no resolved_at: nothing ended it")
            return
        if resolved_at is None:
            raise ValueError(
                f"a {self.state.value} approval must carry the resolved_at it ended at"
            )
        if resolved_at.tzinfo is None or resolved_at.utcoffset() is None:
            raise ValueError("an approval's resolved_at must be offset-aware")
        if resolved_at < self.requested_at:
            raise ValueError(
                "an approval's resolved_at cannot precede its requested_at: "
                "nothing ends a wait before it is opened"
            )
        if self.state is ApprovalState.EXPIRED and resolved_at != self.deadline:
            raise ValueError(
                "an expired approval's resolved_at is its deadline: "
                "a wait that ran out ended when it ran out"
            )
        if self.state in ACTED and resolved_at > self.deadline:
            raise ValueError(
                f"a {self.state.value} approval's resolved_at cannot follow its deadline: "
                "the wait had already run out, so no person could act"
            )

    def _hold_the_one_person(self) -> None:
        """Article 12: exactly one person behind an act, and nobody at all behind a lapse."""
        person = self.person
        if self.state in ACTED:
            if not isinstance(person, str) or not person:
                raise ValueError(
                    f"a {self.state.value} approval must carry the person who acted, "
                    "as a non-empty reference"
                )
            return
        if person is None:
            return
        if self.state is ApprovalState.PENDING:
            raise ValueError("a pending approval carries no person: nobody has acted yet")
        # An expired approval is one nobody acted on; naming a person on it —
        # an empty string included — would attribute an act that never
        # happened (article 2).
        raise ValueError(f"a {self.state.value} approval carries no person: nobody acted")

    @property
    def scope(self) -> str:
        return self.question.scope

    @property
    def capability(self) -> str:
        return self.question.capability

    @property
    def arguments_digest(self) -> str | None:
        """The digest the suspended ask pinned, or `None` where it pinned none."""
        digest = self.question.arguments_digest
        return None if digest == NO_ARGUMENTS_DIGEST else digest

    def state_at(self, now: datetime) -> ApprovalState:
        """PENDING past the deadline reads as EXPIRED; every other state is what it is.

        The bound is inclusive — at the deadline the wait is over — because the
        deadline is the last instant a person could have acted, not the first
        one after it.
        """
        if self.state is ApprovalState.PENDING and now >= self.deadline:
            return ApprovalState.EXPIRED
        return self.state

    def to_document(self, now: datetime, contract_generation: int) -> dict[str, object]:
        """Exactly the members of the published `approval-result`, and no other.

        The state is the one `state_at` renders, so a reader is never told
        `pending` about a wait that has run out. When that is the only reason
        the state is `expired`, the instant it expired at is the deadline — a
        fact this record holds — so it is rendered rather than left null;
        article 2 forbids rendering an absence where a fact is held. The person
        is the same rule on the other side: an act carries one, so the document
        names it, and a wait nobody acted on carries none, so the member is not
        there at all. Whether the document satisfies its schema is the
        contract's question and is asserted in the tests, not here.

        What the wait is *about* is named too, because a person can only answer
        the effect the document describes (article 12): the requester, the
        arguments digest and the rule, as the suspended decision recorded them
        and under the members it records them under, so two waits on one
        capability read as the two effects they are. Only in a generation whose
        `approval-result` publishes them: generation 1 is kept as 0.3.3
        published it, and an answer in it names none of the three.
        """
        if contract_generation < 1:
            raise ValueError("contract generation must be positive")
        state = self.state_at(now)
        resolved_at = self.resolved_at
        if resolved_at is None and state is ApprovalState.EXPIRED:
            resolved_at = self.deadline
        document: dict[str, object] = {
            "contract_generation": contract_generation,
            "authority": "authoritative",
            "approval_ref": self.approval_ref,
            "decision_ref": self.decision_ref,
            "scope": self.scope,
            "capability": self.capability,
            "state": state.value,
            "requested_at": _instant(self.requested_at),
            "deadline": _instant(self.deadline),
            "resolved_at": None if resolved_at is None else _instant(resolved_at),
            "resolution_reason": self.resolution_reason,
        }
        names_subject = approval_subject_published(contract_generation)
        if names_subject and self.requester is not None:
            # Published by generation 2 (article 13), each with the type the
            # decision record publishes for it, and named together because they
            # are that decision's facts: a record built without them names none
            # of them. The digest is `null` where the ask pinned none, which is
            # what that decision says too.
            document["principal"] = self.requester.to_document()
            document["arguments_digest"] = self.arguments_digest
        if names_subject and self.rule_id is not None:
            # Absent rather than null where this record holds none: a null rule
            # in the decision record means « no rule decided », and every
            # suspension names the rule that suspended it.
            document["rule_id"] = self.rule_id
        if state in ACTED and self.person is not None:
            # Additive within generation 1 (article 13): a reader that does not
            # know it keeps it, and it is ABSENT rather than null where nobody
            # acted, because null would be a person this record does not have.
            document["person"] = self.person
        return document


def _instant(value: datetime) -> str:
    """The one text this contract records an instant in, offset and all."""
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
