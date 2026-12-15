# SPDX-License-Identifier: Apache-2.0
"""One-person approval values and bounded waiting."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from functools import cache
from typing import TYPE_CHECKING, Final, Self

from .artifacts import domain_schema
from .status import Principal
from .values import Unknown, read_enum, read_generation

if TYPE_CHECKING:
    from .client import ControlPlaneClient, Result


#: The members of `approval-result` that name what a wait is about, as the
#: suspended decision records them.
APPROVAL_SUBJECT_MEMBERS: Final[tuple[str, ...]] = ("principal", "arguments_digest", "rule_id")


@cache
def approval_subject_published(generation: int) -> bool:
    """Whether the `approval-result` of `generation` publishes `APPROVAL_SUBJECT_MEMBERS`.

    Read from that generation's own schema, so a server and a fake answer in
    each generation exactly the members it publishes (article 13): generation
    1 is frozen as 0.3.3 published it and names none of them; generation 2
    names all three.
    """
    published = domain_schema("approval-result", generation).get("properties")
    if not isinstance(published, Mapping):
        return False
    return all(member in published for member in APPROVAL_SUBJECT_MEMBERS)


class ApprovalState(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    UNKNOWN = "unknown"


class Resolution(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


@dataclass(frozen=True)
class ApprovalResolution:
    scope: str
    approval_ref: str
    resolution: Resolution
    reason: str | None = None

    def to_document(self, contract_generation: int) -> dict[str, object]:
        if contract_generation < 1:
            raise ValueError("contract generation must be positive")
        document: dict[str, object] = {
            "contract_generation": contract_generation,
            "scope": self.scope,
            "approval_ref": self.approval_ref,
            "resolution": self.resolution.value,
        }
        if self.reason is not None:
            document["reason"] = self.reason
        return document


@dataclass(frozen=True)
class Approval:
    approval_ref: str
    decision_ref: str
    scope: str
    capability: str
    state: ApprovalState | Unknown
    requested_at: str
    deadline: str
    resolved_at: str | None
    resolution_reason: str | None
    contract_generation: int
    extra: Mapping[str, object]
    #: Who acted, where a person did. Additive within generation 1 (article
    #: 13): a server that does not send it leaves this `None`, and a reader of
    #: this generation renders it only where it has one — absent rather than
    #: null on a wait nobody acted on, because null would be a person the
    #: record does not have (article 2). Last and defaulted rather than beside
    #: `resolution_reason`, which is where it belongs by meaning: the members
    #: before it are a positional signature a caller may already be writing,
    #: and inserting one in the middle of it would move every argument after it
    #: without a word from the reader.
    person: str | None = None
    #: What the wait is about, as the suspended decision records it: who asked
    #: (the decision record's own `principal` shape), the digest of the
    #: arguments it asked about, and the rule that suspended it. Published by
    #: generation 2 only (`approval_subject_published`): generation 1 is kept
    #: as 0.3.3 published it, so an answer in it carries none of the three.
    #: Last for the reason `person` is: a server that does not send one leaves
    #: it `None`, and so does a member
    #: that is not the shape the contract publishes for it — a reader invents
    #: no requester it was not told about (article 2). `arguments_digest` is
    #: also `None` where the ask pinned no digest, and the `null` the server
    #: sent for that is then kept in `extra`, so the document still says which.
    principal: Principal | None = None
    arguments_digest: str | None = None
    rule_id: str | None = None

    @classmethod
    def from_document(cls, document: Mapping[str, object]) -> Self:
        defined = {
            "contract_generation",
            "authority",
            "approval_ref",
            "decision_ref",
            "scope",
            "capability",
            "state",
            "requested_at",
            "deadline",
            "resolved_at",
            "resolution_reason",
            "person",
        }
        principal = _requester(document.get("principal"))
        arguments_digest = _text(document.get("arguments_digest"))
        rule_id = _text(document.get("rule_id"))
        # Each of the three is read only where it is the shape the contract
        # publishes for it; otherwise it stays in `extra` exactly as it came —
        # a `null` digest included, which says the ask pinned none and which a
        # typed `None` could not tell apart from a server that sent nothing.
        read = {
            name
            for name, value in (
                ("principal", principal),
                ("arguments_digest", arguments_digest),
                ("rule_id", rule_id),
            )
            if value is not None
        }
        return cls(
            approval_ref=str(document["approval_ref"]),
            decision_ref=str(document["decision_ref"]),
            scope=str(document["scope"]),
            capability=str(document["capability"]),
            state=read_enum(ApprovalState, document["state"]),
            requested_at=str(document["requested_at"]),
            deadline=str(document["deadline"]),
            resolved_at=document["resolved_at"]
            if isinstance(document["resolved_at"], str)
            else None,
            resolution_reason=(
                document["resolution_reason"]
                if isinstance(document["resolution_reason"], str)
                else None
            ),
            contract_generation=read_generation(document["contract_generation"]),
            extra={key: value for key, value in document.items() if key not in defined | read},
            person=document["person"] if isinstance(document.get("person"), str) else None,
            principal=principal,
            arguments_digest=arguments_digest,
            rule_id=rule_id,
        )

    def to_document(self) -> dict[str, object]:
        document: dict[str, object] = {
            "contract_generation": self.contract_generation,
            "authority": "authoritative",
            "approval_ref": self.approval_ref,
            "decision_ref": self.decision_ref,
            "scope": self.scope,
            "capability": self.capability,
            "state": self.state.value if isinstance(self.state, ApprovalState) else self.state.raw,
            "requested_at": self.requested_at,
            "deadline": self.deadline,
            "resolved_at": self.resolved_at,
            "resolution_reason": self.resolution_reason,
        }
        if self.person is not None:
            document["person"] = self.person
        if self.principal is not None:
            document["principal"] = {
                "kind": self.principal.kind,
                "uid": self.principal.uid,
                "name": self.principal.name,
            }
        if self.arguments_digest is not None:
            document["arguments_digest"] = self.arguments_digest
        if self.rule_id is not None:
            document["rule_id"] = self.rule_id
        document.update(self.extra)
        return document


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _requester(value: object) -> Principal | None:
    """The suspended decision's principal, where the document carries one of its published shape."""
    if not isinstance(value, Mapping):
        return None
    kind, uid, name = value.get("kind"), value.get("uid"), value.get("name")
    if not isinstance(kind, str) or not isinstance(name, str):
        return None
    if isinstance(uid, bool) or not isinstance(uid, int):
        return None
    return Principal(kind=kind, uid=uid, name=name)


def wait_until_resolved(
    client: ControlPlaneClient,
    scope: str,
    approval_ref: str,
    *,
    pause: Callable[[], None],
    max_polls: int,
) -> Result[Approval]:
    """Read until pending ends, without interpreting an unknown state as permission."""
    from .client import Answered

    if max_polls < 1:
        raise ValueError("max_polls must be positive")
    last: Result[Approval] | None = None
    for poll in range(max_polls):
        last = client.read_approval(scope, approval_ref)
        if not isinstance(last, Answered) or last.value.state is not ApprovalState.PENDING:
            return last
        if poll + 1 < max_polls:
            pause()
    assert last is not None
    return last
