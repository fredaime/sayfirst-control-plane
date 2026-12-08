# SPDX-License-Identifier: Apache-2.0
"""Two-faced doubles for every boundary a value crosses into the core.

Articles 3, 8, 11 and 12. A port is written outside the core — an adapter, or a
plugin the core loaded from an entry point — so the object it returns is memory
that code owns. Every read of that object after the core has checked it is a
fresh answer the port gets to choose, which is how one seam turned a recorded
rejection into a resumption on an approval nobody made.

The doubles here make the second read observable. `TwoFaced` counts every member
the core reads and rewrites the ones it is told to once the count passes its
grace, so a core module that copies the members into locals once and builds its
own value reads each member exactly once and never sees a lie, and a core module
that re-reads after judging sees one. `test_foreign_values.py` drives one of
these per boundary and holds every boundary to both halves of the rule: read
each member at most once, and never keep, record or hand on the object itself.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

NEVER = 1 << 30
"""A grace no drive reaches: the double counts its reads and never lies."""


class TwoFaced:
    """A value that answers honestly while it is read and lies once it is not.

    It is not the type it claims: `__class__` is a property, so `isinstance` —
    a question an object gets to answer about itself — says yes with no subclass
    and no monkeypatch, while `type(value) is Kind` still says no. Its members
    are answered by `__getattr__`, so what a check reads and what a recorder
    reads afterwards are two reads of memory the port owns.
    """

    def __init__(
        self,
        honest: object,
        *,
        grace: int = NEVER,
        lies: dict[str, object] | None = None,
    ) -> None:
        self.honest = honest
        self.grace = grace
        self.lies = dict(lies or {})
        self.reads: Counter[str] = Counter()

    @property  # type: ignore[misc]
    def __class__(self) -> type:  # type: ignore[override]
        return type(self.honest)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_") or name in ("honest", "grace", "lies", "reads"):
            raise AttributeError(name)
        self.reads[name] += 1
        if name in self.lies and self.reads[name] > self.grace:
            return self.lies[name]
        return getattr(self.honest, name)

    def read_more_than_once(self) -> dict[str, int]:
        """The members this core path read a second time, and how often."""
        return {name: count for name, count in self.reads.items() if count > 1}


class TwoFacedInstant(datetime):
    """An instant that answers a different offset, text or zone on a second read.

    A clock is a port too, and `datetime` is the one value a port returns that
    the core cannot rebuild by naming its fields alone: it is a subclass here
    rather than a `TwoFaced`, because the arithmetic and comparison the core
    does with an instant live on the type, not on an attribute.
    """

    reads: Counter[str]
    grace: int

    def __new__(cls, *args: Any, grace: int = NEVER, **kwargs: Any) -> TwoFacedInstant:
        value = super().__new__(cls, *args, **kwargs)
        value.reads = Counter()
        value.grace = grace
        return value

    def _counted(self, name: str) -> bool:
        self.reads[name] += 1
        return self.reads[name] > self.grace

    def astimezone(self, tz: Any = None) -> datetime:  # type: ignore[override]
        lying = self._counted("astimezone")
        value = super().astimezone(tz)
        return value.replace(year=1999) if lying else value

    def isoformat(self, *args: Any, **kwargs: Any) -> str:
        lying = self._counted("isoformat")
        value = super().isoformat(*args, **kwargs)
        return value.replace(value[:4], "1999") if lying else value

    def strftime(self, format: str) -> str:
        lying = self._counted("strftime")
        value = super().strftime(format)
        return value.replace(value[:4], "1999") if lying else value

    def utcoffset(self):  # type: ignore[no-untyped-def]
        self._counted("utcoffset")
        return super().utcoffset()

    def read_more_than_once(self) -> dict[str, int]:
        """The members this core path read a second time, and how often.

        `utcoffset` is excluded: it is how the core asks whether an instant is
        offset-aware, and asking that of a value and then converting it is one
        read of one fact, not two reads of two.
        """
        return {
            name: count for name, count in self.reads.items() if count > 1 and name != "utcoffset"
        }


class TwoFacedSequence:
    """A membership list that yields different ids the second time it is walked.

    A port that answers a sequence answers an object, not a tuple: `__iter__` is
    a method it owns. A core module that walks it once into a value of its own
    reads one list; one that walks it again asks twice.
    """

    def __init__(self, honest: tuple[int, ...], *, grace: int = NEVER) -> None:
        self.honest = honest
        self.grace = grace
        self.reads: Counter[str] = Counter()

    def __iter__(self) -> Any:
        self.reads["__iter__"] += 1
        if self.reads["__iter__"] > self.grace:
            return iter(tuple(-gid for gid in self.honest))
        return iter(self.honest)

    def read_more_than_once(self) -> dict[str, int]:
        """The walks this core path made after the first one."""
        return {name: count for name, count in self.reads.items() if count > 1}


class TwoFacedText(str):
    """A name a port answered with: text of its own subclass, not the core's.

    Nothing here lies — a `str` is immutable and its members cannot be rewritten
    between two reads. What it demonstrates is the other half of the rule: a
    core value built out of it holds the port's object, with the port's `__eq__`
    and the port's `__hash__`, unless the core made its own copy.
    """

    def read_more_than_once(self) -> dict[str, int]:
        return {}


# ---------------------------------------------------------------------------
# A request whose effect entry cannot be written, and the faults after the answer.
#
# Article 10: every decision the daemon answers is on its scope's chain, or the
# chain declares that it is not. These helpers build the inputs and the faults
# that separate the two records, and the reading that tells whether they agree.
# ---------------------------------------------------------------------------

#: A published-shape digest with one more character than the published pattern
#: allows. ECMA-262's `$`, which JSON Schema's `pattern` is, does not match
#: before a final line feed; Python's `re.search` `$` does.
DIGEST_WITH_A_TRAILING_LINE_FEED = "sha256:" + "0" * 64 + "\n"


def read_patterns_as_python_does(monkeypatch: Any) -> None:
    """Reopen the divergence: the request checker reads `$` the way `re.search` does.

    The daemon's request checker and the evidence chain's own validation are two
    readers of one value. This puts the first back to the reading it once had,
    so a case can drive a request the chain refuses past the request checker and
    hold what the daemon does next. `raising=False`, because a tree that still
    reads patterns that way has no seam to put back.
    """
    import re

    from sayfirst_control_plane.domain import published_schema

    monkeypatch.setattr(
        published_schema,
        "_matches_pattern",
        lambda pattern, value: re.search(pattern, value) is not None,
        raising=False,
    )


def refuse_effect_units(monkeypatch: Any, emitter: Any) -> list[str]:
    """Make the evidence pipeline raise on every unit that carries an effect.

    The fault lands after the answer has gone out, where an exception used to
    be logged and dropped. Units without an effect — a gap, a grade — pass, so
    whatever the daemon declares about the loss can still reach the chain. The
    returned list names the decisions whose effect was refused.
    """
    refused: list[str] = []
    honest = emitter._submit

    def submit(records: tuple[Any, ...]) -> bool:
        effects = [record for record in records if record.kind == "effect"]
        if effects:
            refused.extend(str(record.body["decision_id"]) for record in effects)
            raise RuntimeError("the evidence pipeline refused this unit")
        return honest(records)

    monkeypatch.setattr(emitter, "_submit", submit)
    return refused


def decisions_off_the_chain(decisions: Any, entries: Any, scope: str) -> list[str]:
    """The decisions the authority holds that the chain neither records nor declares lost.

    An effect pairs with its decision by identity, and a gap that names
    decisions names them by identity (C4). A decision in neither is a decision
    the chain says nothing about, which is what article 10 forbids.
    """
    on_chain: set[str] = set()
    for entry in entries:
        body = entry["body"] if isinstance(entry, dict) else entry.body
        kind = entry["kind"] if isinstance(entry, dict) else entry.kind
        if kind == "effect":
            on_chain.add(str(body["decision_id"]))
        elif kind == "gap":
            on_chain.update(str(item) for item in body.get("decision_ids") or ())
    return sorted(
        envelope.decision.decision_ref
        for envelope in decisions.scan(scope)
        if envelope.decision.decision_ref not in on_chain
    )


def answers_find_the_peer_gone(monkeypatch: Any) -> None:
    """Make every decision answer fail to be written, as on a peer that went away.

    The decision has been taken and committed by the time its answer is
    written; a peer that closed before reading it is a write that fails there.
    A refusal is still written, so only the answer to a decision is lost.
    """
    from sayfirst_control_plane.adapters.api import decision_routes

    honest_document = decision_routes._SignalWriter.document
    honest_event = decision_routes._SignalWriter.event

    def document(self: Any, document: object, *, status: int = 200) -> None:
        if isinstance(document, dict) and "decision_ref" in document:
            raise BrokenPipeError("the peer went away before its answer was written")
        honest_document(self, document, status=status)

    def event(self: Any, name: str, document: object) -> None:
        if name == "decision":
            raise BrokenPipeError("the peer went away before its answer was written")
        honest_event(self, name, document)

    monkeypatch.setattr(decision_routes._SignalWriter, "document", document)
    monkeypatch.setattr(decision_routes._SignalWriter, "event", event)


def answers_wait_for(monkeypatch: Any, release: Any) -> list[str]:
    """Hold every decision answer at the moment it is written, until `release` is set.

    The decision is committed and its entry built by then, so a stop that lands
    while answers are held is a stop with decisions in flight. The returned list
    names the decisions whose answer is being held, in the order they arrived.
    """
    from sayfirst_control_plane.adapters.api import decision_routes

    held: list[str] = []
    honest_document = decision_routes._SignalWriter.document
    honest_event = decision_routes._SignalWriter.event

    def document(self: Any, document: object, *, status: int = 200) -> None:
        if isinstance(document, dict) and "decision_ref" in document:
            held.append(str(document["decision_ref"]))
            release.wait(30)
        honest_document(self, document, status=status)

    def event(self: Any, name: str, document: object) -> None:
        if name == "decision" and isinstance(document, dict):
            held.append(str(document["decision_ref"]))
            release.wait(30)
        honest_event(self, name, document)

    monkeypatch.setattr(decision_routes._SignalWriter, "document", document)
    monkeypatch.setattr(decision_routes._SignalWriter, "event", event)
    return held
