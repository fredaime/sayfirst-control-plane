# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path

import pytest
from sayfirst_control_plane.adapters.file import evidence_store as file_store
from sayfirst_control_plane.adapters.file.evidence_store import FileEvidenceStore
from sayfirst_control_plane.adapters.memory.evidence_store import InMemoryEvidenceStore
from sayfirst_control_plane.domain.evidence_chain import (
    EvidenceRecord,
    Principal,
    UnreadableEntry,
    canonical_json,
    chained,
    chained_after_unreadable,
    entry_to_document,
    verify,
)
from sayfirst_control_plane.testing import EvidenceStoreContract


def record(scope: str = "local") -> EvidenceRecord:
    return EvidenceRecord(
        scope=scope,
        kind="grade",
        recorded_at=datetime(2026, 9, 4, tzinfo=UTC),
        connection_id="connection-1",
        principal=Principal("user", "example"),
        body={
            "grade": "unverified",
            "basis": "access_not_established",
            "evaluated_at": "2026-09-04T00:00:00Z",
            "paths_inspected": 0,
        },
    )


@pytest.fixture(params=("memory", "file"))
def store(request: pytest.FixtureRequest, tmp_path: Path):
    if request.param == "memory":
        return InMemoryEvidenceStore()
    return FileEvidenceStore(tmp_path / "evidence")


class TestMemoryEvidenceStore(EvidenceStoreContract):
    def make_store(self, tmp_path: Path) -> InMemoryEvidenceStore:
        return InMemoryEvidenceStore()


class TestFileEvidenceStore(EvidenceStoreContract):
    def make_store(self, tmp_path: Path) -> FileEvidenceStore:
        return FileEvidenceStore(tmp_path / "contract-file")


def test_sequences_are_consecutive_per_scope(store) -> None:  # type: ignore[no-untyped-def]
    local = [store.append(record()) for _ in range(3)]
    other = store.append(record("other"))
    assert [entry.sequence for entry in local] == [1, 2, 3]
    assert other.sequence == 1
    assert verify(local, scope="local", from_sequence=1, grades_before={}).up_to == 3


def test_a_reader_must_name_its_scope(store) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ValueError, match="scope"):
        store.read_range("", from_sequence=1)


@pytest.mark.parametrize("scope", ("../outside", "a" * 129))
def test_a_scope_outside_the_contract_is_refused_by_every_operation(store, scope) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ValueError, match="contract"):
        store.append(record(scope))
    with pytest.raises(ValueError, match="contract"):
        store.read_range(scope, from_sequence=1)
    with pytest.raises(ValueError, match="contract"):
        store.latest_sequence(scope)


def test_another_scopes_entries_are_never_read_here(store) -> None:  # type: ignore[no-untyped-def]
    store.append(record())
    store.append(record("other"))
    assert [entry.scope for entry in store.read_range("local", from_sequence=1)] == ["local"]


def test_the_store_has_no_mutating_verb_beyond_append(store) -> None:  # type: ignore[no-untyped-def]
    forbidden = (
        "update",
        "delete",
        "remove",
        "replace",
        "redact",
        "purge",
        "truncate",
        "rewrite",
        "edit",
        "drop",
    )
    assert not [
        name
        for name in dir(store)
        if name != "append" and any(word in name.lower() for word in forbidden)
    ]


def test_two_concurrent_appends_are_consecutive_with_no_duplicate(tmp_path: Path) -> None:
    store = FileEvidenceStore(tmp_path / "concurrent")
    with ThreadPoolExecutor(max_workers=8) as pool:
        entries = tuple(pool.map(lambda _: store.append(record()), range(50)))
    assert sorted(item.sequence for item in entries) == list(range(1, 51))
    assert len({item.entry_hash for item in entries}) == 50


def test_a_read_uses_the_last_complete_file_entry(tmp_path: Path) -> None:
    store = FileEvidenceStore(tmp_path / "partial")
    first = store.append(record())
    with store.location().scope_path("local").open("ab") as stream:  # type: ignore[union-attr]
        stream.write(b'{"incomplete":')
    assert store.latest_sequence("local") == first.sequence
    assert store.read_range("local", from_sequence=1) == (first,)


def test_the_largest_entry_is_readable_and_one_byte_more_is_never_written(tmp_path: Path) -> None:
    """Article 10: an refused entry cannot kill the append-only scope chain."""
    store = FileEvidenceStore(tmp_path / "bounded")
    baseline = record("legal")
    baseline_size = len(canonical_json(entry_to_document(chained(baseline, None)))) + 1
    evaluated_at = str(baseline.body["evaluated_at"])
    filler = "x" * (file_store._ENTRY_BOUND - baseline_size + len(evaluated_at))
    largest = EvidenceRecord(
        **{
            **baseline.__dict__,
            "body": {**baseline.body, "evaluated_at": filler},
        }
    )
    assert (
        len(canonical_json(entry_to_document(chained(largest, None)))) + 1
        == file_store._ENTRY_BOUND
    )
    assert file_store._TAIL_BOUND > file_store._ENTRY_BOUND

    first = store.append(largest)
    target = store.location().scope_path("legal")
    assert target is not None
    before_refusal = target.read_bytes()
    next_baseline = record("legal")
    next_size = len(canonical_json(entry_to_document(chained(next_baseline, first)))) + 1
    next_evaluated_at = str(next_baseline.body["evaluated_at"])
    oversized_filler = "x" * (file_store._ENTRY_BOUND + 1 - next_size + len(next_evaluated_at))
    oversized = EvidenceRecord(
        **{
            **next_baseline.__dict__,
            "body": {**next_baseline.body, "evaluated_at": oversized_filler},
        }
    )
    assert (
        len(canonical_json(entry_to_document(chained(oversized, first)))) + 1
        == file_store._ENTRY_BOUND + 1
    )
    with pytest.raises(ValueError, match="entry.*bound"):
        store.append(oversized)
    assert target.read_bytes() == before_refusal

    second = store.append(next_baseline)
    assert store.latest_sequence("legal") == 2
    assert store.read_range("legal", from_sequence=1) == (first, second)


class FixedClock:
    def now(self) -> datetime:
        return datetime(2026, 9, 4, 12, 0, tzinfo=UTC)


def test_an_append_after_a_torn_last_line_records_and_declares_the_loss(tmp_path: Path) -> None:
    """Article 10: a crash mid-append leaves a declared gap, never a dead scope."""
    store = FileEvidenceStore(tmp_path / "torn", clock=FixedClock())
    store.append(record())
    store.append(record())
    with store.location().scope_path("local").open("ab") as stream:  # type: ignore[union-attr]
        stream.write(b'{"incomplete":')

    fourth = store.append(record())

    assert fourth.sequence == 4
    entries = store.read_range("local", from_sequence=1)
    assert [item.kind for item in entries] == ["grade", "grade", "gap", "grade"]
    assert entries[2].body["reason"] == "torn"
    assert entries[2].body["count"] == 1
    verdict = verify(entries, scope="local", from_sequence=1, to_sequence=4, grades_before={})
    assert verdict.condition.value == "intact"
    assert [gap.sequence for gap in verdict.declared_gaps] == [3]


def test_an_append_after_a_tampered_last_line_keeps_recording(tmp_path: Path) -> None:
    """Article 10: one damaged line is a break the verifier reports, not a stopped recorder."""
    store = FileEvidenceStore(tmp_path / "tampered", clock=FixedClock())
    store.append(record())
    second = store.append(record())
    target = store.location().scope_path("local")
    assert target is not None
    lines = target.read_bytes().splitlines()
    document = json.loads(lines[-1])
    document["entry_hash"] = "0" * 64
    target.write_bytes(b"\n".join((*lines[:-1], canonical_json(document))) + b"\n")

    third = store.append(record())

    assert third.sequence == 3
    assert third.previous_hash == "0" * 64
    entries = store.read_range("local", from_sequence=1)
    verdict = verify(entries, scope="local", from_sequence=1, to_sequence=3, grades_before={})
    assert verdict.condition.value == "broken_at"
    assert verdict.sequence == second.sequence


def test_the_torn_recovery_never_removes_a_complete_entry(tmp_path: Path) -> None:
    """Article 3: only the bytes that never became an entry are dropped."""
    store = FileEvidenceStore(tmp_path / "keeps", clock=FixedClock())
    first = store.append(record())
    second = store.append(record())
    with store.location().scope_path("local").open("ab") as stream:  # type: ignore[union-attr]
        stream.write(b'{"incomplete":')
    store.append(record())
    entries = store.read_range("local", from_sequence=1)
    assert entries[0] == first
    assert entries[1] == second


def _alter(line: bytes, how: str) -> bytes:
    """One byte of a stored line changed, so that it holds no entry of `local` any more."""
    altered = bytearray(line)
    if how == "json":
        altered[0] = ord("x")
    elif how == "utf8":
        altered[line.index(b'"kind":"') + len(b'"kind":"')] = 0xFF
    elif how == "shape":
        altered[line.index(b'"sequence"') + len(b'"sequenc')] = ord("f")
    elif how == "scope":
        altered[line.index(b'"scope":"local"') + len(b'"scope":"loca')] = ord("m")
    else:  # pragma: no cover - the parametrisation names every way
        raise AssertionError(how)
    assert len(altered) == len(line)
    return bytes(altered)


@pytest.mark.parametrize("how", ["json", "utf8", "shape", "scope"])
def test_an_append_after_an_unreadable_last_line_keeps_recording_and_declares_it(
    tmp_path: Path, how: str
) -> None:
    """Article 10: a line no entry can be read from is a break, never a stopped recorder."""
    store = FileEvidenceStore(tmp_path / "unreadable", clock=FixedClock())
    first = store.append(record())
    store.append(record())
    target = store.location().scope_path("local")
    assert target is not None
    lines = target.read_bytes().splitlines()
    damaged = _alter(lines[-1], how)
    target.write_bytes(b"\n".join((*lines[:-1], damaged)) + b"\n")

    assert store.latest_sequence("local") == 2
    third = store.append(record())

    assert third.sequence == 3
    assert third.previous_hash == hashlib.sha256(damaged).hexdigest()
    assert store.latest_sequence("local") == 3
    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == 2
    assert raised.value.where.startswith(f"{target}: line 2 (")
    assert raised.value.readable == (first, third)
    assert store.read_range("local", from_sequence=3) == (third,)
    assert store.read_range("local", from_sequence=1, to_sequence=1) == (first,)
    verdict = verify(
        raised.value.readable,
        scope="local",
        from_sequence=1,
        to_sequence=3,
        grades_before={},
        unreadable_at=raised.value.sequence,
    )
    assert (verdict.condition.value, verdict.sequence) == ("broken_at", 2)


def test_an_unreadable_line_in_the_middle_is_named_and_what_follows_it_is_read(
    tmp_path: Path,
) -> None:
    store = FileEvidenceStore(tmp_path / "middle", clock=FixedClock())
    entries = [store.append(record()) for _ in range(4)]
    target = store.location().scope_path("local")
    assert target is not None
    lines = target.read_bytes().splitlines()
    lines[1] = _alter(lines[1], "json")
    target.write_bytes(b"\n".join(lines) + b"\n")

    fifth = store.append(record())

    assert fifth.sequence == 5
    assert fifth.previous_hash == entries[3].entry_hash
    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == 2
    assert raised.value.readable == (entries[0], entries[2], entries[3], fifth)


def test_a_file_of_unreadable_lines_is_counted_from_the_start(tmp_path: Path) -> None:
    store = FileEvidenceStore(tmp_path / "garbage", clock=FixedClock())
    target = store.location().scope_path("local")
    assert target is not None
    target.write_bytes(b"not an entry\n\n")

    assert store.latest_sequence("local") == 2
    first = store.append(record())

    assert first.sequence == 3
    assert first.previous_hash == hashlib.sha256(b"").hexdigest()
    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert (raised.value.sequence, raised.value.readable) == (1, (first,))


def test_an_entry_out_of_sequence_order_is_a_break_and_the_next_append_follows_it(
    tmp_path: Path,
) -> None:
    """Article 10: a readable entry that does not follow its predecessor stands where it is."""
    store = FileEvidenceStore(tmp_path / "order", clock=FixedClock())
    entries = [store.append(record()) for _ in range(3)]
    target = store.location().scope_path("local")
    assert target is not None
    lines = target.read_bytes().splitlines()
    lines[-1] = lines[-1].replace(b'"sequence":3', b'"sequence":2')
    target.write_bytes(b"\n".join(lines) + b"\n")

    assert store.latest_sequence("local") == 3
    fourth = store.append(record())

    assert fourth.sequence == 4
    assert fourth.previous_hash == hashlib.sha256(lines[-1]).hexdigest()
    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == 3
    assert "out of sequence order" in raised.value.where
    assert raised.value.readable == (entries[0], entries[1], fourth)


def test_an_instant_the_core_cannot_take_is_a_line_that_is_no_entry(tmp_path: Path) -> None:
    store = FileEvidenceStore(tmp_path / "instant", clock=FixedClock())
    first = store.append(record())
    store.append(record())
    target = store.location().scope_path("local")
    assert target is not None
    lines = target.read_bytes().splitlines()
    lines[-1] = re.sub(
        rb'"recorded_at":"[^"]+"', b'"recorded_at":"0001-01-01T00:00:00+23:59"', lines[-1]
    )
    target.write_bytes(b"\n".join(lines) + b"\n")

    third = store.append(record())

    assert third.sequence == 3
    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert (raised.value.sequence, raised.value.readable) == (2, (first, third))


def test_a_tail_longer_than_any_entry_is_kept_and_becomes_a_break(tmp_path: Path) -> None:
    """Article 3: bytes no append could have written are not dropped as a torn append."""
    store = FileEvidenceStore(tmp_path / "long-tail", clock=FixedClock())
    first = store.append(record())
    target = store.location().scope_path("local")
    assert target is not None
    tail = b"\x00" * (file_store._ENTRY_BOUND + 1)
    with target.open("ab") as stream:
        stream.write(tail)

    second = store.append(record())

    assert second.sequence == 3
    assert second.previous_hash == hashlib.sha256(tail).hexdigest()
    assert tail + b"\n" in target.read_bytes()
    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert (raised.value.sequence, raised.value.readable) == (2, (first, second))


def _chain_of(store: FileEvidenceStore, count: int) -> tuple[Path, list]:  # type: ignore[type-arg]
    entries = [store.append(record()) for _ in range(count)]
    target = store.location().scope_path("local")
    assert target is not None
    return target, entries


def test_a_raised_sequence_names_its_own_line_and_the_entries_after_it_stay_served(
    tmp_path: Path,
) -> None:
    """A line whose sequence jumps without a hash that recomputes is out of place, not an anchor."""
    store = FileEvidenceStore(tmp_path / "raised", clock=FixedClock())
    target, entries = _chain_of(store, 6)
    lines = target.read_bytes().splitlines()
    lines[2] = lines[2].replace(b'"sequence":3', b'"sequence":9')
    target.write_bytes(b"\n".join(lines) + b"\n")

    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == 3
    assert raised.value.where.startswith(f"{target}: line 3 (")
    assert raised.value.readable == (entries[0], entries[1], *entries[3:])
    assert store.append(record()).sequence == 7


def test_a_lowered_sequence_one_line_in_keeps_every_later_entry_served(tmp_path: Path) -> None:
    store = FileEvidenceStore(tmp_path / "lowered", clock=FixedClock())
    target, entries = _chain_of(store, 8)
    lines = target.read_bytes().splitlines()
    lines[1] = lines[1].replace(b'"sequence":2', b'"sequence":3')
    target.write_bytes(b"\n".join(lines) + b"\n")

    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == 2
    assert raised.value.readable == (entries[0], *entries[2:])


def test_a_byte_turned_newline_splits_one_line_and_hides_nothing_after_it(tmp_path: Path) -> None:
    """One byte become 0x0A makes two lines of one; the entries after it stay where they are."""
    store = FileEvidenceStore(tmp_path / "split", clock=FixedClock())
    target, entries = _chain_of(store, 6)
    raw = bytearray(target.read_bytes())
    lines = bytes(raw).split(b"\n")
    raw[len(lines[0]) + 1 + len(lines[1]) + 1 + 40] = 0x0A
    target.write_bytes(bytes(raw))

    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == 3
    assert raised.value.readable == (entries[0], entries[1], *entries[3:])
    seventh = store.append(record())
    assert seventh.sequence == 7
    assert seventh.previous_hash == entries[5].entry_hash


@pytest.mark.parametrize("index", [2, -1])
def test_a_sequence_past_every_reader_s_integers_is_no_entry(tmp_path: Path, index: int) -> None:
    store = FileEvidenceStore(tmp_path / "digits", clock=FixedClock())
    target, entries = _chain_of(store, 5)
    lines = target.read_bytes().splitlines()
    held = json.loads(lines[index])["sequence"]
    lines[index] = lines[index].replace(b'"sequence":%d' % held, b'"sequence":' + b"9" * 4300)
    target.write_bytes(b"\n".join(lines) + b"\n")

    sixth = store.append(record())

    assert sixth.sequence == 6
    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == held
    assert store.latest_sequence("local") == 6


def test_a_read_the_host_answers_in_parts_still_reads_the_whole_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A single `pread` answers at most about 2 GB on Linux; the store reads to the end."""
    store = FileEvidenceStore(tmp_path / "parts", clock=FixedClock())
    target, entries = _chain_of(store, 40)
    lines = target.read_bytes().splitlines()
    lines[-1] = b"x" + lines[-1][1:]
    target.write_bytes(b"\n".join(lines) + b"\n")
    whole = os.pread

    def in_parts(descriptor: int, length: int, offset: int) -> bytes:
        return whole(descriptor, min(length, 4096), offset)

    monkeypatch.setattr(file_store.os, "pread", in_parts)

    assert store.latest_sequence("local") == 40
    assert store.append(record()).sequence == 41


def test_an_append_to_an_intact_chain_reads_its_tail_and_not_the_whole_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cost: the first append and head of a life are what they were before damage was read."""
    store = FileEvidenceStore(tmp_path / "tail", clock=FixedClock())
    _chain_of(store, 50)
    again = FileEvidenceStore(tmp_path / "tail", clock=FixedClock())

    def whole_file(*_: object) -> object:
        raise AssertionError("the whole chain was read for an intact tail")

    monkeypatch.setattr(file_store, "_scan", whole_file)

    assert again.latest_sequence("local") == 50
    assert again.append(record()).sequence == 51
    os.utime(again.location().scope_path("local"))  # type: ignore[arg-type]
    assert again.append(record()).sequence == 52


def _forged(sequence: int) -> bytes:
    """A line whose own hash recomputes at any sequence: the recipe takes no key."""
    entry = chained_after_unreadable(record(), position=sequence - 1, stored=b"x")
    return canonical_json(entry_to_document(entry))


@pytest.mark.parametrize("warm", [False, True])
def test_two_last_lines_given_lower_sequences_do_not_place_the_next_append(
    tmp_path: Path, warm: bool
) -> None:
    """The tail alone is no proof of where the chain stands: the append lands where it is read."""
    store = FileEvidenceStore(tmp_path / "pair", clock=FixedClock())
    target, _ = _chain_of(store, 40)
    if warm:
        store.read_range("local", from_sequence=1)
    lines = target.read_bytes().splitlines()
    lines[-2] = lines[-2].replace(b'"sequence":39', b'"sequence":2')
    lines[-1] = lines[-1].replace(b'"sequence":40', b'"sequence":3')
    target.write_bytes(b"\n".join(lines) + b"\n")

    later = [store.append(record()) for _ in range(3)]

    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == 39
    assert [entry.sequence for entry in later] == [41, 42, 43]
    assert {e.entry_hash for e in later} <= {e.entry_hash for e in raised.value.readable}


def test_a_principal_nested_past_what_the_core_rebuilds_is_no_entry(tmp_path: Path) -> None:
    store = FileEvidenceStore(tmp_path / "via", clock=FixedClock())
    target, entries = _chain_of(store, 4)
    lines = target.read_bytes().splitlines()
    via: dict[str, object] = {"kind": "user", "id": "x", "via": []}
    for _ in range(300):
        via = {"kind": "user", "id": "x", "via": [via]}
    document = json.loads(lines[2])
    document["principal"] = via
    lines[2] = canonical_json(document)
    target.write_bytes(b"\n".join(lines) + b"\n")

    fifth = store.append(record())

    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == 3
    assert raised.value.readable == (entries[0], entries[1], entries[3], fifth)


def test_a_forged_entry_at_the_bound_is_not_placed_and_nothing_is_written_past_it(
    tmp_path: Path,
) -> None:
    """An entry no successor could follow is declared; every append stays readable."""
    store = FileEvidenceStore(tmp_path / "bound", clock=FixedClock())
    target, _ = _chain_of(store, 3)
    with target.open("ab") as stream:
        stream.write(_forged(2**53 - 1) + b"\n")

    later = [store.append(record()) for _ in range(2)]

    assert [entry.sequence for entry in later] == [5, 6]
    assert store.latest_sequence("local") == 6
    with pytest.raises(UnreadableEntry) as raised:
        store.read_range("local", from_sequence=1)
    assert raised.value.sequence == 4
    assert {e.entry_hash for e in later} <= {e.entry_hash for e in raised.value.readable}


def test_a_forged_jump_in_the_middle_does_not_hide_the_appends_after_it(tmp_path: Path) -> None:
    store = FileEvidenceStore(tmp_path / "jump", clock=FixedClock())
    target, _ = _chain_of(store, 12)
    store.read_range("local", from_sequence=1)
    lines = target.read_bytes().splitlines()
    target.write_bytes(b"\n".join([*lines[:5], _forged(10**9), *lines[5:]]) + b"\n")

    later = [store.append(record()) for _ in range(3)]

    try:
        served = store.read_range("local", from_sequence=1)
    except UnreadableEntry as damage:
        served = damage.readable
    assert {e.entry_hash for e in later} <= {e.entry_hash for e in served}


_JUST_UNDER_EACH_BOUND = [
    *(2**52 + offset for offset in (-3, -2, -1, 0, 1)),
    *(2**53 + offset for offset in (-3, -2, -1, 0, 1)),
]


@pytest.mark.parametrize("where", ["end", "middle"])
@pytest.mark.parametrize("sequence", _JUST_UNDER_EACH_BOUND)
@pytest.mark.parametrize("warm", [False, True])
def test_every_append_after_a_forged_entry_near_a_bound_is_placed_and_served(
    tmp_path: Path, where: str, sequence: int, warm: bool
) -> None:
    """No line, forged or not, leaves the store writing what its own reader will not place."""
    store = FileEvidenceStore(tmp_path / "near", clock=FixedClock())
    target, _ = _chain_of(store, 8)
    lines = target.read_bytes().splitlines()
    forged = _forged(sequence)
    lines = [*lines, forged] if where == "end" else [*lines[:4], forged, *lines[4:]]
    target.write_bytes(b"\n".join(lines) + b"\n")
    if warm:
        with contextlib.suppress(UnreadableEntry):
            store.read_range("local", from_sequence=1)

    later = [store.append(record()) for _ in range(4)]

    assert all(entry.sequence <= 2**53 - 1 for entry in later)
    assert [b.sequence - a.sequence for a, b in pairwise(later)] == [1, 1, 1]
    assert store.latest_sequence("local") == later[-1].sequence
    try:
        served = store.read_range("local", from_sequence=later[0].sequence)
    except UnreadableEntry as damage:
        served = damage.readable
    assert [entry.entry_hash for entry in served] == [entry.entry_hash for entry in later]
