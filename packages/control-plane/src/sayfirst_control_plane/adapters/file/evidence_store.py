# SPDX-License-Identifier: Apache-2.0
"""One locked, append-only JSON-lines evidence chain per scope."""

from __future__ import annotations

import fcntl
import json
import logging
import os
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Final

from sayfirst_control_plane.domain.evidence_chain import (
    DAEMON_CONNECTION,
    EvidenceEntry,
    EvidenceRecord,
    Principal,
    UnreadableEntry,
    canonical_json,
    chained,
    chained_after_break,
    chained_after_unreadable,
    core_owned_principal,
    entry_from_document,
    entry_to_document,
    entry_verifies,
)
from sayfirst_control_plane.domain.scope import scope_matches_contract, validate_scope
from sayfirst_control_plane.ports.clock import Clock
from sayfirst_control_plane.ports.evidence_store import StoreLocation

_ENTRY_BOUND: Final = 524_288
_TAIL_BOUND: Final = _ENTRY_BOUND + 1
#: The largest sequence a stored line may hold: the largest integer every JSON
#: reader represents exactly (RFC 7493, section 2.2). No writer reaches it, and
#: a line past it is no entry: what a reader cannot hold exactly it cannot
#: place, count from or print (`_read_line`).
_SEQUENCE_BOUND: Final = 2**53 - 1
#: The first sequence a jump may not land on. An entry that follows the chain
#: (one past the last placed entry, or one past each line since that could not
#: be placed) is placed up to `_SEQUENCE_BOUND`; one that jumps ahead is placed
#: only below this, half the bound. So after any placed entry there are at
#: least 2^52 sequences left for the entries that follow it, each of which the
#: reader places by succession: the store never writes an entry its own reader
#: does not place, short of 2^52 lines in one file (`_scan`, `_write`).
_PLACEABLE_BOUND: Final = 2**52
#: How much of the end of a chain the head is read from before the whole file
#: is: enough for the two longest lines an append can have left.
_TWO_LINES: Final = 2 * _TAIL_BOUND
_RECOVERY_PRINCIPAL: Final = Principal("service", "daemon")
#: What reading stored bytes as an entry can raise. The bytes are the file's,
#: not this process's, so every one of these says the same thing about them:
#: they are not an entry (`_read_line`).
_UNREADABLE: Final = (
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    OverflowError,
    RecursionError,
)

LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class _Unreadable:
    """A complete stored line no entry of this chain could be read from.

    `position` is where it stands in the chain: one past the line before it,
    counted from the last entry that could be read. `stored` is the line as
    it stands, without its newline, and `why` names the kind of failure and
    never repeats the bytes, which are the file's and could say anything.
    """

    position: int
    line: int
    stored: bytes
    why: str


class _SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


class FileEvidenceStore:
    def __init__(self, root: Path, *, clock: Clock | None = None) -> None:
        self._root = Path(root)
        self._root.mkdir(parents=True, exist_ok=True)
        self._clock = clock or _SystemClock()
        self._locks_guard = Lock()
        self._locks: dict[str, Lock] = {}
        #: Per scope, where the chain stood when this store last read it whole
        #: or wrote to it: the file (device, inode, size), its last complete
        #: line as it was, and what that line was placed as. An append trusts
        #: it only while the file is still that file ending with that line.
        self._known: dict[str, tuple[tuple[int, int, int], bytes, EvidenceEntry | _Unreadable]] = {}

    def _lock_for(self, scope: str) -> Lock:
        with self._locks_guard:
            return self._locks.setdefault(scope, Lock())

    def _file_for(self, scope: str) -> Path:
        validate_scope(scope)
        return self._root / f"{scope}.jsonl"

    def chains_present(self) -> frozenset[str]:
        """The scope of every chain already in the root, named or not by any rule.

        A chain is named by its scope, so an entry whose name is not a scope's
        is not a chain: no request can name it and no record is ever owed to
        it, and the daemon says nothing about it. What is listed is what the
        daemon owes a proof for at start (rule L2a): a chain that is there and
        cannot be appended to is one the daemon would be owed a record on the
        first time a caller names its scope.
        """
        return frozenset(
            entry.stem
            for entry in self._root.iterdir()
            if entry.suffix == ".jsonl" and scope_matches_contract(entry.stem)
        )

    def prepare_chain(self, scope: str) -> Path:
        """Create the scope's chain if absent, then reopen it; the daemon's start check.

        One append through a creation descriptor proves less than the daemon
        claims by serving (article 2): not that the file can be opened again —
        a permissive umask once left the first chain at mode 000, appendable
        through the descriptor that created it and through nothing else — not
        that a chain can be created for another scope, and not that a chain
        already there is one this account can append to. Each is proved here
        as this process, and refused with the file it is about; none of the
        three repairs itself, so none is left to a later retry (article 10).
        """
        target = self._file_for(scope)
        with self._lock_for(scope):
            existed = os.path.lexists(target)
            doing = "opening the existing chain" if existed else "creating the chain"
            try:
                os.close(self._open_chain(target))
            except OSError as error:
                raise _while(doing, target, error) from error
            try:
                os.close(os.open(target, os.O_RDWR | os.O_APPEND))
            except OSError as error:
                raise _while("reopening the chain for append", target, error) from error
        return target

    def _open_chain(self, target: Path) -> int:
        """Open the chain for append, creating it at 0600 — a mode held, not asked for.

        `O_CREAT` applies its mode through the umask, so the mode is set on
        the descriptor of a file this call itself created (`O_EXCL` says which)
        and on nothing that was already there: an existing chain keeps whatever
        an operator gave it, and the spec's "created at 0600" is the daemon's
        own claim about its own files (rule L2a, article 7).
        """
        try:
            descriptor = os.open(target, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return os.open(target, os.O_RDWR | os.O_APPEND)
        try:
            os.fchmod(descriptor, 0o600)
        except OSError:
            os.close(descriptor)
            raise
        return descriptor

    def append(self, record: EvidenceRecord) -> EvidenceEntry:
        target = self._file_for(record.scope)
        with self._lock_for(record.scope):
            descriptor = self._open_chain(target)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                torn = self._recover_torn_tail(descriptor)
                previous = self._last_line(descriptor, record.scope)
                if torn:
                    previous = self._write(descriptor, self._torn_gap(record.scope, previous))
                entry = self._place(record, previous)
                self._write(descriptor, entry)
                return entry
            finally:
                os.close(descriptor)

    def _place(
        self, record: EvidenceRecord, previous: EvidenceEntry | _Unreadable | None
    ) -> EvidenceEntry:
        """Place the record, and leave a predecessor that does not verify visible.

        Refusing to record anything more because one stored line does not
        recompute would let a single flipped byte stop a scope's evidence for
        good. Article 10 declares the damage instead: the entry names the
        stored predecessor as it stands and the verifier reports `broken_at`
        there, so the recorder keeps recording and the reader keeps being told.

        A predecessor that cannot be read at all is the same event, one byte
        further: it is answered the same way, and said once on the daemon's
        log with the file and the line, so an operator can find it.
        """
        if isinstance(previous, _Unreadable):
            LOG.warning(
                "evidence chain: %s: line %d (%s) is not a readable entry; the chain is broken "
                "at sequence %d and is recorded after it",
                self._file_for(record.scope),
                previous.line,
                previous.why,
                previous.position,
            )
            return chained_after_unreadable(
                record, position=previous.position, stored=previous.stored
            )
        if previous is not None and not entry_verifies(previous):
            return chained_after_break(record, previous)
        return chained(record, previous)

    def _write(self, descriptor: int, entry: EvidenceEntry) -> EvidenceEntry:
        payload = canonical_json(entry_to_document(entry)) + b"\n"
        if len(payload) > _ENTRY_BOUND:
            raise ValueError("evidence entry exceeds the byte bound")
        if entry.sequence > _SEQUENCE_BOUND:
            raise ValueError("evidence entry is past the sequence bound")
        view = memoryview(payload)
        while view:
            view = view[os.write(descriptor, view) :]
        os.fsync(descriptor)
        self._known[entry.scope] = (_file_identity(descriptor), payload[:-1], entry)
        return entry

    def _recover_torn_tail(self, descriptor: int) -> bool:
        """Drop the trailing bytes that never became an entry; keep every entry.

        A process that died mid-append leaves bytes after the last newline.
        They are not an entry: no append completed for them, nothing links to
        them, and no reader has ever seen them. Removing them is not removing a
        record (article 3) — and leaving them would refuse every further append
        to this scope for good, which is a denial of evidence, not a protection.
        The loss is declared by the caller of this method as a `torn` gap.

        Bytes after the last newline that are longer than any entry are not
        what a dead append leaves: no append writes that many. They are kept,
        ended with a newline, and from then on are a line that is no entry —
        a break the verifier declares (`_read_line`), never a removal and never
        a refusal of every further append.
        """
        size = os.lseek(descriptor, 0, os.SEEK_END)
        if size == 0 or os.pread(descriptor, 1, size - 1) == b"\n":
            return False
        keep = 0
        window = min(size, _TAIL_BOUND)
        tail = _pread(descriptor, window, size - window)
        if b"\n" in tail:
            keep = size - window + tail.rindex(b"\n") + 1
        elif window < size:
            os.write(descriptor, b"\n")
            os.fsync(descriptor)
            return False
        os.ftruncate(descriptor, keep)
        os.lseek(descriptor, 0, os.SEEK_END)
        os.fsync(descriptor)
        return True

    def _torn_gap(self, scope: str, previous: EvidenceEntry | _Unreadable | None) -> EvidenceEntry:
        now = self._clock.now()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("clock must return an offset-aware instant")
        instant = now.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        gap = EvidenceRecord(
            scope,
            "gap",
            now,
            DAEMON_CONNECTION,
            _RECOVERY_PRINCIPAL,
            {
                "reason": "torn",
                "count": 1,
                "first_at": instant,
                "last_at": instant,
                "kinds": {},
            },
        )
        return self._place(gap, previous)

    def _last_line(self, descriptor: int, scope: str) -> EvidenceEntry | _Unreadable | None:
        """The last complete line: the entry it holds, or where an unreadable one stands.

        Where a line stands depends on the lines before it (`_scan`), so the
        answer is the one the last whole read or write found, while the file is
        still that file and still ends with that line. With nothing known yet in
        this life, an intact tail is trusted: an entry whose own hash
        recomputes, one past its predecessor's sequence and naming that
        entry's hash, stands where it says. Anything else reads the whole file
        once and remembers what it found.
        """
        size = os.lseek(descriptor, 0, os.SEEK_END)
        if size == 0:
            return None
        known = self._known.get(scope)
        if known is not None:
            identity, line, item = known
            if identity == _file_identity(descriptor) and _ends_with(descriptor, size, line):
                return item
        else:
            trusted = self._intact_tail(descriptor, size, scope)
            if trusted is not None:
                return trusted
        found = self._scanned(scope, descriptor, _pread(descriptor, size, 0))
        return found

    def _intact_tail(self, descriptor: int, size: int, scope: str) -> EvidenceEntry | None:
        amount = min(size, 8192)
        while True:
            tail = _pread(descriptor, amount, size - amount)
            complete = tail[: tail.rfind(b"\n") + 1]
            lines = complete.split(b"\n")[:-1]
            whole = amount == size
            if len(lines) >= (2 if whole else 3) or amount >= min(size, _TWO_LINES):
                break
            amount = min(size, _TWO_LINES, amount * 2)
        if not whole:
            lines = lines[1:]  # the first may be the end of a longer line
        if not lines:
            return None
        last = _read_line(lines[-1], scope)
        if (
            not isinstance(last, EvidenceEntry)
            or last.sequence >= _PLACEABLE_BOUND
            or not entry_verifies(last)
        ):
            return None
        if whole and len(lines) == 1:
            return last if last.sequence == 1 else None
        if len(lines) < 2:
            return None
        before = _read_line(lines[-2], scope)
        if (
            isinstance(before, EvidenceEntry)
            and before.sequence == last.sequence - 1
            and last.previous_hash == before.entry_hash
        ):
            return last
        return None

    def _scanned(
        self, scope: str, descriptor: int, raw: bytes
    ) -> EvidenceEntry | _Unreadable | None:
        """The last line of `raw` as `_scan` places it, remembered with its file."""
        last: EvidenceEntry | _Unreadable | None = None
        for last in _scan(raw, scope):  # noqa: B007
            pass
        if last is not None:
            self._known[scope] = (_file_identity(descriptor), _last_complete(raw), last)
        return last

    def read_range(
        self, scope: str, *, from_sequence: int, to_sequence: int | None = None
    ) -> tuple[EvidenceEntry, ...]:
        _validate_range(scope, from_sequence, to_sequence)
        target = self._file_for(scope)
        if not target.exists():
            return ()
        with self._lock_for(scope), target.open("rb") as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_SH)
            raw = stream.read()
            identity = _file_identity(stream.fileno())

        def requested(sequence: int) -> bool:
            return sequence >= from_sequence and (to_sequence is None or sequence <= to_sequence)

        # One pass, keeping only what was asked for: a chain is kept without a
        # purge, and holding every entry of it to serve one page costs memory
        # and collection time the page does not need.
        entries: list[EvidenceEntry] = []
        damaged: _Unreadable | None = None
        item: EvidenceEntry | _Unreadable | None = None
        for item in _scan(raw, scope):
            if isinstance(item, EvidenceEntry):
                if requested(item.sequence):
                    entries.append(item)
            elif damaged is None and requested(item.position):
                damaged = item
        if item is not None:
            # A whole read is where the chain stands: the next append places
            # its entry from it rather than from the tail alone.
            with self._lock_for(scope):
                self._known[scope] = (identity, _last_complete(raw), item)
        if damaged is not None:
            raise UnreadableEntry(
                scope,
                damaged.position,
                f"{target}: line {damaged.line} ({damaged.why})",
                readable=tuple(entries),
            )
        return tuple(entries)

    def latest_sequence(self, scope: str) -> int | None:
        target = self._file_for(scope)
        if not target.exists():
            return None
        with self._lock_for(scope):
            descriptor = os.open(target, os.O_RDONLY)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_SH)
                last = self._last_line(descriptor, scope)
            finally:
                os.close(descriptor)
        if isinstance(last, _Unreadable):
            return last.position
        return last.sequence if last is not None else None

    def location(self) -> StoreLocation:
        return StoreLocation(
            kind="file",
            root=self._root,
            retention=(
                "kept until an operator removes the file; there is no purge command in this "
                "version and a partial removal is an undeclared gap the verifier refuses"
            ),
        )


def _read_line(line: bytes, scope: str) -> EvidenceEntry | str:
    """The entry one complete stored line holds, or why it holds none.

    Invalid JSON, invalid UTF-8, a document that is not an entry, an entry of
    another scope, a line longer than any entry this store writes, a
    sequence past what a reader can hold, an instant the core cannot take or
    render: each is a line that is not an entry of this chain, and each is
    answered here rather than raised out of a read or an append, so the
    caller can declare it.
    """
    if len(line) >= _ENTRY_BOUND:
        return "longer than any entry"
    try:
        document = json.loads(line)
        if not isinstance(document, dict):
            return "not an object"
        sequence = document.get("sequence")
        if isinstance(sequence, int) and sequence > _SEQUENCE_BOUND:
            return "a sequence past every reader's integers"
        entry = entry_from_document(document)
        # Every later step takes the core's own copy of an entry
        # (`core_owned_entry`), and a line it refuses is no entry. Of what it
        # rebuilds, only a delegated principal and the instant can refuse a
        # value the lines above accepted: the body was already rendered in
        # canonical form by `EvidenceRecord` to its published, shallow shape,
        # which reads back; the other members are text and integers; a
        # principal that delegates nothing rebuilds as it reads; and an
        # instant that converts to UTC renders and reads back. So a delegation
        # is rebuilt here and the instant converted, and nothing else is
        # repeated, which keeps reading a chain at the cost it had.
        if entry.principal.via:
            core_owned_principal(entry.principal)
        entry.recorded_at.astimezone(UTC)
    except _UNREADABLE as error:
        return type(error).__name__
    if entry.scope != scope:
        return "an entry of another scope"
    if entry.sequence > _SEQUENCE_BOUND:
        return "a sequence past every reader's integers"
    return entry


def _scan(raw: bytes, scope: str) -> Iterator[EvidenceEntry | _Unreadable]:
    """Every complete line of a chain file, read as an entry or placed as unreadable.

    The bytes after the last newline are no entry: no append completed for
    them (`_recover_torn_tail`). Where the chain stands is moved only by an
    entry it can place: one whose sequence is past the last placed entry and
    within reach of the lines between them — one past it, or one past each
    line since that could not be placed, which is where an entry stands after
    one line was split in two — or, further on, one whose own hash recomputes,
    which is how a chain reads after a line was removed (a gap the verifier
    reports) and lands below `_PLACEABLE_BOUND`. Any other line is not where
    it says it is: it stands one past
    the line before it and is declared there, and it does not move the chain,
    so a single altered sequence neither hides the entries after it nor names
    them.
    """
    placed = 0
    since = 0
    # The last piece of the split is what follows the last newline: empty, or
    # bytes no append completed. Splitting `raw` itself copies no 100 MB.
    for number, line in enumerate(raw.split(b"\n")[:-1], start=1):
        answered = _read_line(line, scope)
        if isinstance(answered, EvidenceEntry):
            sequence = answered.sequence
            follows = placed < sequence <= placed + since + 1
            jumps = sequence > placed + since + 1
            if follows or (jumps and sequence < _PLACEABLE_BOUND and entry_verifies(answered)):
                placed, since = sequence, 0
                yield answered
                continue
            answered = (
                "out of sequence order"
                if not jumps
                else "a sequence too far ahead to place"
                if sequence >= _PLACEABLE_BOUND
                else "a sequence ahead of its place whose hash does not recompute"
            )
        since += 1
        yield _Unreadable(placed + since, number, line, answered)


def _last_complete(raw: bytes) -> bytes:
    """The last complete line of `raw`, without its newline and without copying the rest."""
    end = raw.rfind(b"\n")
    return raw[raw.rfind(b"\n", 0, end) + 1 : end]


def _file_identity(descriptor: int) -> tuple[int, int, int]:
    facts = os.fstat(descriptor)
    return (facts.st_dev, facts.st_ino, facts.st_size)


def _ends_with(descriptor: int, size: int, line: bytes) -> bool:
    """Whether the file's last complete line is `line`, read from its end alone."""
    if size == len(line) + 1:
        return _pread(descriptor, size, 0) == line + b"\n"
    if size < len(line) + 2:
        return False
    return _pread(descriptor, len(line) + 2, size - len(line) - 2) == b"\n" + line + b"\n"


def _pread(descriptor: int, length: int, offset: int) -> bytes:
    """`length` bytes from `offset`, or fewer at the end of the file.

    One `pread` answers at most about 2 GB on Linux, and a chain is kept
    without a purge, so the read is repeated until it has them all.
    """
    chunks: list[bytes] = []
    while length > 0:
        chunk = os.pread(descriptor, length, offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
        length -= len(chunk)
    return b"".join(chunks)


def _while(doing: str, target: Path, error: OSError) -> OSError:
    """The same refusal the host gave, saying what the store was doing to which file."""
    return OSError(error.errno, f"{doing}: {error.strerror}", str(target))


def _validate_range(scope: str, start: int, end: int | None) -> None:
    validate_scope(scope)
    if start < 1 or (end is not None and end < start):
        raise ValueError("evidence range is invalid")
