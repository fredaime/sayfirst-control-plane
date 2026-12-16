# SPDX-License-Identifier: Apache-2.0
"""TOML read under bounds on its keys that do not depend on the interpreter.

`tomllib` refuses a dotted key of more than 1000 parts from Python 3.12.14,
3.13.14 and 3.14.6 (gh-149231). An earlier patch release of those series parses
one, keeping every prefix of the key while it does: about 4 * n**2 bytes for n
parts, so 20 001 parts (a 40 kB file) take 1.6 GB and 100 001 parts (200 kB)
take 40 GB. Every reader here of a TOML file that comes from outside the code
goes through `loads` or `load`, which refuse such a key before the reader sees
the text, as a `tomllib.TOMLDecodeError`, so a caller that already maps the
reader's refusal to its own outcome maps this one the same way.

The scan is lexical and linear. A key is a run of simple keys (bare, basic
string or literal string) joined by dots with blanks around them, which is
exactly how `tomllib` reads a key after `[`, `[[`, at the start of a line and
inside an inline table. Strings of all four kinds and comments are skipped
whole, so no dot inside one counts. Outside them, a value cannot form a run of
more than two parts (a float such as `1.5` is `1`, `.`, `5`; a date breaks at
`:`), so any run of more than 1000 parts is a key: the bound on a key's parts
refuses no document the reader accepts with keys of 1000 parts or fewer. (The
document budget below can; it says which.)

Where a string does not close, the scan stops: the reader refuses the
document at that string, before anything after it.

The bound on a key's parts holds one key to about 4 MB in the reader. It does
not hold a document: the reader keeps a key's prefixes until the next header,
and every table it creates until the end, so keys of 1000 parts filling a
1 048 576-byte file (the policy size cap) would peak at about 2.3 GB, on every
interpreter. The same scan therefore charges each header, line key, inline key
of three parts or more, inline table and array with an estimate of what the
reader keeps for it (`check_keys` gives the rule), and refuses the document as
a `DocumentCostExceeded` once the estimate passes `DOCUMENT_BUDGET`, 24 MB.
The scan takes up to about 0.5 s per MB.

The budget does not charge everything the reader spends. Short inline keys,
one-part keys and values cost nothing against it, and the reader still spends
memory on them. Measured on 3.12 to 3.14 in processes capped by `RLIMIT_AS`,
one read of the dearest 1 048 576-byte documents found that pass both bounds
peaks at about 260 MB of resident memory (two-part keys with array values in
one inline table; about 213 MB allocated by the reader), about 160 MB (a
single number of a million digits, from the reader's pattern match) or about
150 MB (one-part keys with array values); a document at the budget made of
what it does charge peaks at about 45 MB. That is the bound this module
gives, per read: a few hundred MB for a file under the size cap, not the
2.3 GB to 40 GB it stops. A caller that reads several such files at once
pays for each; the daemon, which re-reads a policy that fails to load on
every decision with no lock around the read, is one such caller.

The estimate is from above for keys and tables, so a document can be refused
that the reader would read: about 19 900 tables or `[[...]]` rows, two-part
keys at the start of a line, or floats alone on their lines in a multi-line
array (each read as a key of two parts); about 20 000 rows of an array at the
start of their lines (each read as a header); about 60 000 inline tables; and,
under a header of h parts, about 24 MB / (8 * h) one-part keys. No valid
policy comes near it: the keys of a valid policy have one or two parts. The
valid policy the budget charges most among those the size cap admits, 12 961
rules written as `[[rule]]` tables without blanks, is charged about 17 MB and
peaks at about 14 MB of process memory growth; as inline rows 14 187 rules
fit, charged 7.1 MB. A daemon or plugin configuration is a handful of tables.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from typing import Any, BinaryIO, Final

MAX_KEY_PARTS: Final = 1000
"""The most parts a dotted key may have: the limit gh-149231 gave `tomllib`."""

KEY_PART_LIMIT_FLOOR: Final[Mapping[tuple[int, int], tuple[int, int, int]]] = {
    (3, 12): (3, 12, 14),
    (3, 13): (3, 13, 14),
    (3, 14): (3, 14, 6),
}
"""The first patch release of each admitted series whose `tomllib` limits a key's parts."""

_BARE = r"[A-Za-z0-9_\-]++"
_BASIC = r'"(?:[^"\\\n]++|\\[^\n])*+"'
_LITERAL = r"'[^'\n]*+'"
_SIMPLE = rf"(?:{_BARE}|{_BASIC}|{_LITERAL})"
# A multi-line string runs to its closing delimiter, plus the one or two quotes
# a closing run of four or five leaves in the content, or to the end of the text.
_MULTI_LINE_BASIC = r'"""(?:[^"\\]++|\\[\s\S]?|"(?!""))*+(?:"""(?:"{1,2})?+)?+'
_MULTI_LINE_LITERAL = r"'''(?:[^']++|'(?!''))*+(?:'''(?:'{1,2})?+)?+"
_COMMENT = r"#[^\n]*+"
# Anything else up to the next string, comment or simple key: blanks, line
# ends, dots, `=`, brackets, braces, commas, the `:` and `+` of values.
_OTHER = r"""[^"'#A-Za-z0-9_\-]++"""

_TOKEN: Final = re.compile(
    rf"(?P<string>{_MULTI_LINE_BASIC}|{_MULTI_LINE_LITERAL})|(?P<comment>{_COMMENT})"
    rf"|(?P<other>{_OTHER})|(?P<run>{_SIMPLE}(?:[ \t]*+\.[ \t]*+{_SIMPLE})*+)"
    r"""|(?P<open>["'])"""
)
_PART: Final = re.compile(_SIMPLE)
# What precedes a run, searched within the token before it: a `[` or `[[` that
# opens a line (a header), or a line start (a key, or a value on its own line).
# `\A` is the start of the text, never of the token.
_OPENS_HEADER: Final = re.compile(r"(?:\A|\n)[ \t]*+\[\[?[ \t]*+\Z")
_OPENS_LINE: Final = re.compile(r"(?:\A|\n)[ \t]*+\Z")

#: The estimated bytes the reader keeps for each part of a table it creates:
#: the table itself and the node that records how it was defined. Measured at
#: about 1000 bytes on 3.12 to 3.14.
_PART_COST: Final = 1200
#: The bytes of one reference in a key prefix the reader keeps.
_POINTER_COST: Final = 8
#: The estimated bytes the reader spends on an inline table (its own table and
#: the bookkeeping it builds to read one: about 375 bytes with a two-part key
#: in it) and on an array (about 80 bytes).
_INLINE_TABLE_COST: Final = 400
_ARRAY_COST: Final = 100

DOCUMENT_BUDGET: Final = 24_000_000
"""The estimated bytes the reader may keep for the keys, tables and containers of
one document: 24 MB."""


class _Refused(tomllib.TOMLDecodeError):
    def __init__(self, message: str, line: int) -> None:
        message = f"{message} (at line {line})"
        # The reader's own constructor changed shape in 3.14; the message is the
        # one thing every caller reads, and it is set the same on every series.
        ValueError.__init__(self, message)
        self.msg = message
        self.lineno = line


class KeyPartsExceeded(_Refused):
    """A dotted key of more than `MAX_KEY_PARTS` parts, refused before the reader."""

    def __init__(self, line: int) -> None:
        super().__init__(f"a key of more than {MAX_KEY_PARTS} parts", line)


class DocumentCostExceeded(_Refused):
    """Keys whose estimated cost passes `DOCUMENT_BUDGET`, refused before the reader."""

    def __init__(self, line: int) -> None:
        super().__init__(
            f"keys and tables past the budget of {DOCUMENT_BUDGET} bytes for one document", line
        )


def _parts(text: str, start: int, end: int) -> int:
    """The parts of the run `text[start:end]`, counted up to one past the bound."""
    if text.find(".", start, end) < 0:
        return 1
    parts = 0
    for parts, _part in enumerate(_PART.finditer(text, start, end), 1):
        if parts > MAX_KEY_PARTS:
            break
    return parts


def check_keys(text: str) -> None:
    """Refuse a key of more than `MAX_KEY_PARTS` parts, and keys past `DOCUMENT_BUDGET`.

    Linear in the length of `text` and constant in memory beyond it. The cost
    of each run is what `tomllib` keeps for it, estimated from above:

    - a header of n parts (a run after a `[` or `[[` that opens a line):
      n tables, `_PART_COST` each;
    - a key of n parts at the start of a line, under a header of h parts:
      n - 1 tables, and the n prefixes the reader holds until the next header,
      `h + 1` to `h + n` references each, so `_POINTER_COST * (n*h + n*(n-1)/2)`;
      h is the longest header seen so far;
    - any other run of 3 parts or more (a key in an inline table): n tables;
    - each `{` (an inline table) and each `[` that opens no header (an array).

    A run of one or two parts elsewhere is a value or a short inline key, and
    costs nothing here.
    """
    spent = 0
    header = 0
    previous: re.Match[str] | None = None
    for token in _TOKEN.finditer(text):
        kind = token.lastgroup
        if kind == "open":
            return
        if kind != "run":
            if kind == "other":
                before, after = token.span()
                spent += _INLINE_TABLE_COST * text.count("{", before, after)
                spent += _ARRAY_COST * text.count("[", before, after)
                if spent > DOCUMENT_BUDGET:
                    raise DocumentCostExceeded(text.count("\n", 0, before) + 1)
            previous = token
            continue
        start, end = token.span()
        parts = _parts(text, start, end)
        if parts > MAX_KEY_PARTS:
            raise KeyPartsExceeded(text.count("\n", 0, start) + 1)
        opening: re.Match[str] | None = None
        if previous is None:
            opens_line = True
        elif previous.lastgroup != "other":
            opens_line = False
        else:
            before, after = previous.span()
            if text.find("[", before, after) >= 0:
                opening = _OPENS_HEADER.search(text, before, after)
            opens_line = (
                opening is None
                and (parts > 1 or header > 0)
                and _OPENS_LINE.search(text, before, after) is not None
            )
        if opening is not None:
            # The `[` or `[[` before it opened a header, not an array.
            brackets = opening.group().count("[")
            spent += _PART_COST * parts - _ARRAY_COST * brackets
            header = max(header, parts)
        elif opens_line:
            spent += _PART_COST * (parts - 1) + _POINTER_COST * (
                parts * header + parts * (parts - 1) // 2
            )
        elif parts >= 3:
            spent += _PART_COST * parts
        if spent > DOCUMENT_BUDGET:
            raise DocumentCostExceeded(text.count("\n", 0, start) + 1)
        previous = token


def loads(text: str) -> dict[str, Any]:
    """`tomllib.loads`, after `check_keys`."""
    check_keys(text)
    return tomllib.loads(text)


def load(stream: BinaryIO) -> dict[str, Any]:
    """`tomllib.load`, after `check_keys`: the bytes are read and decoded as it does."""
    return loads(stream.read().decode())


def upgrade_floor(version: tuple[int, ...]) -> tuple[int, int, int] | None:
    """The release to upgrade to when `version` predates its series' key-part limit, else None."""
    floor = KEY_PART_LIMIT_FLOOR.get((version[0], version[1]))
    if floor is None or tuple(version[:3]) >= floor:
        return None
    return floor
