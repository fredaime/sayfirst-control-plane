# SPDX-License-Identifier: Apache-2.0
"""TOML read under a bound on a key's parts that does not depend on the interpreter.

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
`:`), so any run of more than 1000 parts is a key, and no document the reader
accepts with keys of 1000 parts or fewer is refused.

Where a string does not close, the scan stops: the reader refuses the
document at that string, before anything after it.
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
    rf"(?P<skip>{_MULTI_LINE_BASIC}|{_MULTI_LINE_LITERAL}|{_COMMENT}|{_OTHER})"
    rf"|(?P<run>{_SIMPLE}(?:[ \t]*+\.[ \t]*+{_SIMPLE})*+)"
    r"""|(?P<open>["'])"""
)
_PART: Final = re.compile(_SIMPLE)

#: The shortest run that can hold more parts than the bound: one character a
#: part and a dot between each two.
_SHORTEST_PAST_BOUND: Final = 2 * MAX_KEY_PARTS + 1


class KeyPartsExceeded(tomllib.TOMLDecodeError):
    """A dotted key of more than `MAX_KEY_PARTS` parts, refused before the reader."""

    def __init__(self, line: int) -> None:
        message = f"a key of more than {MAX_KEY_PARTS} parts (at line {line})"
        # The reader's own constructor changed shape in 3.14; the message is the
        # one thing every caller reads, and it is set the same on every series.
        ValueError.__init__(self, message)
        self.msg = message
        self.lineno = line


def check_key_parts(text: str) -> None:
    """Raise `KeyPartsExceeded` if a key in `text` has more than `MAX_KEY_PARTS` parts.

    Linear in the length of `text` and constant in memory beyond it. A text
    with fewer dots than the bound cannot hold such a key and is not scanned.
    """
    if text.count(".") < MAX_KEY_PARTS:
        return
    for token in _TOKEN.finditer(text):
        kind = token.lastgroup
        if kind == "open":
            return
        if kind != "run" or token.end() - token.start() < _SHORTEST_PAST_BOUND:
            continue
        for parts, _part in enumerate(_PART.finditer(text, token.start(), token.end()), 1):
            if parts > MAX_KEY_PARTS:
                raise KeyPartsExceeded(text.count("\n", 0, token.start()) + 1)


def loads(text: str) -> dict[str, Any]:
    """`tomllib.loads`, after `check_key_parts`."""
    check_key_parts(text)
    return tomllib.loads(text)


def load(stream: BinaryIO) -> dict[str, Any]:
    """`tomllib.load`, after `check_key_parts`: the bytes are read and decoded as it does."""
    return loads(stream.read().decode())


def upgrade_floor(version: tuple[int, ...]) -> tuple[int, int, int] | None:
    """The release to upgrade to when `version` predates its series' key-part limit, else None."""
    floor = KEY_PART_LIMIT_FLOOR.get((version[0], version[1]))
    if floor is None or tuple(version[:3]) >= floor:
        return None
    return floor
