# SPDX-License-Identifier: Apache-2.0
"""Forward-compatible readers for closed domain values."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


@dataclass(frozen=True)
class Unknown:
    """A value this generation does not define, retained without interpretation."""

    raw: str


def read_enum[E: Enum](cls: type[E], raw: object) -> E | Unknown:
    """Read a known string member or retain the supplied value as unknown."""
    if not isinstance(raw, str):
        return Unknown(repr(raw))
    try:
        return cls(raw)
    except ValueError:
        return Unknown(raw)


def read_generation(raw: object) -> int:
    """The generation a document states, which is an integer and nothing else.

    `"2"`, `2.0` and `True` are not generations: coercing them would let an
    answer that names no generation pass for one that names this one, and a
    generation is the one thing both sides must have agreed on before anything
    else in the answer means what it says (article 13).
    """
    if not isinstance(raw, int) or isinstance(raw, bool):
        raise ValueError(f"contract_generation is not an integer: {printable_excerpt(raw)}")
    return raw


#: How much of a value from the far end a message repeats.
EXCERPT_LIMIT = 64


def printable_excerpt(value: object, limit: int = EXCERPT_LIMIT) -> str:
    """A value from the far end as a message may repeat it: escaped, and bounded.

    Escaped to ASCII, so no control character or directional mark the far end
    chose reaches a reader's terminal; cut at `limit` characters, so no answer
    can make a message as long as itself.
    """
    try:
        shown = ascii(value)
    except ValueError:
        # An integer past the digits Python converts to text has no spelling
        # to repeat; its size is what a reader can be told.
        bits = value.bit_length() if isinstance(value, int) else 0
        return f"<an integer of {bits} bits>"
    if len(shown) <= limit:
        return shown
    return f"{shown[:limit]}... ({len(shown)} characters)"


def printable_text(text: str, limit: int = 256) -> str:
    """Prose from the far end as a message may repeat it.

    Repeated as it is when it is visible ASCII and spaces within `limit`, which
    is every message a daemon of this distribution writes; escaped and cut
    otherwise, as `printable_excerpt` does.
    """
    if len(text) <= limit and all(" " <= character <= "~" for character in text):
        return text
    return printable_excerpt(text, limit)
