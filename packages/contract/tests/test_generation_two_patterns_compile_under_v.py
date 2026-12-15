# SPDX-License-Identifier: Apache-2.0
"""Article 13: every pattern generation 2 publishes compiles as ECMA-262 under `u` and `v`.

A JSON Schema validator compiles `pattern` as an ECMA-262 expression, and one
built on the `v` flag refuses a literal `-` left unescaped in a character
class. Generation 2 spells it `\\-`. That changes how the pattern is written
and nothing it accepts: the set of strings each pattern matches is the one
generation 1 publishes for the same member, code point by code point, read
by node under `u` and under `v` and by Python's `re.fullmatch`.

Generation 1 is the tree it was published as and keeps its spelling.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Iterator

import pytest
from sayfirst_contract.artifacts import DOMAIN_SCHEMAS, domain_schema, load_json

NODE = shutil.which("node")


def _patterns(value: object, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "pattern" and isinstance(item, str):
                yield path, item
            else:
                yield from _patterns(item, f"{path}/{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _patterns(item, f"{path}/{index}")


def _current() -> dict[str, str]:
    found = {
        f"{name}{path}": pattern
        for name in DOMAIN_SCHEMAS
        for path, pattern in _patterns(domain_schema(name))
    }
    binding = load_json("binding", "http-unix-socket", "openapi.json")
    found.update({f"openapi{path}": pattern for path, pattern in _patterns(binding)})
    return found


def _unescaped_hyphen_in_a_class(pattern: str) -> bool:
    """Whether a class holds a `-` that is neither escaped nor a range between two members."""
    index, in_class, previous_was_member = 0, False, False
    while index < len(pattern):
        character = pattern[index]
        if character == "\\":
            index += 2 if pattern[index + 1] != "u" else 6
            previous_was_member = in_class
            continue
        if not in_class:
            in_class = character == "["
            if in_class and pattern[index + 1 : index + 2] == "^":
                index += 1
            previous_was_member = False
        elif character == "]":
            in_class = False
        elif character == "-":
            following = pattern[index + 1 : index + 2]
            if not previous_was_member or following in {"]", ""}:
                return True
            previous_was_member = False
            index += 1
        else:
            previous_was_member = True
        index += 1
    return False


def test_no_generation_two_pattern_leaves_a_hyphen_unescaped_in_a_class() -> None:
    offending = {
        where: pattern
        for where, pattern in _current().items()
        if _unescaped_hyphen_in_a_class(pattern)
    }
    assert offending == {}
    assert _unescaped_hyphen_in_a_class("^[a-z0-9_-]*$")
    assert not _unescaped_hyphen_in_a_class("^[a-z0-9_\\-]*$")
    assert not _unescaped_hyphen_in_a_class("^[!-~]*$")


@pytest.mark.skipif(NODE is None, reason="node is not on this host's PATH")
def test_every_generation_two_pattern_compiles_under_u_and_v() -> None:
    patterns = sorted(set(_current().values()))
    script = (
        "const failed = [];"
        "for (const p of JSON.parse(process.argv[1])) for (const f of ['u', 'v'])"
        " { try { new RegExp(p, f); } catch (e) { failed.push([f, p, e.message]); } }"
        "console.log(JSON.stringify(failed));"
    )
    run = subprocess.run(
        [str(NODE), "-e", script, json.dumps(patterns)],
        capture_output=True, text=True, timeout=60, check=True,
    )  # fmt: skip
    assert json.loads(run.stdout) == []


#: Each generation 2 spelling and the generation 1 spelling it replaces.
RESPELLED = {
    "^[A-Za-z0-9][A-Za-z0-9._\\-]{0,127}$": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
    "^[a-z][a-z0-9_\\-]*$": "^[a-z][a-z0-9_-]*$",
}


def _class_of(pattern: str) -> str:
    return re.findall(r"\[[^\]]*\]", pattern)[-1]


@pytest.mark.parametrize("respelled", sorted(RESPELLED))
def test_a_respelled_pattern_accepts_exactly_what_it_accepted(respelled: str) -> None:
    published = RESPELLED[respelled]
    assert respelled in _current().values()
    old, new = re.compile(_class_of(published)), re.compile(_class_of(respelled))
    differ = [
        code
        for code in range(0x110000)
        if (old.fullmatch(chr(code)) is None) != (new.fullmatch(chr(code)) is None)
    ]
    assert differ == []
    for sample in ("a", "a-b", "a.b_c", "A0", "-", "a b", "a/b", "", "a" * 128):
        assert (re.fullmatch(published, sample) is None) == (
            re.fullmatch(respelled, sample) is None
        ), sample


@pytest.mark.skipif(NODE is None, reason="node is not on this host's PATH")
@pytest.mark.parametrize("respelled", sorted(RESPELLED))
def test_a_respelled_pattern_matches_the_same_code_points_in_node(respelled: str) -> None:
    published = RESPELLED[respelled]
    script = (
        "const [oldC, newC] = JSON.parse(process.argv[1]);"
        "const o = new RegExp('^' + oldC + '$', 'u');"
        "const nu = new RegExp('^' + newC + '$', 'u');"
        "const nv = new RegExp('^' + newC + '$', 'v');"
        "let differ = 0;"
        "for (let c = 0; c < 0x110000; c++) { const s = String.fromCodePoint(c);"
        " const a = o.test(s); if (a !== nu.test(s) || a !== nv.test(s)) differ++; }"
        "console.log(differ);"
    )
    run = subprocess.run(
        [str(NODE), "-e", script, json.dumps([_class_of(published), _class_of(respelled)])],
        capture_output=True, text=True, timeout=120, check=True,
    )  # fmt: skip
    assert run.stdout.strip() == "0"


def test_generation_one_keeps_its_spelling() -> None:
    frozen = [
        pattern
        for name in DOMAIN_SCHEMAS
        for _, pattern in _patterns(domain_schema(name, 1))
    ]
    assert "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$" in frozen
    assert "^[a-z][a-z0-9_-]*$" in frozen
