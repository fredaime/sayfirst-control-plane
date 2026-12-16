# SPDX-License-Identifier: Apache-2.0
"""A key of more than 1000 parts is refused before the TOML reader sees it.

`tomllib` refuses such a key only from Python 3.12.14, 3.13.14 and 3.14.6
(gh-149231); an earlier patch release parses it at a cost that grows with the
square of its parts. The bound here is this code's own, so it holds on every
interpreter the distributions admit. It must also refuse nothing the reader
accepts with keys of 1000 parts or fewer: a dot in a string, a comment or a
value is not a key separator.
"""

from __future__ import annotations

import random
import tomllib
from collections.abc import Callable

import pytest
from sayfirst_contract import bounded_toml
from sayfirst_contract.bounded_toml import (
    DOCUMENT_BUDGET,
    MAX_KEY_PARTS,
    DocumentCostExceeded,
    KeyPartsExceeded,
)


def _never_read(_text: str) -> object:
    raise AssertionError("the TOML reader was reached with a key past the bound")


def _bare(parts: int) -> str:
    return ".".join(f"k{index % 7}" for index in range(parts))


def _quoted(parts: int) -> str:
    # Every other part is quoted, and every quoted part carries dots of its own.
    return ".".join(
        f'"q.{index}.q"' if index % 3 == 0 else f"'l.{index}'" if index % 3 == 1 else "b"
        for index in range(parts)
    )


def _spaced(parts: int) -> str:
    return " . ".join("\tp" if index % 2 else "p" for index in range(parts))


#: Every place a key is written: at the start of a line, in a table header, in
#: an array-of-tables header, and inside an inline table, on its own or in an
#: array and nested.
POSITIONS: dict[str, Callable[[str], str]] = {
    "key_value": lambda key: f"{key} = 1\n",
    "key_value_in_table": lambda key: f"[t]\n{key} = 'v'\n",
    "table_header": lambda key: f"[{key}]\nx = 1\n",
    "array_table_header": lambda key: f"[[{key}]]\nx = 1\n",
    "inline_table": lambda key: f"x = {{ y = 2, {key} = 1 }}\n",
    "inline_table_in_array": lambda key: f"x = [ {{ {key} = 1 }} ]\n",
    "nested_inline_table": lambda key: f"x = {{ y = {{ {key} = true }} }}\n",
}
SPELLINGS: dict[str, Callable[[int], str]] = {
    "bare": _bare,
    "quoted": _quoted,
    "spaced": _spaced,
}


@pytest.mark.parametrize("spelling", SPELLINGS)
@pytest.mark.parametrize("position", POSITIONS)
def test_a_key_of_1000_parts_is_read(position: str, spelling: str) -> None:
    document = POSITIONS[position](SPELLINGS[spelling](MAX_KEY_PARTS))
    assert bounded_toml.loads(document) == tomllib.loads(document)


@pytest.mark.parametrize("spelling", SPELLINGS)
@pytest.mark.parametrize("position", POSITIONS)
def test_a_key_of_1001_parts_is_refused_before_the_reader(
    monkeypatch: pytest.MonkeyPatch, position: str, spelling: str
) -> None:
    key = SPELLINGS[spelling](MAX_KEY_PARTS + 1)
    document = "# a policy\nformat = 1\n" + POSITIONS[position](key)
    line = document[: document.index(key)].count("\n") + 1
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(KeyPartsExceeded) as refused:
        bounded_toml.loads(document)
    # A refusal is a TOML decode error, so every caller that already maps the
    # reader's refusal to its own outcome maps this one too.
    assert isinstance(refused.value, tomllib.TOMLDecodeError)
    assert str(refused.value) == f"a key of more than 1000 parts (at line {line})"


def test_load_reads_a_binary_stream_under_the_same_bound(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "c.toml"
    path.write_text(_bare(MAX_KEY_PARTS + 1) + " = 1\n", encoding="utf-8")
    with path.open("rb") as stream, pytest.raises(KeyPartsExceeded):
        bounded_toml.load(stream)
    path.write_text(_bare(MAX_KEY_PARTS) + " = 1\n", encoding="utf-8")
    with path.open("rb") as stream, path.open("rb") as again:
        assert bounded_toml.load(stream) == tomllib.load(again)


_MANY = 3 * MAX_KEY_PARTS

#: Documents with far more than 1000 dots outside any key, every one of which the
#: reader accepts: none of those dots separates the parts of a key.
NOT_KEYS: dict[str, str] = {
    "basic_string": 'x = "' + "a." * _MANY + '"\n',
    "basic_string_with_escapes": 'x = "\\"' + 'a.\\"' * _MANY + '\\\\"\n',
    "literal_string": "x = '" + "a." * _MANY + "'\n",
    "multi_line_basic": (
        'x = """\n' + 'a.b = 1 "q" ""\n\\"""\n' * _MANY + 'tail."""\n' + "y.z = 2\n"
    ),
    "multi_line_basic_ending_in_quotes": 'x = """' + "a." * _MANY + '"""""\n',
    "multi_line_literal": "x = '''\n" + "a.b = 'v' ''\n" * _MANY + "'''\ny = 1\n",
    "multi_line_literal_ending_in_quotes": "x = '''" + "a." * _MANY + "'''''\n",
    "comment": "# " + "a." * _MANY + "\nx = 1 # " + "b." * _MANY + "\n",
    "floats": "x = [" + ", ".join(["1.5", "-0.25e3", "6.626e-34"] * _MANY) + "]\n",
    "floats_over_lines": "x = [\n" + "  1.5, # c.d\n" * _MANY + "]\n",
    "dates": "x = [" + ", ".join(["1979-05-27T07:32:00.999Z", "07:32:00.5"] * _MANY) + "]\n",
    "space_separated_datetime": "x = [" + ", ".join(["1979-05-27 07:32:00.25"] * _MANY) + "]\n",
    "strings_in_array": "x = [" + ", ".join(['"a.b"', "'c.d'"] * _MANY) + "]\n",
    "inline_table_values": "x = {" + ", ".join(f"k{i} = 1.5" for i in range(_MANY)) + "}\n",
    "quoted_key_with_dots": '"' + "a." * _MANY + '" = 1\n' + "'" + "b." * _MANY + "' = 2\n",
    "many_short_keys": "".join(f"a{i}.b.c = 1.5\n" for i in range(_MANY)),
}


@pytest.mark.parametrize("name", NOT_KEYS)
def test_a_dot_outside_a_key_is_not_a_part(name: str) -> None:
    document = NOT_KEYS[name]
    assert document.count(".") > MAX_KEY_PARTS
    assert bounded_toml.loads(document) == tomllib.loads(document)


def test_dots_inside_quoted_parts_do_not_add_parts() -> None:
    key = ".".join(['"' + "." * 50 + '"'] * MAX_KEY_PARTS)
    assert bounded_toml.loads(f"{key} = 1\n") == tomllib.loads(f"{key} = 1\n")
    with pytest.raises(KeyPartsExceeded):
        bounded_toml.loads(f"{key}.x = 1\n")


def test_a_key_after_a_multi_line_string_is_still_counted() -> None:
    """The scan does not lose its place: a key after strings, comments and values is seen."""
    prefix = (
        'a = """x.y\n"\\"""" # not closed by the escaped quote\n'
        "b = '''p.q\n'''\n"
        "c = [1.5, 'r.s', \"t.u\"] # v.w\n"
        "d = { e = 1979-05-27T07:32:00.5Z }\n"
    )
    assert bounded_toml.loads(prefix + _bare(MAX_KEY_PARTS) + " = 1\n")
    with pytest.raises(KeyPartsExceeded):
        bounded_toml.loads(prefix + _bare(MAX_KEY_PARTS + 1) + " = 1\n")


@pytest.mark.parametrize(
    "document",
    [
        pytest.param('x = "open\n' + _bare(MAX_KEY_PARTS + 1) + " = 1\n", id="basic"),
        pytest.param("x = 'open\n" + _bare(MAX_KEY_PARTS + 1) + " = 1\n", id="literal"),
        pytest.param('x = """open\n' + _bare(MAX_KEY_PARTS + 1) + " = 1\n", id="multi_line"),
    ],
)
def test_a_string_that_does_not_close_is_refused_whatever_follows(document: str) -> None:
    """The reader refuses at the string, so what the scan does past it changes nothing."""
    with pytest.raises(tomllib.TOMLDecodeError):
        bounded_toml.loads(document)


_FRAGMENTS = (
    "a{u}.b.c = 1\n",
    '"x.y{u}".z = "s.t"\n',
    "[tbl{u}.sub]\n",
    "[[arr{u}.tbl]]\n",
    "v{u} = [1.5, 2.5e-3, 1979-05-27T07:32:00.5Z, 'p.q', \"r.s\"]\n",
    "w{u} = {{ m.n = 1, o = 2.5 }}\n",
    "# c.d.e.f\n",
    'm{u} = """\nq.r.s = 1 # "\n"""\n',
    "n{u} = '''t.u'''\n",
)


def test_mixed_documents_are_judged_by_their_longest_key() -> None:
    """A differential check: whatever surrounds a key, the verdict follows its parts."""
    rng = random.Random(149231)
    names = iter(range(10**9))
    for _ in range(200):
        body = [rng.choice(_FRAGMENTS).format(u=next(names)) for _ in range(rng.randrange(1, 12))]
        name = f"k{next(names)}."
        at = rng.randrange(len(body) + 1)
        short = rng.choice((MAX_KEY_PARTS - 2, MAX_KEY_PARTS - 1))
        accepted = "".join([*body[:at], name + _bare(short) + " = 1\n", *body[at:]])
        refused = "".join([*body[:at], name + _bare(MAX_KEY_PARTS) + " = 1\n", *body[at:]])
        assert bounded_toml.loads(accepted) == tomllib.loads(accepted)
        with pytest.raises(KeyPartsExceeded):
            bounded_toml.loads(refused)


@pytest.mark.parametrize(
    ("version", "floor"),
    [
        ((3, 12, 13), (3, 12, 14)),
        ((3, 12, 14), None),
        ((3, 13, 0), (3, 13, 14)),
        ((3, 13, 14), None),
        ((3, 14, 4), (3, 14, 6)),
        ((3, 14, 5), (3, 14, 6)),
        ((3, 14, 6), None),
        ((3, 14, 8), None),
    ],
)
def test_the_floor_is_named_only_below_it(
    version: tuple[int, int, int], floor: tuple[int, int, int] | None
) -> None:
    assert bounded_toml.upgrade_floor(version) == floor


# The document budget. Each key, table and container a document defines costs
# the reader memory it keeps until the end, and a key's prefixes are kept until
# the next header: about 4 MB for one key of 1000 parts. The bound on a key's
# parts holds each key to that; the budget holds the document.


def _long_keys(count: int) -> str:
    return "[t]\n" + "".join(f"b{index}" + ".a" * 999 + " = 1\n" for index in range(count))


def test_four_keys_of_1000_parts_in_one_table_are_read() -> None:
    document = _long_keys(4)
    assert bounded_toml.loads(document) == tomllib.loads(document)


def test_a_fifth_key_of_1000_parts_in_one_table_passes_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document = _long_keys(5)
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(DocumentCostExceeded) as refused:
        bounded_toml.loads(document)
    assert isinstance(refused.value, tomllib.TOMLDecodeError)
    assert not isinstance(refused.value, KeyPartsExceeded)
    assert str(refused.value) == (
        f"keys and tables past the budget of {DOCUMENT_BUDGET} bytes for one document (at line 6)"
    )


def test_the_budget_counts_tables_up_to_its_last_byte(monkeypatch: pytest.MonkeyPatch) -> None:
    """20 000 one-part tables cost 1200 bytes each: exactly the budget, and one more passes it."""
    at_budget = "".join(f"[a{index}]\n" for index in range(DOCUMENT_BUDGET // 1200))
    bounded_toml.check_keys(at_budget)
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(DocumentCostExceeded):
        bounded_toml.loads(at_budget + "[last]\n")


def test_a_long_header_makes_every_key_under_it_dearer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Under a header of h parts the reader keeps h + 1 references for a key of two."""
    header = "[" + ".".join(["h"] * MAX_KEY_PARTS) + "]\n"
    few = header + "".join(f"x{index}.y = 1\n" for index in range(1000))
    assert bounded_toml.loads(few) == tomllib.loads(few)
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(DocumentCostExceeded):
        bounded_toml.loads(header + "".join(f"x{index}.y = 1\n" for index in range(5000)))


@pytest.mark.parametrize(
    "document",
    [
        pytest.param("x = [" + "{}," * 300_000 + "]\n", id="inline_tables"),
        pytest.param("x = [" + "[]," * 300_000 + "]\n", id="arrays"),
        pytest.param(
            "x = {" + ", ".join(f"k{i}.a.b = 1" for i in range(20_000)) + "}\n", id="keys"
        ),
    ],
)
def test_containers_and_inline_keys_count_against_the_budget(
    monkeypatch: pytest.MonkeyPatch, document: str
) -> None:
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(DocumentCostExceeded):
        bounded_toml.loads(document)


@pytest.mark.parametrize(
    "string",
    [
        pytest.param('"""a""""', id="basic_closed_by_four_quotes"),
        pytest.param('"""a"""""', id="basic_closed_by_five_quotes"),
        pytest.param("'''a''''", id="literal_closed_by_four_quotes"),
        pytest.param("'''a'''''", id="literal_closed_by_five_quotes"),
    ],
)
def test_a_key_after_a_multi_line_string_closed_by_extra_quotes_is_counted(
    monkeypatch: pytest.MonkeyPatch, string: str
) -> None:
    """A closing run of four or five quotes keeps one or two in the content.

    Read as a close of three, the quote left over would open a string that
    never closes, and the scan would stop before the key that follows.
    """
    head = f"x = {string}\n"
    assert tomllib.loads(head)["x"] == "a" + string[0] * (len(string) - 7)
    assert bounded_toml.loads(head + _bare(MAX_KEY_PARTS) + " = 1\n")
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(KeyPartsExceeded):
        bounded_toml.loads(head + _bare(MAX_KEY_PARTS + 1) + " = 1\n")


_LONG_HEADER = "[" + ".".join(["h"] * MAX_KEY_PARTS) + "]\n"


def test_one_part_keys_under_a_long_header_count_against_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each key under a header of h parts makes the reader walk and hold h references."""
    few = _LONG_HEADER + "".join(f"x{index} = 1\n" for index in range(100))
    assert bounded_toml.loads(few) == tomllib.loads(few)
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(DocumentCostExceeded):
        bounded_toml.loads(_LONG_HEADER + "".join(f"x{index} = 1\n" for index in range(3000)))


def test_a_row_of_an_array_does_not_shorten_the_header_it_sits_under(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A row at the start of a line reads like a header of one part; the long one still counts."""
    row = "rows = [\n[1, 2],\n]\n"
    few = _LONG_HEADER + row + "".join(f"x{index} = 1\n" for index in range(100))
    assert bounded_toml.loads(few) == tomllib.loads(few)
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(DocumentCostExceeded):
        bounded_toml.loads(_LONG_HEADER + row + "".join(f"x{i} = 1\n" for i in range(3000)))
