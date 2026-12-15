# SPDX-License-Identifier: Apache-2.0
"""Article 1: a body this daemon cannot read is refused by name, never `internal`.

A JSON integer of four hundred digits is a number to the published schemas,
and a body nested thirty thousand arrays deep is still within the bound the
daemon reads. Neither is a defect of the daemon: the first is a generation (or
a member) the schema reads as an integer whatever its size, the second a body
the parser will not descend, which is a body that is not a request this
generation defines. Each is answered with a published problem.

A generation spelled as a string in the body is not a generation the surface
has read: only the query of a request line is text by construction. Its
refusal is in the oldest generation served, like any refusal given before the
generation is known.
"""

from __future__ import annotations

import json

import pytest
from handler_bytes import HandlerHost, answer_inline, request_bytes
from sayfirst_contract.generation import UNREAD_REQUEST_GENERATION
from sayfirst_contract.problems import classes_by_code

HUGE = int("9" * 400)
DEEP = b"[" * 30000 + b"]" * 30000


@pytest.fixture
def surface():  # type: ignore[no-untyped-def]
    made = HandlerHost()
    try:
        yield made
    finally:
        made.close()


def _post(target: str, body: bytes) -> bytes:
    return b"\r\n".join(
        (
            f"POST {target} HTTP/1.1".encode(),
            b"Host: sayfirst",
            b"Content-Type: application/json",
            b"Content-Length: " + str(len(body)).encode(),
            b"",
            body,
        )
    )


def _named(run) -> str:  # type: ignore[no-untyped-def]
    document = run.document()
    assert run.status() < 500, document
    assert document["code"] != "internal", document
    assert document["code"] in classes_by_code(), document
    return str(document["code"])


@pytest.mark.parametrize(
    "body",
    [json.dumps({"contract_generation": HUGE}).encode(), DEEP],
    ids=["huge-integer", "deep-nesting"],
)
def test_an_unknown_operation_is_still_unknown_whatever_its_body(surface, body: bytes) -> None:  # type: ignore[no-untyped-def]
    run = answer_inline(surface, _post("/nowhere", body))
    assert run.status() == 404, run.document()
    assert _named(run) == "operation_unknown"


def test_a_body_nested_past_the_parser_is_refused_by_name(surface) -> None:  # type: ignore[no-untyped-def]
    """The resolution route reads its body the same way; the socket suite holds it."""
    _named(answer_inline(surface, _post("/decisions", DEEP)))


def test_a_generation_of_four_hundred_digits_is_an_integer_nobody_speaks(surface) -> None:  # type: ignore[no-untyped-def]
    run = answer_inline(surface, request_bytes(generation=HUGE))
    assert _named(run) == "generation_unsupported"


def test_a_member_of_four_hundred_digits_is_read_as_the_integer_it_is(surface) -> None:  # type: ignore[no-untyped-def]
    """The schema bounds a delegated uid below and not above: it is answered, not a defect."""
    delegation = {"chain": [{"kind": "user", "via": "scheduler", "name": None, "uid": HUGE}]}
    run = answer_inline(surface, request_bytes(generation=2, members={"delegation": delegation}))
    assert run.status() < 500, run.document()
    assert run.document().get("code") != "internal", run.document()


@pytest.mark.parametrize("spelled", ["2", "1", " 2"])
def test_a_generation_spelled_as_text_in_the_body_is_not_read(surface, spelled: str) -> None:  # type: ignore[no-untyped-def]
    run = answer_inline(surface, request_bytes(generation=spelled))
    document = run.document()
    assert document["code"] == "generation_unreadable", document
    assert document["contract_generation"] == UNREAD_REQUEST_GENERATION, document


@pytest.mark.parametrize("member", ["contract_generation", "uid"])
def test_a_body_holding_an_integer_past_the_parser_says_it_was_not_read(  # type: ignore[no-untyped-def]
    surface, member: str
) -> None:
    """Past 4 300 digits Python's parser reads no integer, so the body is not read at all.

    It is answered with the code an unreadable body has always had, and the
    message says that the body was not read, not that the generation is absent
    from a body that declares one.
    """
    past = "9" * 4400
    if member == "uid":
        body = (
            '{"contract_generation": 2, "capability": "storage.write", "scope": "local",'
            ' "delegation": {"chain": [{"kind": "user", "via": "scheduler", "name": null,'
            f' "uid": {past}}}]}}}}'
        ).encode()
    else:
        body = f'{{"contract_generation": {past}, "capability": "storage.write"}}'.encode()
    run = answer_inline(surface, _post("/decisions", body))
    document = run.document()
    assert run.status() == 400, document
    assert document["code"] == "generation_missing", document
    assert "required" not in document["message"], document
    assert "not read" in document["message"], document
