# SPDX-License-Identifier: Apache-2.0
"""Article 13: the generation a query declares is read one way, and never fails the daemon.

A read declares its generation in the query of its request line, and the
daemon reads that query twice: once to answer an early refusal in the
generation asked in, and once at the route. The two readings are one reader,
so a refusal given before the route and the route's own answer are in the same
generation for every spelling the route accepts.

A generation too long to be an integer to Python — more than 4 300 digits,
leading zeros included — is refused by name as it always was
(`generation_unreadable` on a read, the route's own answer elsewhere), never
answered `internal`; and a connection that already carried an answer still
gets one.
"""

from __future__ import annotations

from urllib.parse import quote

import pytest

RULES = [("allow", "example.effect")]
LONG = "0" + "2" * 4400
Q = f"contract_generation={LONG}"


def _ask(generation: int = 2) -> dict[str, object]:
    return {"contract_generation": generation, "capability": "example.effect", "scope": "local"}


#: Each request, and the status and code a daemon of the base answered it with.
HOSTILE = {
    "GET read": ("GET", f"/policy/status?{Q}", None, 400, "generation_unreadable"),
    "GET unknown": ("GET", f"/nowhere?{Q}", None, 404, "operation_unknown"),
    "POST ask": ("POST", f"/decisions?{Q}", _ask(), 200, None),
    "POST unknown": ("POST", f"/nowhere?{Q}", _ask(), 404, "operation_unknown"),
    "DELETE": ("DELETE", f"/decisions?{Q}", None, 404, "operation_unknown"),
}  # fmt: skip


@pytest.mark.parametrize("reused", [False, True], ids=["fresh", "reused"])
@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_a_generation_too_long_for_an_integer_is_refused_by_name(  # type: ignore[no-untyped-def]
    composed, name: str, reused: bool
) -> None:
    session = composed(rules=RULES)
    method, target, body, status, code = HOSTILE[name]
    connection = session.connect()
    try:
        if reused:
            first, _ = session.request("GET", "/whoami", connection=connection)
            assert first == 200
        answered, document = session.request(method, target, body, connection=connection)
    finally:
        connection.close()
    assert answered == status, document
    assert document.get("code") == code, document
    if code is not None:
        # Nothing in the query was read as a generation: a body that declares
        # one is answered in it, and a request with none in the oldest served.
        assert document["contract_generation"] == (2 if body else 1), document


#: Every spelling Python's `int` reads as 2, which the read routes accepted.
SPELLINGS = ["2", "+2", " 2", "2\n", "02", "0_2", chr(0x0662), chr(0xFF12)]


@pytest.mark.parametrize("spelled", SPELLINGS, ids=lambda item: ascii(item))
def test_an_early_refusal_and_the_route_read_one_spelling_alike(composed, spelled: str) -> None:  # type: ignore[no-untyped-def]
    session = composed(rules=RULES)
    query = f"contract_generation={quote(spelled)}"
    status, read = session.request("GET", f"/policy/status?{query}")
    assert status == 200, read
    _, refused = session.request("GET", f"/nowhere?{query}")
    assert refused["code"] == "operation_unknown", refused
    assert refused["contract_generation"] == read["contract_generation"] == 2, (read, refused)
