# SPDX-License-Identifier: Apache-2.0
"""Article 13: generation 2 refuses invisible characters in what a request names.

Generation 1 bounded `correlation`, `reason` and the strings of a declared
delegation by their length alone, so a control character, a bidirectional
override or a lone surrogate travelled from a request into a record and back
out to a reader. Generation 2 publishes a pattern on each of them, on the
REQUEST schemas only: what is already written stays readable, so no reader of
a record, a page or a bundle is tightened.

Generation 1 is not changed in the same release. Its tree is frozen
(`test_frozen_generations.py`) and a request of generation 1 still carries
these characters through; this file holds both halves.
"""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path

import pytest
from sayfirst_contract.artifacts import (
    FROZEN_GENERATIONS,
    artifact,
    domain_schema,
    load_json,
)
from sayfirst_contract.generation import (
    CONTRACT_GENERATION,
    SUPPORTED_GENERATIONS,
    load_generation_marker,
)
from sayfirst_contract.golden import load_scenarios
from sayfirst_testing.schemas import document_is_valid

#: The visible ASCII range, and nothing else: an identifier, not prose.
CORRELATION_PATTERN = "^[!-~]*$"
#: Every C0 control (TAB, CR and LF included), DEL, every C1 control, the
#: Arabic letter mark, the two directional marks, the five embeddings and
#: overrides and the two separators beside them, the four isolates and the six
#: deprecated format characters after them (U+206A to U+206F), and the
#: surrogate range — which a string holds only as a lone surrogate. Not U+200C
#: nor U+200D: Persian, the Indic scripts and emoji need them.
REFUSED_PATTERN = (
    "^[^\\u0000-\\u001f\\u007f-\\u009f\\u061c\\u200e\\u200f"
    "\\u2028-\\u202e\\u2066-\\u206f\\ud800-\\udfff]*$"
)

#: One character, or one short run, per kind of thing generation 2 refuses.
VECTORS: dict[str, str] = {
    "esc": "\x1b[31m",
    "csi_c1": "\x9b31m",
    "nul": "\x00",
    "tab": "\t",
    "cr": "\r",
    "lf_inside": "\n",
    "lf_final": "\n",
    "del": "\x7f",
    "u061c": "\u061c",
    "u200e": "\u200e",
    "u202e": "\u202e",
    "u2066": "\u2066",
    "u206a": "\u206a",
    "u206f": "\u206f",
    "u2028": "\u2028",
    "u2029": "\u2029",
    "lone_surrogate": "\ud800",
}

#: A marker no message of the contract spells, so a reflected value is seen.
MARK = "QZXV"


def hostile(name: str) -> str:
    """The value a vector is carried in: the marker around it, or before it."""
    if name == "lf_final":
        return MARK + VECTORS[name]
    return MARK + VECTORS[name] + MARK


def _vector_params() -> list[object]:
    return list(VECTORS)


def _ask(generation: int, **members: object) -> dict[str, object]:
    return {"contract_generation": generation, "capability": "example.effect", **members}


def _resolution(generation: int, **members: object) -> dict[str, object]:
    return {
        "contract_generation": generation,
        "scope": "local",
        "approval_ref": "approval-1",
        "resolution": "approve",
        **members,
    }


def _delegated(generation: int, member: str, value: str) -> dict[str, object]:
    link: dict[str, object] = {"kind": "user", "name": "alice", "uid": 1000, "via": "scheduler"}
    if member == "status":
        return _ask(generation, delegation={"status": value, "chain": [link]})
    link[member] = value
    return _ask(generation, delegation={"chain": [link]})


def test_generation_two_is_current_and_deprecates_generation_one_in_0_4_0() -> None:
    marker = load_generation_marker()
    assert marker.contract_generation == 2 == CONTRACT_GENERATION
    assert [
        (item.contract_generation, item.deprecated_in_release)
        for item in marker.deprecated_generations
    ] == [(1, "0.4.0")]
    assert SUPPORTED_GENERATIONS == (2, 1)
    assert set(FROZEN_GENERATIONS) == {1}


def test_the_request_patterns_are_the_ones_decided() -> None:
    ask = domain_schema("decision-ask-request")["properties"]
    assert ask["correlation"]["pattern"] == CORRELATION_PATTERN
    assert ask["correlation"]["maxLength"] == 128
    resolve = domain_schema("approval-resolve-request")["properties"]
    assert resolve["reason"]["pattern"] == REFUSED_PATTERN
    assert resolve["reason"]["maxLength"] == 1024
    delegation = domain_schema("delegation")["properties"]
    link = delegation["chain"]["items"]["properties"]
    for member in ("kind", "via", "name"):
        assert link[member]["pattern"] == REFUSED_PATTERN, member
    status = delegation["status"]
    assert status["maxLength"] == status["x-max-bytes"] == 64
    assert status["pattern"] == REFUSED_PATTERN


def test_generation_one_keeps_its_requests_as_published() -> None:
    assert "pattern" not in domain_schema("decision-ask-request", 1)["properties"]["correlation"]
    assert "pattern" not in domain_schema("approval-resolve-request", 1)["properties"]["reason"]
    link = domain_schema("delegation", 1)["properties"]["chain"]["items"]["properties"]
    assert not any("pattern" in link[member] for member in ("kind", "via", "name"))
    assert "maxLength" not in domain_schema("delegation", 1)["properties"]["status"]
    assert "pattern" not in domain_schema("delegation", 1)["properties"]["status"]


def _strings_named(value: object, names: set[str]):  # type: ignore[no-untyped-def]
    if isinstance(value, dict):
        for key, item in value.items():
            if key in names and isinstance(item, dict):
                yield key, item
            yield from _strings_named(item, names)
    elif isinstance(value, list):
        for item in value:
            yield from _strings_named(item, names)


@pytest.mark.parametrize(
    "name",
    [
        "decision-record",
        "decision-result",
        "approval-result",
        "evidence-entry",
        "evidence-entry-writer",
        "evidence-page-result",
        "evidence-export-result",
    ],
)
def test_no_reader_of_what_is_already_written_is_tightened(name: str) -> None:
    """A record of generation 1 carrying these characters stays readable in generation 2."""
    members = {"correlation", "reason", "resolution_reason"}
    current = list(_strings_named(domain_schema(name), members))
    frozen = list(_strings_named(domain_schema(name, 1), members))
    assert current == frozen
    assert not any("pattern" in schema for _, schema in current)


@pytest.mark.parametrize("vector", _vector_params())
def test_generation_two_refuses_each_vector_in_every_member(vector: str) -> None:
    value = hostile(vector)
    for document, schema in (
        (_ask(2, correlation=value), "decision-ask-request"),
        (_resolution(2, reason=value), "approval-resolve-request"),
        (_delegated(2, "kind", value), "decision-ask-request"),
        (_delegated(2, "via", value), "decision-ask-request"),
        (_delegated(2, "name", value), "decision-ask-request"),
        (_delegated(2, "status", value), "decision-ask-request"),
    ):
        assert not document_is_valid(document, schema, 2), (vector, document)


@pytest.mark.parametrize("vector", list(VECTORS))
def test_generation_one_accepts_each_vector_as_it_did(vector: str) -> None:
    value = hostile(vector)
    assert document_is_valid(_ask(1, correlation=value), "decision-ask-request", 1)
    assert document_is_valid(_resolution(1, reason=value), "approval-resolve-request", 1)
    assert document_is_valid(_delegated(1, "status", value), "decision-ask-request", 1)
    for member in ("kind", "via", "name"):
        # A lone surrogate has no UTF-8 form, so generation 1's byte bound
        # already refused it in a delegation, and still does.
        expected = vector != "lone_surrogate"
        assert document_is_valid(_delegated(1, member, value), "decision-ask-request", 1) is (
            expected
        ), (vector, member)


@pytest.mark.parametrize(
    "value",
    ["sayfirst-verify:4b0f6c1e-3f1d-4a5e-9a59-7d3c2f1e0b9a", "", "a" * 128, "x!~"],
)
def test_an_identifier_is_still_a_correlation(value: str) -> None:
    assert document_is_valid(_ask(2, correlation=value), "decision-ask-request", 2)


@pytest.mark.parametrize("value", ["café", "two words", "שלום"])
def test_a_correlation_outside_visible_ascii_is_refused(value: str) -> None:
    assert not document_is_valid(_ask(2, correlation=value), "decision-ask-request", 2)
    assert document_is_valid(_ask(1, correlation=value), "decision-ask-request", 1)


@pytest.mark.parametrize(
    "value",
    [
        "approved after review",
        "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",  # Persian, with U+200C
        "\U0001f468\u200d\U0001f4bb",  # an emoji sequence joined by U+200D
        "\u0928\u092e\u0938\u094d\u200d\u0924\u0947",
        "café",
    ],
)
def test_prose_in_any_script_is_still_a_reason(value: str) -> None:
    assert document_is_valid(_resolution(2, reason=value), "approval-resolve-request", 2)


def test_the_delegation_status_is_bounded() -> None:
    document = _ask(
        2,
        delegation={
            "status": "d" * 65,
            "chain": [{"kind": "user", "name": None, "uid": None, "via": "scheduler"}],
        },
    )
    assert not document_is_valid(document, "decision-ask-request", 2)
    document["delegation"]["status"] = "declared"  # type: ignore[index]
    assert document_is_valid(document, "decision-ask-request", 2)


def test_generation_two_scenarios_script_a_refused_correlation() -> None:
    current = load_scenarios()
    scenario = current["correlation_refused"]
    assert scenario.generation == 2
    assert scenario.binds_server()
    assert scenario.expect.members() == {"result": "refused", "problem": "request_malformed"}
    assert scenario.ask.correlation is not None
    assert not document_is_valid(
        _ask(2, scope="local", correlation=scenario.ask.correlation), "decision-ask-request", 2
    )
    assert "correlation_refused" not in load_scenarios(generation=1)


def test_generation_two_scenarios_script_a_refused_reason() -> None:
    scenario = load_scenarios()["reason_refused"]
    assert scenario.generation == 2
    assert scenario.binds_server() and scenario.binds_client()
    assert scenario.expect.members() == {"outcome": "suspend", "reason": "policy_requires_review"}
    assert scenario.then is not None and scenario.then.reason is not None
    # Nothing is applied: the wait is still pending after the refused act.
    assert scenario.then.expect_state == "pending"
    assert scenario.then.expect_resolution == {
        "result": "refused",
        "problem": "request_malformed",
    }
    reason = scenario.then.reason
    assert not document_is_valid(_resolution(2, reason=reason), "approval-resolve-request", 2)
    assert document_is_valid(_resolution(1, reason=reason), "approval-resolve-request", 1)
    assert "reason_refused" not in load_scenarios(generation=1)


def test_generation_two_scenarios_script_a_refused_delegation() -> None:
    scenario = load_scenarios()["delegation_refused"]
    assert scenario.generation == 2
    assert scenario.binds_server() and scenario.binds_client()
    assert scenario.expect.members() == {"result": "refused", "problem": "request_malformed"}
    assert scenario.ask.delegation is not None
    asked = scenario.ask.to_document(2)
    assert asked["delegation"] == scenario.raw["ask"]["delegation"]  # type: ignore[index]
    assert not document_is_valid(asked, "decision-ask-request", 2)
    assert document_is_valid(scenario.ask.to_document(1), "decision-ask-request", 1)
    assert "delegation_refused" not in load_scenarios(generation=1)


def test_every_current_artefact_names_generation_two() -> None:
    for relative in (
        "domain/problem-codes.json",
        "domain/attributes.json",
        "domain/golden-scenarios.json",
        "digests.json",
    ):
        document = load_json(*relative.split("/"))
        assert isinstance(document, dict)
        assert document.get("x-contract-generation") == 2, relative
    for name in ("decision-ask-request", "evidence-page-result", "whoami-result"):
        assert domain_schema(name)["x-contract-generation"] == 2
    for name in ("evidence-page-result", "evidence-export-result"):
        assert domain_schema(name)["properties"]["contract_version"]["const"] == "2"
        assert domain_schema(name, 1)["properties"]["contract_version"]["const"] == "1"
    binding = load_json("binding", "http-unix-socket", "openapi.json")
    assert binding["info"]["x-contract-generation"] == 2  # type: ignore[index]
    assert binding["info"]["version"] == "0.4.0"  # type: ignore[index]


def _invisible(text: str) -> list[tuple[int, str]]:
    return [
        (index, f"U+{ord(character):04X}")
        for index, character in enumerate(text)
        if character != "\n"
        and (
            unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp", "Co", "Cn"}
            or character == "\ufeff"
        )
    ]


def test_no_published_artefact_carries_a_raw_invisible_character() -> None:
    """Every pattern is spelled in `\\u` escapes; a raw character would be invisible to review."""
    root = Path(str(artifact()))
    checked = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        found = _invisible(path.read_bytes().decode("utf-8"))
        assert found == [], (path.relative_to(root).as_posix(), found[:5])
        checked += 1
    readme = Path(__file__).resolve().parents[1] / "README.md"
    assert _invisible(readme.read_text(encoding="utf-8")) == []
    assert checked >= 58


def test_the_patterns_are_written_as_escapes() -> None:
    for name in ("decision-ask-request", "approval-resolve-request", "delegation"):
        raw = artifact("domain", "schemas", f"{name}.schema.json").read_text(encoding="utf-8")
        if name != "decision-ask-request":
            assert "\\\\u0000-\\\\u001f" in raw, name
        json.loads(raw)
