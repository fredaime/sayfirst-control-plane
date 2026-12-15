# SPDX-License-Identifier: Apache-2.0
"""The kit reads every published `pattern` as ECMA-262 does, behind a `$ref` too.

A schema reached through `$ref` declares its own `$schema`, and `jsonschema`
picks the validator class for it from that declaration: the base 2020-12 class,
which hands `pattern` to Python's `re.search`. Python's `$` matches before a
final line feed and ECMA-262's does not, so the kit would accept there what the
daemon refuses, and a differential between the two would see nothing wrong
with the kit.
"""

from __future__ import annotations

import pytest
from sayfirst_contract.artifacts import DOMAIN_SCHEMAS, domain_schema
from sayfirst_testing.schemas import _validator, document_is_valid, published_validator_class


def _ask(**delegation: object) -> dict[str, object]:
    return {
        "contract_generation": 2,
        "capability": "example.effect",
        "delegation": delegation,
    }


@pytest.mark.parametrize("member", ["kind", "via", "name"])
def test_a_final_line_feed_behind_a_reference_is_refused(member: str) -> None:
    link = {"kind": "sudo", "via": "scheduler", "name": "alice", "uid": 1000}
    link[member] = "QZXV\n"
    clean = dict(link, **{member: "QZXV"})
    assert document_is_valid(_ask(chain=[clean]), "decision-ask-request", 2)
    assert not document_is_valid(_ask(chain=[link]), "decision-ask-request", 2)


def test_every_schema_a_reference_reaches_is_read_by_the_published_class() -> None:
    published = published_validator_class()
    for generation in (1, 2):
        for name in DOMAIN_SCHEMAS:
            validator = _validator(name, generation)
            assert isinstance(validator, published), (name, generation)
            for target in DOMAIN_SCHEMAS:
                evolved = validator.evolve(schema=domain_schema(target, generation))
                assert isinstance(evolved, published), (name, target, generation)
