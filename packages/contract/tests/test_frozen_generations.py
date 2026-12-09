# SPDX-License-Identifier: Apache-2.0
"""Article 13: an earlier generation is the tree it was published as, byte for byte.

A server accepts every generation whose deprecation window has not expired, so
a generation that is no longer current is still a contract a client relies
on. Its tree is copied once and never regenerated; a pinned digest proves it
has not moved, and these tests prove the pin is held and is not vacuous.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest
from sayfirst_contract.artifacts import (
    DOMAIN_ARTIFACTS,
    DOMAIN_SCHEMAS,
    FROZEN_GENERATIONS,
    artifact,
    current_generation,
    domain_schema,
    frozen_generation_failures,
    frozen_generation_files,
    generation_root,
    load_json,
)

#: The SHA-256 of `digests.json` as release 0.3.3 published it, the last
#: release in which generation 1 was the current generation.
RELEASE_0_3_3_DIGESTS = "cbef3413e4e406a096a041118c9bdc3fef71500e1c1f430c714c717c36464033"


def _contracts() -> Path:
    return Path(str(artifact()))


def test_generation_one_is_pinned_to_the_tree_of_release_0_3_3() -> None:
    assert FROZEN_GENERATIONS[1] == RELEASE_0_3_3_DIGESTS


@pytest.mark.parametrize("generation", sorted(FROZEN_GENERATIONS))
def test_every_frozen_tree_is_the_tree_it_pins(generation: int) -> None:
    assert frozen_generation_failures(generation) == ()
    marker = load_json("domain", "generation.json", generation=generation)
    assert isinstance(marker, dict)
    assert marker["contract_generation"] == generation


@pytest.mark.parametrize("generation", sorted(FROZEN_GENERATIONS))
def test_every_frozen_tree_holds_every_artefact_a_generation_publishes(generation: int) -> None:
    root = Path(str(generation_root(generation)))
    for relative in (*DOMAIN_ARTIFACTS, "binding/http-unix-socket/openapi.json", "digests.json"):
        assert (root / relative).is_file(), relative
    assert len(frozen_generation_files(generation)) == 29


def _planted_copy(tmp_path: Path) -> Path:
    target = tmp_path / "_contracts"
    shutil.copytree(_contracts(), target)
    return target


def test_the_frozen_guard_catches_one_changed_byte(tmp_path: Path) -> None:
    contracts = _planted_copy(tmp_path)
    schema = contracts / "generations" / "1" / "domain" / "schemas"
    target = schema / "decision-ask-request.schema.json"
    target.write_bytes(target.read_bytes().replace(b'"maxLength": 128', b'"maxLength": 129', 1))
    assert frozen_generation_failures(1, contracts) == (
        "domain/schemas/decision-ask-request.schema.json",
    )


def test_the_frozen_guard_catches_a_rehashed_tree(tmp_path: Path) -> None:
    """A change whose digest file was regenerated to match is still a change."""
    contracts = _planted_copy(tmp_path)
    root = contracts / "generations" / "1"
    target = root / "domain" / "schemas" / "approval-resolve-request.schema.json"
    target.write_bytes(target.read_bytes().replace(b'"maxLength": 1024', b'"maxLength": 1025', 1))
    digests = json.loads((root / "digests.json").read_text(encoding="utf-8"))
    digests["artifacts"]["domain/schemas/approval-resolve-request.schema.json"] = hashlib.sha256(
        target.read_bytes()
    ).hexdigest()
    (root / "digests.json").write_text(json.dumps(digests, indent=2), encoding="utf-8")
    assert frozen_generation_failures(1, contracts) == ("digests.json",)


def test_the_frozen_guard_catches_a_planted_file(tmp_path: Path) -> None:
    contracts = _planted_copy(tmp_path)
    (contracts / "generations" / "1" / "domain" / "planted.json").write_text("{}\n")
    assert frozen_generation_failures(1, contracts) == ("domain/planted.json (not pinned)",)


def test_the_frozen_guard_catches_a_missing_file(tmp_path: Path) -> None:
    contracts = _planted_copy(tmp_path)
    (contracts / "generations" / "1" / "domain" / "attributes.json").unlink()
    assert frozen_generation_failures(1, contracts) == ("domain/attributes.json (missing)",)


@pytest.mark.parametrize("name", DOMAIN_SCHEMAS)
def test_each_generation_reads_its_own_tree(name: str) -> None:
    current = current_generation()
    assert domain_schema(name) == domain_schema(name, current)
    assert domain_schema(name, current) == json.loads(
        (_contracts() / "domain" / "schemas" / f"{name}.schema.json").read_text(encoding="utf-8")
    )
    for generation in FROZEN_GENERATIONS:
        if generation == current:
            continue
        frozen = _contracts() / "generations" / str(generation) / "domain" / "schemas"
        assert domain_schema(name, generation) == json.loads(
            (frozen / f"{name}.schema.json").read_text(encoding="utf-8")
        )


def test_a_generation_this_distribution_does_not_publish_is_not_read() -> None:
    unpublished = max(current_generation(), *FROZEN_GENERATIONS) + 1
    with pytest.raises(KeyError, match="not published"):
        domain_schema("decision-ask-request", unpublished)
    with pytest.raises(KeyError, match="not published"):
        generation_root(0)
