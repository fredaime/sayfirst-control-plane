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
    unpublished_generation_trees,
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


def test_the_frozen_guard_catches_a_pinned_file_replaced_by_a_link_to_the_same_bytes(
    tmp_path: Path,
) -> None:
    """The tree is its bytes under its names: a link makes them depend on another file."""
    contracts = _planted_copy(tmp_path)
    target = contracts / "generations" / "1" / "domain" / "attributes.json"
    elsewhere = tmp_path / "attributes.json"
    elsewhere.write_bytes(target.read_bytes())
    target.unlink()
    target.symlink_to(elsewhere)
    assert frozen_generation_failures(1, contracts) == (
        "domain/attributes.json (a link, not a regular file)",
    )


def test_the_frozen_guard_catches_a_directory_replaced_by_a_link(tmp_path: Path) -> None:
    contracts = _planted_copy(tmp_path)
    recipes = contracts / "generations" / "1" / "domain" / "recipes"
    elsewhere = tmp_path / "recipes"
    shutil.move(recipes, elsewhere)
    recipes.symlink_to(elsewhere, target_is_directory=True)
    failures = frozen_generation_failures(1, contracts)
    assert "domain/recipes (a link, not a regular file)" in failures
    assert any(item.startswith("domain/recipes/policy-evaluation-v1.md (") for item in failures)


def test_the_frozen_guard_catches_a_dangling_link(tmp_path: Path) -> None:
    contracts = _planted_copy(tmp_path)
    (contracts / "generations" / "1" / "domain" / "gone.json").symlink_to(tmp_path / "nowhere")
    assert frozen_generation_failures(1, contracts) == (
        "domain/gone.json (a link, not a regular file)",
    )


def test_the_frozen_guard_catches_a_cache_directory(tmp_path: Path) -> None:
    contracts = _planted_copy(tmp_path)
    cache = contracts / "generations" / "1" / "domain" / "__pycache__"
    cache.mkdir()
    (cache / "planted.cpython-313.pyc").write_bytes(b"")
    assert frozen_generation_failures(1, contracts) == ("domain/__pycache__/ (not pinned)",)


def test_the_frozen_guard_names_a_missing_digest_file_without_raising(tmp_path: Path) -> None:
    contracts = _planted_copy(tmp_path)
    (contracts / "generations" / "1" / "digests.json").unlink()
    failures = frozen_generation_failures(1, contracts)
    assert failures[0] == "digests.json (missing)"


def test_the_frozen_guard_names_an_unreadable_digest_file_without_raising(tmp_path: Path) -> None:
    contracts = _planted_copy(tmp_path)
    (contracts / "generations" / "1" / "digests.json").write_text("{", encoding="utf-8")
    assert frozen_generation_failures(1, contracts)[:2] == (
        "digests.json",
        "digests.json (unreadable)",
    )


def test_a_tree_beside_the_frozen_ones_is_named(tmp_path: Path) -> None:
    contracts = _planted_copy(tmp_path)
    generations = contracts / "generations"
    shutil.copytree(generations / "1", generations / "3")
    (generations / "1.0").mkdir()
    (generations / "notes.txt").write_text("planted\n", encoding="utf-8")
    assert unpublished_generation_trees(contracts) == (
        "generations/1.0 (not a frozen generation)",
        "generations/3 (not a frozen generation)",
        "generations/notes.txt (not a frozen generation)",
    )
    assert unpublished_generation_trees() == ()


def test_the_build_check_names_each_failure_and_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`build_contract.py --check` alone sees all of the above, by name, with no traceback."""
    import importlib.util
    import sys

    import sayfirst_contract.artifacts as artifacts

    script = Path(__file__).parents[1] / "scripts" / "build_contract.py"
    spec = importlib.util.spec_from_file_location("build_contract_under_test", script)
    assert spec is not None and spec.loader is not None
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)

    contracts = _planted_copy(tmp_path)
    generations = contracts / "generations"
    (generations / "3").mkdir()
    (generations / "1" / "digests.json").unlink()
    monkeypatch.setattr(artifacts, "_root", lambda: contracts)
    monkeypatch.setattr(sys, "argv", ["build_contract.py", "--check"])
    assert build.main() == 1
    printed = capsys.readouterr().err
    assert "frozen generation differs from its pin: generations/3 (not a frozen generation)" in (
        printed
    )
    assert "generations/1/digests.json (missing)" in printed
    assert "Traceback" not in printed


@pytest.mark.parametrize("unreadable", ["domain/attributes.json", "digests.json"])
def test_the_frozen_guard_names_a_file_it_cannot_read_without_raising(
    tmp_path: Path, unreadable: str
) -> None:
    import os

    if os.geteuid() == 0:
        pytest.skip("root reads a file whatever its mode")
    contracts = _planted_copy(tmp_path)
    target = contracts / "generations" / "1" / unreadable
    target.chmod(0)
    try:
        failures = frozen_generation_failures(1, contracts)
    finally:
        target.chmod(0o644)
    assert f"{unreadable} (unreadable)" in failures, failures
