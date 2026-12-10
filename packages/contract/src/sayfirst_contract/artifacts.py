# SPDX-License-Identifier: Apache-2.0
"""Access to every artefact published as package data."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from functools import cache
from importlib.resources import files
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import Final

DOMAIN_SCHEMAS: Final[tuple[str, ...]] = (
    "decision-ask-request",
    "decision-result",
    "decision-record",
    "grant",
    "grant-signal",
    "policy-status",
    "approval-resolve-request",
    "approval-result",
    "evidence-entry",
    "evidence-entry-writer",
    "evidence-verdict",
    "evidence-page-result",
    "evidence-export-result",
    "status-result",
    "problem-document",
    "principal",
    "peer",
    "delegation",
    "whoami-result",
)
DOMAIN_RECIPES: Final[tuple[str, ...]] = (
    "domain/policy-evaluation-v1.json",
    "domain/evidence-preimage-v1.json",
    "domain/evidence-export-manifest-vectors.json",
)
"""The recipe vectors published beside the schemas (article 13): each is the
one fixture arbiter between two implementations, read from the installed wheel."""
DOMAIN_DOCUMENTS: Final[tuple[str, ...]] = ("domain/recipes/policy-evaluation-v1.md",)
"""The normative recipe texts, published as prose beside their vectors and
digested with them; a document is read, never parsed as a schema."""
DOMAIN_ARTIFACTS: Final[tuple[str, ...]] = (
    "domain/generation.json",
    "domain/problem-codes.json",
    "domain/attributes.json",
    "domain/golden-scenarios.json",
    *(f"domain/schemas/{name}.schema.json" for name in DOMAIN_SCHEMAS),
    *DOMAIN_RECIPES,
)
BINDING_ARTIFACTS: Final[tuple[str, ...]] = ("binding/http-unix-socket/openapi.json",)

FROZEN_GENERATIONS: Final[Mapping[int, str]] = MappingProxyType(
    {
        1: "cbef3413e4e406a096a041118c9bdc3fef71500e1c1f430c714c717c36464033",
    }
)
"""Every earlier generation still published, with the SHA-256 of its `digests.json`.

A generation that is no longer the current one is never regenerated and never
edited: its tree under `_contracts/generations/<n>/` is the tree it was
published as, byte for byte, and this pin is what proves it. The tree's own
`digests.json` pins every other file in it, and this constant pins that file,
so one changed byte anywhere in a frozen tree is a failed check
(`frozen_generation_failures`) rather than a silent change of a meaning a
client of that generation relies on (article 13). Withdrawing a generation is
deleting its directory and its line here, nothing else.

Generation 1 is the tree of release 0.3.3."""

_CONTRACTS: Final[str] = "_contracts"
_GENERATIONS: Final[str] = "generations"


def _root() -> Traversable:
    return files(__package__).joinpath(_CONTRACTS)


@cache
def current_generation() -> int:
    """The generation of the current tree, read from its published marker.

    Read here rather than imported from `generation`, which reads its marker
    through this module. Read once: the marker is a file of the installed
    distribution and does not change while a process runs, and this is asked
    on every read of a schema.
    """
    document = json.loads(_root().joinpath("domain", "generation.json").read_text("utf-8"))
    value = document["contract_generation"]
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("the generation marker does not name an integer generation")
    return value


def generation_root(generation: int | None = None) -> Traversable:
    """The published tree of one generation; the current tree when none is named.

    The current generation is the tree `_contracts/` itself, generated and
    byte-checked by `scripts/build_contract.py`. An earlier one still
    published is its frozen copy. Any other generation is not published by
    this distribution, and asking for it is an error rather than a fallback to
    some other generation's meaning.
    """
    if generation is None or generation == current_generation():
        return _root()
    if generation in FROZEN_GENERATIONS:
        return _root().joinpath(_GENERATIONS, str(generation))
    raise KeyError(f"contract generation {generation!r} is not published by this distribution")


def artifact(*parts: str, generation: int | None = None) -> Traversable:
    """Return one published artefact by its parts below a generation's root."""
    return generation_root(generation).joinpath(*parts)


def load_json(*parts: str, generation: int | None = None) -> object:
    return json.loads(artifact(*parts, generation=generation).read_text(encoding="utf-8"))


def domain_schema(name: str, generation: int | None = None) -> dict[str, object]:
    """One published domain schema, in the generation named, or the current one."""
    if name not in DOMAIN_SCHEMAS:
        raise KeyError(name)
    document = load_json("domain", "schemas", f"{name}.schema.json", generation=generation)
    if not isinstance(document, dict):
        raise ValueError(f"schema {name!r} is not an object")
    return document


def frozen_generation_failures(
    generation: int, contracts: Traversable | None = None
) -> tuple[str, ...]:
    """Every way the frozen tree of `generation` differs from the tree it pins.

    Empty when the tree is intact: its `digests.json` has the pinned digest,
    every file that digest file names has the digest it names, and the tree
    holds no file it does not name. Each failure names the file. `contracts`
    is the contract root to look in, this distribution's own by default.
    """
    pinned = FROZEN_GENERATIONS[generation]
    root = (contracts or _root()).joinpath(_GENERATIONS, str(generation))
    failures: list[str] = []
    digest_file = root.joinpath("digests.json")
    raw = digest_file.read_bytes()
    if hashlib.sha256(raw).hexdigest() != pinned:
        failures.append("digests.json")
    listed = json.loads(raw)["artifacts"]
    for relative, expected in sorted(listed.items()):
        target = root.joinpath(*relative.split("/"))
        if not target.is_file():
            failures.append(f"{relative} (missing)")
        elif hashlib.sha256(target.read_bytes()).hexdigest() != expected:
            failures.append(relative)
    present = set(_files_below(root))
    failures.extend(
        f"{relative} (not pinned)" for relative in sorted(present - {*listed, "digests.json"})
    )
    return tuple(failures)


def frozen_generation_files(generation: int) -> tuple[str, ...]:
    """The files of one frozen tree, relative to the contract root."""
    root = _root().joinpath(_GENERATIONS, str(generation))
    return tuple(
        sorted(f"{_GENERATIONS}/{generation}/{relative}" for relative in _files_below(root))
    )


def _files_below(root: Traversable, prefix: str = "") -> list[str]:
    found: list[str] = []
    for item in root.iterdir():
        relative = f"{prefix}{item.name}"
        if item.is_dir():
            if item.name != "__pycache__":
                found.extend(_files_below(item, f"{relative}/"))
        elif item.is_file():
            found.append(relative)
    return found
