# SPDX-License-Identifier: Apache-2.0
"""Every action a workflow uses is named by the full commit it was resolved to,
and every container image by its digest.

A tag is a name somebody can move; a commit is not. The workflows and the
composite actions are parsed with a real YAML parser (a test-only dependency)
and the parsed tree is what is checked, so no spelling of a key or a value can
read differently here than it does to the runner. The table below records, for
each action this repository uses, the commit and the release it is. Anything
that is not one of the accepted shapes fails, and so does a file that does not
load, that holds more than one document, or that repeats a key.

The one thing the parser cannot see is a comment, so the trailing `# vX.Y.Z`
on a `uses:` line is read from the text and must be the release the table
records for that commit.

`tests/pin_guard_plants.py` holds the planted files: each must be refused,
except the ones whose label begins CONTROL or LEGIT, which must pass.
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any

import pytest
import yaml
from pin_guard_plants import PLANTS

REPOSITORY = Path(__file__).resolve().parents[1]

#: (action, commit) -> release that commit is.
KNOWN = {
    ("actions/checkout", "11d5960a326750d5838078e36cf38b85af677262"): "v4.4.0",
    ("astral-sh/setup-uv", "d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86"): "v5.4.2",
    ("actions/configure-pages", "45bfe0192ca1faeb007ade9deae92b16b8254a0d"): "v6.0.0",
    ("actions/upload-pages-artifact", "fc324d3547104276b827a68afc52ff2a11cc49c9"): "v5.0.0",
    ("actions/deploy-pages", "368f82528645a54fb793d4d04e342629a3f51346"): "v5.0.1",
    ("actions/upload-artifact", "ea165f8d65b6e75b540449e92b4886f43607fa02"): "v4.6.2",
    ("actions/download-artifact", "d3f86a106a0bac45b974a628896c90dbdf5c8093"): "v4.3.0",
    ("pypa/gh-action-pypi-publish", "dc37677b2e1c63e2034f94d8a5b11f265b73ba33"): "v1.14.2",
}

PINNED = re.compile(r"(?P<action>[\w.-]+/[\w.-]+)(?:/[\w./-]+)?@(?P<sha>[0-9a-f]{40})")
DOCKER = re.compile(r"docker://\S+@sha256:[0-9a-f]{64}")
DIGEST = re.compile(r".+@sha256:[0-9a-f]{64}")
NOTE = re.compile(r"uses:\s*(?P<ref>[^\s#]+)\s+#\s*(?P<note>.*?)\s*$")
GUARDED_KEYS = ("uses", "image", "container")
#: Characters PyYAML (YAML 1.1) reads as line ends and a YAML 1.2 reader does
#: not: a `uses:` can hide behind a comment for one reader and not the other.
AMBIGUOUS_BREAKS = ("\u0085", "\u2028", "\u2029")


def _files(root: Path) -> list[Path]:
    """Workflows in either spelling GitHub accepts, and every composite action.

    Composite actions are found anywhere in the tree, not only under
    `.github/actions`: a local `uses: ./tools/setup` may point at any directory.
    """
    github = root / ".github"
    skipped = {".git", ".venv", ".venv-reduced", "node_modules"}
    actions = [
        path
        for pattern in ("action.yml", "action.yaml")
        for path in root.rglob(pattern)
        if not skipped & set(path.relative_to(root).parts)
    ]
    return sorted({*github.glob("workflows/*.yml"), *github.glob("workflows/*.yaml"), *actions})


class _Strict(yaml.SafeLoader):
    """SafeLoader that refuses a repeated key, which PyYAML would silently resolve."""

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            try:
                repeated = key in seen
            except TypeError as error:
                raise yaml.YAMLError(f"a key that cannot be compared: {key!r}") from error
            if repeated:
                raise yaml.YAMLError(f"duplicate key {key!r}")
            seen.add(key)
        return super().construct_mapping(node, deep)


def _load(text: str) -> Any:
    documents = list(yaml.load_all(text.lstrip("\ufeff"), Loader=_Strict))
    if len(documents) != 1:
        raise yaml.YAMLError(f"{len(documents)} documents, expected exactly one")
    return documents[0]


def _walk(node: Any, path: str = "") -> list[tuple[str, Any, Any]]:
    """Every (path, key, value) of every mapping in the tree."""
    found: list[tuple[str, Any, Any]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            found.append((path, key, value))
            found.extend(_walk(value, f"{path}/{key}"))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            found.extend(_walk(value, f"{path}[{index}]"))
    return found


def _local_target(ref: str, root: Path) -> Path | None:
    target = (root / ref).resolve()
    if root.resolve() not in (target, *target.parents):
        return None
    read = {path.resolve() for path in _files(root)}
    for candidate in (target, target / "action.yml", target / "action.yaml"):
        if candidate.is_file() and candidate in read:
            return candidate
    return None


def _image_problems(where: str, value: Any) -> list[str]:
    if isinstance(value, dict):
        value = value.get("image")
    if not isinstance(value, str):
        return [f"{where}: an image that is not a string: {value!r}"]
    if not DIGEST.fullmatch(value):
        return [f"{where}: image {value} is not pinned by digest"]
    return []


def _problems(name: str, text: str, root: Path = REPOSITORY) -> list[str]:
    if any(character in text for character in AMBIGUOUS_BREAKS):
        return [f"{name}: a line separator that readers of YAML do not agree on"]
    try:
        tree = _load(text)
    except (yaml.YAMLError, ValueError, KeyError, TypeError) as error:
        return [f"{name}: does not load as one YAML document: {error}"]
    problems: list[str] = []
    for path, key, value in _walk(tree):
        where = f"{name}{path}/{key!r}" if not isinstance(key, str) else f"{name}{path}/{key}"
        if not isinstance(key, str):
            if not (path == "" and key is True):  # YAML 1.1 reads a top-level `on` as true
                problems.append(f"{where}: a key that is not a string: {key!r}")
            continue
        folded = unicodedata.normalize("NFKC", key).casefold()
        if folded in GUARDED_KEYS and key != folded:
            problems.append(f"{where}: a spelling of `{folded}` other than the canonical one")
        elif not key.isascii():
            problems.append(f"{where}: a key with characters outside ASCII is not read")
        if key == "uses":
            problems.extend(_uses_problems(where, value, root))
        if key == "container" and path.count("/") == 2 and path.startswith("/jobs"):
            problems.extend(_image_problems(where, value))
        if key == "services" and path.count("/") == 2 and path.startswith("/jobs"):
            if isinstance(value, dict):
                for service, body in value.items():
                    problems.extend(_image_problems(f"{where}/{service}", body))
            else:
                problems.append(f"{where}: services that is not a mapping")
        if key == "using" and path == "/runs" and str(value).lower() == "docker":
            problems.append(f"{where}: a Docker action is not read; use a composite action")
        if key == "image" and path == "/runs" and str(value).lower().startswith("docker://"):
            problems.extend(_image_problems(where, value))
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        match = NOTE.search(line)
        pinned = PINNED.fullmatch(match["ref"]) if match else None
        if match and pinned:
            release = KNOWN.get((pinned["action"], pinned["sha"]))
            if release is not None and match["note"] != release:
                problems.append(
                    f"{name}:{number}: comment {match['note']!r} is not the release {release}"
                )
    return problems


def _uses_problems(where: str, value: Any, root: Path) -> list[str]:
    if not isinstance(value, str):
        return [f"{where}: a `uses` that is not a string: {value!r}"]
    if value.startswith("./"):
        if _local_target(value, root) is None:
            return [f"{where}: {value} names a local action that is not among the files read"]
        return []
    if value.lower().startswith("docker://"):
        return [] if DOCKER.fullmatch(value) else [f"{where}: {value} is not pinned by digest"]
    pinned = PINNED.fullmatch(value)
    if not pinned:
        return [f"{where}: {value} is not pinned by a 40-digit commit"]
    if (pinned["action"], pinned["sha"]) not in KNOWN:
        return [f"{where}: {value} is a commit this table does not know"]
    return []


def _count_uses(text: str) -> int:
    return sum(1 for _, key, _ in _walk(_load(text)) if key == "uses")


def test_every_use_is_pinned_by_a_known_commit_and_every_image_by_digest() -> None:
    files = _files(REPOSITORY)
    assert files, "no workflow found"
    total = 0
    problems: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        problems += _problems(path.name, text)
        if not problems:
            total += _count_uses(text)
    assert problems == [], problems
    assert total >= 10, total


def _plants() -> dict[str, dict[str, str]]:
    return {
        label: {path: "".join(lines) for path, lines in files.items()}
        for label, files in PLANTS.items()
    }


def _verdict(label: str, files: dict[str, str], tmp: Path) -> list[str]:
    for relative, text in files.items():
        target = tmp / ".github" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
    problems: list[str] = []
    for path in _files(tmp):
        raw = path.read_bytes().decode("utf-8")
        problems += _problems(path.name, raw, tmp)
    return problems


@pytest.mark.parametrize("label", sorted(_plants()))
def test_each_planted_file_is_judged_as_expected(label: str, tmp_path: Path) -> None:
    problems = _verdict(label, _plants()[label], tmp_path)
    if label.startswith(("CONTROL", "LEGIT")):
        assert problems == [], f"FAIL a legitimate file was refused: {label}: {problems}"
    else:
        assert problems, f"FAIL not caught: {label}"


def test_a_local_action_must_be_one_of_the_files_read(tmp_path: Path) -> None:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    use = "- uses: ./tools/setup\n"
    assert _problems("p.yml", use, tmp_path), "FAIL a local action that does not exist"
    (tmp_path / "tools" / "setup").mkdir(parents=True)
    action = tmp_path / "tools" / "setup" / "action.yml"
    action.write_text("runs:\n  steps:\n    - uses: actions/checkout@v4\n", encoding="utf-8")
    assert _problems("p.yml", use, tmp_path) == []
    assert _problems(action.name, action.read_text(), tmp_path), "FAIL not read"
    assert action in _files(tmp_path)
    assert _problems("p.yml", "- uses: ./../outside\n", tmp_path)


def test_the_guard_reads_yaml_and_composite_actions(tmp_path: Path) -> None:
    assert "ci.yml" in {path.name for path in _files(REPOSITORY)}
    for relative in (
        "workflows/lint.yaml",
        "workflows/lint.yml",
        "actions/setup/action.yml",
        "actions/a/b/action.yaml",
    ):
        planted = tmp_path / ".github" / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("- uses: actions/checkout@v4\n", encoding="utf-8")
    files = _files(tmp_path)
    assert len(files) == 4, files
    for path in files:
        assert _problems(path.name, path.read_text(encoding="utf-8"), tmp_path), path


def test_a_file_that_does_not_load_or_holds_two_documents_or_repeats_a_key_fails() -> None:
    assert _problems("p.yml", "a: [\n")
    assert _problems("p.yml", "a: 1\n---\nb: 2\n")
    assert _problems("p.yml", "- uses: actions/checkout@v4\n  uses: actions/checkout@v4\n")
    assert _problems("p.yml", "- uses: 1\n")
    assert _problems("p.yml", "jobs:\n  a:\n    container: 7\n")
    assert _problems("p.yml", "jobs:\n  a:\n    container: {image: python:3.12-slim}\n")


def test_the_version_comment_must_be_the_recorded_release() -> None:
    action, sha = next(iter(KNOWN))
    release = KNOWN[(action, sha)]
    assert _problems("p.yml", f"- uses: {action}@{sha} # {release}\n") == []
    assert _problems("p.yml", f"- uses: {action}@{sha}\n") == []
    assert _problems("p.yml", f"- uses: {action}@{sha} # v9.9.9\n")
