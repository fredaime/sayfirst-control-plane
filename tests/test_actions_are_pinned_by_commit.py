# SPDX-License-Identifier: Apache-2.0
"""Every action a workflow uses is named by the full commit it was resolved to,
and every container image by its digest.

A tag is a name somebody can move; a commit is not. The table below records,
for each action this repository uses, the commit and the release it is. A
`uses:` line that carries anything but forty hexadecimal digits, or a commit
the table does not know, or a commit whose recorded release is not the one the
trailing comment states, fails here.
"""

from __future__ import annotations

import re
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]


def _files(root: Path) -> list[Path]:
    """Workflows in either spelling GitHub accepts, and composite actions."""
    github = root / ".github"
    return sorted(
        [
            *github.glob("workflows/*.yml"),
            *github.glob("workflows/*.yaml"),
            *github.glob("actions/**/action.yml"),
            *github.glob("actions/**/action.yaml"),
        ]
    )


WORKFLOWS = _files(REPOSITORY)

#: A `uses` key in any spelling YAML allows: bare, quoted, spaced before the
#: colon, or inside a flow mapping. PyYAML is not in the test environment, so
#: the reading is lexical, and the shape check in `_problems` cross-checks it.
USES = re.compile(r"(?<![\w-])[\"']?uses[\"']?\s*:\s*[\"']?(?P<ref>[^\s\"',}#]+)")
#: Anything shaped like an action reference, wherever it sits on a line.
SHAPED = re.compile(r"(?<![\w./-])(?:[\w.-]+/[\w.-]+(?:/[\w./-]+)?|docker://\S+?)@[^\s\"',}#]+")
PINNED = re.compile(r"(?P<action>[\w.-]+/[\w.-]+)@(?P<sha>[0-9a-f]{40})")
#: The value of an `image:` or `container:` key given as a scalar.
IMAGE = re.compile(r"(?<![\w-])[\"']?(?:image|container)[\"']?\s*:\s*[\"']?(?P<ref>[^\s\"',}#{]+)")
DIGEST = re.compile(r".+@sha256:[0-9a-f]{64}")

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


def _code(lines: list[str]) -> list[tuple[int, str]]:
    return [(n, line) for n, line in enumerate(lines, 1) if not line.lstrip().startswith("#")]


def _uses(lines: list[str]) -> list[tuple[int, str, str | None]]:
    found = []
    for number, line in _code(lines):
        for match in USES.finditer(line):
            note = line.split("#", 1)[1].strip() if "#" in line[match.end() :] else None
            found.append((number, match["ref"], note))
    return found


def _problems(name: str, lines: list[str]) -> list[str]:
    problems = []
    uses = _uses(lines)
    seen = {ref for _, ref, _ in uses}
    for number, line in _code(lines):
        for shaped in SHAPED.findall(line):
            if shaped not in seen:
                problems.append(f"{name}:{number}: {shaped} is a reference this guard did not read")
    for number, ref, note in uses:
        where = f"{name}:{number}: {ref}"
        if ref.startswith("./"):
            continue
        pinned = PINNED.fullmatch(ref)
        if not pinned:
            problems.append(f"{where} is not pinned by a 40-digit commit")
            continue
        release = KNOWN.get((pinned["action"], pinned["sha"]))
        if release is None:
            problems.append(f"{where} is a commit this table does not know")
        elif note is not None and note != release:
            problems.append(f"{where} comment {note!r} is not the recorded release {release}")
    for number, line in _code(lines):
        for match in IMAGE.finditer(line):
            if not DIGEST.fullmatch(match["ref"]):
                problems.append(f"{name}:{number}: image {match['ref']} is not pinned by digest")
    return problems


def _read() -> tuple[int, list[str]]:
    total = 0
    problems: list[str] = []
    for workflow in WORKFLOWS:
        lines = workflow.read_text(encoding="utf-8").splitlines()
        total += len(_uses(lines))
        problems += _problems(workflow.name, lines)
    return total, problems


def test_every_use_is_pinned_by_a_known_commit_and_every_image_by_digest() -> None:
    assert WORKFLOWS, "no workflow found"
    total, problems = _read()
    assert total >= 10, total
    assert problems == [], problems


_SHA = "11d5960a326750d5838078e36cf38b85af677262"


def test_the_guard_catches_every_planted_form() -> None:
    plants = {
        "tag": "      - uses: actions/checkout@v4",
        "unknown commit": "      - uses: actions/checkout@" + "a" * 40,
        "short": "      - uses: actions/checkout@" + "a" * 39,
        "flow mapping": "      - {uses: actions/checkout@v4}",
        "quoted key": '      - "uses": actions/checkout@v4',
        "spaced colon": "      - uses : actions/checkout@v4",
        "quoted value": "      - uses: 'actions/checkout@v4'",
        "wrong comment": f"      - uses: actions/checkout@{_SHA} # v9",
        "image by tag": "    container: python:3.12-slim",
        "image mapping by tag": "      image: postgres:16",
        "image digest truncated": "    container: python:3.12-slim@sha256:" + "a" * 63,
        "image removed digest": "    image: 'python:3.12-slim'",
    }
    for label, line in plants.items():
        assert _problems("p.yml", [line]), f"FAIL not caught: {label}"
    assert _problems("p.yml", ["    container: python:3.12-slim@sha256:" + "a" * 64]) == []
    assert _problems("p.yml", ["      # - uses: actions/checkout@v4"]) == []


def test_the_guard_reads_yaml_and_composite_actions(tmp_path: Path) -> None:
    assert "ci.yml" in {path.name for path in WORKFLOWS}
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
        assert _problems(path.name, path.read_text(encoding="utf-8").splitlines()), path
