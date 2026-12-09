# SPDX-License-Identifier: Apache-2.0
"""Every action a workflow uses is named by the full commit it was resolved to.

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
WORKFLOWS = sorted((REPOSITORY / ".github" / "workflows").glob("*.yml"))

USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<ref>\S+)(?:\s+#\s*(?P<note>.*))?$")
PINNED = re.compile(r"(?P<action>[\w.-]+/[\w.-]+)@(?P<sha>[0-9a-f]{40})")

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


def _uses(lines: list[str]) -> list[tuple[int, str, str | None]]:
    found = []
    for number, line in enumerate(lines, 1):
        match = USES.match(line)
        if match:
            found.append((number, match["ref"], match["note"]))
    return found


def _problems(name: str, lines: list[str]) -> list[str]:
    problems = []
    for number, ref, note in _uses(lines):
        where = f"{name}:{number}: {ref}"
        pinned = PINNED.fullmatch(ref)
        if not pinned:
            problems.append(f"{where} is not pinned by a 40-digit commit")
            continue
        release = KNOWN.get((pinned["action"], pinned["sha"]))
        if release is None:
            problems.append(f"{where} is a commit this table does not know")
        elif note is not None and note.strip() != release:
            problems.append(f"{where} comment {note!r} is not the recorded release {release}")
    return problems


def test_every_use_is_pinned_by_a_known_commit() -> None:
    assert WORKFLOWS, "no workflow found"
    total = 0
    problems = []
    for workflow in WORKFLOWS:
        lines = workflow.read_text(encoding="utf-8").splitlines()
        total += len(_uses(lines))
        problems += _problems(workflow.name, lines)
    assert total >= 10, total
    assert problems == [], problems


def test_the_guard_catches_a_tag_and_an_unknown_commit() -> None:
    assert _problems("p.yml", ["      - uses: actions/checkout@v4"])
    assert _problems("p.yml", ["      - uses: actions/checkout@" + "a" * 40])
    assert _problems("p.yml", ["      - uses: actions/checkout@" + "a" * 39])
    wrong = "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v9"
    assert _problems("p.yml", [wrong])
