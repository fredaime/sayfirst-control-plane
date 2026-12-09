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
#: Forms this lexical reader will not try to read, and refuses instead: a key
#: that matters with no value on its line, an explicit `?` key, and any escape
#: inside a double-quoted scalar (which can spell any character, so any key or
#: value, and can continue onto the next line).
EMPTY_KEY = re.compile(r"(?<![\w-])[\"']?(?P<key>uses|image|container)[\"']?\s*:\s*(?:#.*)?$")
EXPLICIT_KEY = re.compile(r"^\s*(?:-\s+)*\?(?:\s|$)")
DOUBLE_QUOTED = re.compile(r"(?:^\s*(?:-\s+)*|[:,\[{]\s*)\"(?P<body>[^\"\n]*)")
BLOCK_IMAGE = re.compile(r"^\s+[\"']?image[\"']?\s*:\s*[^\s#]")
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
    return [
        (n, line)
        for n, line in enumerate(lines, 1)
        if not line.lstrip("\ufeff").lstrip().startswith("#")
    ]


def _uses(lines: list[str]) -> list[tuple[int, str, str | None]]:
    found = []
    for number, line in _code(lines):
        for match in USES.finditer(line):
            note = line.split("#", 1)[1].strip() if "#" in line[match.end() :] else None
            found.append((number, match["ref"], note))
    return found


def _non_canonical(name: str, lines: list[str]) -> list[str]:
    """The spellings refused rather than read: a reader that cannot be sure fails closed."""
    problems = []
    code = _code(lines)
    for index, (number, line) in enumerate(code):
        if EXPLICIT_KEY.match(line):
            problems.append(f"{name}:{number}: an explicit `?` key is not read")
        for quoted in DOUBLE_QUOTED.finditer(line):
            if "\\" in quoted["body"]:
                problems.append(f"{name}:{number}: an escape in a double-quoted scalar is not read")
        for empty in EMPTY_KEY.finditer(line):
            following = code[index + 1][1] if index + 1 < len(code) else ""
            if empty["key"] == "container" and BLOCK_IMAGE.match(following):
                continue
            problems.append(f"{name}:{number}: `{empty['key']}` has no value on its own line")
    return problems


def _local_target(ref: str, root: Path) -> Path | None:
    target = (root / ref).resolve()
    if root.resolve() not in (target, *target.parents):
        return None
    for candidate in (target, target / "action.yml", target / "action.yaml"):
        if candidate.is_file() and candidate in {path.resolve() for path in _files(root)}:
            return candidate
    return None


def _problems(name: str, lines: list[str], root: Path = REPOSITORY) -> list[str]:
    problems = _non_canonical(name, lines)
    uses = _uses(lines)
    seen = {ref for _, ref, _ in uses}
    for number, line in _code(lines):
        for shaped in SHAPED.findall(line):
            if shaped not in seen:
                problems.append(f"{name}:{number}: {shaped} is a reference this guard did not read")
    for number, ref, note in uses:
        where = f"{name}:{number}: {ref}"
        if ref.startswith("./"):
            if _local_target(ref, root) is None:
                problems.append(f"{where} names a local action that is not among the files read")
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


def test_the_guard_refuses_the_spellings_it_does_not_read() -> None:
    head = ["jobs:", "  a:"]
    plants = {
        "image on the next line": [*head, "    container:", "      python:3.12-slim"],
        "service image on the next line": [
            *head,
            "    services:",
            "      db:",
            "        image:",
            "          postgres:16",
        ],
        "escaped line break in a value": [
            "      - uses:",
            '          "actions/checkout\\',
            '          @v4"',
        ],
        "escaped key and value": ['      - "u\\x73es": "actions/checkout\\x40v4"'],
        "explicit key": ["      - ? uses", '        : "actions/checkout\\x40v4"'],
        "explicit plain key": ["      - ? uses", "        : actions/checkout@v4"],
        "escaped image key": [*head, '    container: {"im\\x61ge": python:3.12-slim}'],
        "explicit image key": [
            *head,
            "    container:",
            "      ? image",
            "      : python:3.12-slim",
        ],
        "folded value": ["      - uses: >-", "          actions/checkout@v4"],
        "folded image": [*head, "    container: >-", "      python:3.12-slim"],
        "image alias": [*head, "    container: *img"],
        "uses alias": ["      - uses: *co"],
        "uses on the next line": ["      - uses:", "          actions/checkout@v4"],
        "flow mapping over lines": [
            "      - {",
            "          uses:",
            "            actions/checkout@v4",
            "        }",
        ],
        "container block without an image line": [
            *head,
            "    container:",
            "      options: --user 0",
        ],
    }
    for label, lines in plants.items():
        assert _problems("p.yml", lines), f"FAIL not caught: {label}"
    accepted = [*head, "    container:", "      image: python:3.12-slim@sha256:" + "a" * 64]
    assert _problems("p.yml", accepted) == []


def test_a_local_action_must_be_one_of_the_files_read(tmp_path: Path) -> None:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    use = ["      - uses: ./tools/setup"]
    assert _problems("p.yml", use, tmp_path), "FAIL a local action that does not exist"
    (tmp_path / "tools" / "setup").mkdir(parents=True)
    action = tmp_path / "tools" / "setup" / "action.yml"
    action.write_text("runs:\n  steps:\n    - uses: actions/checkout@v4\n", encoding="utf-8")
    assert _problems("p.yml", use, tmp_path) == []
    assert _problems(action.name, action.read_text().splitlines(), tmp_path), "FAIL not read"
    assert action in _files(tmp_path)
    assert _problems("p.yml", ["      - uses: ./../outside"], tmp_path)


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
