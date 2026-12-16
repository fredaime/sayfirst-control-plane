# SPDX-License-Identifier: Apache-2.0
"""The document budget refuses no realistic file and holds the worst one to tens of MB.

`bounded_toml` charges every key, table and container a document defines with
an estimate, from above, of what `tomllib` keeps for it, and refuses the
document past 24 MB of estimate. A valid policy is a few tables and keys of
one or two parts, so even the densest one the 1 048 576-byte cap admits stays
well under it; a document built to make the reader keep as much as it can is
measured here in a child capped at 1 GB.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path

import pytest
from sayfirst_contract import bounded_toml
from sayfirst_control_plane.domain.policy import Policy, parse_policy
from sayfirst_quickstart import launcher as quickstart

REPOSITORY = Path(__file__).resolve().parents[4]
MAX_POLICY_BYTES = 1_048_576


def _densest_valid_policy() -> bytes:
    """As many rules as the size cap admits, each as short as the format allows."""
    head = 'format = 1\n[revision]\nreason = "r"\n'
    pieces, size, index = [head], len(head), 0
    while True:
        rule = (
            f'[[rule]]\nid = "{index}"\ncapability = "a"\nprincipals = ["user:a"]\n'
            'outcome = "deny"\nreason = "r"\n'
        )
        if size + len(rule) > MAX_POLICY_BYTES:
            return "".join(pieces).encode()
        pieces.append(rule)
        size += len(rule)
        index += 1


def test_the_densest_valid_policy_under_the_size_cap_is_accepted() -> None:
    raw = _densest_valid_policy()
    answer = parse_policy(raw)
    assert isinstance(answer, Policy), answer
    assert len(answer.rules) > 10_000


def _documented_toml() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for path in [*REPOSITORY.glob("docs/*.md"), *REPOSITORY.glob("packages/*/README.md")]:
        text = path.read_text(encoding="utf-8")
        for index, block in enumerate(re.findall(r"```toml\n(.*?)```", text, re.DOTALL)):
            found.append((f"{path.relative_to(REPOSITORY)}#{index}", block))
    for path in REPOSITORY.glob("**/pyproject.toml"):
        if ".venv" not in path.parts:
            found.append((str(path.relative_to(REPOSITORY)), path.read_text(encoding="utf-8")))
    return found


def test_every_toml_file_and_example_of_the_repository_is_within_the_bounds(
    tmp_path: Path,
) -> None:
    """The quickstart's policy and configuration, the documented examples, the manifests."""
    documents = [
        ("starter_policy", quickstart.starter_policy("example")),
        (
            "starter_configuration",
            quickstart.starter_configuration(quickstart.layout(str(tmp_path))),
        ),
        *_documented_toml(),
    ]
    read = 0
    for name, document in documents:
        try:
            expected = tomllib.loads(document)
        except tomllib.TOMLDecodeError:
            continue  # an excerpt, not a whole document
        assert bounded_toml.loads(document) == expected, name
        read += 1
    assert read >= 12


def test_the_worst_documents_under_the_size_cap_cost_tens_of_mb(tmp_path: Path) -> None:
    """Each document is as dear as the budget lets it be, padded to the size cap.

    The padding is the dearest content the budget does not charge (two-part
    keys in one inline table, about 26 MB for a whole file of them). Measured
    in a child whose address space is capped at 1 GB, so a budget that let
    the reader run away stops at the cap instead of taking the host's memory.
    """
    resource = pytest.importorskip("resource")
    probe = textwrap.dedent(
        r"""
        import json, time, tracemalloc, tomllib
        from sayfirst_contract.bounded_toml import DocumentCostExceeded, check_keys
        CAP = 1_048_576

        def padded(body):
            room = CAP - len(body.encode()) - len("zz={}\n")
            keys, size = [], 0
            while size + len(f"q{len(keys)}.r=1,") <= room:
                size += len(f"q{len(keys)}.r=1,")
                keys.append(f"q{len(keys)}.r=1")
            return body + "zz={" + ",".join(keys) + "}\n"

        # Each document, and the one piece more of its own kind that passes the budget.
        documents = {
            # Headers of 30 parts: 36 kB each against the budget.
            "deep_headers": (
                "".join(f"[a{i}" + ".a" * 29 + "]\n" for i in range(666)),
                "[z" + ".a" * 29 + "]\n",
            ),
            # Keys of 1000 parts in one table, about 4 MB each to the reader.
            "long_keys": (
                "[t]\n" + "".join(f"b{i}" + ".a" * 999 + " = 1\n" for i in range(4)),
                "z" + ".a" * 999 + " = 1\n",
            ),
            # A table and a two-part key, over and over.
            "tables_and_keys": (
                "".join(f"[a{i}]\nb.c = 1\n" for i in range(9900)),
                "[z]\nb.c = 1\n",
            ),
            # A header of 1000 parts, then two-part keys under it.
            "long_header": (
                "[" + ".".join(["h"] * 1000) + "]\n"
                + "".join(f"x{i}.y = 1\n" for i in range(1324)),
                "z.y = 1\n",
            ),
        }
        measured = {}
        for name, (body, one_more) in documents.items():
            document = padded(body)
            assert len(document.encode()) <= CAP, name
            started = time.perf_counter()
            check_keys(document)
            try:
                check_keys(document + one_more)
                at_budget = False
            except DocumentCostExceeded:
                at_budget = True
            tracemalloc.start()
            tomllib.loads(document)
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            measured[name] = {
                "peak": peak,
                "elapsed": time.perf_counter() - started,
                "at_budget": at_budget,
            }
        print(json.dumps(measured))
        """
    )
    cap = 1_000_000_000

    def capped() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (cap, cap))

    finished = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=300,
        preexec_fn=capped,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
        check=False,
    )
    assert finished.returncode == 0, finished.stderr[-2000:]
    measured = json.loads(finished.stdout)
    print(json.dumps(measured, indent=1))  # shown with -rP: the figures the README states
    for name, result in measured.items():
        assert result["at_budget"], (name, result)
        assert result["peak"] < 60_000_000, (name, result)
        assert result["elapsed"] < 15.0, (name, result)
