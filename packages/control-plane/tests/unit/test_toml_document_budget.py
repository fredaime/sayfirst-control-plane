# SPDX-License-Identifier: Apache-2.0
"""The document budget refuses no valid policy and holds the reader to the bound it states.

`bounded_toml` charges every header, line key, long inline key, inline table
and array a document defines with an estimate of what `tomllib` keeps for it,
and refuses the document past 24 MB of estimate. A valid policy is a few
tables and keys of one or two parts, so even the densest one the
1 048 576-byte cap admits stays well under it. What the budget does not
charge (short inline keys, one-part keys, values) still costs the reader
memory: the dearest 1 MB documents found are measured here, each in a child
whose address space is capped, so a regression stops at the cap instead of
taking the host's memory.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import string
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
NAMES = tuple(
    "".join(letters)
    for letters in itertools.product(string.ascii_letters + string.digits + "_-", repeat=3)
)


def _densest_valid_policy() -> bytes:
    """As many rules as the size cap admits, each as short as the format allows.

    No blanks, and identifiers of one to three letters or digits.
    """
    alphabet = string.ascii_lowercase + string.digits
    identifiers = ["".join(t) for n in (1, 2, 3) for t in itertools.product(alphabet, repeat=n)]
    head = 'format=1\nrevision.reason="r"\n'
    pieces, size, index = [head], len(head), 0
    while True:
        rule = (
            f'[[rule]]\nid="{identifiers[index]}"\ncapability="a"\nprincipals=["user:a"]\n'
            'outcome="deny"\nreason="r"\n'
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
    assert len(answer.rules) == 12_961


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


def test_the_documents_at_the_budget_cost_the_reader_tens_of_mb(tmp_path: Path) -> None:
    """Each document is as dear as the budget lets it be, padded to the size cap.

    The padding is two-part keys with integer values in one inline table,
    which the budget does not charge (about 26 MB for a whole file of them).
    The time allowed is wide: the work takes about 2 s on an idle host, and
    the assertion is about memory, not speed.
    """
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
    measured = _run_capped(probe, cap=1_000_000_000)
    print(json.dumps(measured, indent=1))  # shown with -rP: the figures the README states
    for name, result in measured.items():
        assert result["at_budget"], (name, result)
        assert result["peak"] < 60_000_000, (name, result)
        assert result["elapsed"] < 120.0, (name, result)


def _run_capped(probe: str, *, cap: int, stdin: str = "") -> dict[str, object]:
    """Run `probe` in a child whose address space is capped at `cap` bytes; read its JSON."""
    resource = pytest.importorskip("resource")

    def capped() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (cap, cap))

    finished = subprocess.run(
        [sys.executable, "-c", probe],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=600,
        preexec_fn=capped,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
        check=False,
    )
    assert finished.returncode == 0, finished.stderr[-2000:]
    return json.loads(finished.stdout)


#: The dearest documents found under the size cap that pass both bounds: what
#: the budget does not charge. Each keeps one read at a few hundred MB, which
#: is the per-read bound the README states.
UNCHARGED = {
    # Two-part keys with array values in one inline table: a table and two
    # nodes of the reader's bookkeeping each, about 213 MB traced, 260 MB of
    # process memory.
    "inline_two_part_keys_with_arrays": (
        "x={" + ",".join(f"{n}.b=[]" for n in itertools.islice(NAMES, 116_000)) + "}\n"
    ),
    # One-part keys with array values, one a line: about 150 MB of process memory.
    "one_part_keys_with_arrays": "".join(f"{n}=[]\n" for n in itertools.islice(NAMES, 149_000)),
    # One number of a million digits: the reader's pattern match, about 160 MB.
    "hexadecimal_integer": "x=0x" + "f" * (MAX_POLICY_BYTES - 5) + "\n",
}


@pytest.mark.parametrize("name", UNCHARGED)
def test_what_the_budget_does_not_charge_stays_within_the_stated_bound(name: str) -> None:
    document = UNCHARGED[name]
    assert len(document.encode()) <= MAX_POLICY_BYTES
    bounded_toml.check_keys(document)  # both bounds let it through
    probe = textwrap.dedent(
        """
        import json, resource, sys, tomllib
        document = sys.stdin.read()
        unit = 1 if sys.platform == "darwin" else 1024  # ru_maxrss: bytes there, kB here
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * unit
        tomllib.loads(document)
        after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * unit
        print(json.dumps({"before": before, "after": after}))
        """
    )
    measured = _run_capped(probe, cap=1_500_000_000, stdin=document)
    print(name, json.dumps(measured))  # shown with -rP
    # The whole child's peak resident memory, measured at about 240 to 260 MB
    # for the dearest; the margin absorbs allocator differences between releases.
    assert measured["after"] < 450_000_000, measured
