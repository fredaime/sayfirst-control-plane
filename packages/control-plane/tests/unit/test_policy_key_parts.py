# SPDX-License-Identifier: Apache-2.0
"""Article 2: a key of more than 1000 parts is a malformed policy on every interpreter.

The bound is the daemon's own, applied before `tomllib` reads the file, so a
Python release whose reader does not limit a key's parts (any before 3.12.14,
3.13.14 and 3.14.6, gh-149231) answers as a current one does, and at a cost
that does not grow with the square of the parts.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import tomllib

import pytest
from sayfirst_control_plane.domain.policy import Policy, PolicyInvalid, parse_policy


def _key(parts: int) -> str:
    return ".".join(f"k{index % 5}" for index in range(parts))


#: Every place a key is written in a policy file.
POSITIONS = {
    "key_value": lambda key: f"{key} = 1\n",
    "quoted_parts": lambda key: ".".join(f'"{part}.x"' for part in key.split(".")) + " = 1\n",
    "table_header": lambda key: f"[{key}]\n",
    "array_table_header": lambda key: f"[[{key}]]\n",
    "inline_table": lambda key: f"revision = {{ {key} = 1 }}\n",
}


def _policy(tail: str) -> bytes:
    return ("format = 1\n" + tail).encode()


def _never_read(_text: str) -> object:
    raise AssertionError("the TOML reader was reached with a key past the bound")


@pytest.mark.parametrize("position", POSITIONS)
def test_a_key_of_1001_parts_is_malformed_without_reaching_the_reader(
    monkeypatch: pytest.MonkeyPatch, position: str
) -> None:
    monkeypatch.setattr(tomllib, "loads", _never_read)
    answer = parse_policy(_policy(POSITIONS[position](_key(1001))))
    assert isinstance(answer, PolicyInvalid)
    assert answer.reason == "malformed"
    assert "more than 1000 parts" in answer.message


@pytest.mark.parametrize("position", POSITIONS)
def test_a_key_of_1000_parts_reaches_the_reader(position: str) -> None:
    """At the bound the file is read; it is then refused for what it says, not as unreadable."""
    answer = parse_policy(_policy(POSITIONS[position](_key(1000))))
    assert isinstance(answer, PolicyInvalid)
    assert answer.reason != "malformed"


def test_a_large_valid_policy_is_accepted() -> None:
    """Dots in capabilities, reasons, digests and comments are not key parts."""
    rules = "".join(
        f"[[rule]] # rule {index}: a.b.c.d.e\n"
        f'id = "r.{index}"\n'
        f'capability = "mail.send.v{index % 9}"\n'
        f'scope = "host.example.{index}"\n'
        'principals = ["user:build.bot", "group:ops.team"]\n'
        f'outcome = "{("allow", "deny", "suspend")[index % 3]}"\n'
        f'reason = "rule {index}. see runbook 4.2.1. ok."\n'
        f'arguments_digest = "sha256:{index:064x}"\n'
        for index in range(3000)
    )
    raw = _policy('revision.reason = "large. dotted. reason."\n' + rules)
    assert raw.count(b".") > 30_000
    assert len(raw) < 1_048_576
    answer = parse_policy(raw)
    assert isinstance(answer, Policy), answer
    assert len(answer.rules) == 3000


def test_a_key_of_100001_parts_costs_little(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """The refusal is cheap: memory and time stay small for a 200 kB key.

    Measured in a child whose address space is capped at 1 GB, so an
    interpreter that parsed the key would stop at the cap with a `MemoryError`
    rather than take the host's memory (about 40 GB for this key otherwise).
    """
    resource = pytest.importorskip("resource")
    probe = textwrap.dedent(
        """
        import json, sys, time, tracemalloc
        from sayfirst_control_plane.domain.policy import parse_policy
        raw = b"format = 1\\n" + b"x" + b".x" * 100_000 + b" = 1\\n"
        tracemalloc.start()
        started = time.perf_counter()
        answer = parse_policy(raw)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
        print(json.dumps({"reason": answer.reason, "peak": peak, "elapsed": elapsed}))
        """
    )
    cap = 1_000_000_000

    def capped() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (cap, cap))

    finished = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=120,
        preexec_fn=capped,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
        check=False,
    )
    assert finished.returncode == 0, finished.stderr[-2000:]
    measured = json.loads(finished.stdout)
    assert measured["reason"] == "malformed"
    assert measured["peak"] < 5_000_000, measured
    # About 4 ms on an idle host; the margin is for a loaded runner.
    assert measured["elapsed"] < 10.0, measured
