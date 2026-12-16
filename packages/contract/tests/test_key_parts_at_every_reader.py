# SPDX-License-Identifier: Apache-2.0
"""Every reader of a TOML file from outside the code holds the same bound on a key.

The retrospective evaluator reads the policy bytes an export carries, and the
plugin configuration reader reads a file an operator names. Neither may parse
a key of more than 1000 parts on an interpreter that would (gh-149231), and
neither may let what the reader raises out as an exception: the evaluator
answers `PolicyUnparseable`, a verdict about the bytes (article 2).
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from sayfirst_contract.bounded_toml import KeyPartsExceeded
from sayfirst_contract.plugins import read_plugin_configuration
from sayfirst_contract.retrospective_policy import PolicyUnparseable, evaluate_recorded_inputs

_LONG_KEY = "x" + ".x" * 1000


def _never_read(_text: str) -> object:
    raise AssertionError("the TOML reader was reached with a key past the bound")


def _evaluate(policy: bytes) -> object:
    return evaluate_recorded_inputs(
        policy,
        scope="host",
        capability="mail.send",
        principal_references=("user:build",),
        arguments_digest=None,
    )


def test_the_retrospective_evaluator_refuses_a_long_key_before_the_reader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tomllib, "loads", _never_read)
    answer = _evaluate(f"format = 1\n{_LONG_KEY} = 1\n".encode())
    assert isinstance(answer, PolicyUnparseable)
    assert "more than 1000 parts" in answer.message


@pytest.mark.parametrize(
    "tail",
    [
        pytest.param("x = " + "9" * 4301, id="integer_of_4301_digits"),
        pytest.param("x = " + "[" * 600 + "]" * 600, id="arrays_nested_600_deep"),
    ],
)
def test_what_the_reader_raises_on_exported_bytes_is_unparseable_not_an_exception(
    tail: str,
) -> None:
    answer = _evaluate(f"format = 1\n{tail}\n".encode())
    assert isinstance(answer, PolicyUnparseable)


def test_the_plugin_configuration_reader_refuses_a_long_key_before_the_reader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "plugins.toml"
    path.write_text(f'[plugins.{_LONG_KEY}]\nprovider = "none"\n', encoding="utf-8")
    monkeypatch.setattr(tomllib, "load", _never_read)
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(KeyPartsExceeded):
        read_plugin_configuration(path)
