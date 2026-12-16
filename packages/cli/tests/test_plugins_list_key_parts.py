# SPDX-License-Identifier: Apache-2.0
"""`plugins list --config` reads the file under the daemon's bound on a key's parts."""

from __future__ import annotations

import tomllib
from io import StringIO
from pathlib import Path

import pytest
from sayfirstd.main import main


def _never_read(_stream: object) -> object:
    raise AssertionError("the TOML reader was reached with a key past the bound")


def test_a_key_of_1001_parts_is_the_caller_s_misuse_said_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "daemon.toml"
    config.write_text("[plugins.x" + ".x" * 1000 + ']\nprovider = "none"\n', encoding="utf-8")
    monkeypatch.setattr(tomllib, "load", _never_read)
    monkeypatch.setattr(tomllib, "loads", _never_read)
    errors = StringIO()
    code = main(
        ["plugins", "list", "--config", str(config)],
        entry_points=[],
        stdout=StringIO(),
        stderr=errors,
    )
    assert code == 64
    assert str(config) in errors.getvalue()
    assert "more than 1000 parts" in errors.getvalue()
    assert "Traceback" not in errors.getvalue()


def test_a_configuration_the_reader_recurses_on_is_the_caller_s_misuse_said_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nesting too deep for the reader is a `RecursionError`, not a traceback."""
    import sayfirstd.main

    def recursing(_stream: object) -> object:
        raise RecursionError("maximum recursion depth exceeded")

    config = tmp_path / "daemon.toml"
    config.write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(sayfirstd.main.bounded_toml, "load", recursing)
    errors = StringIO()
    code = main(
        ["plugins", "list", "--config", str(config)],
        entry_points=[],
        stdout=StringIO(),
        stderr=errors,
    )
    assert code == 64
    assert str(config) in errors.getvalue()
    assert "recursion" in errors.getvalue()
    assert "Traceback" not in errors.getvalue()
