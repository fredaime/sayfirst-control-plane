# SPDX-License-Identifier: Apache-2.0
"""A daemon configuration the TOML reader cannot take is `configuration_unreadable`.

Article 2: a start the daemon cannot name, it names, with exit 78 and one
reason. That holds for a key of more than 1000 parts, refused by the daemon's
own bound on every interpreter (gh-149231), and for what the reader raises
rather than reports.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from sayfirst_control_plane.cli import load_settings
from sayfirst_control_plane.settings import StartRefused


def _never_read(_text: str) -> object:
    raise AssertionError("the TOML reader was reached with a key past the bound")


def test_a_key_of_1001_parts_refuses_the_start_before_the_reader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "daemon.toml"
    path.write_text("[socket" + ".x" * 1000 + "]\nmode = 'per_user'\n", encoding="utf-8")
    monkeypatch.setattr(tomllib, "loads", _never_read)
    with pytest.raises(StartRefused) as refused:
        load_settings(path, platform="linux")
    assert refused.value.reason == "configuration_unreadable"
    assert "more than 1000 parts" in refused.value.detail


@pytest.mark.parametrize(
    "tail",
    [
        pytest.param("x = " + "9" * 4301, id="integer_of_4301_digits"),
        pytest.param("x = " + "[" * 600 + "]" * 600, id="arrays_nested_600_deep"),
        pytest.param("x = '\udcff'", id="not_utf_8"),
    ],
)
def test_what_the_reader_raises_refuses_the_start_by_name(tmp_path: Path, tail: str) -> None:
    path = tmp_path / "daemon.toml"
    path.write_bytes(("[socket]\n" + tail + "\n").encode("utf-8", "surrogateescape"))
    with pytest.raises(StartRefused) as refused:
        load_settings(path, platform="linux")
    assert refused.value.reason == "configuration_unreadable"
