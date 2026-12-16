# SPDX-License-Identifier: Apache-2.0
"""An interpreter older than its series' floor is named at start, and refuses nothing.

The daemon bounds a policy key's parts itself, so an interpreter whose
`tomllib` does not (before 3.12.14, 3.13.14 and 3.14.6, gh-149231) is not a
reason to refuse to start. It is a reason to tell the operator, on the start
log where the daemon already says what its start checks noticed.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sayfirst_control_plane.adapters import socket_server
from sayfirst_control_plane.adapters.socket_server import Daemon, interpreter_notes
from sayfirst_control_plane.cli import start_report
from sayfirst_control_plane.settings import read_settings
from sayfirst_testing.doubles import FixedClock, StaticAccountDirectory, StaticPeerIdentity


@pytest.mark.parametrize(
    ("version", "floor"),
    [((3, 12, 13), "3.12.14"), ((3, 13, 2), "3.13.14"), ((3, 14, 4), "3.14.6")],
)
def test_an_interpreter_below_its_floor_is_named_with_the_floor(
    version: tuple[int, int, int], floor: str
) -> None:
    (note,) = interpreter_notes(version)
    running = ".".join(map(str, version))
    assert note.startswith("python: ")
    assert f"Python {running} " in note
    assert f"older than {floor}" in note
    assert "upgrade" in note


@pytest.mark.parametrize("version", [(3, 12, 14), (3, 13, 14), (3, 14, 6), (3, 14, 8)])
def test_an_interpreter_at_or_above_its_floor_adds_no_note(version: tuple[int, int, int]) -> None:
    assert interpreter_notes(version) == []


def _daemon(tmp_path: Path) -> tuple[object, Daemon]:
    root = tmp_path / "run"
    root.mkdir(mode=0o700)
    settings = read_settings(
        {"socket": {"mode": "per_user", "path": str(root / "daemon.sock")}, "identity": {}},
        platform="linux",
    )
    daemon = Daemon(
        settings,
        platform="linux",
        directory=StaticAccountDirectory(),
        peer_identity=StaticPeerIdentity(),
        clock=FixedClock(),
        account_uid=lambda _name: None,
        overflow_ids=(65534, 65534),
    )
    return settings, daemon


def test_the_start_log_warns_of_an_old_interpreter_and_the_daemon_serves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(socket_server, "running_python", lambda: (3, 14, 4))
    settings, daemon = _daemon(tmp_path)
    daemon.start()
    try:
        assert Path(settings.socket_path).exists()  # type: ignore[attr-defined]
        report = start_report(settings, daemon)  # type: ignore[arg-type]
        assert report[0].startswith("serving ")
        assert report[1:] == daemon.start_notes
        (note,) = [line for line in report if line.startswith("python: ")]
        assert "Python 3.14.4 " in note and "3.14.6" in note
    finally:
        daemon.stop()


def test_the_start_log_is_silent_on_a_current_interpreter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(socket_server, "running_python", lambda: (3, 14, 6))
    settings, daemon = _daemon(tmp_path)
    daemon.start()
    try:
        report = start_report(settings, daemon)  # type: ignore[arg-type]
        assert not [line for line in report if line.startswith("python: ")]
    finally:
        daemon.stop()
