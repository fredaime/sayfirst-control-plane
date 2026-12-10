# SPDX-License-Identifier: Apache-2.0
"""Article 13: a peer refused at admission is told why, whichever generation it speaks.

The daemon refuses a peer it does not admit before it reads a byte of its
request, so it cannot know which generation the request speaks. It stamps the
refusal with the oldest generation it serves: a client of release 0.3.3, which
speaks generation 1 and refuses any other echo, reads the refusal exactly as a
daemon of 0.3.3 gave it. A client of this release accepts an admission refusal
under any generation it knows, and only an admission refusal.

The client of release 0.3.3 is built from the two tags when this checkout and
the neighbouring command-line checkout carry them, and is run as a person runs
it, against this daemon.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterator
from contextlib import closing
from io import BytesIO
from pathlib import Path

import pytest
from sayfirst_contract.binding.http_unix_socket.client import SocketClient
from sayfirst_contract.client import CouldNotAsk, Refused
from sayfirst_contract.decisions import DecisionAsk
from sayfirst_contract.generation import UNREAD_REQUEST_GENERATION
from sayfirst_contract.problems import ProblemCode
from sayfirst_contract.transport.peer import PeerCredential
from sayfirst_contract.transport.socket_client import SocketProfile, connect
from sayfirst_control_plane.adapters.http_surface import _REFUSAL_MESSAGES
from sayfirst_testing.doubles import StaticAccountDirectory

REPOSITORY = Path(__file__).resolve().parents[4]
CLIENT_CHECKOUT = REPOSITORY.parent / "sayfirst-cli"
EARLIER = "v0.3.3"
ME, MY_GID = os.geteuid(), os.getegid()
_AT = "2026-09-04T00:00:00+00:00"

#: What release 0.3.3 said for each refusal given before a request is read,
#: word for word. A change to one of these is a change to what every client of
#: generation 1 shows a person, so it is held here rather than read back.
EARLIER_MESSAGES = {
    "peer_not_admitted": "the peer's credential is not on this daemon's admission list",
    "peer_uid_unmapped": (
        "the kernel reported the overflow id: a user id from another user namespace "
        "with no mapping here"
    ),
    "peer_credential_unavailable": (
        "the operating system delivered no credential for this connection"
    ),
}

#: Each refusal, how the daemon is arranged to give it, and the result a
#: client reports for it (the class the registry publishes).
CASES = {
    "peer_not_admitted": ({"credential": PeerCredential(ME + 1, MY_GID, 4242, _AT)}, "refused"),
    "peer_uid_unmapped": ({"credential": PeerCredential(65534, 65534, 4242, _AT)}, "refused"),
    "peer_credential_unavailable": ({"unavailable": True}, "could not ask"),
}


def _directory() -> StaticAccountDirectory:
    return StaticAccountDirectory(
        accounts={ME: ("alice", MY_GID)},
        memberships={"alice": (MY_GID,)},
        group_names={MY_GID: "alice"},
    )


def test_the_messages_are_those_of_the_earlier_release() -> None:
    for code, message in EARLIER_MESSAGES.items():
        assert _REFUSAL_MESSAGES[code] == message
    assert UNREAD_REQUEST_GENERATION == 1


@pytest.mark.parametrize("code", sorted(CASES))
def test_a_refusal_before_reading_is_in_the_oldest_generation_served(
    make_session, code: str
) -> None:  # type: ignore[no-untyped-def]
    arrangement, _ = CASES[code]
    session = make_session(directory=_directory(), **arrangement)
    # The body declares generation 2; it is never read, so it changes nothing.
    status, document = session.request(
        "POST", "/decisions", {"contract_generation": 2, "capability": "example.effect"}
    )
    assert status in {403, 503}, document
    assert document == {
        "code": code,
        "contract_generation": 1,
        "message": EARLIER_MESSAGES[code],
        "retryable": document["retryable"],
    }


@pytest.mark.parametrize("code", sorted(CASES))
def test_a_client_of_this_release_reports_the_refusal_by_its_own_reason(
    make_session, code: str
) -> None:  # type: ignore[no-untyped-def]
    arrangement, kind = CASES[code]
    session = make_session(directory=_directory(), **arrangement)
    path = Path(session.daemon.settings.socket_path)
    expected = Refused if kind == "refused" else CouldNotAsk

    binding = SocketClient(path, expected_uid=ME).ask_decision(DecisionAsk("example.effect"))
    assert isinstance(binding, expected), binding
    assert binding.problem.code is ProblemCode(code)
    assert binding.problem.message == EARLIER_MESSAGES[code]

    with closing(
        connect(SocketProfile(str(path), mode="per_user", daemon_user=None, scope="local"))
    ) as transport:
        answer = transport.ask_decision(DecisionAsk("example.effect"))
    assert isinstance(answer, expected), answer
    assert answer.problem.code is ProblemCode(code)
    assert answer.problem.message == EARLIER_MESSAGES[code]


# -- the command line of release 0.3.3, built from its tags -----------------------


def _archive(checkout: Path, target: Path) -> None:
    raw = subprocess.run(
        ["git", "-C", str(checkout), "archive", EARLIER],
        check=True,
        capture_output=True,
    ).stdout
    with tarfile.open(fileobj=BytesIO(raw)) as archive:
        archive.extractall(target, filter="data")


def _has_tag(checkout: Path) -> bool:
    if not (checkout / ".git").exists() or shutil.which("git") is None:
        return False
    found = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "--verify", "--quiet", f"{EARLIER}^{{commit}}"],
        capture_output=True,
    )
    return found.returncode == 0


@pytest.fixture(scope="module")
def earlier_command() -> Iterator[Path]:
    """`sayfirst` of release 0.3.3, installed in an environment of its own."""
    if not (_has_tag(REPOSITORY) and _has_tag(CLIENT_CHECKOUT)):
        pytest.skip(f"the {EARLIER} tags of both repositories are not in these checkouts")
    root = Path(tempfile.mkdtemp(prefix="sf-033-"))
    try:
        _archive(REPOSITORY, root / "cp")
        _archive(CLIENT_CHECKOUT, root / "cli")
        wheels = root / "wheels"
        for package in ("sayfirst-contract", "sayfirst-boundary"):
            subprocess.run(
                ["uv", "build", "--offline", "--project", str(root / "cp"), "--package", package,
                 "--wheel", "-o", str(wheels)],
                check=True, capture_output=True,
            )  # fmt: skip
        subprocess.run(
            ["uv", "build", "--offline", str(root / "cli"), "--wheel", "-o", str(wheels)],
            check=True,
            capture_output=True,
        )
        environment = root / "venv"
        subprocess.run(
            ["uv", "venv", "--offline", "--python", sys.executable, str(environment)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["uv", "pip", "install", "--offline", "--python", str(environment / "bin" / "python"),
             "--no-deps", *map(str, sorted(wheels.glob("*.whl")))],
            check=True, capture_output=True,
        )  # fmt: skip
        installed = subprocess.run(
            [str(environment / "bin" / "python"), "-I", "-c",
             "from importlib.metadata import version as v; "
             "print(v('sayfirst-cli'), v('sayfirst-contract'), v('sayfirst-boundary'))"],
            check=True, capture_output=True, text=True,
        ).stdout.split()  # fmt: skip
        assert installed == [EARLIER.removeprefix("v")] * 3, installed
        yield environment / "bin" / "sayfirst"
    finally:
        shutil.rmtree(root, ignore_errors=True)


@pytest.mark.parametrize("code", sorted(CASES))
def test_the_command_line_of_the_earlier_release_says_what_it_always_said(  # type: ignore[no-untyped-def]
    make_session, earlier_command: Path, code: str
) -> None:
    arrangement, kind = CASES[code]
    session = make_session(directory=_directory(), **arrangement)
    result = subprocess.run(
        [str(earlier_command), "ask", "--capability", "example.effect",
         "--socket", str(session.daemon.settings.socket_path)],
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "PYTHONSAFEPATH": "1"},
    )  # fmt: skip
    assert result.returncode == (3 if kind == "refused" else 4), (result.stdout, result.stderr)
    assert f"{kind}: {code}: {EARLIER_MESSAGES[code]}\n" in result.stderr
    assert "generation_unsupported" not in result.stderr
    assert result.stdout == ""
