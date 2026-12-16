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
from sayfirst_contract.approvals import ApprovalResolution, Resolution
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


# -- refusals of an ADMITTED request given before its route reads the generation --
#
# A daemon composed without a policy authority serves `/status` and refuses the
# reads it has nothing to answer from by `operation_unknown`; a body past the
# bound the daemon reads is `request_malformed` before any of it is read. The
# peer is admitted, so the generation its request line or its body declares is
# read where it already has been, and the refusal is in it. A body that was
# not read declares nothing, and its refusal is in the oldest generation.

LONG = "a" * 70000
UNSERVED = {
    "evidence history": (["evidence", "history", "--scope", "local", "--from", "1"], "GET",
                         "/scopes/local/evidence?contract_generation={g}&from_sequence=1", None),
    "explain": (["explain", "--scope", "local", "--decision", "x"], "GET",
                "/decisions/x?contract_generation={g}&scope=local", None),
    "approvals approve": (["approvals", "approve", "--scope", "local", "--approval", "x"],
                          "POST", "/approvals/x/resolution",
                          {"scope": "local", "approval_ref": "x", "resolution": "approve"}),
}  # fmt: skip


def _admitted(make_session):  # type: ignore[no-untyped-def]
    return make_session(credential=PeerCredential(ME, MY_GID, 4242, _AT), directory=_directory())


@pytest.mark.parametrize("generation", [1, 2])
@pytest.mark.parametrize("name", sorted(UNSERVED))
def test_an_unserved_operation_is_refused_in_the_generation_it_declared(  # type: ignore[no-untyped-def]
    make_session, name: str, generation: int
) -> None:
    _, method, target, body = UNSERVED[name]
    session = _admitted(make_session)
    document = None if body is None else {"contract_generation": generation, **body}
    status, problem = session.request(method, target.format(g=generation), document)
    assert (status, problem["code"], problem["contract_generation"]) == (
        404,
        "operation_unknown",
        generation,
    ), problem
    assert problem["message"] == "operation is not defined"


def test_a_body_too_long_to_read_is_refused_in_the_oldest_generation(make_session) -> None:  # type: ignore[no-untyped-def]
    session = _admitted(make_session)
    status, problem = session.request(
        "POST",
        "/decisions",
        {"contract_generation": 2, "capability": "example.effect", "correlation": LONG},
    )
    assert (status, problem["code"], problem["contract_generation"]) == (
        400,
        "request_malformed",
        UNREAD_REQUEST_GENERATION,
    ), problem


def test_a_client_of_this_release_reads_those_refusals(make_session) -> None:  # type: ignore[no-untyped-def]
    session = _admitted(make_session)
    path = Path(session.daemon.settings.socket_path)
    with closing(
        connect(SocketProfile(str(path), mode="per_user", daemon_user=None, scope="local"))
    ) as transport:
        for result in (
            transport.read_evidence("local", 1),
            transport.read_decision("local", "x"),
        ):
            assert isinstance(result, Refused), result
            assert result.problem.code is ProblemCode.OPERATION_UNKNOWN
            assert result.problem.message == "operation is not defined"
        # Not read, so in the oldest generation: this client cannot read the
        # refusal, says so, and names the code it carried. The body is past the
        # bound, so the daemon answers before reading it, shuts its write side
        # and drains what the client is still writing, within 1 MB and 1 s,
        # before it closes: the client writes the body whole and reads the
        # answer (`test_a_refusal_before_the_body_reaches_a_client_still_writing.py`).
        asked = transport.ask_decision(DecisionAsk("example.effect", correlation=LONG))
    assert isinstance(asked, CouldNotAsk), asked
    assert asked.problem.code is ProblemCode.GENERATION_UNSUPPORTED
    assert asked.problem.message.endswith("; it carried the problem request_malformed")
    binding = SocketClient(path, expected_uid=ME)
    resolved = binding.resolve_approval(ApprovalResolution("local", "x", Resolution.APPROVE))
    assert isinstance(resolved, Refused), resolved
    assert resolved.problem.code is ProblemCode.OPERATION_UNKNOWN


@pytest.mark.parametrize("name", sorted(UNSERVED))
def test_the_earlier_command_line_meets_an_unserved_operation_as_before(  # type: ignore[no-untyped-def]
    make_session, earlier_command: Path, name: str
) -> None:
    argv = UNSERVED[name][0]
    session = _admitted(make_session)
    result = subprocess.run(
        [str(earlier_command), *argv, "--socket", str(session.daemon.settings.socket_path)],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert result.returncode == 3, (result.stdout, result.stderr)
    # `evidence history` prefixes where it stopped; the reason is the daemon's.
    assert "refused: operation_unknown: " in result.stderr
    assert "operation is not defined\n" in result.stderr
    assert "generation_unsupported" not in result.stderr


def test_the_earlier_command_line_meets_a_body_too_long_as_before(  # type: ignore[no-untyped-def]
    make_session, earlier_command: Path
) -> None:
    session = _admitted(make_session)
    result = subprocess.run(
        [str(earlier_command), "ask", "--capability", "example.effect", "--scope", "local",
         "--correlation", LONG, "--socket", str(session.daemon.settings.socket_path)],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert result.returncode == 3, (result.stdout, result.stderr)
    assert "refused: request_malformed: Content-Length" in result.stderr
