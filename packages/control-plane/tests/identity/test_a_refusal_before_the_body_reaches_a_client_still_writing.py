# SPDX-License-Identifier: Apache-2.0
"""Article 2: a refusal given before the body was read reaches a client still writing it.

The daemon refuses a peer it does not admit, and a body past the bound it
reads, on the strength of the request's head alone, and ends the connection.
A client is then often still writing the body: it wrote the head and was
descheduled before the body, or the body is larger than its send buffer. Had
the daemon closed at once, that write would fail with a broken pipe, and a
plain HTTP/1.1 client — `http.client`, or the client of release 0.3.3 — stops
there and reports that no daemon answered, when one did.

So the daemon ends such a connection in stages: it shuts its write side once
the refusal is written, then reads and discards what the peer is still
sending, within a bound in bytes and in time, and only then closes. The
client below is the plainest there is, with a send buffer of a few kilobytes,
and writes a body many times that size: without the staged close its write
fails on every run, not on some of them.
"""

from __future__ import annotations

import errno
import http.client
import json
import os
import socket
import time

import pytest
from sayfirst_contract.generation import UNREAD_REQUEST_GENERATION
from sayfirst_contract.transport.peer import PeerCredential
from sayfirst_control_plane.adapters.http_surface import _REFUSAL_MESSAGES
from sayfirst_testing.doubles import StaticAccountDirectory

ME, MY_GID = os.geteuid(), os.getegid()
_AT = "2026-09-04T00:00:00+00:00"

#: A send buffer a few kilobytes long: far less than the bodies below, so the
#: client is still writing when the daemon has answered.
SMALL_SEND_BUFFER = 4096
#: Within the bound the daemon reads, so only the refusal stops it being read.
WITHIN_BOUND = "a" * 60000
#: Just past the bound the daemon reads.
PAST_BOUND = "a" * 70000

ADMISSION = {
    "peer_not_admitted": ({"credential": PeerCredential(ME + 1, MY_GID, 4242, _AT)}, 403),
    "peer_uid_unmapped": ({"credential": PeerCredential(65534, 65534, 4242, _AT)}, 403),
    "peer_credential_unavailable": ({"unavailable": True}, 503),
}


def _directory() -> StaticAccountDirectory:
    return StaticAccountDirectory(
        accounts={ME: ("alice", MY_GID)},
        memberships={"alice": (MY_GID,)},
        group_names={MY_GID: "alice"},
    )


def _plain_client(session) -> http.client.HTTPConnection:  # type: ignore[no-untyped-def]
    connection = http.client.HTTPConnection("sayfirst")
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SMALL_SEND_BUFFER)
    connection.sock.settimeout(10)
    connection.sock.connect(session.daemon.settings.socket_path)
    return connection


def _ask(session, document: object) -> tuple[int, dict]:  # type: ignore[no-untyped-def]
    """A plain HTTP/1.1 client: it writes the whole request, then reads the answer."""
    connection = _plain_client(session)
    try:
        body = json.dumps(document)
        connection.request(
            "POST", "/decisions", body=body, headers={"Content-Type": "application/json"}
        )
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


@pytest.mark.parametrize("code", sorted(ADMISSION))
def test_an_admission_refusal_reaches_a_client_still_writing_its_body(  # type: ignore[no-untyped-def]
    make_session, code: str
) -> None:
    arrangement, status = ADMISSION[code]
    session = make_session(directory=_directory(), **arrangement)
    for _ in range(3):
        answered, problem = _ask(
            session,
            {"contract_generation": 2, "capability": "example.effect", "correlation": WITHIN_BOUND},
        )
        assert (answered, problem["code"], problem["contract_generation"]) == (
            status,
            code,
            UNREAD_REQUEST_GENERATION,
        ), problem
        assert problem["message"] == _REFUSAL_MESSAGES[code]


def test_a_body_past_the_bound_is_refused_to_a_client_still_writing_it(make_session) -> None:  # type: ignore[no-untyped-def]
    session = make_session(credential=PeerCredential(ME, MY_GID, 4242, _AT), directory=_directory())
    document = {"contract_generation": 2, "capability": "example.effect", "correlation": PAST_BOUND}
    declared = len(json.dumps(document).encode())
    for _ in range(3):
        answered, problem = _ask(session, document)
        assert (answered, problem["code"], problem["contract_generation"]) == (
            400,
            "request_malformed",
            UNREAD_REQUEST_GENERATION,
        ), problem
        assert problem["message"] == (
            f"Content-Length '{declared}' is past the 65536 bytes this daemon reads"
        )


# -- the staged close is bounded --------------------------------------------------


def _refused_raw(make_session, declared: int) -> socket.socket:  # type: ignore[no-untyped-def]
    """A refused peer that wrote a head declaring `declared` bytes and read the refusal."""
    session = make_session(credential=PeerCredential(ME + 1, MY_GID, 4242, _AT))
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    peer.settimeout(10)
    peer.connect(session.daemon.settings.socket_path)
    peer.sendall(
        b"POST /decisions HTTP/1.1\r\nHost: sayfirst\r\nContent-Type: application/json\r\n"
        b"Content-Length: " + str(declared).encode() + b"\r\n\r\n"
    )
    answer = b""
    while chunk := peer.recv(65536):  # the refusal, then the daemon's half-close
        answer += chunk
    assert answer.startswith(b"HTTP/1.1 403 "), answer[:80]
    assert b'"code": "peer_not_admitted"' in answer, answer
    return peer


def _cut(error: OSError) -> bool:
    return error.errno in {errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN}


def test_a_peer_that_keeps_writing_is_cut_off_after_a_bounded_number_of_bytes(  # type: ignore[no-untyped-def]
    make_session,
) -> None:
    peer = _refused_raw(make_session, 10**9)
    block = b"a" * 65536
    written = 0
    with peer:
        try:
            while written < 50_000_000:
                written += peer.send(block)
        except OSError as error:
            assert _cut(error), error
        else:
            pytest.fail(f"the daemon read {written} bytes of a refused body and kept reading")


def test_a_peer_that_trickles_is_cut_off_after_a_bounded_time(make_session) -> None:  # type: ignore[no-untyped-def]
    peer = _refused_raw(make_session, 10**6)
    started = time.monotonic()
    with peer:
        try:
            while time.monotonic() - started < 10:
                peer.send(b"a")  # each write is read at once; none extends the bound
                time.sleep(0.05)
        except OSError as error:
            assert _cut(error), error
        else:
            pytest.fail("the daemon held a refused connection for ten seconds")
    assert time.monotonic() - started < 5
