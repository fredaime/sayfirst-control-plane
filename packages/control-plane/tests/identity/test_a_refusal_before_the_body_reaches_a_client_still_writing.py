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


def test_a_kept_connection_still_drains_a_later_request_answered_unread(make_session) -> None:  # type: ignore[no-untyped-def]
    """Whether a request was read whole is that request's alone, never an earlier one's."""
    session = make_session(credential=PeerCredential(ME, MY_GID, 4242, _AT), directory=_directory())
    connection = _plain_client(session)
    try:
        for _ in range(3):
            connection.request("GET", "/status?contract_generation=2")
            response = connection.getresponse()
            response.read()
            assert response.status == 200
            assert not response.will_close  # the same connection carries the next request
        body = json.dumps(
            {"contract_generation": 2, "capability": "example.effect", "correlation": PAST_BOUND}
        )
        connection.request(
            "POST", "/decisions", body=body, headers={"Content-Type": "application/json"}
        )
        response = connection.getresponse()
        problem = json.loads(response.read())
    finally:
        connection.close()
    assert (response.status, problem["code"], problem["contract_generation"]) == (
        400,
        "request_malformed",
        UNREAD_REQUEST_GENERATION,
    ), problem


# -- the staged close is prompt, and bounded ----------------------------------------

#: How long a step that takes no time at all may take on a loaded machine. Half
#: the staged close's one second, so a close that waited it out is told apart.
PROMPT = 0.5


def _raw(session) -> socket.socket:  # type: ignore[no-untyped-def]
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    peer.settimeout(10)
    peer.connect(session.daemon.settings.socket_path)
    return peer


def _head(declared: int) -> bytes:
    return (
        b"POST /decisions HTTP/1.1\r\nHost: sayfirst\r\nContent-Type: application/json\r\n"
        b"Content-Length: " + str(declared).encode() + b"\r\n\r\n"
    )


def _refused(make_session):  # type: ignore[no-untyped-def]
    return make_session(credential=PeerCredential(ME + 1, MY_GID, 4242, _AT))


def _read_to_the_end_after(peer: socket.socket) -> bytes:
    rest = b""
    while chunk := peer.recv(65536):
        rest += chunk
    return rest


def _read_to_the_end(peer: socket.socket) -> bytes:
    answer = _read_to_the_end_after(peer)  # the refusal, then the daemon's half-close
    assert answer.startswith(b"HTTP/1.1 403 "), answer[:80]
    assert b'"code": "peer_not_admitted"' in answer, answer
    return answer


def _refused_raw(make_session, declared: int) -> socket.socket:  # type: ignore[no-untyped-def]
    """A refused peer that wrote a head declaring `declared` bytes and read the refusal."""
    peer = _raw(_refused(make_session))
    peer.sendall(_head(declared))
    _read_to_the_end(peer)
    return peer


def _cut(error: OSError) -> bool:
    # EPROTOTYPE: macOS can answer a send on an AF_UNIX socket being torn down so.
    return error.errno in {errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN, errno.EPROTOTYPE}


def test_the_refusal_ends_at_once_for_a_peer_still_writing(make_session) -> None:  # type: ignore[no-untyped-def]
    """The write side is shut with the refusal, not when the drain gives up on the peer."""
    peer = _raw(_refused(make_session))
    with peer:
        peer.sendall(_head(10**6) + b"a" * 16384)  # and the rest of the body still to come
        first = peer.recv(1)
        arrived = time.monotonic()
        answer = first + _read_to_the_end_after(peer)
        ended = time.monotonic() - arrived
    assert answer.startswith(b"HTTP/1.1 403 "), answer[:80]
    assert ended < PROMPT, f"the end of the refusal came {ended:.3f} s after its first byte"


def test_a_connection_whose_request_was_read_whole_closes_without_draining(  # type: ignore[no-untyped-def]
    make_session,
) -> None:
    session = make_session(credential=PeerCredential(ME, MY_GID, 4242, _AT), directory=_directory())
    peer = _raw(session)
    with peer:  # held open: a drain would wait for it
        peer.sendall(
            b"GET /status?contract_generation=2 HTTP/1.1\r\nHost: sayfirst\r\n"
            b"Connection: close\r\n\r\n"
        )
        answer = _read_to_the_end_after(peer)
        ended = time.monotonic()
        assert answer.startswith(b"HTTP/1.1 200 "), answer[:80]
        while "connection_closed" not in session.evidence.kinds():
            assert time.monotonic() - ended < PROMPT, "the daemon held a connection it had read"
            time.sleep(0.01)


def test_a_peer_that_keeps_writing_is_cut_off_after_a_bounded_number_of_bytes(  # type: ignore[no-untyped-def]
    make_session,
) -> None:
    peer = _raw(_refused(make_session))
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
    peer.sendall(_head(10**9))
    _read_to_the_end(peer)
    block = b"a" * 65536
    written = 0
    with peer:
        try:
            # The bound is 1 MB; what this side and the kernel buffer comes on top.
            while written < 5_000_000:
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
            # The bound is 1 s from the half-close, which came before `started`.
            while time.monotonic() - started < 2.5:
                peer.send(b"a")  # each write is read at once; none extends the bound
                time.sleep(0.05)
        except OSError as error:
            assert _cut(error), error
        else:
            pytest.fail("the daemon held a refused connection for 2.5 s")


def _admitted(make_session):  # type: ignore[no-untyped-def]
    return make_session(credential=PeerCredential(ME, MY_GID, 4242, _AT), directory=_directory())


def _closed_promptly(session, ended: float) -> None:  # type: ignore[no-untyped-def]
    """The daemon let the connection go at once, while its peer still holds it open."""
    while "connection_closed" not in session.evidence.kinds():
        assert time.monotonic() - ended < PROMPT, "the daemon held a connection it had read"
        time.sleep(0.01)


def test_a_post_whose_body_was_read_closes_without_draining(make_session) -> None:  # type: ignore[no-untyped-def]
    """A request read to the end of its `Content-Length` has nothing left to drain."""
    session = _admitted(make_session)
    body = json.dumps({"contract_generation": 2, "capability": "example.effect"}).encode()
    peer = _raw(session)
    with peer:  # held open: a drain would wait for it
        peer.sendall(
            b"POST /decisions HTTP/1.1\r\nHost: sayfirst\r\nConnection: close\r\n"
            b"Content-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        answer = _read_to_the_end_after(peer)
        ended = time.monotonic()
        assert answer.startswith(b"HTTP/1.1 "), answer[:80]
        assert b"\r\nConnection: close\r\n" in answer, answer
        _closed_promptly(session, ended)


#: A framing the daemon does not read, ahead of a body many times the client's
#: send buffer and within what the staged close drains.
UNREAD_FRAMINGS = {
    "gzip": ("gzip", b"a" * 200000),
    "bad-chunk-size": ("chunked", b"zz\r\n" + b"a" * 200000),
}


@pytest.mark.parametrize("case", sorted(UNREAD_FRAMINGS))
def test_a_framing_refused_unread_reaches_a_client_still_writing_its_body(  # type: ignore[no-untyped-def]
    make_session, case: str
) -> None:
    """The stream cannot be skipped to its end, so the refusal ends it in stages."""
    encoding, body = UNREAD_FRAMINGS[case]
    session = _admitted(make_session)
    for _ in range(3):
        connection = _plain_client(session)
        try:
            connection.request(
                "POST",
                "/decisions",
                body=body,
                headers={"Content-Type": "application/json", "Transfer-Encoding": encoding},
            )
            response = connection.getresponse()
            problem = json.loads(response.read())
        finally:
            connection.close()
        assert (response.status, problem["code"], response.will_close) == (
            400,
            "request_malformed",
            True,
        ), problem
        assert problem["message"].endswith(f"Transfer-Encoding: {encoding} is not read")


#: A request whose chunked body is skipped to its end, from a caller that said
#: it is done with the connection: by its header, or by its version.
CALLER_CLOSES = {
    "connection-close": b"POST /decisions HTTP/1.1\r\nHost: sayfirst\r\nConnection: close\r\n",
    "http-1.0": b"POST /decisions HTTP/1.0\r\nHost: sayfirst\r\n",
}


@pytest.mark.parametrize("case", sorted(CALLER_CLOSES))
def test_a_chunked_request_skipped_whole_keeps_the_callers_close(  # type: ignore[no-untyped-def]
    make_session, case: str
) -> None:
    """Skipping the framing offers to keep the connection; it never overrides the caller."""
    session = _admitted(make_session)
    peer = _raw(session)
    with peer:  # held open: a drain, or a kept connection, would wait for it
        peer.sendall(
            CALLER_CLOSES[case]
            + b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
            + b"5\r\nhello\r\n0\r\n\r\n"
        )
        answer = b""
        while b"\r\n\r\n" not in answer:
            answer += peer.recv(65536)
        head, _, body = answer.partition(b"\r\n\r\n")
        declared = int(head.lower().split(b"content-length: ", 1)[1].split(b"\r\n", 1)[0])
        while len(body) < declared:
            body += peer.recv(65536)
        assert head.startswith(b"HTTP/1.1 400 "), head
        assert json.loads(body)["code"] == "request_malformed", body
        assert b"\r\nConnection: close" in head, head
        peer.settimeout(PROMPT)
        try:
            ended_by_daemon = peer.recv(1) == b""
        except TimeoutError:
            ended_by_daemon = False
        assert ended_by_daemon, "the daemon kept a connection its caller had closed"
        _closed_promptly(session, time.monotonic())
