# SPDX-License-Identifier: Apache-2.0
"""Rule P1: a defect is answered `internal`, on a connection that already carried an answer too.

Whether an answer was begun is one request's fact. Kept across requests, a
connection whose first request was answered would meet a defect in its second
with nothing written at all — what a daemon that died looks like — because the
daemon would believe a response was already under way. The defect here is
injected in process, so the case holds whatever request happens to fail.
"""

from __future__ import annotations

import socket

import pytest
from sayfirst_control_plane.adapters import http_surface

RULES = [("allow", "example.effect")]


def _get(target: str) -> bytes:
    return f"GET {target} HTTP/1.1\r\nHost: sayfirst\r\n\r\n".encode()


def _one_response(peer: socket.socket, buffered: bytes) -> tuple[bytes, bytes]:
    """One response off the stream, and what was read past it."""
    while b"\r\n\r\n" not in buffered:
        chunk = peer.recv(65536)
        assert chunk, buffered
        buffered += chunk
    head, _, rest = buffered.partition(b"\r\n\r\n")
    length = next(
        int(line.split(b":", 1)[1])
        for line in head.split(b"\r\n")
        if line.lower().startswith(b"content-length:")
    )
    while len(rest) < length:
        chunk = peer.recv(65536)
        assert chunk, rest
        rest += chunk
    return head + b"\r\n\r\n" + rest[:length], rest[length:]


def test_a_defect_after_an_answer_on_a_kept_connection_is_answered_once(  # type: ignore[no-untyped-def]
    composed, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = composed(rules=RULES)

    def failing(self) -> None:  # type: ignore[no-untyped-def]
        raise RuntimeError("an injected defect")

    monkeypatch.setattr(http_surface.RequestHandler, "_answer_status", failing)
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    peer.settimeout(20)
    peer.connect(str(session.daemon.settings.socket_path))
    with peer:
        peer.sendall(_get("/whoami"))
        first, rest = _one_response(peer, b"")
        assert first.startswith(b"HTTP/1.1 200 "), first[:200]

        peer.sendall(_get("/status"))
        second, rest = _one_response(peer, rest)
        while chunk := peer.recv(65536):  # the daemon ends the connection after it
            rest += chunk

    assert second.startswith(b"HTTP/1.1 500 "), second[:200]
    assert b'"code": "internal"' in second, second
    assert b"connection: close" in second.lower(), second
    assert rest == b"", rest  # written once, and nothing after it
