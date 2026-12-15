# SPDX-License-Identifier: Apache-2.0
"""Sending a request whose answer may arrive before the request is whole.

A daemon refuses a body past the bound it reads on the strength of its declared
length: it answers and hangs up without reading the body. A client still
writing that body then writes to a closed stream and the write fails — while
the answer it was given is already on its side of the socket. Reporting the
failed write would say no daemon answered (« unreachable »), when one did
(article 2). So a write cut short is followed by a read of whatever answer was
left behind, and only when there is none does the write's failure stand.

Only a refusal is read this way. A far end that answers `200` to a question it
did not receive whole (or any other success) answered no question at all, and an `allow` read off it
would run an effect nobody decided (article 1): that write's failure stands,
« unreachable », whatever was left behind.
"""

from __future__ import annotations

import http.client


def send(
    connection: http.client.HTTPConnection,
    method: str,
    target: str,
    *,
    body: str | None,
    headers: dict[str, str],
) -> http.client.HTTPResponse | None:
    """Send one request; the answer already given if the far end cut the write short.

    `None` means the request was written whole and its answer is still to be
    read with `getresponse`. A write the far end cut short with no answer
    behind it raises as it did, so a caller's account of what may have been
    received is unchanged: nothing whole was.
    """
    try:
        connection.request(method, target, body=body, headers=headers)
    except (BrokenPipeError, ConnectionResetError):
        early = _left_behind(connection)
        if early is None:
            raise
        return early
    return None


def _left_behind(connection: http.client.HTTPConnection) -> http.client.HTTPResponse | None:
    try:
        response = connection.getresponse()
    except (OSError, http.client.HTTPException):
        return None
    if 200 <= response.status < 300:
        response.close()
        return None
    return response
