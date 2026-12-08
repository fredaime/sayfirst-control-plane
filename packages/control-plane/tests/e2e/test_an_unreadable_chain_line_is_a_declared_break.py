# SPDX-License-Identifier: Apache-2.0
"""Article 10: one altered byte in a stored chain line is a break the daemon declares.

A stored line that no longer parses as an entry — invalid JSON, invalid UTF-8,
or a valid document that is not an entry — is the same event as a line whose
hash no longer recomputes: an entry that was written and is not what was
written any more. The store already keeps recording after a predecessor that
does not verify and the verifier reports `broken_at` there; these cases hold
the published daemon to the same reading of a line it cannot read at all, while
it runs and across a restart. Nothing here is a doubled object: each case
drives the published command over its socket and alters the file on disk.
"""

from __future__ import annotations

import http.client
import json
import socket
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from _daemon import ALLOW, _Daemon

POLL_SECONDS = 10.0


def _ask(running: _Daemon, method: str, target: str, document: object | None = None):  # type: ignore[no-untyped-def]
    connection = http.client.HTTPConnection("sayfirst")
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.sock.settimeout(10)
    connection.sock.connect(str(running.socket_path))
    body = None if document is None else json.dumps(document)
    connection.request(
        method,
        target,
        body=body,
        headers={} if body is None else {"Content-Type": "application/json"},
    )
    response = connection.getresponse()
    parsed = json.loads(response.read() or b"{}")
    connection.close()
    return response.status, parsed


def _decide(running: _Daemon) -> str:
    status, decision = _ask(
        running,
        "POST",
        "/decisions",
        {"contract_generation": 1, "capability": "example.effect", "scope": "local"},
    )
    assert status == 200, decision
    assert decision["outcome"] == "allow", decision
    return str(decision["decision_ref"])


def _chain(running: _Daemon) -> Path:
    return running.run / "evidence" / "local.jsonl"


def _recorded(running: _Daemon) -> set[str]:
    """Every decision an effect line the file still holds readably names."""
    found: set[str] = set()
    for line in _chain(running).read_bytes().splitlines():
        try:
            document = json.loads(line)
        except ValueError:
            continue
        if isinstance(document, dict) and document.get("kind") == "effect":
            found.add(str(document["body"]["decision_id"]))
    return found


def _until(probe: Callable[[], bool], describe: Callable[[], object]) -> None:
    deadline = time.monotonic() + POLL_SECONDS
    while not probe():
        assert time.monotonic() < deadline, describe()
        time.sleep(0.05)


def _sequence_of(line: bytes) -> int:
    return int(json.loads(line)["sequence"])


def _alter_one_byte(path: Path, index: int, how: str) -> int:
    """Alter one byte of the line at `index`; answer the sequence that line held.

    The length of the file does not change and every other line is untouched.
    """
    lines = path.read_bytes().splitlines(keepends=True)
    original = lines[index]
    sequence = _sequence_of(original)
    altered = bytearray(original)
    if how == "json":
        altered[0] = ord("x")  # the opening brace: no longer a JSON document
    elif how == "utf8":
        start = bytes(altered).index(b'"kind":"') + len(b'"kind":"')
        altered[start] = 0xFF  # inside a string: no longer UTF-8
    elif how == "shape":
        start = bytes(altered).index(b'"sequence"') + len(b'"sequenc')
        altered[start] = ord("f")  # valid JSON, but not an entry any more
    else:  # pragma: no cover - the parametrisation names every way
        raise AssertionError(how)
    assert len(altered) == len(original)
    lines[index] = bytes(altered)
    path.write_bytes(b"".join(lines))
    return sequence


def _status(running: _Daemon) -> dict[str, object]:
    status, document = _ask(running, "GET", "/status")
    assert status == 200, document
    return document


def _verdict(running: _Daemon) -> dict[str, object]:
    status, page = _ask(
        running, "GET", "/scopes/local/evidence?contract_generation=1&from_sequence=1"
    )
    assert status == 200, page
    return page["verification"]


@pytest.mark.parametrize("how", ["json", "utf8", "shape"])
def test_a_running_daemon_records_past_an_unreadable_last_line_and_declares_it(
    daemon,  # type: ignore[no-untyped-def]
    how: str,
) -> None:
    running = daemon(ALLOW)
    first = _decide(running)
    _until(lambda: first in _recorded(running), lambda: _chain(running).read_bytes())
    lines = _chain(running).read_bytes().splitlines()
    damaged = _alter_one_byte(_chain(running), len(lines) - 1, how)

    later = {_decide(running), _decide(running)}

    # Both answers are on the chain, after the damaged line, and the pipeline
    # is delivering: nothing is held back where no reader of the chain sees it.
    _until(
        lambda: later <= _recorded(running),
        lambda: (later, _chain(running).read_bytes()[-2000:]),
    )
    emission = _status(running)["evidence_emission"]
    assert emission["delivering"] is True, emission
    verdict = _verdict(running)
    assert (verdict["condition"], verdict["sequence"]) == ("broken_at", damaged), verdict


def test_a_running_daemon_declares_an_unreadable_line_in_the_middle(daemon) -> None:  # type: ignore[no-untyped-def]
    running = daemon(ALLOW)
    references = {_decide(running), _decide(running)}
    _until(lambda: references <= _recorded(running), lambda: _chain(running).read_bytes())
    damaged = _alter_one_byte(_chain(running), 1, "json")

    later = _decide(running)

    _until(lambda: later in _recorded(running), lambda: _chain(running).read_bytes()[-2000:])
    verdict = _verdict(running)
    assert (verdict["condition"], verdict["sequence"]) == ("broken_at", damaged), verdict
    assert _status(running)["evidence_emission"]["delivering"] is True


@pytest.mark.parametrize("where", ["last", "middle"])
def test_a_restart_over_an_unreadable_line_names_it_and_keeps_declaring_it(
    daemon,  # type: ignore[no-untyped-def]
    where: str,
) -> None:
    """The start names the file and the line; status and the verdict say the chain is broken.

    `docs/deployment.md` keeps a start refusal for a store the daemon cannot
    use and reports a historical discrepancy in status, refusing no start; the
    store records past a damaged line. So the next start serves, names the
    damage on standard error, reports the scope's reconciliation `not_run` —
    a chain it cannot read whole is no basis for a comparison — and goes on
    recording after the break, which every read of that range declares.
    """
    running = daemon(ALLOW)
    reference = _decide(running)
    _until(lambda: reference in _recorded(running), lambda: _chain(running).read_bytes())
    running.stop()
    lines = _chain(running).read_bytes().splitlines()
    index = len(lines) - 1 if where == "last" else 1
    damaged = _alter_one_byte(_chain(running), index, "json")

    running.restart()  # raises unless the daemon announces its socket

    reconciliations = {
        item["scope"]: item for item in _status(running)["decision_store"]["reconciliations"]
    }
    assert reconciliations["local"]["state"] == "not_run", reconciliations["local"]
    after = _decide(running)
    _until(lambda: after in _recorded(running), lambda: _chain(running).read_bytes()[-2000:])
    verdict = _verdict(running)
    assert (verdict["condition"], verdict["sequence"]) == ("broken_at", damaged), verdict
    running.stop()
    assert running.process.stderr is not None
    written = running.process.stderr.read()
    assert f"{_chain(running)}: line {index + 1} " in written, written
    assert f"broken at sequence {damaged}" in written, written
    assert "Traceback" not in written, written
