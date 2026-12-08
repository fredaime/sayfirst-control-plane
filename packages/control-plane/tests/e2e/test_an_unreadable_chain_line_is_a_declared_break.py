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
import re
import socket
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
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


# -- what a reader accepts and a later step refuses is a break too ---------------


def _documents(running: _Daemon) -> list[dict[str, object]]:
    """Every line of the chain that still parses as an object, in file order."""
    found: list[dict[str, object]] = []
    for line in _chain(running).read_bytes().splitlines():
        try:
            document = json.loads(line)
        except ValueError:
            continue
        if isinstance(document, dict):
            found.append(document)
    return found


def _rewrite_line(path: Path, index: int, change: Callable[[bytes], bytes]) -> int:
    """Rewrite the line at `index` and answer the sequence it held before."""
    lines = path.read_bytes().splitlines(keepends=True)
    sequence = _sequence_of(lines[index])
    body = lines[index].rstrip(b"\n")
    lines[index] = change(body) + b"\n"
    path.write_bytes(b"".join(lines))
    return sequence


def _declared(running: _Daemon) -> set[str]:
    """Every decision a readable gap line names by identity."""
    named: set[str] = set()
    for document in _documents(running):
        body = document.get("body")
        if document.get("kind") == "gap" and isinstance(body, dict):
            named.update(str(item) for item in body.get("decision_ids") or ())
    return named


def test_a_killed_life_over_an_unreadable_line_is_still_closed_and_its_losses_named(
    daemon,  # type: ignore[no-untyped-def]
) -> None:
    """C3, C4: the epoch a dead process left open is declared whatever a line elsewhere says.

    Reconciliation's comparison needs the whole chain and is `not_run`; the
    closure of the dead epoch and the naming of every decision it answered
    without an effect need only what can be read, and they are made.
    """
    running = daemon(ALLOW)
    first = {_decide(running), _decide(running)}
    _until(lambda: first <= _recorded(running), lambda: _chain(running).read_bytes())
    running.stop()
    _alter_one_byte(_chain(running), 2, "json")
    running.restart()
    with ThreadPoolExecutor(16) as pool:
        answered = set(pool.map(lambda _: _decide(running), range(120)))
    running.process.kill()  # a dead process: nothing drains, no clean marker
    running.process.wait(timeout=20)
    running.stopped = True

    running.restart()
    _status(running)
    running.restart()  # converges: a second start declares nothing twice

    documents = _documents(running)
    unclean = [
        item
        for item in documents
        if item.get("kind") == "recovery"
        and isinstance(item.get("body"), dict)
        and item["body"].get("event") == "unclean_stop"
    ]
    assert len(unclean) == 1, unclean
    neither = answered - _recorded(running) - _declared(running)
    assert neither == set(), (len(neither), len(answered))
    reconciliations = {
        item["scope"]: item for item in _status(running)["decision_store"]["reconciliations"]
    }
    assert reconciliations["local"]["state"] == "not_run", reconciliations["local"]


def test_a_policy_version_no_archive_can_hold_is_a_break_not_a_failed_start(daemon) -> None:  # type: ignore[no-untyped-def]
    running = daemon(ALLOW)
    reference = _decide(running)
    _until(lambda: reference in _recorded(running), lambda: _chain(running).read_bytes())
    running.stop()
    lines = _chain(running).read_bytes().splitlines()
    index = next(number for number, line in enumerate(lines) if b'"kind":"effect"' in line)

    def one_hex_digit(line: bytes) -> bytes:
        at = line.index(b'"policy_version":"sha256:') + len(b'"policy_version":"sha256:')
        return line[:at] + b"g" + line[at + 1 :]

    damaged = _rewrite_line(_chain(running), index, one_hex_digit)

    running.restart()  # raises unless the daemon announces its socket

    status, bundle = _ask(
        running, "GET", "/scopes/local/evidence/export?contract_generation=1&from_sequence=1"
    )
    assert status == 200, bundle
    verdict = bundle["verification"]
    assert (verdict["condition"], verdict["sequence"]) == ("broken_at", damaged), verdict
    assert _verdict(running)["condition"] == "broken_at"


def test_a_sequence_out_of_order_is_a_break_and_recording_stays_in_order(daemon) -> None:  # type: ignore[no-untyped-def]
    running = daemon(ALLOW)
    references = {_decide(running), _decide(running)}
    _until(lambda: references <= _recorded(running), lambda: _chain(running).read_bytes())
    lines = _chain(running).read_bytes().splitlines()
    last = _sequence_of(lines[-1])

    damaged = _rewrite_line(
        _chain(running),
        len(lines) - 1,
        lambda line: line.replace(b'"sequence":%d' % last, b'"sequence":%d' % (last - 2)),
    )
    later = {_decide(running), _decide(running)}

    _until(lambda: later <= _recorded(running), lambda: _chain(running).read_bytes()[-2000:])
    verdict = _verdict(running)
    assert (verdict["condition"], verdict["sequence"]) == ("broken_at", damaged), verdict
    written = [int(item["sequence"]) for item in _documents(running)][len(lines) :]
    assert written and written[0] == damaged + 1, written
    assert written == sorted(set(written)), written


def test_an_instant_outside_the_calendar_is_a_break_not_a_failed_start(daemon) -> None:  # type: ignore[no-untyped-def]
    running = daemon(ALLOW)
    reference = _decide(running)
    _until(lambda: reference in _recorded(running), lambda: _chain(running).read_bytes())
    running.stop()
    damaged = _rewrite_line(
        _chain(running),
        2,
        lambda line: re.sub(
            rb'"recorded_at":"[^"]+"', b'"recorded_at":"0001-01-01T00:00:00+23:59"', line
        ),
    )

    running.restart()  # raises unless the daemon announces its socket

    verdict = _verdict(running)
    assert (verdict["condition"], verdict["sequence"]) == ("broken_at", damaged), verdict
    after = _decide(running)
    _until(lambda: after in _recorded(running), lambda: _chain(running).read_bytes()[-2000:])


def test_a_tail_longer_than_any_entry_is_a_break_and_recording_goes_on(daemon) -> None:  # type: ignore[no-untyped-def]
    """Bytes after the last newline that no append could have written are no torn append.

    They are kept, ended by a newline, and declared as a line that is no entry.
    """
    running = daemon(ALLOW)
    reference = _decide(running)
    _until(lambda: reference in _recorded(running), lambda: _chain(running).read_bytes())
    position = _sequence_of(_chain(running).read_bytes().splitlines()[-1]) + 1
    with _chain(running).open("ab") as stream:
        stream.write(b"\x00" * 524_289)

    later = {_decide(running), _decide(running)}

    _until(lambda: later <= _recorded(running), lambda: _chain(running).read_bytes()[-2000:])
    assert _status(running)["evidence_emission"]["delivering"] is True
    verdict = _verdict(running)
    assert (verdict["condition"], verdict["sequence"]) == ("broken_at", position), verdict
    running.restart()  # raises unless the daemon announces its socket
    assert _verdict(running)["condition"] == "broken_at"


def test_a_sequence_no_reader_can_hold_is_a_break_hot_and_across_a_restart(daemon) -> None:  # type: ignore[no-untyped-def]
    """A readable line must not move where the chain stands to a number nothing can hold."""
    running = daemon(ALLOW)
    references = {_decide(running), _decide(running)}
    _until(lambda: references <= _recorded(running), lambda: _chain(running).read_bytes())
    held = _sequence_of(_chain(running).read_bytes().splitlines()[2])
    damaged = _rewrite_line(
        _chain(running),
        2,
        lambda line: line.replace(b'"sequence":%d' % held, b'"sequence":' + b"9" * 4300),
    )

    later = {_decide(running), _decide(running)}

    _until(lambda: later <= _recorded(running), lambda: _chain(running).read_bytes()[-2000:])
    assert _status(running)["evidence_emission"]["delivering"] is True
    verdict = _verdict(running)
    assert (verdict["condition"], verdict["sequence"]) == ("broken_at", damaged), verdict
    running.restart()  # raises unless the daemon announces its socket
    after = _decide(running)
    _until(lambda: after in _recorded(running), lambda: _chain(running).read_bytes()[-2000:])
    assert _verdict(running)["sequence"] == damaged
    running.stop()
    assert running.process.stderr is not None
    assert "Traceback" not in running.process.stderr.read()


def test_a_byte_turned_newline_hides_none_of_the_entries_after_it(daemon) -> None:  # type: ignore[no-untyped-def]
    running = daemon(ALLOW)
    references = [_decide(running) for _ in range(6)]
    _until(lambda: set(references) <= _recorded(running), lambda: _chain(running).read_bytes())
    raw = bytearray(_chain(running).read_bytes())
    lines = bytes(raw).split(b"\n")
    damaged = _sequence_of(lines[2])
    raw[len(lines[0]) + 1 + len(lines[1]) + 1 + 40] = 0x0A
    _chain(running).write_bytes(bytes(raw))
    later = _decide(running)
    _until(lambda: later in _recorded(running), lambda: _chain(running).read_bytes()[-2000:])

    status, page = _ask(
        running, "GET", "/scopes/local/evidence?contract_generation=1&from_sequence=1"
    )
    assert status == 200, page
    assert (page["verification"]["condition"], page["verification"]["sequence"]) == (
        "broken_at",
        damaged,
    )
    served = {
        entry["body"]["decision_id"] for entry in page["entries"] if entry["kind"] == "effect"
    }
    assert (set(references) | {later}) & _recorded(running) <= served
