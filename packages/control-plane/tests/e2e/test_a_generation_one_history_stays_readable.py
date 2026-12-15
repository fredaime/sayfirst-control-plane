# SPDX-License-Identifier: Apache-2.0
"""Article 13: what generation 1 wrote stays readable once generation 2 is current.

Generation 2 refuses invisible characters in a request; it does not refuse
them in a record. A store and a chain written under generation 1 — the only
generation 0.3.3 served, and still served beside generation 2 — may carry
them, and a daemon of this release starts over them, reconciles, serves every
record in both generations, exports it, and the export verifies offline.
Tightening a reader instead would make an existing chain illegible (the class
of defect M9 was).
"""

from __future__ import annotations

import time

import pytest
from sayfirst_contract.evidence import ChainCondition, verify_export
from sayfirst_testing.schemas import document_is_valid

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

MARK = "QZXV"
#: What a generation 1 ask may carry and generation 2 refuses.
CARRIED = (
    "\x1b[31m",
    "\x9b31m",
    "\x00",
    "\t",
    "\r",
    "\n",
    "\x7f",
    "\u061c",
    "\u200e",
    "\u202e",
    "\u2066",
    "\u2028",
    "\u2029",
    "\ud800",
)
RULES = [("allow", "example.effect"), ("suspend", "example.waits")]


def _ask(generation: int, capability: str, **members: object) -> dict[str, object]:
    return {
        "contract_generation": generation,
        "capability": capability,
        "scope": "local",
        **members,
    }


def _read(session, reference: str, generation: int) -> dict:  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + 10
    while True:
        status, document = session.request(
            "GET", f"/decisions/{reference}?contract_generation={generation}&scope=local"
        )
        if status == 200:
            return document
        assert status == 404 and time.monotonic() < deadline, (status, document)
        time.sleep(0.02)


def test_a_generation_one_history_restarts_reads_exports_and_verifies(composed) -> None:  # type: ignore[no-untyped-def]
    first = composed(rules=RULES)
    written: dict[str, str] = {}
    for character in CARRIED:
        correlation = MARK + character + MARK
        status, document = first.request(
            "POST", "/decisions", _ask(1, "example.effect", correlation=correlation)
        )
        assert status == 200, document
        written[document["decision_ref"]] = correlation
    status, suspended = first.request("POST", "/decisions", _ask(1, "example.waits"))
    assert status == 200 and suspended["outcome"] == "suspend", suspended
    reference = suspended["approval_ref"]
    reason = "ok\x1b]0;title\x07\u202eevil\n" + MARK
    status, resolved = first.request(
        "POST",
        f"/approvals/{reference}/resolution",
        {
            "contract_generation": 1,
            "scope": "local",
            "approval_ref": reference,
            "resolution": "approve",
            "reason": reason,
        },
    )
    assert status == 200, resolved
    status, resumed = first.request("POST", "/decisions", _ask(1, "example.waits"))
    assert (status, resumed["outcome"]) == (200, "allow"), resumed
    for ref in written:
        _read(first, ref, 1)
    first.flush()
    root = first.root
    first.close()

    second = composed(rules=RULES, root=root, rewrite_policy=False)

    for ref, correlation in written.items():
        for generation in (1, 2):
            record = _read(second, ref, generation)
            assert record["contract_generation"] == generation
            assert record["correlation"] == correlation
            assert document_is_valid(record, "decision-record", generation), (ref, generation)
    assert _read(second, resumed["decision_ref"], 2)["outcome"] == "allow"

    for generation in (1, 2):
        status, page = second.request(
            "GET", f"/scopes/local/evidence?contract_generation={generation}&from_sequence=1"
        )
        assert status == 200, page
        assert page["contract_version"] == str(generation)
        effects = [entry for entry in page["entries"] if entry["kind"] == "effect"]
        carried = {entry["body"].get("correlation") for entry in effects}
        assert set(written.values()) <= carried
        for entry in page["entries"]:
            assert document_is_valid(entry, "evidence-entry", generation), entry["sequence"]
        status, bundle = second.request(
            "GET",
            f"/scopes/local/evidence/export?contract_generation={generation}&from_sequence=1",
        )
        assert status == 200, bundle
        assert bundle["contract_version"] == str(generation)
        verdict = verify_export(bundle)
        assert verdict.manifest_hash_recomputes is True, verdict
        assert verdict.chain is not None and verdict.chain.condition in {
            ChainCondition.intact,
        }, verdict
