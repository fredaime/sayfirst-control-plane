# SPDX-License-Identifier: Apache-2.0
"""Article 9: what a scenario says its act is answered is compared, and its shape is read.

`reason_refused` asserts both that the wait stays pending and how the act was
answered. The second is not implied by the first — an act never sent leaves
the wait pending too — so a replay that dropped it from the comparison would
prove less than the scenario claims. And a scenario naming the act's answer in
a shape no replay can observe is a defect of the fixture, refused on reading.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from sayfirst_contract.golden import ContractDefect, load_scenarios
from sayfirst_contract.replay import Side, Verdict, expected_members, replay
from sayfirst_contract_stub.stub import StubHarness


def _raw() -> dict[str, object]:
    return copy.deepcopy(dict(load_scenarios()["reason_refused"].raw))


def _load(tmp_path: Path, raw: dict[str, object]):  # type: ignore[no-untyped-def]
    path = tmp_path / "scenarios.json"
    path.write_text(json.dumps({"scenarios": {"reason_refused": raw}}), encoding="utf-8")
    return load_scenarios(path)


def test_the_act_s_answer_is_part_of_what_is_compared() -> None:
    scenario = load_scenarios()["reason_refused"]
    assert expected_members(scenario)["resolution"] == {
        "result": "refused",
        "problem": "request_malformed",
    }


def test_a_replay_that_sees_another_answer_to_the_act_fails(tmp_path: Path) -> None:
    raw = _raw()
    raw["then"]["expect"]["resolution"]["problem"] = "approval_unknown"  # type: ignore[index]
    scenarios = _load(tmp_path, raw)
    report = replay(scenarios, StubHarness(), Side.SERVER)
    [line] = report.scenarios
    assert line.verdict is Verdict.FAILED, line
    assert "resolution" in line.detail, line


@pytest.mark.parametrize(
    "resolution",
    [
        "refused",
        {"result": "refused"},
        {"result": "refused", "problem": "request_malformed", "extra": 1},
        {"result": "denied", "problem": "request_malformed"},
        {"result": "refused", "problem": "zz-not-a-published-code"},
        {"result": "refused", "problem": 7},
    ],
    ids=["text", "no-problem", "extra-member", "no-such-result", "no-such-code", "not-text"],
)
def test_an_answer_to_the_act_in_a_shape_no_replay_observes_is_a_defect(
    tmp_path: Path, resolution: object
) -> None:
    raw = _raw()
    raw["then"]["expect"]["resolution"] = resolution  # type: ignore[index]
    with pytest.raises(ContractDefect, match="resolution"):
        _load(tmp_path, raw)
