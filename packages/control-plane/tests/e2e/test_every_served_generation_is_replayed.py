# SPDX-License-Identifier: Apache-2.0
"""Article 13: the daemon replays the scenario set of every generation it serves.

Each published generation carries its own scenario set, and a generation the
daemon still serves is one whose scenarios are still the arbiter. The client
of a replay speaks the generation of the set it replays, so a set of
generation 1 is asked in generation 1 and answered in it.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sayfirst_contract.generation import SUPPORTED_GENERATIONS
from sayfirst_contract.golden import load_scenarios
from sayfirst_contract.replay import RunVerdict, Side, compare, replay
from sayfirst_contract_stub.stub import StubHarness
from scenario_daemon import DaemonHarness


@pytest.fixture
def daemons(tmp_path: Path):  # type: ignore[no-untyped-def]
    harness = DaemonHarness(tmp_path)
    try:
        yield harness
    finally:
        harness.close()


def test_two_generations_are_served() -> None:
    assert SUPPORTED_GENERATIONS == (2, 1)


@pytest.mark.parametrize("generation", [1, 2])
def test_the_daemon_replays_the_set_of_each_served_generation(daemons, generation: int) -> None:  # type: ignore[no-untyped-def]
    scenarios = load_scenarios(generation=generation)
    assert {item.generation for item in scenarios.values()} == {generation}
    report = replay(scenarios, daemons, Side.SERVER)

    assert report.failures() == (), [(item.name, item.detail) for item in report.failures()]
    bound = {name for name, item in scenarios.items() if item.binds_server()}
    assert {item.name for item in report.proven()} == bound
    assert report.verdict is RunVerdict.PROVEN

    stub = replay(scenarios, StubHarness(), Side.SERVER)
    assert compare(report, stub) == ()
