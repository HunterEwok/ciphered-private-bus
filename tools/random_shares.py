# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""How tools/run_random_tests.py shares the processor time out among its fuzzers and targets.

The runs of a whole group get most of it: a fault that needs several devices and an order of events shows only
there. A fuzzer that changes one message or record of a group that stands still, and a target of tools/fuzz that
reads bytes alone, soon comes to nothing new.

A run of a group is a work of its own in each cipher suite. What it comes to hardly depends on the suite, but a life
in the slowest takes hundreds of times as long as one in the fastest: with as many lives in each, nearly all the time
would go to the slow signatures. The fastest suite therefore gets half of the time of each such run, and the others
the rest in equal parts, so that lengths and limits of every suite are tried too.
"""

from __future__ import annotations

from dataclasses import dataclass

# In parts of a hundred, each for a run of whole groups.
RUNS_OF_A_GROUP = {
    "fuzz_lives_of_a_group": 30,
    "fuzz_written_lives_of_a_group": 20,
    "fuzz_schedules_with_failing_storage": 12,
    "fuzz_new_devices_with_failing_storage": 8,
    "fuzz_one_group_lives_on": 5,
}
# For all other fuzzers of the conformance workspace together, and for all targets together.
OTHER_FUZZERS = 20
TARGETS = 5
FASTEST_SUITE = "0x0001"
SHARE_OF_THE_FASTEST_SUITE = 0.5
# The inputs of a round of a run in one suite. In the fastest one they make so many lives that each story of
# `fuzz_lives_of_a_group` has many of them; in the slowest one a round ends within minutes.
INPUTS_IN_THE_FASTEST_SUITE = 6400
INPUTS_IN_ANOTHER_SUITE = 200


@dataclass(frozen=True)
class Part:
    """What one cipher suite gets of a run of a group."""

    suite: str
    share: float
    inputs: int


def by_suite(test: str, suites: list[str]) -> list[Part]:
    """The parts of a run of a group in the cipher suites of the library; none for another fuzzer."""
    whole = RUNS_OF_A_GROUP.get(test.rpartition("::")[2])
    if whole is None:
        return []
    others = [suite for suite in suites if suite != FASTEST_SUITE]
    if len(others) in {0, len(suites)}:
        fastest, rest = whole if not others else 0, whole
    else:
        fastest, rest = whole * SHARE_OF_THE_FASTEST_SUITE, whole * (1 - SHARE_OF_THE_FASTEST_SUITE)
    return [
        Part(suite, fastest, INPUTS_IN_THE_FASTEST_SUITE)
        if suite == FASTEST_SUITE
        else Part(suite, rest / len(others), INPUTS_IN_ANOTHER_SUITE)
        for suite in suites
    ]
