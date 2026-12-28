# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The counts of what random lives came to (`CPB_FUZZ_TALLY`, tests/README.md), and those of several rounds as one."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

TALLY_VARIABLE = "CPB_FUZZ_TALLY"
# What a run of tools/run_random_tests.py writes at its end, in its folder: the counts of its fuzzers by name.
COUNTS_FILE = "counts.json"
SITUATIONS, NEVER = "situations", "never_came_to"

type Counts = dict[str, object]


def read(path: Path) -> Counts:
    """The counts of one round; none if it wrote none."""
    return json.loads(path.read_text()) if path.exists() else {}


def together(one: Mapping[str, object], other: Mapping[str, object]) -> Counts:
    """The counts of two runs of one test as if they were one run."""
    both: Counts = dict(one)
    for name, value in other.items():
        before = both.get(name)
        if isinstance(value, dict):
            both[name] = together(before if isinstance(before, dict) else {}, value)
        elif isinstance(value, int) and isinstance(before, int):
            both[name] = before + value
        else:
            both[name] = value
    situations = both.get(SITUATIONS)
    if isinstance(situations, dict):
        both[NEVER] = sorted(name for name, times in situations.items() if not times)
    return both
