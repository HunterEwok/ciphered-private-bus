#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Compares the three ways of tests/conformance/tests/guided_lives.rs to look for a known fault of a library.

    python3 tools/compare_searches.py FOLDER --fault NAME LIBRARY WORDS [--fault ...] [--seeds N] [--seconds N]

A fault is given by a short name, the folder of a library that has it, and the words of its finding, separated by "|".
Each way looks for each fault with the same seeds, and as many searches run side by side as there are jobs, in the order
of the seeds, so that a run that is stopped has as many searches of each way. FOLDER/searches.jsonl gets a line for each
search and FOLDER/table.txt the comparison so far; run again with the same folder, the script does only what is missing.

A search that found nothing counts with its whole time limit in the mean time. "guided" is better at a fault if its mean
time is by a fifth shorter than that of each of the other two and no smaller share of its searches found the fault.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import mean
from threading import Lock

ROOT = Path(__file__).resolve().parent.parent
TEST = "a_way_to_look_for_a_finding"
PROGRAM = "guided_lives"
WAYS = ("new", "changed", "guided")
GUIDED = "guided"
FIRST_SEED = 1_000_003
SEEDS, SECONDS = 20, 120
MILLISECONDS = 1000
MUCH_SHORTER = 0.8
SUITE = "0x0001"
END_OF_A_LOG = 3000


def program(library: str) -> Path:
    """The test program, built for a library, which it names for good."""
    environment = {**os.environ, "CPB_LIBRARY_DIR": library, "CARGO_PROFILE_DEV_OPT_LEVEL": "2"}
    command = ["cargo", "test", "--package", "cpb-conformance", "--test", PROGRAM, "--no-run"]
    done = subprocess.run(command, cwd=ROOT / "tests", env=environment, capture_output=True, text=True, check=False)
    built = re.search(rf"\((\S*/{PROGRAM}-[0-9a-f]+)\)", done.stderr)
    if done.returncode or not built:
        sys.exit(f"the tests do not build:\n{done.stderr[-END_OF_A_LOG:]}")
    return ROOT / "tests" / built[1]


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def table(searches: list[dict], faults: list[str], seconds: int) -> str:
    """The comparison, by fault and way."""
    head = f"{'fault':<12}{'way':<9}{'runs':>5}{'found':>7}{'mean s':>8}{'lives/s':>9}"
    lines = [f"{head}{'situations/s':>14}{'standings':>10}{'transitions':>12}{'serving %':>10}"]
    won = 0
    for fault in faults:
        times, shares = {}, {}
        for way in WAYS:
            of_it = [each for each in searches if (each["fault"], each["way"]) == (fault, way)]
            if not of_it:
                continue
            spent = sum(each["milliseconds"] for each in of_it) / MILLISECONDS
            serving = sum(each["milliseconds_of_the_search"] for each in of_it) / MILLISECONDS
            shares[way] = mean(each["found"] for each in of_it)
            limited = (each["milliseconds"] / MILLISECONDS if each["found"] else seconds for each in of_it)
            times[way] = mean(min(one, seconds) for one in limited)
            text = f"{fault:<12}{way:<9}{len(of_it):>5}{shares[way]:>7.0%}{times[way]:>8.1f}"
            text += f"{sum(each['lives'] for each in of_it) / spent:>9.2f}"
            text += f"{sum(each['situations'] for each in of_it) / spent:>14.2f}"
            for name, width in (("standings", 10), ("transitions", 12)):
                text += f"{mean(each[name] for each in of_it):>{width}.0f}"
            lines.append(f"{text}{serving / spent:>10.1%}")
        if len(times) == len(WAYS):
            others = [way for way in WAYS if way != GUIDED]
            is_shorter = all(times[GUIDED] <= MUCH_SHORTER * times[way] for way in others)
            is_better = is_shorter and all(shares[GUIDED] >= shares[way] for way in others)
            won += is_better
            lines.append(f"{fault}: guided is {'better' if is_better else 'not better'} than both")
    lines.append(f"guided is better at {won} of {len(faults)} faults; it wins with 2 of 3")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(prog="compare_searches.py")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--fault", nargs=3, action="append", required=True, metavar=("NAME", "LIBRARY", "WORDS"))
    parser.add_argument("--seeds", type=int, default=SEEDS)
    parser.add_argument("--seconds", type=int, default=SECONDS)
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    arguments = parser.parse_args()
    folder = arguments.folder.resolve()
    folder.mkdir(parents=True, exist_ok=True)
    results, lock = folder / "searches.jsonl", Lock()
    searches = read(results)
    done = {(each["fault"], each["way"], each["seed"]) for each in searches}
    names = [name for name, _, _ in arguments.fault]
    programs = {}
    for name, library, _ in arguments.fault:
        # The next build takes the place of this one.
        programs[name] = folder / f"{PROGRAM}-{name}"
        shutil.copy(program(str(Path(library).resolve())), programs[name])
    seeds = [FIRST_SEED * number for number in range(1, arguments.seeds + 1)]
    waiting = [
        (name, words, way, seed)
        for seed in seeds
        for name, _, words in arguments.fault
        for way in WAYS
        if (name, way, seed) not in done
    ]
    begun = time.monotonic()

    def search(task: tuple[str, str, str, int]) -> None:
        name, words, way, seed = task
        told, output = folder / f"{name}-{way}-{seed}.json", folder / f"{name}-{way}-{seed}.txt"
        told.unlink(missing_ok=True)
        variables = {
            "CPB_SEARCH": way,
            "CPB_SEARCH_SECONDS": str(arguments.seconds),
            "CPB_FUZZ_SEED": str(seed),
            "CPB_FUZZ_NAME_SOUGHT": words,
            "CPB_FUZZ_PROGRESS": str(told),
            "CPB_FUZZ_TALLY": str(folder / f"{name}-{way}-{seed}.tally"),
            "CPB_CONFORMANCE_ONLY_SUITE": SUITE,
        }
        command = [programs[name], "--exact", "--include-ignored", TEST]
        with output.open("w") as log:
            environment = {**os.environ, **variables}
            tests = ROOT / "tests" / "conformance"
            ended = subprocess.run(command, cwd=tests, env=environment, stdout=log, stderr=log, check=False)
        with lock:
            if ended.returncode or not told.exists():
                print(f"BROKE OFF: {name} {way} {seed}, status {ended.returncode}: {output}", flush=True)
                return
            result = {"fault": name, **read(told)[0]}
            searches.append(result)
            with results.open("a") as file:
                file.write(json.dumps(result) + "\n")
            (folder / "table.txt").write_text(table(searches, names, arguments.seconds) + "\n")
            minutes = (time.monotonic() - begun) / 60
            what = f"found after {result['milliseconds'] / MILLISECONDS:.0f} s" if result["found"] else "not found"
            print(f"alive {minutes:.0f} min: {len(searches)} searches done; {name} {way} {seed}: {what}", flush=True)
        for path in (told, output, folder / f"{name}-{way}-{seed}.tally"):
            path.unlink(missing_ok=True)

    with ThreadPoolExecutor(arguments.jobs) as pool:
        list(pool.map(search, waiting))
    print(table(searches, names, arguments.seconds))
    return 0


if __name__ == "__main__":
    sys.exit(main())
