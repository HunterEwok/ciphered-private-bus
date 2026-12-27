# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the runner of the guided search (tools/run_guided_group.py), with a program in place of the target that
plays no lives."""

import contextlib
import io
import json
import os
import signal
import tempfile
import threading
import time
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

import run_guided_group
from run_guided_group import BROKEN, FOUND, NOTHING_FOUND, ONLY_KNOWN

SUITE, OTHER_SUITE = "0x0001", "0x0006"
FINDING = "00000000000000aa"
OTHER_FINDING = "00000000000000bb"
# Two findings whose kinds are the same for as long as the beginning of a kind goes.
KIND = "after the steps: " + "a device holds a record that it has no use for; " * 10
LIFE = f"# finding {FINDING}: {KIND}\n# step 3 failed\nsuite {SUITE}\nrest\n"
OTHER_LIFE = f"# finding {OTHER_FINDING}: {KIND}another one\n# step 5 failed\nsuite {SUITE}\nrest\n"
# After so many seconds the target says that it met each of the two; the lines come in another order.
FIRST_AFTER, OTHER_FIRST_AFTER = 50, 20
# Imitates what the runner reads of the target. FAKE says what goes wrong. It takes as little time as it can.
TARGET = f"""#!/usr/bin/env python3
import os, pathlib, signal, sys, time

fake = os.environ.get("FAKE", "")
first, told = os.environ.get("CPB_GUIDED_FIRST_INPUTS"), os.environ.get("CPB_GUIDED_TOLD_LIFE")
if first:
    pathlib.Path(first, "first-1").write_bytes(b"1")
    suites = "" if fake == "no-suite" else "{SUITE}\\n{OTHER_SUITE}\\n"
    pathlib.Path(first).with_name("suites.txt").write_text(suites)
    sys.exit(0)
prefix = next(each for each in sys.argv if each.startswith("-artifact_prefix=")).partition("=")[2]
names = [each for each in sys.argv[1:] if not each.startswith("-")]
if fake != "no-counters":
    print("INFO: Loaded 1 modules   (500 inline 8-bit counters): 500 [0x7f, 0x80), ")
if told:
    pathlib.Path(told).write_text("# the library ended the program\\nsuite {SUITE}\\nrest\\n")
    sys.exit(77)
log = open(os.environ["CPB_GUIDED_LOG"], "a")
asked = ("OTHER_LIVES", "SHARED_LIVES", "RANDOM_LIVES", "WITHOUT_MARKS")
told = " ".join(os.environ.get("CPB_GUIDED_" + name, "no") for name in asked)
assert "-merge=1" in sys.argv or "-reload=0" in sys.argv or os.environ.get("CPB_GUIDED_FULL_LOAD")
pathlib.Path(os.environ["CPB_LIBRARY_DIR"], f"told-{{os.getpid()}}").write_text(told)
log.write(f"began {{time.time() - 2}}\\nplayed 3 1 192 30 60 9 3\\nmarks 5 6\\nmarks 7\\n")
log.flush()
if fake == "finding":
    met = [("{FINDING}", {FIRST_AFTER}), ("{FINDING}", {FIRST_AFTER} + 1), ("{OTHER_FINDING}", {OTHER_FIRST_AFTER})]
    for name, after in met:
        log.write(f"found {{name}} {{time.time() + after}}\\n")
    pathlib.Path(os.environ["CPB_GUIDED_FINDINGS"], "{FINDING}.txt").write_text({LIFE!r})
    pathlib.Path(os.environ["CPB_GUIDED_FINDINGS"], "{OTHER_FINDING}.txt").write_text({OTHER_LIFE!r})
if fake == "crash":
    pathlib.Path(prefix, "crash-0123").write_bytes(b"0")
    sys.exit(77)
if fake == "broken":
    print("thread 'main' panicked at hidden/place.rs:1:2")
    print("tools/run_guided_group.py: cannot write a file", flush=True)
    sys.exit(1)
if fake == "waits":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(72))
    print("ready", flush=True)
    time.sleep(60)
if "-merge=1" in sys.argv:
    smaller, kept = names
    pathlib.Path(smaller, "a").write_bytes(pathlib.Path(kept, "a").read_bytes())
    print("MERGE-OUTER: 1 new files with 9 new features added; 7 new coverage edges")
elif os.environ.get("CPB_GUIDED_FULL_LOAD"):
    print("".join(f"Running: {{name}}\\n" for name in names))
else:
    pathlib.Path(names[0], "new-" + str(os.getpid())).write_bytes(b"2")
    print("#8\\tNEW    cov: 40 ft: 50 corp: 2/9b\\n#10\\tDONE   cov: 41 ft: 51 corp: 3/9b")
    print("stat::number_of_executed_units: 10\\nstat::peak_rss_mb:              77")
"""
EXECUTABLE = 0o755
SECONDS_TO_START = 10
JOBS_OF_A_SERVER = 32
SECONDS_OF_A_SHORT_RUN = 60
SECONDS_OF_A_LONG_RUN = 4800


class SearchTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.corpus, self.findings = self.folder / "corpus", self.folder / "findings"
        self.target = self.folder / "target"
        self.target.write_text(TARGET)
        self.target.chmod(EXECUTABLE)
        for name in (signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, name, signal.getsignal(name))

    def run_it(self, *arguments: str, fake: str = "") -> tuple[int, str]:
        """Runs the script with the fake target; gives its exit status and what it printed."""
        folders = ["--corpus", str(self.corpus), "--findings", str(self.findings)]
        printed = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"CPB_LIBRARY_DIR": str(self.folder), "FAKE": fake}),
            mock.patch.object(run_guided_group, "build_target", return_value=self.target),
            mock.patch.object(run_guided_group, "LOOK_SECONDS", 1),
            contextlib.redirect_stdout(printed),
        ):
            status = run_guided_group.main([*folders, *arguments])
        return status, printed.getvalue()

    def test_a_search_without_findings_gives_its_numbers(self) -> None:
        numbers = self.folder / "summary.json"
        status, _ = self.run_it("1", "--jobs", "2", "--summary", str(numbers))
        self.assertEqual(status, NOTHING_FOUND)
        told = json.loads(numbers.read_text())
        self.assertEqual(
            {name: told[name] for name in ("runs", "corpus", "reached", "findings")},
            {
                "runs": 20,
                "corpus": 2,
                "reached": 41,
                "findings": 0,
            },
        )
        self.assertIsInstance(told["runs_per_second"], int)
        self.assertEqual(list(told["suites"]), [SUITE, OTHER_SUITE])
        of_a_suite = told["suites"][SUITE]
        self.assertEqual([of_a_suite[name] for name in ("runs", "places", "memory_mib_of_a_process")], [10, 500, 77])
        parts = {"beginning": 10, "steps": 20, "end": 3, "judging": 1}
        self.assertEqual((of_a_suite["read_again"], of_a_suite["milliseconds_of_a_life"]), (1, parts))
        self.assertEqual((of_a_suite["steps_of_a_life"], of_a_suite["marks"]), (64, 3))

    def told_to_the_target(self) -> set[str]:
        return {path.read_text() for path in self.folder.glob("told-*")}

    def test_a_process_is_told_of_the_lives_of_the_other_suites(self) -> None:
        self.assertEqual(self.run_it("1", "--jobs", "2")[0], NOTHING_FOUND)
        own, other = (self.corpus.resolve() / suite for suite in (SUITE, OTHER_SUITE))
        self.assertEqual(self.told_to_the_target(), {f"{other} {own} no no", f"{own} {other} no no"})

    def test_a_search_may_leave_the_marks_out(self) -> None:
        self.assertEqual(self.run_it("1", "--jobs", "1", "--suites", SUITE, "--without-marks")[0], NOTHING_FOUND)
        self.assertEqual({told.split()[-1] for told in self.told_to_the_target()}, {"1"})

    def test_random_lives_go_on_from_nothing(self) -> None:
        self.assertEqual(self.run_it("1", "--jobs", "1", "--suites", SUITE, "--random-lives")[0], NOTHING_FOUND)
        self.assertEqual(self.told_to_the_target(), {"no no 1 no"})

    def test_a_life_that_went_wrong_is_kept_as_a_case_with_its_command(self) -> None:
        status, printed = self.run_it("1", "--jobs", "1", "--suites", SUITE, fake="finding")
        self.assertEqual(status, FOUND)
        self.assertIn(f"FINDING, kind 1: {FINDING}: after the steps: a device holds a record", printed)
        kinds = json.loads((self.findings / "kinds.json").read_text())
        life = f"{FINDING}.txt"
        self.assertEqual((len(kinds), kinds[0]["cases"], kinds[0]["first"]["input"]), (2, 1, life))
        repeat = f"python3 tools/play_life.py {life}"
        self.assertEqual(kinds[0]["first"]["repeat"], repeat)
        self.assertEqual((self.findings / "kind-1" / "case-1" / life).read_text(), LIFE)

    def test_two_findings_that_begin_alike_are_two(self) -> None:
        numbers = self.folder / "summary.json"
        arguments = ("1", "--jobs", "3", "--suites", SUITE, "--summary", str(numbers))
        status, printed = self.run_it(*arguments, fake="finding")
        self.assertEqual(status, FOUND)
        kinds = json.loads((self.findings / "kinds.json").read_text())
        self.assertEqual(
            [(kind["first"]["section"], kind["cases"]) for kind in kinds],
            [(f"finding {FINDING}", 3), (f"finding {OTHER_FINDING}", 3)],
        )
        self.assertEqual(len({kind["name"] for kind in kinds}), 2)
        told = json.loads(numbers.read_text())
        self.assertEqual(told["findings"], 2)
        found = [(each["name"], each["lives"], each["processes"], each["kind"]) for each in told["found"]]
        self.assertEqual(found, [(OTHER_FINDING, 3, 3, f"{KIND}another one"), (FINDING, 6, 3, KIND)])
        first, second = (each["first_after_seconds"] for each in told["found"])
        self.assertTrue(OTHER_FIRST_AFTER <= first < FIRST_AFTER <= second, told["found"])
        self.assertIn(f"finding {OTHER_FINDING}: first after {first} s, 3 lives in 3 processes: {KIND}another", printed)

    def test_a_known_finding_fails_nothing_but_is_still_there(self) -> None:
        known = self.folder / "known.txt"
        known.write_text(f"# a comment\n{FINDING}  # why\n{OTHER_FINDING}\n")
        status, printed = self.run_it("1", "--jobs", "2", "--known", str(known), fake="finding")
        self.assertEqual(status, ONLY_KNOWN)
        self.assertIn("findings 0, known 2", printed)
        self.assertIn(f"finding {FINDING} (known): first after", printed)
        self.assertEqual(list(self.findings.iterdir()), [])

    def test_a_life_at_which_the_program_ended_is_a_finding(self) -> None:
        with mock.patch.object(run_guided_group, "MOST_ENDS", 2):
            status, printed = self.run_it("100", "--jobs", "1", "--suites", SUITE, fake="crash")
        self.assertEqual(status, FOUND)
        self.assertIn("program_ended_by_crash", printed)
        kinds = json.loads((self.findings / "kinds.json").read_text())
        self.assertEqual((len(kinds), kinds[0]["cases"]), (1, 2))
        life = (self.findings / "kind-1" / "case-1" / "program_ended_by_crash.txt").read_text()
        self.assertIn(f"\n# the library ended the program\nsuite {SUITE}\nrest\n", life)

    def test_a_process_that_breaks_off_shows_only_its_own_message(self) -> None:
        status, printed = self.run_it("1", "--jobs", "1", fake="broken")
        self.assertEqual(status, BROKEN)
        self.assertIn("BROKEN OFF: cannot write a file", printed)
        self.assertNotIn("panicked", printed)

    def test_a_library_that_does_not_count_or_has_no_suite_is_told(self) -> None:
        for fake, reason in (("no-counters", "CPB_LIBRARY_BUILD=instrumented"), ("no-suite", "no cipher suite")):
            status, printed = self.run_it("1", "--jobs", "1", fake=fake)
            self.assertEqual(status, BROKEN)
            self.assertIn(reason, printed)
        self.assertEqual(self.run_it("1", "--jobs", "1", "--without-a-group", fake="no-suite")[0], NOTHING_FOUND)

    def test_a_merge_leaves_the_lives_that_are_needed_and_plays_them(self) -> None:
        kept = self.corpus / SUITE
        kept.mkdir(parents=True)
        for name in ("a", "b"):
            (kept / name).write_bytes(name.encode())
        status, printed = self.run_it("--merge", "--jobs", "2")
        self.assertEqual(status, NOTHING_FOUND, printed)
        self.assertEqual([path.name for path in kept.iterdir()], ["a"])
        self.assertEqual(sorted(path.name for path in self.corpus.iterdir()), [SUITE, OTHER_SUITE])
        self.assertIn("1 lives stay of 2", printed)
        self.assertIn("reach 7 of 500 places", printed)

    def test_a_signal_ends_the_search_which_says_what_it_came_to(self) -> None:
        def interrupt() -> None:
            end = time.monotonic() + SECONDS_TO_START
            while not any(self.corpus.glob("*")) and time.monotonic() < end:
                time.sleep(0.1)
            time.sleep(1)
            os.kill(os.getpid(), signal.SIGINT)

        numbers = self.folder / "summary.json"
        interrupter = threading.Thread(target=interrupt)
        interrupter.start()
        status, printed = self.run_it("100", "--jobs", "2", "--summary", str(numbers), fake="waits")
        interrupter.join()
        self.assertEqual(status, NOTHING_FOUND, printed)
        # Three lives of each process, by its log.
        self.assertEqual(json.loads(numbers.read_text())["runs"], 6)

    def test_a_process_ended_for_its_memory_is_no_finding(self) -> None:
        with mock.patch.object(run_guided_group, "MOST_ENDS", 1):
            status, printed = self.run_it(
                "9", "--jobs", "1", "--suites", SUITE, "--memory-gib", "0.000001", fake="waits"
            )
        self.assertEqual(status, NOTHING_FOUND)
        self.assertIn("MEMORY", printed)
        self.assertIn("3 lives played", printed)


class PartsTest(unittest.TestCase):
    def test_each_suite_has_its_share_of_the_processes(self) -> None:
        suites = sorted(run_guided_group.SHARES)
        for offset in (0, 0.5, 0.99):
            plan = run_guided_group.turns_of(suites, JOBS_OF_A_SERVER, SECONDS_OF_A_SHORT_RUN, offset)
            self.assertEqual({len(turns) for turns in plan}, {1})
            counted = Counter(suite for turns in plan for suite, _ in turns)
            for suite, share in run_guided_group.SHARES.items():
                self.assertLess(abs(counted[suite] - JOBS_OF_A_SERVER * share / 100), 1, (suite, offset))

    def test_a_suite_with_less_than_a_turn_has_one_in_some_runs(self) -> None:
        suites = sorted(run_guided_group.SHARES)
        runs = [run_guided_group.turns_of(suites, 1, SECONDS_OF_A_SHORT_RUN, offset / 100) for offset in range(100)]
        self.assertEqual({sum(seconds for _, seconds in turns) for (turns,) in runs}, {SECONDS_OF_A_SHORT_RUN})
        counted = Counter(suite for ((turn,),) in runs for suite in turn[:1])
        self.assertEqual(counted, run_guided_group.SHARES)

    def test_a_long_run_of_one_process_goes_through_the_suites(self) -> None:
        (turns,) = run_guided_group.turns_of(["0x0001", "0x0003", "0x0006"], 1, SECONDS_OF_A_LONG_RUN, 0.5)
        self.assertEqual(turns, [("0x0001", 2100), ("0x0003", 600), ("0x0006", 2100)])

    def test_seconds_or_a_merge_are_asked_for_and_new_findings(self) -> None:
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {"CPB_LIBRARY_DIR": folder}):
            (Path(folder) / "old").write_text("")
            for wrong in ([], ["5", "--merge"], ["0"], ["5", "--jobs", "0"], ["5", "--findings", folder]):
                with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                    run_guided_group.read_arguments(["--corpus", "c", "--findings", "f", *wrong])


if __name__ == "__main__":
    unittest.main()
