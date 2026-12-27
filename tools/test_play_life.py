# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of tools/play_life.py, with a program in place of the test program that plays no lives."""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import play_life
from play_life import ENDS_WELL, GOES_WRONG, NOT_PLAYED
from run_tests import Program

# Goes wrong if a new host comes after a rest, in another way if there is a removal too, and ends itself at a copy.
PROGRAM = """#!/usr/bin/env python3
import os, pathlib, signal, sys

steps = [line.split()[0] for line in pathlib.Path(os.environ["CPB_KEPT_LIVES"]).read_text().splitlines() if line]
if "kept_lives_are_scripts" in sys.argv:
    sys.exit(101 if "nonsense" in steps else 0)
if "copy" in steps:
    os.kill(os.getpid(), signal.SIGABRT)
if "rest" in steps and "new-host" in steps[steps.index("rest"):]:
    kind = "bb: another" if "removal" in steps else "aa: a kind"
    pathlib.Path(os.environ["CPB_FUZZ_PROGRESS"]).write_text("finding " + kind + "\\n")
    print("the account of the run")
    sys.exit(101)
"""
EXECUTABLE = 0o755
HEADER = "suite 0x0001\nbeginning new-group\nnetwork\nend working\nseed 1\n"
WRONG = "# a comment\n" + HEADER + "transfer 1\nrest\ntransfer 2\ndeliver-some 4\nnew-host 3\ntransfer\nrest 1\n"


class PlayLifeTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        program = self.folder / "program"
        program.write_text(PROGRAM)
        program.chmod(EXECUTABLE)
        self.programs = [Program(str(program), self.folder, "tests/kept_lives.rs")]
        self.suites = ["0x0001"]
        self.life = self.folder / "life.txt"

    def play(self, life: str, *arguments: str) -> tuple[int, str]:
        self.life.write_text(life)
        return self.play_the_file(*arguments)

    def play_the_file(self, *arguments: str) -> tuple[int, str]:
        printed = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"CPB_LIBRARY_DIR": str(self.folder)}),
            mock.patch.object(play_life, "build", return_value=self.programs),
            mock.patch.object(play_life, "supported_cipher_suites", return_value=self.suites),
            contextlib.redirect_stdout(printed),
        ):
            return play_life.main([str(self.life), *arguments]), printed.getvalue()

    def test_the_status_says_how_the_life_ended(self) -> None:
        self.assertEqual(self.play(HEADER + "rest\n")[0], ENDS_WELL)
        status, printed = self.play(WRONG)
        self.assertEqual(status, GOES_WRONG)
        self.assertIn("the account of the run", printed)
        self.assertIn("THE LIFE GOES WRONG: aa: a kind", printed)

    def test_a_library_that_ends_the_program_is_a_finding(self) -> None:
        status, printed = self.play(HEADER + "copy\n")
        self.assertEqual(status, GOES_WRONG)
        self.assertIn("the test program ended with signal 6", printed)

    def test_what_was_not_played_is_told_from_a_finding(self) -> None:
        self.assertEqual(self.play_the_file()[0], NOT_PLAYED)
        self.assertEqual(self.play("nonsense\n")[0], NOT_PLAYED)
        programs, self.programs = self.programs, None
        self.assertEqual(self.play(WRONG)[0], NOT_PLAYED)
        self.programs, self.suites = programs, []
        self.assertEqual(self.play(WRONG)[0], NOT_PLAYED)

    def test_a_shorter_life_goes_wrong_in_the_same_way(self) -> None:
        new = self.folder / "new.txt"
        self.assertEqual(self.play(WRONG, "--shorten", str(new))[0], GOES_WRONG)
        self.assertEqual(new.read_text(), HEADER + "rest\nnew-host 3\n")
        # Without the removal it would go wrong in another way.
        self.play(HEADER + "removal\nrest\nnew-host\n", "--shorten", str(new))
        self.assertEqual(new.read_text(), HEADER + "removal\nrest\nnew-host\n")
        self.play(HEADER + "rest\ncopy 1\nrest\n", "--shorten", str(new))
        self.assertEqual(new.read_text(), HEADER + "copy 1\n")


if __name__ == "__main__":
    unittest.main()
