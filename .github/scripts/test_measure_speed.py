# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of measure_speed.py: what it reads, how it compares, and which program runs with the library
of the commit it compares with. Nothing is built or counted here.

Run: python3 -m unittest discover -s .github/scripts -p 'test_measure_speed.py'
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import measure_speed as m

OPERATIONS = """
[[speed.operation]]
name = "packet"
program = "packet 0x0001"
times = 10
bytes = 16
counts = "cpb_core_*"
growth_limit_percent = 1

[[speed.operation]]
name = "session"
program = "session 0x0003"
times = 1
bytes = 0
counts = "cpb_core_*"
"""
ACCEPTED = """
[[speed.accepted_growth]]
operations = ["packet"]
percent = 5
reason = "a check of the sender"
"""
COUNTED = """==7== Events    : Ir
==7== Collected : 152528199
==7==
==7== I   refs:      152,528,199
"""
AUTHOR = ("-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "core.hooksPath=/dev/null")


class ReadTest(unittest.TestCase):
    def test_the_operations_of_the_repository_are_read(self) -> None:
        speed = m.read_speed((m.ROOT / m.CONFIG).read_text(encoding="utf-8"))
        self.assertTrue(speed.operations)
        self.assertTrue(any(operation.growth_limit_percent for operation in speed.operations))

    def test_a_commit_without_the_table_has_no_operation(self) -> None:
        self.assertEqual(m.read_speed("[target.x86_64]\n"), m.Speed([], []))

    def test_what_is_wrong_in_the_file_is_refused(self) -> None:
        for text, reason in (
            (OPERATIONS.replace("times = 10\n", ""), "has no 'times'"),
            (OPERATIONS.replace('"session"', '"packet"'), "two operations have one name"),
            (OPERATIONS + ACCEPTED.replace('"packet"', '"parcel"'), "parcel, which is no operation"),
            (OPERATIONS + ACCEPTED.replace('["packet"]', '"packet"'), "names no list of operations"),
            (OPERATIONS + ACCEPTED + ACCEPTED, "accepted twice for one operation"),
            (OPERATIONS + ACCEPTED.replace("a check of the sender", " "), "has no reason"),
            (OPERATIONS + ACCEPTED.replace("5", "0"), "is not a positive whole number"),
            (OPERATIONS + ACCEPTED.replace("5", "5.5"), "is not a positive whole number"),
        ):
            with self.subTest(reason), self.assertRaisesRegex(m.SpeedError, reason):
                m.read_speed(text)


class ComparedTest(unittest.TestCase):
    def setUp(self) -> None:
        self.before = m.read_speed(OPERATIONS)
        self.packet, self.session = self.before.operations

    def test_the_cost_is_of_one_operation_without_the_group(self) -> None:
        counts = {self.packet.repeated: 1500, self.packet.without: 500}
        self.assertEqual(m.cost(self.packet, counts), 100)

    def test_a_growth_up_to_the_limit_passes_and_one_above_fails(self) -> None:
        self.assertIsNone(m.Compared(self.packet, 1000, 1010, None).error())
        self.assertIsNone(m.Compared(self.packet, 1000, 500, None).error())
        self.assertIn("packet: 1.10 % more instructions", m.Compared(self.packet, 1000, 1011, None).error() or "")

    def test_an_operation_without_a_limit_is_only_shown(self) -> None:
        compared = m.Compared(self.session, 1000, 3000, None)
        self.assertIsNone(compared.error())
        self.assertIn("| +200.00 % | none |", compared.row())

    def test_an_operation_that_takes_nothing_is_an_error(self) -> None:
        with self.assertRaises(m.SpeedError):
            m.Compared(self.packet, 0, 0, None).error()

    def test_a_growth_the_change_accepts_passes_up_to_its_number(self) -> None:
        accepted = m.new_accepted(m.read_speed(OPERATIONS + ACCEPTED), self.before)["packet"]
        within = m.Compared(self.packet, 1000, 1050, accepted)
        self.assertIsNone(within.error())
        self.assertIn("5 % (a check of the sender)", within.row())
        self.assertIsNotNone(m.Compared(self.packet, 1000, 1051, accepted).error())

    def test_one_entry_accepts_the_growth_of_several_operations(self) -> None:
        both = ACCEPTED.replace('["packet"]', '["packet", "session"]')
        self.assertEqual(set(m.new_accepted(m.read_speed(OPERATIONS + both), self.before)), {"packet", "session"})

    def test_a_growth_accepted_before_counts_no_more(self) -> None:
        after = m.read_speed(OPERATIONS + ACCEPTED)
        self.assertEqual(m.new_accepted(after, after), {})
        larger = m.read_speed(OPERATIONS + ACCEPTED.replace("5", "7"))
        self.assertEqual(m.new_accepted(larger, after)["packet"].percent, 7)


class CountTest(unittest.TestCase):
    side = m.Side(Path("/build/cpb-speed"))
    run_of_packets = m.Run("packet 0x0001", 10, 16, "cpb_core_*")

    def count(self, output: str) -> int:
        with mock.patch.object(m, "run_command", return_value=output) as command:
            counted = m.count(self.side, self.run_of_packets)
        self.assertEqual(command.call_args.args[0][-5:], ["/build/cpb-speed", "packet", "0x0001", "10", "16"])
        return counted

    def test_the_count_of_callgrind_is_read(self) -> None:
        self.assertEqual(self.count(f"done\n{COUNTED}"), 152_528_199)

    def test_a_run_that_did_not_end_or_counted_nothing_is_an_error(self) -> None:
        for output in (COUNTED, "done\n", "done\n==7== Collected : 0\n"):
            with self.subTest(output), self.assertRaisesRegex(m.SpeedError, "counted nothing"):
                self.count(output)

    def test_a_command_that_fails_shows_what_it_printed(self) -> None:
        with self.assertRaisesRegex(m.SpeedError, "status 3:\nthe cause"):
            m.run_command(["sh", "-c", "echo the cause; exit 3"], Path("/"))


class SourcesTest(unittest.TestCase):
    """Which checkout gives the program that runs with the library of the earlier commit."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "repository"
        self.root.mkdir()
        self.git("init", "--quiet")
        root = mock.patch.object(m, "ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)

    def git(self, *arguments: str) -> str:
        command = ["git", *AUTHOR, *arguments]
        return subprocess.run(command, cwd=self.root, capture_output=True, text=True, check=True).stdout.strip()

    def commit(self, **files: str) -> str:
        for name, text in files.items():
            path = self.root / {"header": "include/cpb.h", "program": "tools/speed/main.rs"}[name]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        self.git("add", "--all")
        self.git("commit", "--quiet", "--message", "test")
        return self.git("rev-parse", "HEAD")

    def test_one_program_runs_with_both_libraries_of_one_interface(self) -> None:
        base = self.commit(header="one")
        head = self.commit(program="new")
        self.assertEqual(m.sources_for(base, head, self.root.parent / "base"), self.root)

    def test_another_interface_gets_the_program_of_its_own_commit(self) -> None:
        base = self.commit(header="one", program="old")
        head = self.commit(header="two", program="new")
        sources = m.sources_for(base, head, self.root.parent / "base")
        self.assertEqual((sources / "tools" / "speed" / "main.rs").read_text(encoding="utf-8"), "old")
        self.assertEqual((sources / "include" / "cpb.h").read_text(encoding="utf-8"), "one")

    def test_another_interface_without_a_program_is_an_error(self) -> None:
        base = self.commit(header="one")
        head = self.commit(header="two", program="new")
        with self.assertRaisesRegex(m.SpeedError, "has no tools/speed"):
            m.sources_for(base, head, self.root.parent / "base")


if __name__ == "__main__":
    unittest.main()
