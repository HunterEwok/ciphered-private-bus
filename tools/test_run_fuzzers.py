# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the runner of the fuzz targets (tools/run_fuzzers.py), without running a target."""

import tempfile
import unittest
from pathlib import Path

import run_fuzzers
from run_fuzzers import MESSAGES, PACKET_CONTENTS, RECORDS

# What libFuzzer prints of a run, shortened.
OUTPUT = """INFO: seed corpus: files: 230 min: 1b max: 9970b total: 215030b rss: 40Mb
#231\tINITED cov: 1619 ft: 4180 corp: 210/190Kb exec/s: 0 rss: 60Mb
#4013\tNEW    cov: 1650 ft: 4200 corp: 211/190Kb lim: 9970 exec/s: 0 rss: 60Mb L: 20/9970 MS: 1 CMP-
#4096\tDONE   cov: 1881 ft: 5200 corp: 260/210Kb lim: 9970 exec/s: 97895 rss: 90Mb
stat::number_of_executed_units: 4096
stat::average_exec_per_sec:     97895
"""

# The exit status of libFuzzer at an input that fails.
FAILED = 77


def vector(read_as: str, type_name: str, **more: object) -> dict[str, object]:
    return {"read_as": read_as, "type": type_name, "bytes": "0a0b", **more}


def seeds_of(*vectors: dict[str, object]) -> list[tuple[str, bytes]]:
    return list(run_fuzzers.seeds_of_vectors({"cipher_suite": "0x0003", "vectors": list(vectors)}, 2))


class SeedsTest(unittest.TestCase):
    def test_a_message_and_a_content_begin_with_the_place_of_their_suite(self) -> None:
        found = seeds_of(vector("message", "HostLine"), vector("packet_content", "DataPacketContent"))
        self.assertEqual(found, [(MESSAGES, b"\x02\x0a\x0b"), (PACKET_CONTENTS, b"\x02\x0a\x0b")])

    def test_a_group_becomes_a_record_of_its_suite(self) -> None:
        self.assertEqual(seeds_of(vector("structure", "Group")), [(RECORDS, b"\x00\x03\x00\x01\x00\x03\x0a\x0b")])

    def test_a_full_group_state_is_a_message_and_a_record(self) -> None:
        targets = [target for target, _ in seeds_of(vector("message", "FullGroupState"))]
        self.assertEqual(targets, [MESSAGES, RECORDS])

    def test_a_packet_that_is_not_written_out_is_no_seed(self) -> None:
        self.assertEqual(seeds_of(vector("message", "Packet", then_repeated={"byte": "00", "count": 5})), [])

    def test_only_the_records_of_a_group_are_taken(self) -> None:
        record = bytes([0, 1]) + bytes(2) + bytes(4) + (3).to_bytes(4) + b"abc"
        public_key = bytes([3, 2]) + bytes(2) + bytes(4) + (2).to_bytes(4) + b"de"
        self.assertEqual(list(run_fuzzers.records_of_a_group(record + public_key + record)), [b"abc", b"abc"])

    def test_the_repository_gives_every_target_seeds(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            run_fuzzers.write_seeds(Path(folder))
            for target in run_fuzzers.TARGETS:
                self.assertTrue(any((Path(folder) / target).iterdir()), target)

    def test_the_seeds_of_an_earlier_run_are_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            earlier = Path(folder) / RECORDS / "earlier"
            earlier.parent.mkdir()
            earlier.write_bytes(b"")
            run_fuzzers.write_seeds(Path(folder))
            self.assertFalse(earlier.exists())


class ResultsTest(unittest.TestCase):
    def test_the_first_and_the_last_count_of_edges_are_read(self) -> None:
        found = run_fuzzers.result_of(MESSAGES, 0, OUTPUT, [])
        self.assertEqual((found.inputs, found.edges_before, found.edges_after), (4096, 1619, 1881))
        self.assertFalse(found.failed)

    def test_a_target_that_did_not_start_has_failed(self) -> None:
        found = run_fuzzers.result_of(MESSAGES, 1, "error: no such toolchain", [])
        self.assertEqual((found.inputs, found.edges_after, found.failed), (0, 0, True))

    def test_the_summary_says_how_to_repeat_a_finding(self) -> None:
        passed = run_fuzzers.result_of(MESSAGES, 0, OUTPUT, [])
        failed = run_fuzzers.result_of(RECORDS, FAILED, OUTPUT, [Path("findings/records/crash-0123")])
        text = run_fuzzers.summary([passed, failed])
        self.assertIn("| `messages` | 4096 | 1619 | 1881 | no failure |", text)
        self.assertIn("| `records` | 4096 | 1619 | 1881 | **failed** |", text)
        self.assertIn("    cargo +nightly fuzz run --fuzz-dir tools/fuzz records crash-0123", text)


if __name__ == "__main__":
    unittest.main()
