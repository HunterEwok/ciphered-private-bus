# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for format_sizes.py: the numbers in the texts pass, and a wrong one is found.

Run: python3 -m unittest discover -s .github/scripts
"""

import copy
import re
import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_format as c
import format_data
import format_sizes as s


class Units(unittest.TestCase):
    def test_lineset_bytes(self):
        for members, runs, line_count, expected in (
            (0, 0, 100, (0, 0, 0)),
            (6, 6, 100, (12, 0, 0)),
            (7, 7, 100, (0, 0, 13)),
            (7, 1, 100, (0, 4, 0)),
            (2, 1, 100, (4, 0, 0)),  # a tie goes to the list
            (65534, 1, 65535, (0, 4, 0)),
            (65534, 2, 65535, (0, 8, 0)),
            (32768, 32768, 65535, (0, 0, 8192)),
            (4096, 2048, 65535, (8192, 0, 0)),  # a tie of all three goes to the list
            (4097, 2048, 65535, (0, 0, 8192)),  # the runs are not shorter than the bitmap
            (4096, 2047, 65535, (0, 8188, 0)),
        ):
            with self.subTest(members=members, runs=runs, line_count=line_count):
                self.assertEqual(s.lineset_bytes(members, runs, line_count), expected)

    def test_about(self):
        self.assertTrue(s.about("136", 136.1))
        self.assertTrue(s.about("584", 584.54))  # cut to the digits written
        self.assertTrue(s.about("11.9", 11.93))
        self.assertTrue(s.about("1.2 × 10^-10", 1.164e-10))
        self.assertTrue(s.about("4.0 x 10^-7", 4.0000004e-7))
        self.assertFalse(s.about("13", 11.93))
        self.assertFalse(s.about("1.3 × 10^-10", 1.164e-10))

    def test_strings_of_a_table(self):
        self.assertEqual(s.strings({"a": "x", "b": [{"c": "y"}, 1], "d": 2}), ["x", "y"])


@unittest.skipUnless(c.DATA.exists() and c.DOC.exists(), "the format is not present")
class Texts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.right = tomllib.loads(c.DATA.read_text(encoding="utf-8"))
        cls.model = format_data.build(cls.right)
        cls.texts = {
            s.DOCUMENT: c.DOC.read_text(encoding="utf-8"),
            s.DATA: " ".join(s.strings(cls.right)),
            s.RULES: " ".join(s.strings(tomllib.loads(c.RULES.read_text(encoding="utf-8")))),
        }

    def errors(self, raw: format_data.Table) -> list[str]:
        return s.errors(format_data.build(raw), self.texts)

    def test_texts_pass(self):
        self.assertEqual(s.errors(self.model, self.texts), [])

    def test_every_statement_is_compared(self):
        for claim in s.CLAIMS:
            with self.subTest(file=claim.file, pattern=claim.pattern):
                text = " ".join(self.texts[claim.file].split())
                self.assertIsNone(s.fault(claim, self.model, text))
                self.assertIn("no longer in the text", s.fault(claim, self.model, "") or "")
                found = re.search(claim.pattern, text)
                if isinstance(claim, s.Holds):
                    false = s.Holds(claim.file, claim.pattern, lambda _m: False)
                    self.assertIn("is not true", s.fault(false, self.model, text) or "")
                    continue
                start = found.start(1)
                wrong = text[:start] + ("8" if text[start] == "9" else "9") + text[start + 1 :]
                self.assertIn("computed", s.fault(claim, self.model, wrong) or "")

    def test_limit_that_is_too_high(self):
        raw = copy.deepcopy(self.right)
        raw["limits"]["Nfail"]["in_suite"].update({"0x0001": "2^47", "0x0005": "2^22"})
        raw["limits"]["Nseal"]["in_suite"].update({"0x0004": "2^37", "0x0005": "2^46"})
        found = self.errors(raw)
        for name, suite in (("Nfail", "0x0001"), ("Nfail", "0x0005"), ("Nseal", "0x0004"), ("Nseal", "0x0005")):
            text = f"limits.{name}: the chance"
            self.assertTrue(any(text in e and suite in e for e in found), f"{name} in {suite}: {found}")

    def test_payload_that_does_not_fit_a_datagram(self):
        raw = copy.deepcopy(self.right)
        raw["numbers"]["max_payload_length"]["value"] = 1200
        self.assertTrue(any("over a datagram" in e for e in self.errors(raw)))

    def test_longest_packet(self):
        raw = copy.deepcopy(self.right)
        raw["numbers"]["gost_longest_packet_blocks"]["value"] += 1
        self.assertTrue(any("numbers.gost_longest_packet_blocks: is" in e for e in self.errors(raw)))


if __name__ == "__main__":
    unittest.main()
