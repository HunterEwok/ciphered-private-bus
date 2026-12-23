# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the key encapsulation of the cipher suites (tools/cpb_crypto/kem.py) against the cases of
[RFC9180] and [HPKE-PQ], Appendix A: their recipient key pair, encapsulation and shared secret. The
bus takes from HPKE only its KEM (format.md, Sections 4.3 to 4.8); the rest of each case, the key
schedule and the encryptions, is not used.

    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cpb_crypto import kem, suites
from cpb_format.schema import ROOT, suite_name
from test_primitive_sources import HEXADECIMAL, raw, source_cases

FORMAT_TEXT = ROOT / "docs" / "spec" / "format.md"
# The kem_id that format.md names for the DHKEM of each suite that has one, by the section of the suite.
SUITE_SECTIONS = {
    suites.SUITE_0X0001: "### 4.3. ",
    suites.SUITE_0X0005: "### 4.7. ",
    suites.SUITE_0X0006: "### 4.8. ",
}
SECTION_START = "\n### "
KEM_IDENTIFIER = re.compile(r"KEM (0x[0-9A-F]{4})|`kem_id`(?: is the number of the suite,)? (0x[0-9A-F]{4})")
# The identifiers of [RFC9180], Section 7.1, and [HPKE-PQ], Section 8, that the cases use.
KEMS: dict[int, Any] = {0x0010: kem.DHKEM_P256_HKDF_SHA256, 0x0042: kem.MLKEM1024, 0x647A: kem.XWING}


def kem_cases() -> list[dict[str, Any]]:
    return source_cases("rfc9180", "hpke") + source_cases("hpke_pq", "hpke")


def format_kem_identifier(number: int) -> int:
    text = FORMAT_TEXT.read_text(encoding="utf-8")
    start = text.index(SUITE_SECTIONS[number])
    section = " ".join(text[start : text.index(SECTION_START, start + 1)].split())
    found = KEM_IDENTIFIER.search(section)
    if found is None:
        raise AssertionError(f"format.md names no kem_id in {SUITE_SECTIONS[number].strip('# ')}")
    return int(found.group(1) or found.group(2), HEXADECIMAL)


class KemSources(unittest.TestCase):
    def test_identifiers_are_those_of_the_format(self) -> None:
        """The labels of a DHKEM hold its kem_id ([RFC9180], Section 4.1), so its number is in every
        shared secret."""
        with_identifier = {number for number, suite in suites.SUITES.items() if isinstance(suite.kem, kem.Dhkem)}
        self.assertEqual(with_identifier, set(SUITE_SECTIONS))
        for number in sorted(with_identifier):
            with self.subTest(suite=suite_name(number)):
                self.assertEqual(suites.SUITES[number].kem.kem_id, format_kem_identifier(number))

    def test_every_published_kem_is_that_of_a_suite(self) -> None:
        """The cases are of the KEM of a cipher suite: DHKEM(P-256), X-Wing and ML-KEM-1024."""
        of_suites = [suite.kem for suite in suites.SUITES.values()]
        self.assertEqual({case["kem_id"] for case in kem_cases()}, set(KEMS))
        for scheme in KEMS.values():
            self.assertIn(scheme, of_suites)

    def test_recipient_key_pair(self) -> None:
        for case in kem_cases():
            with self.subTest(kem_id=case["kem_id"]):
                scheme = KEMS[case["kem_id"]]
                if isinstance(scheme, kem.Dhkem):
                    public = scheme.group.public_key(raw(case["skRm"]))
                else:
                    public = scheme.key_pair(raw(case["skRm"]))[1]
                self.assertEqual(public.hex(), case["pkRm"])

    def test_decap(self) -> None:
        for case in kem_cases():
            with self.subTest(kem_id=case["kem_id"]):
                shared_secret = KEMS[case["kem_id"]].decap(raw(case["enc"]), raw(case["skRm"]))
                self.assertEqual(shared_secret.hex(), case["shared_secret"])


if __name__ == "__main__":
    unittest.main()
