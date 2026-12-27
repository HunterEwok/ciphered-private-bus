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
from cpb_format.schema import load_format_data, parse_suite_name
from test_primitive_sources import HEXADECIMAL, raw, source_cases

# The suites whose KEM is a DHKEM, as docs/spec/format.toml describes it. The number of a published KEM
# stands in the source it names; a KEM of the bus itself has a `kem_id`.
DHKEM = "DHKEM"
PUBLISHED_KEM = re.compile(r"KEM (0x[0-9A-F]{4})")
# The identifiers of [RFC9180], Section 7.1, and [HPKE-PQ], Section 8, that the cases use.
KEMS: dict[int, Any] = {0x0010: kem.DHKEM_P256_HKDF_SHA256, 0x0042: kem.MLKEM1024, 0x647A: kem.XWING}


def kem_cases() -> list[dict[str, Any]]:
    return source_cases("rfc9180", "hpke") + source_cases("hpke_pq", "hpke")


def format_kem_identifiers() -> dict[int, int]:
    """The kem_id that the message format gives the DHKEM of each suite that has one."""
    identifiers = {}
    for name, suite in load_format_data()["suites"].items():
        described = suite["key_encapsulation"]
        if not described["algorithm"].startswith(DHKEM):
            continue
        published = PUBLISHED_KEM.search(described["source"])
        if published is None and "kem_id" not in described:
            raise AssertionError(f"format.toml names no kem_id in suite {name}")
        identifiers[parse_suite_name(name)] = (
            described["kem_id"] if published is None else int(published.group(1), HEXADECIMAL)
        )
    return identifiers


class KemSources(unittest.TestCase):
    def test_identifiers_are_those_of_the_format(self) -> None:
        """The labels of a DHKEM hold its kem_id ([RFC9180], Section 4.1), so its number is in every
        shared secret."""
        of_suites = {
            number: suite.kem.kem_id for number, suite in suites.SUITES.items() if isinstance(suite.kem, kem.Dhkem)
        }
        self.assertEqual(of_suites, format_kem_identifiers())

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
