# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the two password-authenticated key exchanges of the short bootstrapping code
(tools/cpb_crypto/pake.py) against the examples of their texts: SPAKE2+ against [RFC9383],
Appendix C, and SESPAKE against [RFC8133], Appendix A.2.6; and PBKDF2 against Python's own.

    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cpb_crypto import curves, hashing, pake

SOURCE_DIRECTORY = Path(__file__).resolve().parents[2] / "vectors" / "sources"
SPAKE2PLUS_SUITES = {
    "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256": pake.P256_SHA256,
    "SPAKE2+-P384-SHA512-HKDF-SHA512-HMAC-SHA512": pake.P384_SHA512,
}
PBKDF2_SAMPLE_ITERATIONS = 3
SAMPLE_SCALARS = (5, 7, 11)
PBKDF2_SAMPLE_LENGTH = 112


def source_cases(name: str) -> list[dict[str, Any]]:
    return json.loads((SOURCE_DIRECTORY / f"{name}.json").read_text(encoding="utf-8"))["cases"]


def raw(text: str) -> bytes:
    return bytes.fromhex(text)


def number(text: str) -> int:
    return int.from_bytes(raw(text), "big")


class Spake2Plus(unittest.TestCase):
    def test_rfc9383_vectors(self) -> None:
        for case in source_cases("rfc9383"):
            suite = SPAKE2PLUS_SUITES[case["ciphersuite"]]
            with self.subTest(ciphersuite=case["ciphersuite"]):
                w0, w1, x, y = (number(case[name]) for name in ("w0", "w1", "x", "y"))
                record = suite.verifier_record(w1)
                self.assertEqual(record.hex(), case["L"])
                share_p, share_v = suite.share_p(w0, x), suite.share_v(w0, y)
                self.assertEqual((share_p.hex(), share_v.hex()), (case["share_p"], case["share_v"]))
                values = suite.prover_values(w0, w1, x, share_v)
                self.assertEqual(values, suite.verifier_values(w0, record, y, share_p))
                self.assertEqual((values[0].hex(), values[1].hex()), (case["Z"], case["V"]))
                identities = (raw(case["context"]), raw(case["id_prover"]), raw(case["id_verifier"]))
                transcript = suite.transcript(*identities, (share_p, share_v), values, w0)
                self.assertEqual(transcript.hex(), case["TT"])
                keys = suite.key_schedule(transcript)
                self.assertEqual(
                    (keys.main.hex(), keys.confirm_p.hex(), keys.confirm_v.hex(), keys.shared.hex()),
                    (case["K_main"], case["K_confirmP"], case["K_confirmV"], case["K_shared"]),
                )
                self.assertEqual(suite.confirmation(keys.confirm_p, share_v).hex(), case["confirm_p"])
                self.assertEqual(suite.confirmation(keys.confirm_v, share_p).hex(), case["confirm_v"])

    def test_points_m_and_n_are_on_their_curves(self) -> None:
        for suite in SPAKE2PLUS_SUITES.values():
            with self.subTest(suite=suite.name):
                self.assertTrue(suite.curve.contains(suite.m))
                self.assertTrue(suite.curve.contains(suite.n))

    def test_p384_generator(self) -> None:
        curves.P384_CURVE.check()

    def test_share_off_the_curve_is_refused(self) -> None:
        suite = pake.P256_SHA256
        share = bytearray(suite.share_v(1, 2))
        share[-1] ^= 1
        with self.assertRaises(pake.PakeError):
            suite.prover_values(1, 1, 1, bytes(share))

    def test_share_that_makes_z_the_point_at_infinity_is_refused(self) -> None:
        """shareV = w0 * N and shareP = w0 * M are points of the curve, but leave the point at infinity
        for Z ([RFC9383], Sections 3.3 and 6)."""
        for suite in SPAKE2PLUS_SUITES.values():
            with self.subTest(suite=suite.name):
                w0, w1, scalar = SAMPLE_SCALARS
                record = suite.verifier_record(w1)
                share_v = suite.encode(suite.curve.multiply(w0, suite.n))
                share_p = suite.encode(suite.curve.multiply(w0, suite.m))
                with self.assertRaises(pake.PakeError):
                    suite.prover_values(w0, w1, scalar, share_v)
                with self.assertRaises(pake.PakeError):
                    suite.verifier_values(w0, record, scalar, share_p)


class Sespake(unittest.TestCase):
    def test_rfc8133_example(self) -> None:
        case = source_cases("rfc8133")[0]
        sespake = pake.SESPAKE_GC256A
        self.assertEqual(sespake.point_q1, (number(case["q_ind"]["x"]), number(case["q_ind"]["y"])))
        password, salt = raw(case["password"]), raw(case["salt"])
        derived = hashing.pbkdf2(sespake.prf_hash, password, salt, pake.SESPAKE_ITERATIONS, pake.SESPAKE_F_LENGTH)
        self.assertEqual(derived.hex(), case["f"])
        password_point = sespake.password_point(password, salt)
        self.assertEqual(password_point, (number(case["q_pw"]["x"]), number(case["q_pw"]["y"])))
        alpha, beta = number(case["alpha"]), number(case["beta"])
        share_a, share_b = sespake.share_a(password_point, alpha), sespake.share_b(password_point, beta)
        self.assertEqual(sespake.decode(share_a), (number(case["u_1"]["x"]), number(case["u_1"]["y"])))
        self.assertEqual(sespake.decode(share_b), (number(case["u_2"]["x"]), number(case["u_2"]["y"])))
        key_b, small_b = sespake.key_of_b(password_point, share_a, beta)
        key_a, small_a = sespake.key_of_a(password_point, share_b, alpha)
        self.assertEqual((key_a.hex(), key_b.hex(), small_a, small_b), (case["k_a"], case["k_b"], False, False))
        self.assertEqual(sespake.hash_function.digest(raw(case["src"])).hex(), case["k_b"])
        index = bytes([case["ind"]])
        shares = (share_a, share_b)
        self.assertEqual(sespake.mac_a(key_a, raw(case["id_a"]), index, salt, shares, b"").hex(), case["mac_a"])
        self.assertEqual(sespake.mac_b(key_b, raw(case["id_b"]), index, salt, shares, b"").hex(), case["mac_b"])


class Pbkdf2(unittest.TestCase):
    def test_agrees_with_python(self) -> None:
        for function, name in ((hashing.SHA256, "sha256"), (hashing.SHA512, "sha512")):
            with self.subTest(hash=name):
                ours = hashing.pbkdf2(function, b"password", b"salt", PBKDF2_SAMPLE_ITERATIONS, PBKDF2_SAMPLE_LENGTH)
                theirs = hashlib.pbkdf2_hmac(name, b"password", b"salt", PBKDF2_SAMPLE_ITERATIONS, PBKDF2_SAMPLE_LENGTH)
                self.assertEqual(ours, theirs)


if __name__ == "__main__":
    unittest.main()
