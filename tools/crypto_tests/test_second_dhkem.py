# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the DHKEM of suites 0x0005 (GC256A) and 0x0006 (curveSM2) in vectors/crypto/ a second way:
the shared point by second_arithmetic.py, on the parameters gostcrypto and gmssl hold, and
ExtractAndExpand of [RFC9180], Section 4.1, over another HMAC (gostcrypto's GOST R 34.11-2012 and
OpenSSL's SM3). The secrets of the vectors were written by tools/cpb_crypto/kem.py; none of it is
used here.

    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import second_arithmetic
from cpb_crypto import curves, suites
from cpb_format.schema import load, suite_name
from cryptography.hazmat.primitives.asymmetric import ec
from gmssl import sm2
from gostcrypto.gostsignature import gost_34_10_2012 as gost_signature
from second_arithmetic import SecondCurve
from test_bus_vectors import DIRECTION_SEPARATOR, VALID, second_expand, second_extract, vector_files
from test_primitive_sources import HEXADECIMAL, raw, source_cases

GC256A_NAME = "id-tc26-gost-3410-2012-256-paramSetA"
ELEMENT_LENGTH_256 = 32
ELEMENT_LENGTH_512 = 64
# [RFC9180], Sections 4 and 4.1: the labels of the KEM's suite_id, LabeledExtract and LabeledExpand.
KEM_SUITE_LABEL = b"KEM"
HPKE_VERSION_LABEL = b"HPKE-v1"
IDENTIFIER_LENGTH = 2
EXTRACT_LABEL = b"eae_prk"
EXPAND_LABEL = b"shared_secret"
SMALL_ORDER_DESCRIPTION = "a point of small order: the shared point is the point at infinity"
# The KDF of each DHKEM by the suite whose HMAC test_bus_vectors.second_hmac computes; the KEM of
# [RFC9180], Appendix A.3, uses HKDF-SHA256, the KDF of suite 0x0001.
SUITE_OF_SHA256 = suites.SUITE_0X0001


def gmssl_curve() -> SecondCurve:
    """curveSM2 as gmssl holds it ([RFC8998], Section 3.2.1)."""
    table = sm2.default_ecc_table
    point = raw(table["g"])
    base = (
        int.from_bytes(point[:ELEMENT_LENGTH_256], "big"),
        int.from_bytes(point[ELEMENT_LENGTH_256:], "big"),
    )
    values = (int(table[name], HEXADECIMAL) for name in ("p", "a", "b"))
    return SecondCurve("curveSM2", *values, base, int(table["n"], HEXADECIMAL), 1, ELEMENT_LENGTH_256)


def gostcrypto_curve(name: str, length: int) -> SecondCurve:
    return second_arithmetic.from_parameters(name, gost_signature.CURVES_R_1323565_1_024_2019[name], length)


# Each suite's curve and whether it writes points and numbers little-endian (format.md, Sections 4.7
# and 4.8).
CURVES = {
    suites.SUITE_0X0005: (gostcrypto_curve(GC256A_NAME, ELEMENT_LENGTH_256), True),
    suites.SUITE_0X0006: (gmssl_curve(), False),
}


def encode(curve: SecondCurve, little: bool, point: tuple[int, int]) -> bytes:
    return curve.little_endian(point) if little else curve.big_endian(point)


def decode(curve: SecondCurve, little: bool, data: bytes) -> tuple[int, int] | None:
    return curve.from_little_endian(data) if little else curve.from_big_endian(data)


def extract_and_expand(suite_of_hash: int, kem_id: int, dh: bytes, kem_context: bytes, length: int) -> bytes:
    """ExtractAndExpand of [RFC9180], Section 4.1, with LabeledExtract and LabeledExpand of Section 4."""
    suite_id = KEM_SUITE_LABEL + kem_id.to_bytes(IDENTIFIER_LENGTH, "big")
    prk = second_extract(suite_of_hash, b"", HPKE_VERSION_LABEL + suite_id + EXTRACT_LABEL + dh)
    info = length.to_bytes(IDENTIFIER_LENGTH, "big") + HPKE_VERSION_LABEL + suite_id + EXPAND_LABEL + kem_context
    return second_expand(suite_of_hash, prk, info, length)


class SecondDhkem(unittest.TestCase):
    schema = load()

    def decap(self, number: int, encapsulation: bytes, private_key: bytes) -> bytes | None:
        """Decap of [RFC9180], Section 4.1, with DH the x coordinate of (h * d) * Q (format.md,
        Sections 4.7 and 4.8): None for a point not on the curve or a shared point at infinity."""
        curve, little = CURVES[number]
        point = decode(curve, little, encapsulation)
        if point is None:
            return None
        byte_order = "little" if little else "big"
        scalar = int.from_bytes(private_key, byte_order)
        shared = curve.multiply(curve.cofactor * scalar, point)
        if shared is None:
            return None
        dh = shared[0].to_bytes(curve.element_length, byte_order)
        recipient = encode(curve, little, curve.multiply(scalar, curve.base))
        length = self.schema.suite_length(number, "Nss") or 0
        return extract_and_expand(number, number, dh, encapsulation + recipient, length)

    def test_parameters_are_those_of_curves_py(self) -> None:
        """gostcrypto's GC256A and gmssl's curveSM2 are the curves tools/cpb_crypto uses."""
        for number, (curve, _) in CURVES.items():
            with self.subTest(suite=suite_name(number)):
                group = suites.SUITES[number].kem.group
                theirs = group.curve
                self.assertEqual(
                    (curve.p, curve.a, curve.b, curve.base, curve.order, curve.cofactor),
                    (theirs.p, theirs.a, theirs.b, theirs.generator, theirs.order, theirs.cofactor),
                )
                self.assertTrue(curve.on_curve(curve.base))
                self.assertIsNone(curve.multiply(curve.order, curve.base))
        self.assertEqual(CURVES[suites.SUITE_0X0006][0].p, curves.SM2_PRIME)

    def test_rfc9367_ecdhe(self) -> None:
        """The cofactor ECDHE of [RFC9367], Section 6.1.1, on GC512C: the x coordinate of (h * d) * Q,
        little-endian."""
        for case in source_cases("rfc9367", "ecdhe"):
            with self.subTest(private_key=case["private_key"][:HEXADECIMAL]):
                curve = gostcrypto_curve(case["curve"], ELEMENT_LENGTH_512)
                scalar = int.from_bytes(raw(case["private_key"]), "little")
                self.assertEqual(curve.little_endian(curve.multiply(scalar, curve.base)).hex(), case["public_key"])
                peer = curve.from_little_endian(raw(case["peer_public_key"]))
                shared = curve.multiply(curve.cofactor * scalar, peer)
                self.assertEqual(shared[0].to_bytes(ELEMENT_LENGTH_512, "little").hex(), case["shared"])

    def test_rfc9180_extract_and_expand(self) -> None:
        """ExtractAndExpand here gives the shared secret of [RFC9180], Appendix A.3, from the DH of
        OpenSSL."""
        for case in source_cases("rfc9180", "dhkem"):
            with self.subTest(kem_id=case["kem_id"]):
                private = ec.derive_private_key(int.from_bytes(raw(case["skEm"]), "big"), ec.SECP256R1())
                recipient = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw(case["pkRm"]))
                dh = private.exchange(ec.ECDH(), recipient)
                length = len(raw(case["shared_secret"]))
                kem_context = raw(case["enc"]) + raw(case["pkRm"])
                secret = extract_and_expand(SUITE_OF_SHA256, case["kem_id"], dh, kem_context, length)
                self.assertEqual(secret.hex(), case["shared_secret"])

    def test_key_encapsulation(self) -> None:
        for number, document in self.files():
            curve, little = CURVES[number]
            for case in document["key_encapsulation"]:
                with self.subTest(suite=suite_name(number), operation=case["operation"], case=case["description"]):
                    if case["operation"] == "Encap":
                        self.assertFalse(self.takes_public_key(number, raw(case["public_key"])))
                        continue
                    private = raw(case["private_key"])
                    scalar = int.from_bytes(private, "little" if little else "big")
                    self.assertEqual(
                        encode(curve, little, curve.multiply(scalar, curve.base)).hex(), case["public_key"]
                    )
                    secret = self.decap(number, raw(case["encapsulation"]), private)
                    if case["result"] == VALID:
                        self.assertEqual(secret.hex() if secret else None, case["shared_secret"])
                    else:
                        self.assertIsNone(secret)

    def takes_public_key(self, number: int, public_key: bytes) -> bool:
        """Whether Encap can use the key: a point of the curve whose (h * d) * Q is not the point at
        infinity for a d below the order."""
        curve, little = CURVES[number]
        point = decode(curve, little, public_key)
        return point is not None and curve.multiply(curve.cofactor, point) is not None

    def test_small_order_point_is_on_the_curve(self) -> None:
        """The case of a point of small order is refused for the shared point at infinity, not by
        the decoding of the point (format.md, Section 4.7)."""
        for number, document in self.files():
            curve, little = CURVES[number]
            cases = [case for case in document["key_encapsulation"] if case["description"] == SMALL_ORDER_DESCRIPTION]
            with self.subTest(suite=suite_name(number)):
                self.assertEqual(len(cases) > 0, curve.cofactor > 1)
                for case in cases:
                    point = decode(curve, little, raw(case.get("encapsulation") or case["public_key"]))
                    self.assertIsNotNone(point)
                    self.assertIsNone(curve.multiply(curve.cofactor, point))

    def test_packet_key_encapsulations(self) -> None:
        """Each encapsulation of packet_keys opens to the secret of its side under the session key pair
        of the other device (format.md, Section 10.2)."""
        for number, document in self.files():
            curve, little = CURVES[number]
            devices = document["keys"]["devices"]
            for name, device in devices.items():
                scalar = int.from_bytes(raw(device["session_private_key"]), "little" if little else "big")
                public = encode(curve, little, curve.multiply(scalar, curve.base))
                self.assertEqual(public.hex(), device["session_public_key"], name)
            for case in document["packet_keys"]:
                sender, receiver = case["direction"].split(DIRECTION_SEPARATOR)
                for side, opener in (("sender", receiver), ("receiver", sender)):
                    with self.subTest(suite=suite_name(number), exchange=case["exchange"], side=side):
                        secret = self.decap(
                            number, raw(case[f"encapsulation_of_{side}"]), raw(devices[opener]["session_private_key"])
                        )
                        self.assertEqual(secret.hex() if secret else None, case[f"secret_of_{side}"])

    @staticmethod
    def files() -> list[tuple[int, dict[str, Any]]]:
        return [(number, document) for number, document in vector_files() if number in CURVES]


if __name__ == "__main__":
    unittest.main()
