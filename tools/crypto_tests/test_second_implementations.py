# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the packets and the signatures of vectors/crypto/ with a second implementation of each
algorithm: MGM of suite 0x0005 by second_mgm.py, the signatures whose keys are points by
second_signatures.py, and the other authenticated encryptions by the library called here, without the
registry of tools/cpb_crypto/suites.py, so that an algorithm registered under the wrong suite shows.
Each second implementation first passes the published examples.

    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import sys
import unittest
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import second_mgm
import second_signatures
import test_bus_vectors
from cpb_crypto import curves, suites
from cpb_format import codec
from cpb_format.schema import load, suite_name
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from second_arithmetic import SecondCurve
from test_bus_vectors import VALID, nist_curve, vector_files
from test_gost_sources import (
    CERTIFICATE_VERIFY_CONTEXT,
    CERTIFICATE_VERIFY_PADDING,
    GOST_ELEMENT_256,
    GOST_ELEMENT_512,
)
from test_primitive_sources import HEXADECIMAL, raw, source_cases
from test_second_dhkem import gmssl_curve, gostcrypto_curve

TAG_LENGTH = 16
GC256A = gostcrypto_curve("id-tc26-gost-3410-2012-256-paramSetA", GOST_ELEMENT_256)
GC512A = gostcrypto_curve("id-tc26-gost-3410-12-512-paramSetA", GOST_ELEMENT_512)
P256 = nist_curve(curves.P256_CURVE)
CURVE_SM2 = gmssl_curve()

Opener = Callable[[bytes, bytes, bytes, bytes], bytes | None]
Verifier = Callable[[SecondCurve, bytes, bytes, bytes], bool]


def chacha20_poly1305(key: bytes, nonce: bytes, associated_data: bytes, sealed: bytes) -> bytes | None:
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, sealed, associated_data)
    except InvalidTag:
        return None


def aes_gcm(key: bytes, nonce: bytes, associated_data: bytes, sealed: bytes) -> bytes | None:
    try:
        return AESGCM(key).decrypt(nonce, sealed, associated_data)
    except InvalidTag:
        return None


def sm4_gcm(key: bytes, nonce: bytes, associated_data: bytes, sealed: bytes) -> bytes | None:
    decryptor = Cipher(algorithms.SM4(key), modes.GCM(nonce, sealed[-TAG_LENGTH:])).decryptor()
    decryptor.authenticate_additional_data(associated_data)
    try:
        return decryptor.update(sealed[:-TAG_LENGTH]) + decryptor.finalize()
    except InvalidTag:
        return None


# format.md, Sections 4.3 to 4.8: the authenticated encryption of the packets of each suite.
OPENERS: dict[int, Opener] = {
    suites.SUITE_0X0001: chacha20_poly1305,
    suites.SUITE_0X0002: chacha20_poly1305,
    suites.SUITE_0X0003: chacha20_poly1305,
    suites.SUITE_0X0004: aes_gcm,
    suites.SUITE_0X0005: second_mgm.opened,
    suites.SUITE_0X0006: sm4_gcm,
}
# format.md, Sections 4.3, 4.7 and 4.8: the signatures whose keys are points, by suite and signer.
VERIFIERS: dict[tuple[int, str], tuple[Verifier, SecondCurve]] = {
    (suites.SUITE_0X0001, "device"): (second_signatures.ecdsa_accepts, P256),
    (suites.SUITE_0X0001, "owner"): (second_signatures.ecdsa_accepts, P256),
    (suites.SUITE_0X0005, "device"): (second_signatures.gost_accepts, GC256A),
    (suites.SUITE_0X0005, "owner"): (second_signatures.gost_accepts, GC512A),
    (suites.SUITE_0X0006, "device"): (second_signatures.sm2_accepts, CURVE_SM2),
    (suites.SUITE_0X0006, "owner"): (second_signatures.sm2_accepts, CURVE_SM2),
}
# The other keys of the group owner are of the algorithm of the owner key.
VERIFIERS |= {
    (number, other): VERIFIERS[(number, signer)]
    for number, signer in list(VERIFIERS)
    if signer == "owner"
    for other in ("confirming", "recovery")
}
SUITES_WITH_KEYS_OF_POINTS = frozenset(number for number, _ in VERIFIERS)


def with_changed_bit(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 1])


class SecondMgm(unittest.TestCase):
    def test_rfc9058_examples(self) -> None:
        for case in source_cases("rfc9058"):
            with self.subTest(section=case["section"]):
                key, nonce, associated_data = raw(case["key"]), raw(case["nonce"]), raw(case["associated_data"])
                sealed = raw(case["ciphertext"] + case["tag"])
                self.assertEqual(second_mgm.opened(key, nonce, associated_data, sealed), raw(case["plaintext"]))
                self.assertIsNone(second_mgm.opened(key, nonce, associated_data, with_changed_bit(sealed)))

    def test_rfc9367_records(self) -> None:
        for case in source_cases("rfc9367", "record"):
            with self.subTest(nonce=case["nonce"]):
                key, nonce, header = raw(case["key"]), raw(case["nonce"]), raw(case["associated_data"])
                sealed = raw(case["ciphertext"])[len(header) :]
                self.assertEqual(second_mgm.opened(key, nonce, header, sealed), raw(case["plaintext"]))


class SecondSignatures(unittest.TestCase):
    def test_rfc6979_ecdsa(self) -> None:
        for case in source_cases("rfc6979"):
            with self.subTest(message=case["message"]):
                public, message, signature = (raw(case[name]) for name in ("public_key", "message", "signature"))
                self.assertTrue(second_signatures.ecdsa_accepts(P256, public, message, signature))
                self.assertFalse(second_signatures.ecdsa_accepts(P256, public, message, with_changed_bit(signature)))

    def test_sm2_example(self) -> None:
        for case in source_cases("sm2"):
            names = ("p", "a", "b", "generator_x", "generator_y", "order", "public_x", "public_y")
            p, a, b, x, y, order, public_x, public_y = (int(case[name], HEXADECIMAL) for name in names)
            curve = SecondCurve("Fp-256 of the example", p, a, b, (x, y), order, 1, CURVE_SM2.element_length)
            public = curve.big_endian((public_x, public_y))
            message, signature = raw(case["message"]), raw(case["r"] + case["s"])
            identifier = raw(case["identifier"])
            self.assertTrue(second_signatures.sm2_accepts(curve, public, message, signature, identifier))
            changed = with_changed_bit(signature)
            self.assertFalse(second_signatures.sm2_accepts(curve, public, message, changed, identifier))

    def test_rfc9367_certificate_verify(self) -> None:
        for case in source_cases("rfc9367", "certificate verify"):
            curve = gostcrypto_curve(case["curve"], GOST_ELEMENT_256)
            content = CERTIFICATE_VERIFY_PADDING + CERTIFICATE_VERIFY_CONTEXT + raw(case["transcript_hash"])
            public, signature = raw(case["public_key"]), raw(case["signature"])
            self.assertTrue(second_signatures.gost_accepts(curve, public, content, signature))
            self.assertFalse(second_signatures.gost_accepts(curve, public, content, with_changed_bit(signature)))


class CryptoVectors(unittest.TestCase):
    schema = load()

    def test_packets(self) -> None:
        for number, document in vector_files():
            header = test_bus_vectors.BusVectors.packet_header()
            header_length = len(codec.write("PacketHeader", header, codec.Context(number), self.schema))
            for case in document["packets"]:
                with self.subTest(
                    suite=suite_name(number), number=case["sequence_number"], description=case["description"]
                ):
                    packet = raw(case["packet"])
                    opened = OPENERS[number](
                        raw(case["record_key"]), raw(case["nonce"]), packet[:header_length], packet[header_length:]
                    )
                    self.assertEqual(opened, raw(case["content"]) if case["result"] == VALID else None)

    def test_signatures(self) -> None:
        checked = set()
        for number, document in vector_files():
            for case in document["signatures"]:
                if number not in SUITES_WITH_KEYS_OF_POINTS:
                    continue
                accepts, curve = VERIFIERS[(number, case["signer"])]
                checked.add((number, case["signer"]))
                with self.subTest(suite=suite_name(number), signer=case["signer"], description=case["description"]):
                    accepted = accepts(
                        curve, raw(case["public_key"]), raw(case["signature_content"]), raw(case["signature"])
                    )
                    self.assertEqual(accepted, case["result"] == VALID)
        self.assertEqual(checked, set(VERIFIERS))


if __name__ == "__main__":
    unittest.main()
