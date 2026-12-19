# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the algorithms of suite 0x0005 in tools/cpb_crypto/gost.py, and gostcrypto under them,
against the examples of the RFCs that define them (vectors/sources/), as the vectors of the other
suites are checked in test_primitive_sources.py.

    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cpb_crypto import gost, hashing, kem
from test_primitive_sources import HEXADECIMAL, SAMPLE_COUNT, raw, source_cases

GOST_ELEMENT_256 = 32
GOST_ELEMENT_512 = 64
STREEBOG256_BITS = 256
TLS13_LABEL_PREFIX = b"tls13 "
TLS13_LENGTH_FIELD = 2
# The 64 spaces that open the content of a CertificateVerify ([RFC8446], Section 4.4.3).
CERTIFICATE_VERIFY_PADDING_LENGTH = 64
CERTIFICATE_VERIFY_PADDING = b"\x20" * CERTIFICATE_VERIFY_PADDING_LENGTH
CERTIFICATE_VERIFY_CONTEXT = b"TLS 1.3, server CertificateVerify\x00"
TWISTED_EDWARDS_S_DIVISOR = 4
TWISTED_EDWARDS_T_DIVISOR = 6
WEIERSTRASS_A_T_FACTOR = 3
WEIERSTRASS_B_T_FACTOR = 2


def number(text: str) -> int:
    return int(text, HEXADECIMAL)


def reversed_bytes(text: str) -> bytes:
    return bytes(reversed(raw(text)))


def element_length(prime: int) -> int:
    return GOST_ELEMENT_256 if prime.bit_length() <= STREEBOG256_BITS else GOST_ELEMENT_512


def expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    """HKDF-Expand-Label of [RFC8446], Section 7.1, over GOST R 34.11-2012 ([RFC9367], Section 4.1)."""
    full_label = TLS13_LABEL_PREFIX + label
    info = length.to_bytes(TLS13_LENGTH_FIELD, "big") + bytes([len(full_label)]) + full_label
    return hashing.hkdf_expand(gost.STREEBOG256, secret, info + bytes([len(context)]) + context, length)


def cases_of(source: str, kind: str) -> list[dict[str, Any]]:
    return [case for case in source_cases(source) if case.get("kind") == kind]


class HashAndBlockCipher(unittest.TestCase):
    def test_rfc6986_streebog(self) -> None:
        """[RFC6986] prints messages and hash codes as numbers; the byte strings are reversed."""
        hashes = {gost.STREEBOG256.output_length: gost.STREEBOG256, gost.STREEBOG512.output_length: gost.STREEBOG512}
        for case in source_cases("rfc6986"):
            with self.subTest(section=case["section"]):
                digest = raw(case["digest"])
                function = hashes[len(digest)]
                self.assertEqual(function.digest(reversed_bytes(case["message"])), bytes(reversed(digest)))

    def test_rfc7836_hmac(self) -> None:
        functions = {"hmac 256": gost.STREEBOG256, "hmac 512": gost.STREEBOG512}
        for kind, function in functions.items():
            for case in cases_of("rfc7836", kind):
                with self.subTest(kind=kind):
                    mac = hashing.hmac(function, raw(case["key"]), raw(case["data"]))
                    self.assertEqual(mac.hex(), case["mac"])

    def test_rfc7836_kdf(self) -> None:
        for case in cases_of("rfc7836", "kdf"):
            value = gost.kdf_gostr3411_2012_256(raw(case["key"]), raw(case["label"]), raw(case["seed"]))
            self.assertEqual(value.hex(), case["value"])

    def test_rfc7801_kuznyechik(self) -> None:
        for case in source_cases("rfc7801"):
            ciphertext = gost.kuznyechik_encrypt(raw(case["key"]), raw(case["plaintext"]))
            self.assertEqual(ciphertext.hex(), case["ciphertext"])

    def test_rfc9058_mgm(self) -> None:
        for case in source_cases("rfc9058"):
            with self.subTest(section=case["section"]):
                key, nonce, associated_data = raw(case["key"]), raw(case["nonce"]), raw(case["associated_data"])
                sealed = gost.mgm_encrypt(key, nonce, associated_data, raw(case["plaintext"]))
                self.assertEqual(sealed.hex(), case["ciphertext"] + case["tag"])
                self.assertEqual(gost.mgm_decrypt(key, nonce, associated_data, sealed), raw(case["plaintext"]))
                tampered = sealed[:-1] + bytes([sealed[-1] ^ 1])
                self.assertIsNone(gost.mgm_decrypt(key, nonce, associated_data, tampered))
                self.assertIsNone(gost.mgm_decrypt(key, nonce, associated_data + b"\x00", sealed))


class Curves(unittest.TestCase):
    def test_rfc7836_parameter_sets(self) -> None:
        """gostcrypto's canonical parameters equal those of [RFC7836], Appendix A; for the sets of
        twisted Edwards form, the canonical values also follow from e, d, u, v by Section 5.2."""
        for case in cases_of("rfc7836", "parameter set"):
            with self.subTest(name=case["name"]):
                values = {name: number(case[name]) for name in gost.CANONICAL_PARAMETER_NAMES}
                parameters = gost.GostCurve(case["name"], element_length(values["p"]))
                self.assertEqual(parameters.canonical, values)
                parameters.curve.check()
                if "u" in case:
                    self.assertEqual(self.canonical_of_twisted_edwards(case), values)

    @staticmethod
    def canonical_of_twisted_edwards(case: dict[str, Any]) -> dict[str, int]:
        p, e, d, u, v = (number(case[name]) for name in ("p", "e", "d", "u", "v"))
        s = (e - d) * pow(TWISTED_EDWARDS_S_DIVISOR, -1, p) % p
        t = (e + d) * pow(TWISTED_EDWARDS_T_DIVISOR, -1, p) % p
        ratio = (1 + v) * pow(1 - v, -1, p) % p
        return {
            "p": p,
            "a": (s * s - WEIERSTRASS_A_T_FACTOR * t * t) % p,
            "b": (WEIERSTRASS_B_T_FACTOR * t**3 - t * s * s) % p,
            "m": number(case["m"]),
            "q": number(case["q"]),
            "x": (s * ratio + t) % p,
            "y": s * ratio * pow(u, -1, p) % p,
        }

    def test_rfc7836_vko(self) -> None:
        """VKO_GOSTR3410_2012 ([RFC7836], Section 4.3): the public keys from the private keys and
        the hash of (UKM * x) * (y * P), all little-endian, on id-tc26-gost-3410-12-512-paramSetA."""
        group = gost.gost_group(gost.GC512A)
        curve = gost.GC512A.curve
        for kind, function in (("vko 256", gost.STREEBOG256), ("vko 512", gost.STREEBOG512)):
            for case in cases_of("rfc7836", kind):
                with self.subTest(kind=kind):
                    self.assertEqual(group.public_key(raw(case["private_key_a"])).hex(), case["public_key_a"])
                    self.assertEqual(group.public_key(raw(case["private_key_b"])).hex(), case["public_key_b"])
                    scalar = int.from_bytes(raw(case["ukm"]), "little") * int.from_bytes(
                        raw(case["private_key_a"]), "little"
                    )
                    point = curve.multiply(
                        curve.cofactor * scalar % curve.order, curve.decode_little_endian(raw(case["public_key_b"]))
                    )
                    self.assertEqual(function.digest(curve.encode_little_endian(point)).hex(), case["kek"])

    def test_rfc9367_ecdhe(self) -> None:
        """The ECDHE of [RFC9367], Section 6.1.1, on GC512C, whose cofactor is 4: the DH of the KEM
        of suite 0x0005 on another curve."""
        for case in source_cases("rfc9367"):
            if case.get("kind") != "ecdhe":
                continue
            with self.subTest(private_key=case["private_key"][:HEXADECIMAL]):
                group = gost.gost_group(gost.GostCurve(case["curve"], GOST_ELEMENT_512))
                private = raw(case["private_key"])
                self.assertEqual(group.public_key(private).hex(), case["public_key"])
                self.assertEqual(group.shared_value(private, raw(case["peer_public_key"])).hex(), case["shared"])
                off_curve = raw(case["peer_public_key"])[:-1] + bytes([raw(case["peer_public_key"])[-1] ^ 1])
                with self.assertRaises(kem.KemError):
                    group.shared_value(private, off_curve)


class Signatures(unittest.TestCase):
    def test_rfc7091_example(self) -> None:
        for case in source_cases("rfc7091"):
            values = [number(case[name]) for name in ("p", "a", "b", "m", "q", "x_p", "y_p")]
            parameters = gost.GostCurve("example of RFC 7091", GOST_ELEMENT_256, tuple(values))
            parameters.curve.check()
            scheme = gost.GostSignature(parameters, gost.STREEBOG256)
            secret, digest_number = number(case["d"]), number(case["e"])
            public = parameters.curve.multiply(secret, parameters.curve.generator)
            self.assertEqual(public, (number(case["x_q"]), number(case["y_q"])))
            r, s = scheme.sign_number(secret, digest_number, number(case["k"]))
            self.assertEqual((r, s), (number(case["r"]), number(case["s"])))
            self.assertTrue(scheme.verify_number(public, digest_number, r, s))
            self.assertFalse(scheme.verify_number(public, digest_number + 1, r, s))

    def test_rfc9367_certificate_verify(self) -> None:
        """A signature of gostr34102012_256b over the content of [RFC8446], Section 4.4.3, with the
        public key of the server's certificate: the byte orders of [RFC9367], Section 5.3."""
        for case in source_cases("rfc9367"):
            if case.get("kind") != "certificate verify":
                continue
            scheme = gost.GostSignature(gost.GostCurve(case["curve"], GOST_ELEMENT_256), gost.STREEBOG256)
            content = CERTIFICATE_VERIFY_PADDING + CERTIFICATE_VERIFY_CONTEXT + raw(case["transcript_hash"])
            public, signature = raw(case["public_key"]), raw(case["signature"])
            self.assertTrue(scheme.verify(public, content, signature))
            self.assertFalse(scheme.verify(public, content + b"\x00", signature))
            self.assertFalse(
                scheme.verify(public, content, signature[GOST_ELEMENT_256:] + signature[:GOST_ELEMENT_256])
            )

    def test_signatures_of_the_suite_agree_with_gostcrypto(self) -> None:
        """Each signature made here is checked by gostcrypto's own verification as well as by
        curves.py (GostSignature.sign); the public key is gostcrypto's."""
        for scheme in (gost.GOST256_SIGNATURE, gost.GOST512_SIGNATURE):
            length = scheme.parameters.length
            for sample in range(SAMPLE_COUNT):
                with self.subTest(scheme=scheme.name, sample=sample):
                    seed = hashing.SHA256.digest(b"GOST key %d" % sample) * (length // GOST_ELEMENT_256)
                    private, public = scheme.key_pair(seed)
                    message = b"message %d" % sample
                    signature = scheme.sign(private, message)
                    digest = bytes(reversed(scheme.hash_function.digest(message)))
                    big_endian_public = bytes(reversed(public[:length])) + bytes(reversed(public[length:]))
                    big_endian_signature = bytes(reversed(signature[:length])) + bytes(reversed(signature[length:]))
                    self.assertTrue(
                        scheme.parameters.signer.verify(
                            bytearray(big_endian_public), bytearray(digest), bytearray(big_endian_signature)
                        )
                    )
                    self.assertFalse(scheme.verify(public, message + b"!", signature))


class RecordProtection(unittest.TestCase):
    def test_rfc9367_key_schedule(self) -> None:
        """HKDF over GOST R 34.11-2012 ([RFC7836], Section 4.1.1), as the key schedule of
        [RFC9367], Appendix A.1.2, uses it."""
        for case in source_cases("rfc9367"):
            if case.get("kind") != "key schedule":
                continue
            function = gost.STREEBOG256
            zero = bytes(function.output_length)
            early = hashing.hkdf_extract(function, zero, zero)
            self.assertEqual(early.hex(), case["early_secret"])
            derived = expand_label(early, b"derived", function.digest(b""), function.output_length)
            self.assertEqual(derived.hex(), case["derived"])
            handshake = hashing.hkdf_extract(function, derived, raw(case["shared"]))
            self.assertEqual(handshake.hex(), case["handshake_secret"])
            traffic = expand_label(handshake, b"s hs traffic", raw(case["transcript_hash"]), function.output_length)
            self.assertEqual(traffic.hex(), case["traffic_secret"])
            self.assertEqual(expand_label(traffic, b"key", b"", gost.KEY_LENGTH).hex(), case["key"])
            self.assertEqual(expand_label(traffic, b"iv", b"", gost.BLOCK_LENGTH).hex(), case["iv"])
            finished_key = expand_label(traffic, b"finished", b"", function.output_length)
            self.assertEqual(finished_key.hex(), case["finished_key"])
            finished = hashing.hmac(function, finished_key, raw(case["finished_transcript_hash"]))
            self.assertEqual(finished.hex(), case["finished"])

    def test_rfc9367_tlstree(self) -> None:
        for case in source_cases("rfc9367"):
            if case.get("kind") != "tlstree":
                continue
            with self.subTest(root=case["root"], index=case["index"]):
                self.assertEqual(gost.tlstree(raw(case["root_key"]), case["index"]).hex(), case["key"])

    def test_rfc9367_records(self) -> None:
        """Kuznyechik-MGM with the first bit of the nonce set to zero ([RFC9367], Section 4.1.1)."""
        for case in source_cases("rfc9367"):
            if case.get("kind") != "record":
                continue
            with self.subTest(nonce=case["nonce"]):
                key, nonce, header = raw(case["key"]), raw(case["nonce"]), raw(case["associated_data"])
                sealed = gost.aead_encrypt(key, nonce, header, raw(case["plaintext"]))
                self.assertEqual((header + sealed).hex(), case["ciphertext"])
                self.assertEqual(gost.aead_decrypt(key, nonce, header, sealed), raw(case["plaintext"]))
                first_bit_set = bytes([nonce[0] | gost.TOP_BIT_OF_BYTE]) + nonce[1:]
                self.assertEqual(gost.aead_decrypt(key, first_bit_set, header, sealed), raw(case["plaintext"]))
                self.assertIsNone(gost.aead_decrypt(key, nonce, header, sealed[:-1] + bytes([sealed[-1] ^ 1])))


if __name__ == "__main__":
    unittest.main()
