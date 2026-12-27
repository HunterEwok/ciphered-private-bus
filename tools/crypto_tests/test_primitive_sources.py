# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks every algorithm of tools/cpb_crypto, and the library under it, against the vectors of the
text that defines the algorithm (vectors/sources/) and of Project Wycheproof and the NIST ACVP server
(tools/fetch_vector_sources.py), before any of them writes a vector of the bus.

A file that was not fetched is a skipped test that says "source unavailable", not a failure.

    python3 tools/fetch_vector_sources.py
    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import hashlib
import inspect
import json
import sys
import unittest
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import fetch_vector_sources  # noqa: E402
from cpb_crypto import aead, curves, hashing, kem, signatures  # noqa: E402
from cpb_crypto.slhdsa_of_openssl import openssl_with  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87  # noqa: E402
from gmssl import sm3 as gmssl_sm3  # noqa: E402
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024  # noqa: E402
from slhdsa import PublicKey as SlhDsaPublicKey  # noqa: E402
from slhdsa import SecretKey as SlhDsaSecretKey  # noqa: E402
from slhdsa import sha2_192s  # noqa: E402

SOURCE_DIRECTORY = TOOLS.parent / "vectors" / "sources"
BITS_PER_BYTE = 8
BUS_NONCE_BITS = 96
BUS_TAG_BITS = 128
AES_256_KEY_LENGTH = 32
VALID = "valid"
INVALID = "invalid"
ACCEPTABLE = "acceptable"
P256_PRIVATE_LENGTH = 32
P256_PUBLIC_LENGTH = 65
COMPRESSED_POINT = 0x02
HYBRID_POINT = 0x06
X25519_LENGTH = 32
MLDSA_MAXIMUM_CONTEXT = 255
HEXADECIMAL = 16
SAMPLE_COUNT = 8
MLDSA_RANDOMNESS_LENGTH = 32


MLDSA_SCHEMES = (signatures.MLDSA44, signatures.MLDSA65, signatures.MLDSA87)


def source_cases(name: str, kind: str | None = None) -> list[dict[str, Any]]:
    """The cases of vectors/sources/<name>.json, or only those of one kind."""
    cases = json.loads((SOURCE_DIRECTORY / f"{name}.json").read_text(encoding="utf-8"))["cases"]
    return [case for case in cases if kind is None or case.get("kind") == kind]


def external(test: unittest.TestCase, name: str) -> Any:
    try:
        return fetch_vector_sources.load(name)
    except fetch_vector_sources.SourceUnavailableError as error:
        test.skipTest(f"source unavailable: {error}")


def wycheproof_tests(document: Any) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    for group in document["testGroups"]:
        for case in group["tests"]:
            yield group, case


def acvp_tests(document: Any, parameter_set: str, **conditions: Any) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    for group in document["testGroups"]:
        if group["parameterSet"] != parameter_set:
            continue
        if any(group.get(name) != value for name, value in conditions.items()):
            continue
        for case in group["tests"]:
            yield group, case


def raw(text: str) -> bytes:
    return bytes.fromhex(text)


# What gmssl strips from the start of an SM2 public key, character by character.
GMSSL_STRIPPED_PREFIX = "04"


def outcome_or_error(function: Callable[..., Any], *arguments: Any) -> Any:
    """What the function returns for the arguments, or the error it raises for input it refuses."""
    try:
        return function(*arguments)
    except (ValueError, kem.KemError) as error:
        return error


class Hashes(unittest.TestCase):
    def test_rfc6234_messages(self) -> None:
        functions = {"SHA-256": hashing.SHA256, "SHA-384": hashing.SHA384}
        for case in source_cases("rfc6234"):
            with self.subTest(hash=case["hash"], test=case["test"]):
                message = raw(case["message"]) * case["repeat"]
                self.assertEqual(functions[case["hash"]].digest(message).hex(), case["digest"])

    def test_sm3_examples(self) -> None:
        for case in source_cases("sm3"):
            with self.subTest(section=case["section"]):
                message = raw(case["message"])
                self.assertEqual(hashing.SM3.digest(message).hex(), case["digest"])
                self.assertEqual(gmssl_sm3.sm3_hash(list(message)), case["digest"])

    def test_rfc4231_hmac(self) -> None:
        for case in source_cases("rfc4231"):
            with self.subTest(section=case["section"]):
                key, data = raw(case["key"]), raw(case["data"])
                self.assertEqual(hashing.hmac(hashing.SHA256, key, data).hex(), case["hmac_sha256"])
                self.assertEqual(hashing.hmac(hashing.SHA384, key, data).hex(), case["hmac_sha384"])

    def check_wycheproof_hmac(self, name: str, hash_function: hashing.HashFunction) -> None:
        for group, case in wycheproof_tests(external(self, name)):
            with self.subTest(file=name, tcId=case["tcId"]):
                tag = hashing.hmac(hash_function, raw(case["key"]), raw(case["msg"]))[
                    : group["tagSize"] // BITS_PER_BYTE
                ]
                self.assertEqual(tag.hex() == case["tag"], case["result"] == VALID)

    def test_wycheproof_hmac_sha256(self) -> None:
        self.check_wycheproof_hmac("hmac_sha256_test", hashing.SHA256)

    def test_wycheproof_hmac_sha384(self) -> None:
        self.check_wycheproof_hmac("hmac_sha384_test", hashing.SHA384)

    def test_wycheproof_hmac_sm3(self) -> None:
        self.check_wycheproof_hmac("hmac_sm3_test", hashing.SM3)

    def test_rfc5869_hkdf(self) -> None:
        for case in source_cases("rfc5869"):
            with self.subTest(section=case["section"]):
                pseudorandom_key = hashing.hkdf_extract(hashing.SHA256, raw(case["salt"]), raw(case["ikm"]))
                self.assertEqual(pseudorandom_key.hex(), case["prk"])
                output = hashing.hkdf_expand(hashing.SHA256, pseudorandom_key, raw(case["info"]), case["length"])
                self.assertEqual(output.hex(), case["okm"])

    def check_wycheproof_hkdf(self, name: str, hash_function: hashing.HashFunction) -> None:
        for _, case in wycheproof_tests(external(self, name)):
            with self.subTest(file=name, tcId=case["tcId"]):
                output = outcome_or_error(
                    hashing.hkdf, hash_function, raw(case["salt"]), raw(case["ikm"]), raw(case["info"]), case["size"]
                )
                if case["result"] == VALID:
                    self.assertEqual(output.hex(), case["okm"])
                else:
                    self.assertIsInstance(output, ValueError)

    def test_wycheproof_hkdf_sha256(self) -> None:
        self.check_wycheproof_hkdf("hkdf_sha256_test", hashing.SHA256)

    def test_wycheproof_hkdf_sha384(self) -> None:
        self.check_wycheproof_hkdf("hkdf_sha384_test", hashing.SHA384)


class AuthenticatedEncryption(unittest.TestCase):
    def test_rfc8439(self) -> None:
        for case in source_cases("rfc8439"):
            key, nonce, associated, plaintext = (raw(case[name]) for name in ("key", "nonce", "aad", "plaintext"))
            sealed = aead.CHACHA20_POLY1305.seal(key, nonce, associated, plaintext)
            self.assertEqual(sealed.hex(), case["ciphertext"] + case["tag"])
            self.assertEqual(aead.CHACHA20_POLY1305.open(key, nonce, associated, sealed), plaintext)

    def test_rfc8998_sm4_gcm(self) -> None:
        for case in source_cases("rfc8998"):
            key, nonce, associated, plaintext = (raw(case[name]) for name in ("key", "nonce", "aad", "plaintext"))
            sealed = aead.SM4_GCM.seal(key, nonce, associated, plaintext)
            self.assertEqual(sealed.hex(), case["ciphertext"] + case["tag"])
            self.assertEqual(aead.SM4_GCM.open(key, nonce, associated, sealed), plaintext)

    def check_wycheproof_aead(self, name: str, make: Callable[[int], aead.Aead]) -> None:
        checked = 0
        for group, case in wycheproof_tests(external(self, name)):
            if group["ivSize"] != BUS_NONCE_BITS or group["tagSize"] != BUS_TAG_BITS:
                continue
            with self.subTest(file=name, tcId=case["tcId"]):
                algorithm = make(group["keySize"] // BITS_PER_BYTE)
                key, nonce, associated = raw(case["key"]), raw(case["iv"]), raw(case["aad"])
                sealed = raw(case["ct"]) + raw(case["tag"])
                opened = algorithm.open(key, nonce, associated, sealed)
                if case["result"] == VALID:
                    self.assertEqual(opened, raw(case["msg"]))
                    self.assertEqual(algorithm.seal(key, nonce, associated, raw(case["msg"])), sealed)
                else:
                    self.assertIsNone(opened)
                checked += 1
        self.assertGreater(checked, 0)

    def test_wycheproof_chacha20_poly1305(self) -> None:
        self.check_wycheproof_aead("chacha20_poly1305_test", lambda _: aead.CHACHA20_POLY1305)

    def test_wycheproof_aes_gcm(self) -> None:
        """The groups with a key of 256 bits run on the AEAD of suite 0x0004 itself, the others on the
        same code with their key length."""

        def algorithm(key_length: int) -> aead.Aead:
            return aead.AES_256_GCM if key_length == AES_256_KEY_LENGTH else aead.AesGcmAead(key_length=key_length)

        self.check_wycheproof_aead("aes_gcm_test", algorithm)

    def test_wycheproof_sm4_gcm(self) -> None:
        self.check_wycheproof_aead("sm4_gcm_test", lambda _: aead.SM4_GCM)


class Signatures(unittest.TestCase):
    def test_rfc6979_ecdsa_p256(self) -> None:
        scheme = signatures.ECDSA_P256
        for case in source_cases("rfc6979"):
            with self.subTest(message=case["message"]):
                private, message = raw(case["private_key"]), raw(case["message"])
                signature = scheme.sign(private, message)
                self.assertEqual(signature.hex(), case["signature"])
                self.assertTrue(scheme.verify(raw(case["public_key"]), message, signature))

    def test_wycheproof_ecdsa_p256(self) -> None:
        for group, case in wycheproof_tests(external(self, "ecdsa_secp256r1_sha256_p1363_test")):
            with self.subTest(tcId=case["tcId"]):
                public = raw(group["publicKey"]["uncompressed"])
                accepted = signatures.ECDSA_P256.verify(public, raw(case["msg"]), raw(case["sig"]))
                # The source has no case it leaves open: r and s in [1, n - 1] are enough for a
                # signature that satisfies the equation ([FIPS186-5], Section 6.4.2).
                self.assertIn(case["result"], {VALID, INVALID})
                self.assertEqual(accepted, case["result"] == VALID)

    def test_sm2_example(self) -> None:
        for case in source_cases("sm2"):
            numbers = {
                name: int(case[name], HEXADECIMAL) for name in ("p", "a", "b", "generator_x", "generator_y", "order")
            }
            curve = curves.PrimeCurve("Fp-256 of the example", **numbers)
            curve.check()
            scheme = signatures.Sm2(curve=curve, identifier=raw(case["identifier"]))
            public_point = curve.multiply(int(case["private_key"], HEXADECIMAL), curve.generator)
            self.assertEqual(public_point, (int(case["public_x"], HEXADECIMAL), int(case["public_y"], HEXADECIMAL)))
            self.assertEqual(scheme.z_value(public_point).hex(), case["z"])
            message = raw(case["message"])
            self.assertEqual(scheme.digest_of(public_point, message), int(case["digest"], HEXADECIMAL))
            signature = scheme.sign_with_nonce(raw(case["private_key"]), message, int(case["nonce"], HEXADECIMAL))
            self.assertEqual(signature.hex(), case["r"] + case["s"])
            public = curve.encode_uncompressed(public_point)
            self.assertTrue(scheme.verify(public, message, signature))
            self.assertFalse(scheme.verify(public, message + b"!", signature))

    def test_sm2_examples_on_curve_sm2(self) -> None:
        """The signature of the standard comes out of its private key and its nonce, and verifies under the
        public key of that private key, which Z holds too; the other source prints the public key itself."""
        scheme = signatures.SM2_WITH_SM3
        for case in source_cases("sm2_curve_example"):
            private, public = scheme.owner_key_pair(raw(case["private_key"])) or (b"", b"")
            message, signature = raw(case["message"]), raw(case["r"] + case["s"])
            self.assertEqual(scheme.sign_with_nonce(private, message, int(case["nonce"], HEXADECIMAL)), signature)
            self.assertTrue(scheme.verify(public, message, signature))
        for case in source_cases("sm2_curve_key"):
            pair = scheme.owner_key_pair(raw(case["private_key"]))
            self.assertEqual(pair, (raw(case["private_key"]), raw(case["public_key"])))

    def test_sm2_on_curve_sm2_agrees_with_gmssl(self) -> None:
        """Every signature is made again by gmssl with the same nonce and checked by it (Sm2.sign)."""
        curves.CURVE_SM2.check()
        scheme = signatures.SM2_WITH_SM3
        for number in range(SAMPLE_COUNT):
            with self.subTest(sample=number):
                private, public = scheme.key_pair(hashing.SHA256.digest(b"SM2 key %d" % number))
                message = b"message %d" % number
                signature = scheme.sign(private, message)
                self.assertTrue(scheme.verify(public, message, signature))
                tampered = bytes([signature[0] ^ 1]) + signature[1:]
                self.assertFalse(scheme.verify(public, message, tampered))

    def test_sm2_gmssl_check_keeps_a_key_whose_x_begins_with_04(self) -> None:
        """gmssl strips "0" and "4" from the start of a key written as "04...": the check gives it the
        key as it is, so a key whose x begins with the digits 0 and 4 is checked like any other."""
        scheme = signatures.SM2_WITH_SM3
        number = 0
        while True:
            private, public = scheme.key_pair(hashing.SHA256.digest(b"SM2 key %d" % number))
            if public[1:].hex().startswith(GMSSL_STRIPPED_PREFIX):
                break
            number += 1
        message = b"message of a key whose x begins with 04"
        signature = scheme.sign(private, message)
        self.assertTrue(scheme.verify(public, message, signature))

    def test_acvp_mldsa_key_generation(self) -> None:
        document = external(self, "ML-DSA-keyGen-FIPS204")
        for scheme in MLDSA_SCHEMES:
            for _, case in acvp_tests(document, scheme.name):
                with self.subTest(tcId=case["tcId"]):
                    private, public = scheme.key_pair(raw(case["seed"]))
                    self.assertEqual((private, public), (raw(case["sk"]), raw(case["pk"])))
                    by_openssl = signatures._MLDSA_OF_OPENSSL[scheme.name]
                    self.assertIsNotNone(by_openssl.from_public_bytes(public))

    def test_acvp_mldsa_signing(self) -> None:
        document = external(self, "ML-DSA-sigGen-FIPS204")
        libraries = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
        for name, library in libraries.items():
            for group, case in acvp_tests(document, name, signatureInterface="external", preHash="pure"):
                with self.subTest(tcId=case["tcId"]):
                    message, context = raw(case["message"]), raw(case["context"])
                    if group["deterministic"]:
                        signature = library.sign(raw(case["sk"]), message, context, deterministic=True)
                    else:
                        formatted = bytes([0, len(context)]) + context + message
                        signature = library._sign_internal(raw(case["sk"]), formatted, raw(case["rnd"]))
                    self.assertEqual(signature.hex().upper(), case["signature"])
        for scheme in MLDSA_SCHEMES:
            with self.subTest(scheme=scheme.name):
                self.check_signing_of_the_suite(scheme, document)

    def check_signing_of_the_suite(self, scheme: signatures.SignatureScheme, document: Any) -> None:
        """The scheme the suites sign with gives the signatures of the source where the source has an
        empty context and signs deterministically, and others for a message under another context: the
        bus signs in the pure form with an empty context (format.md, Section 4.4)."""
        with_empty_context = 0
        conditions = {"signatureInterface": "external", "preHash": "pure", "deterministic": True}
        for _, case in acvp_tests(document, scheme.name, **conditions):
            signature = scheme.sign(raw(case["sk"]), raw(case["message"])).hex().upper()
            self.assertEqual(signature == case["signature"], case["context"] == "", case["tcId"])
            with_empty_context += case["context"] == ""
        self.assertGreater(with_empty_context, 0)

    def check_verification_of_the_suite(self, scheme: signatures.SignatureScheme, document: Any) -> int:
        """The scheme the suites verify with takes a signature of the source only if the source does
        and its context is empty; gives the number of signatures taken."""
        taken = 0
        for _, case in acvp_tests(document, scheme.name, signatureInterface="external", preHash="pure"):
            accepted = scheme.verify(raw(case["pk"]), raw(case["message"]), raw(case["signature"]))
            self.assertEqual(accepted, case["testPassed"] and case["context"] == "", case["tcId"])
            taken += accepted
        return taken

    def test_acvp_mldsa_verification(self) -> None:
        document = external(self, "ML-DSA-sigVer-FIPS204")
        for scheme in MLDSA_SCHEMES:
            with self.subTest(scheme=scheme.name):
                self.check_verification_of_the_suite(scheme, document)
        for name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            library = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}[name]
            public_type = signatures._MLDSA_OF_OPENSSL[name]
            for _, case in acvp_tests(document, name, signatureInterface="external", preHash="pure"):
                with self.subTest(tcId=case["tcId"]):
                    public, message, context, signature = (
                        raw(case[field]) for field in ("pk", "message", "context", "signature")
                    )
                    self.assertEqual(library.verify(public, message, signature, context), case["testPassed"])
                    self.assertEqual(
                        self.openssl_accepts(public_type, public, message, signature, context), case["testPassed"]
                    )

    @staticmethod
    def openssl_accepts(public_type: Any, public: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
        try:
            public_type.from_public_bytes(public).verify(signature, message, context)
        except (InvalidSignature, ValueError):
            return False
        return True

    def sign_as_wycheproof(self, scheme: signatures.MlDsa, group: dict[str, Any], case: dict[str, Any]) -> bytes:
        """A signature of a sign test of Wycheproof: deterministic, or with the rnd the case gives, of
        the message or of the mu the case gives (FIPS 204, Algorithm 7)."""
        library = signatures._MLDSA_OF_PYTHON[scheme.name]
        private, public = scheme.key_pair(raw(group["privateSeed"]))
        self.assertEqual(public.hex(), group["publicKey"])
        randomness = raw(case.get("rnd", "")) or bytes(MLDSA_RANDOMNESS_LENGTH)
        if "msg" not in case:
            return library._sign_internal(private, raw(case["mu"]), randomness, external_mu=True)
        message, context = raw(case["msg"]), raw(case.get("ctx", ""))
        if "rnd" not in case:
            return library.sign(private, message, context, deterministic=True)
        if len(context) > MLDSA_MAXIMUM_CONTEXT:
            raise ValueError(f"context of {len(context)} bytes")
        formatted = bytes([0, len(context)]) + context + message
        return library._sign_internal(private, formatted, randomness)

    @staticmethod
    def is_signed_as_the_suites_sign(case: dict[str, Any]) -> bool:
        """Whether a sign test signs a message deterministically under an empty context."""
        return "msg" in case and "rnd" not in case and not case.get("ctx")

    def test_wycheproof_mldsa(self) -> None:
        for scheme, size in ((signatures.MLDSA44, 44), (signatures.MLDSA65, 65), (signatures.MLDSA87, 87)):
            library = signatures._MLDSA_OF_PYTHON[scheme.name]
            public_type = signatures._MLDSA_OF_OPENSSL[scheme.name]
            for group, case in wycheproof_tests(external(self, f"mldsa_{size}_sign_seed_test")):
                with self.subTest(file=f"mldsa_{size}_sign_seed_test", tcId=case["tcId"]):
                    signature = outcome_or_error(self.sign_as_wycheproof, scheme, group, case)
                    if case["result"] == VALID:
                        self.assertEqual(signature.hex(), case["sig"])
                        if self.is_signed_as_the_suites_sign(case):
                            private, _ = scheme.key_pair(raw(group["privateSeed"]))
                            self.assertEqual(scheme.sign(private, raw(case["msg"])).hex(), case["sig"])
                    else:
                        self.assertIsInstance(signature, ValueError)
            for group, case in wycheproof_tests(external(self, f"mldsa_{size}_verify_test")):
                with self.subTest(file=f"mldsa_{size}_verify_test", tcId=case["tcId"]):
                    public, message, signature = raw(group["publicKey"]), raw(case["msg"]), raw(case["sig"])
                    context = raw(case.get("ctx", ""))
                    expected = case["result"] == VALID
                    by_python = outcome_or_error(library.verify, public, message, signature, context)
                    self.assertEqual(by_python is True, expected)
                    self.assertEqual(self.openssl_accepts(public_type, public, message, signature, context), expected)
                    by_scheme = scheme.verify(public, message, signature)
                    self.assertEqual(by_scheme, expected and not context)

    def test_acvp_slhdsa_key_generation(self) -> None:
        scheme = signatures.SLHDSA_SHA2_192S
        for _, case in acvp_tests(external(self, "SLH-DSA-keyGen-FIPS205"), scheme.name):
            with self.subTest(tcId=case["tcId"]):
                seed = raw(case["skSeed"]) + raw(case["skPrf"]) + raw(case["pkSeed"])
                self.assertEqual(scheme.key_pair(seed), (raw(case["sk"]), raw(case["pk"])))

    def test_acvp_slhdsa_signing(self) -> None:
        document = external(self, "SLH-DSA-sigGen-FIPS205")
        cases = acvp_tests(
            document,
            signatures.SLHDSA_SHA2_192S.name,
            signatureInterface="external",
            preHash="pure",
            deterministic=True,
        )
        for _, case in cases:
            with self.subTest(tcId=case["tcId"]):
                secret = SlhDsaSecretKey.from_digest(raw(case["sk"]), sha2_192s)
                signature = secret.sign_pure(raw(case["message"]), randomize=False, ctx=raw(case["context"]))
                self.assertEqual(signature.hex().upper(), case["signature"])
        self.check_signing_of_the_suite(signatures.SLHDSA_SHA2_192S, document)

    def test_slhdsa_of_openssl_gives_the_bytes_of_the_library(self) -> None:
        scheme = signatures.SLHDSA_SHA2_192S
        openssl = openssl_with(scheme.name)
        if not openssl:
            self.skipTest("the system has no OpenSSL with SLH-DSA")
        for message in (b"", b"a message", bytes(scheme.signature_length)):
            seed = hashlib.shake_256(message).digest(scheme.seed_length)
            with self.subTest(length=len(message)):
                private, public = scheme.key_pair(seed)
                self.assertEqual(public, scheme.public_key_by_library(seed))
                signature = openssl.sign(private, message, scheme.signature_length)
                self.assertEqual(signature, scheme.sign_by_library(private, message))
                self.assertTrue(scheme.verify(public, message, signature))

    def test_acvp_slhdsa_verification(self) -> None:
        document = external(self, "SLH-DSA-sigVer-FIPS205")
        for _, case in acvp_tests(
            document, signatures.SLHDSA_SHA2_192S.name, signatureInterface="external", preHash="pure"
        ):
            with self.subTest(tcId=case["tcId"]):
                public = SlhDsaPublicKey.from_digest(raw(case["pk"]), sha2_192s)
                accepted = outcome_or_error(
                    public.verify_pure, raw(case["message"]), raw(case["signature"]), raw(case["context"])
                )
                self.assertEqual(accepted is True, case["testPassed"])
        self.assertGreater(self.check_verification_of_the_suite(signatures.SLHDSA_SHA2_192S, document), 0)


class KeyEncapsulation(unittest.TestCase):
    def test_rfc9180_dhkem_p256(self) -> None:
        scheme = kem.DHKEM_P256_HKDF_SHA256
        for case in source_cases("rfc9180", "dhkem"):
            self.assertEqual(scheme.key_pair(raw(case["ikmE"])), (raw(case["skEm"]), raw(case["pkEm"])))
            self.assertEqual(scheme.key_pair(raw(case["ikmR"])), (raw(case["skRm"]), raw(case["pkRm"])))
            secret, encapsulation = scheme.encap(raw(case["pkRm"]), raw(case["ikmE"]))
            self.assertEqual((secret.hex(), encapsulation.hex()), (case["shared_secret"], case["enc"]))
            self.assertEqual(scheme.decap(encapsulation, raw(case["skRm"])), secret)

    def test_rfc9180_dhkem_p256_on_own_arithmetic(self) -> None:
        """The DHKEM and the curve arithmetic that curveSM2 and the GOST curves use, on P-256."""
        curves.P256_CURVE.check()
        scheme = kem.Dhkem(
            "DHKEM(P-256) on curves.py", kem.P256_OWN_ARITHMETIC, hashing.SHA256, kem.DHKEM_P256_HKDF_SHA256_IDENTIFIER
        )
        for case in source_cases("rfc9180", "dhkem"):
            self.assertEqual(scheme.key_pair(raw(case["ikmR"])), (raw(case["skRm"]), raw(case["pkRm"])))
            secret, encapsulation = scheme.encap(raw(case["pkRm"]), raw(case["ikmE"]))
            self.assertEqual((secret.hex(), encapsulation.hex()), (case["shared_secret"], case["enc"]))
            self.assertEqual(scheme.decap(encapsulation, raw(case["skRm"])), secret)

    def test_wycheproof_ecdh_p256_on_own_arithmetic(self) -> None:
        for _, case in wycheproof_tests(external(self, "ecdh_secp256r1_ecpoint_test")):
            with self.subTest(tcId=case["tcId"]):
                private = int(case["private"], HEXADECIMAL).to_bytes(P256_PRIVATE_LENGTH, "big")
                self.check_ecdh_outcome(
                    case, outcome_or_error(kem.P256_OWN_ARITHMETIC.shared_value, private, raw(case["public"]))
                )

    def test_wycheproof_ecdh_p256(self) -> None:
        for _, case in wycheproof_tests(external(self, "ecdh_secp256r1_ecpoint_test")):
            with self.subTest(tcId=case["tcId"]):
                private = int(case["private"], HEXADECIMAL).to_bytes(P256_PRIVATE_LENGTH, "big")
                self.check_ecdh_outcome(case, outcome_or_error(kem.P256.shared_value, private, raw(case["public"])))

    def check_ecdh_outcome(self, case: dict[str, Any], shared: Any) -> None:
        """Only an uncompressed point is a public key of the bus (format.md, Section 4.3): a compressed
        point, which the source calls valid or acceptable, is refused like a point off the curve."""
        if len(raw(case["public"])) == P256_PUBLIC_LENGTH and case["result"] in {VALID, ACCEPTABLE}:
            self.assertEqual(shared, raw(case["shared"]))
        else:
            self.assertIsInstance(shared, kem.KemError)

    def test_other_forms_of_a_p256_point_are_refused(self) -> None:
        """The compressed and the hybrid form of [SEC1], Section 2.3.3, of the points of [RFC9180],
        Appendix A.3: the first by its length, the second by its first byte."""
        for group in (kem.P256, kem.P256_OWN_ARITHMETIC):
            for case in source_cases("rfc9180", "dhkem"):
                private, public = raw(case["skEm"]), raw(case["pkRm"])
                parity = public[-1] & 1
                compressed = bytes([COMPRESSED_POINT | parity]) + public[1 : 1 + P256_PRIVATE_LENGTH]
                hybrid = bytes([HYBRID_POINT | parity]) + public[1:]
                self.assertEqual(len(group.shared_value(private, public)), P256_PRIVATE_LENGTH)
                for name, other_form in (("compressed", compressed), ("hybrid", hybrid)):
                    with self.subTest(form=name), self.assertRaises(kem.KemError):
                        group.shared_value(private, other_form)

    def test_wycheproof_x25519(self) -> None:
        """X-Wing takes the X25519 of [RFC7748], Section 5, with no check of its input or its result, so
        an acceptable case, such as a point of small order or a u not below p, gives the shared value
        of the source like a valid one."""
        for _, case in wycheproof_tests(external(self, "x25519_test")):
            with self.subTest(tcId=case["tcId"]):
                self.assertIn(case["result"], {VALID, ACCEPTABLE})
                shared = outcome_or_error(kem.x25519_function, raw(case["private"]), raw(case["public"]))
                self.assertEqual(shared, raw(case["shared"]))

    def test_acvp_mlkem(self) -> None:
        key_generation = external(self, "ML-KEM-keyGen-FIPS203")
        encapsulation = external(self, "ML-KEM-encapDecap-FIPS203")
        for scheme, library in ((kem.MLKEM768, ML_KEM_768), (kem.MLKEM1024, ML_KEM_1024)):
            for _, case in acvp_tests(key_generation, scheme.name):
                with self.subTest(tcId=case["tcId"]):
                    seed = raw(case["d"]) + raw(case["z"])
                    self.assertEqual(scheme.key_pair(seed)[1], raw(case["ek"]))
                    self.assertEqual(library._keygen_internal(raw(case["d"]), raw(case["z"]))[1], raw(case["dk"]))
                    openssl_type = kem._MLKEM_OF_OPENSSL[scheme.name]
                    self.assertEqual(
                        openssl_type.from_seed_bytes(seed).public_key().public_bytes_raw(), raw(case["ek"])
                    )
            for group, case in acvp_tests(encapsulation, scheme.name):
                with self.subTest(tcId=case["tcId"], function=group["function"]):
                    if group["function"] == "encapsulation":
                        secret, ciphertext = scheme.encap(raw(case["ek"]), raw(case["m"]))
                        self.assertEqual((secret, ciphertext), (raw(case["k"]), raw(case["c"])))
                    elif group["function"] == "decapsulation":
                        self.assertEqual(library.decaps(raw(case["dk"]), raw(case["c"])), raw(case["k"]))
                    elif group["function"] == "encapsulationKeyCheck":
                        outcome = outcome_or_error(scheme.encap, raw(case["ek"]), bytes(kem.MLKEM_RANDOMNESS_LENGTH))
                        self.assertEqual(not isinstance(outcome, kem.KemError), case["testPassed"])

    def test_wycheproof_mlkem(self) -> None:
        for scheme, size in ((kem.MLKEM768, 768), (kem.MLKEM1024, 1024)):
            library = kem._MLKEM_OF_PYTHON[scheme.name]
            for _, case in wycheproof_tests(external(self, f"mlkem_{size}_keygen_seed_test")):
                with self.subTest(file=f"mlkem_{size}_keygen_seed_test", tcId=case["tcId"]):
                    seed = raw(case["seed"])
                    self.assertEqual(scheme.key_pair(seed)[1].hex(), case["ek"])
                    half = kem.MLKEM_SEED_HALF
                    self.assertEqual(library._keygen_internal(seed[:half], seed[half:])[1].hex(), case["dk"])
            for _, case in wycheproof_tests(external(self, f"mlkem_{size}_encaps_test")):
                with self.subTest(file=f"mlkem_{size}_encaps_test", tcId=case["tcId"]):
                    outcome = outcome_or_error(scheme.encap, raw(case["ek"]), raw(case["m"]))
                    if case["result"] == VALID:
                        self.assertEqual(outcome, (raw(case["K"]), raw(case["c"])))
                    else:
                        self.assertIsInstance(outcome, kem.KemError)
            for _, case in wycheproof_tests(external(self, f"mlkem_{size}_test")):
                with self.subTest(file=f"mlkem_{size}_test", tcId=case["tcId"]):
                    seed = raw(case["seed"])
                    outcome = outcome_or_error(self.key_and_secret, scheme, seed, raw(case["c"]))
                    if case["result"] == VALID:
                        self.assertEqual(outcome, (raw(case["ek"]), raw(case["K"])))
                    else:
                        self.assertTrue(isinstance(outcome, ValueError) or outcome[1] is None, outcome)

    @staticmethod
    def key_and_secret(scheme: kem.MlKem, seed: bytes, encapsulation: bytes) -> tuple[bytes, bytes | None]:
        return scheme.key_pair(seed)[1], scheme.decap(encapsulation, seed)

    def test_xwing_draft_vectors(self) -> None:
        for number, case in enumerate(source_cases("xwing")):
            with self.subTest(case=number):
                private, public = kem.XWING.key_pair(raw(case["seed"]))
                self.assertEqual((private, public), (raw(case["sk"]), raw(case["pk"])))
                secret, encapsulation = kem.XWING.encap(public, raw(case["eseed"]))
                self.assertEqual((secret, encapsulation), (raw(case["ss"]), raw(case["ct"])))
                self.assertEqual(kem.XWING.decap(encapsulation, private), secret)


class LibraryInternals(unittest.TestCase):
    """tools/cpb_crypto calls two functions that kyber-py does not export as its interface; a new
    release that renames them or changes their parameters must fail here, not change a vector."""

    def test_kyber_internal_functions(self) -> None:
        for scheme in (ML_KEM_768, ML_KEM_1024):
            with self.subTest(scheme=type(scheme).__name__):
                self.assertEqual(list(inspect.signature(scheme._encaps_internal).parameters), ["ek", "m"])
                self.assertEqual(list(inspect.signature(scheme._keygen_internal).parameters), ["d", "z"])

    def test_dilithium_deterministic_signing(self) -> None:
        for scheme in (ML_DSA_44, ML_DSA_65, ML_DSA_87):
            with self.subTest(scheme=type(scheme).__name__):
                parameters = inspect.signature(scheme.sign).parameters
                self.assertIn("deterministic", parameters)


if __name__ == "__main__":
    unittest.main()
