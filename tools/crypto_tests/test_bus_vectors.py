# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks vectors/crypto/ a second way: every structure is read back by tools/cpb_format, every
HMAC and HKDF is computed again by another implementation (Python's hmac over OpenSSL, gostcrypto's
HMAC for GOST R 34.11-2012), and every signature, encapsulation, packet and owner exchange is
verified or opened as a receiver would.

    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import second_arithmetic
from cpb_crypto import curves, hpke, pake, suites
from cpb_crypto.kem import KemError
from cpb_format import codec
from cpb_format.schema import load, parse_suite_name, suite_name
from gostcrypto import gosthash, gosthmac, gostpbkdf
from gostcrypto.gostsignature import gost_34_10_2012 as gost_signature
from second_arithmetic import SecondCurve
from second_signatures import second_sm3
from test_primitive_sources import source_cases

VECTOR_DIRECTORY = Path(__file__).resolve().parents[2] / "vectors" / "crypto"
VALID = "valid"
INVALID = "invalid"
HKDF_COUNTER_LIMIT = 255
KDF_LABEL_PREFIX = b"CPB "
OWNER_REQUEST_LABEL = b"CPB owner request"
ENCAPSULATION_REFERENCE_LABEL = b"CPB encapsulation reference"
DIRECTION_SEPARATOR = " to "
ADMISSION_REQUEST = "AdmissionRequest"
# format.md, Section 8.6: the hash of SPAKE2+ in each suite, by its name in Python's hashlib.
SPAKE2PLUS_HASH_NAMES = {
    "P256-SHA256-HKDF-SHA256-HMAC-SHA256": "sha256",
    "P384-SHA512-HKDF-SHA512-HMAC-SHA512": "sha512",
}
SPAKE2PLUS_EXCHANGES = {exchange.name: exchange for exchange in (pake.P256_SHA256, pake.P384_SHA512)}
LENGTH_PREFIX_BYTES = 8
GOST_MAC_NAME = "HMAC_GOSTR3411_2012_256"
# The name of each hash in Python's hmac, which takes it from OpenSSL; GOST R 34.11-2012 is not there.
OPENSSL_HASH_NAMES = {
    suites.SUITE_0X0001: "sha256",
    suites.SUITE_0X0002: "sha256",
    suites.SUITE_0X0003: "sha256",
    suites.SUITE_0X0004: "sha384",
    suites.SUITE_0X0006: "sm3",
}
GOSTCRYPTO_HMAC_NAME = "HMAC_GOSTR3411_2012_256"
STREEBOG_BLOCK_LENGTH = 64
STREEBOG256_NAME = "streebog256"
# [RFC9367], Section 4.1.2, Table 1: C_1, C_2, C_3 of TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S, the
# constants of the packet key in suite 0x0005 (format.md, Section 4.7).
TLSTREE_MASKS = (0xFFFFFFFFE0000000, 0xFFFFFFFFFFFF0000, 0xFFFFFFFFFFFFFFF8)
TLSTREE_INDEX_LENGTH = 8
TLSTREE_LEVEL_LABEL = b"level"
# [RFC7836], Section 4.5: KDF_GOSTR3411_2012_256(K, label, seed) is the HMAC of
# 0x01 | label | 0x00 | seed | 0x01 | 0x00.
GOST_KDF_PREFIX = b"\x01"
GOST_KDF_SEPARATOR = b"\x00"
GOST_KDF_LENGTH_FIELD = b"\x01\x00"
BINDER_LABEL = b"CPB binder"
HOST_RESPONSE_LABEL = b"CPB host response"
REQUEST_REFERENCE_LABEL = b"CPB request reference"
# format.md, Section 10.2: the labels of the three outputs of a direction, each with the name of
# its length in format.md, Section 2.4 (Nk and Nn of the suite, Nkp of every suite).
PACKET_KEY_OUTPUTS = (("key", b"packet key", "Nk"), ("iv", b"packet iv", "Nn"), ("key_pointer", b"key pointer", "Nkp"))
# The boot counts of the vectors' devices are in keys.devices; KeyContext names the two of a direction.
SIDES = ("sender", "receiver")
# [RFC9383], Section 3.3: the parts of TT; M and N are the fourth and the fifth.
SPAKE2PLUS_CIPHERSUITE_PREFIX = "SPAKE2+-"
TRANSCRIPT_POINT_M = 3
TRANSCRIPT_POINT_N = 4
SESPAKE_CURVE_NAME = "id-tc26-gost-3410-2012-256-paramSetA"
SESPAKE_ELEMENT_LENGTH = 32
SESPAKE_MAC_A_PREFIX = b"\x01"
SESPAKE_MAC_B_PREFIX = b"\x02"
HEXADECIMAL = 16
# Randomness for Encap that is not all zeros, so that a key is refused by its check and not by the
# randomness (format.md, Section 4.9).
ORDINARY_RANDOMNESS_LABEL = b"CPB ordinary randomness of Encap"


def raw(text: str) -> bytes:
    return bytes.fromhex(text)


def vector_files() -> list[tuple[int, dict[str, Any]]]:
    files = []
    for path in sorted(VECTOR_DIRECTORY.glob("0x*.json")):
        files.append((parse_suite_name(path.stem), json.loads(path.read_text(encoding="utf-8"))))
    return files


def second_hmac(number: int, key: bytes, message: bytes) -> bytes:
    """HMAC by an implementation other than tools/cpb_crypto/hashing.py."""
    if number == suites.SUITE_0X0005:
        if len(key) > STREEBOG_BLOCK_LENGTH:
            # gostcrypto takes no longer key; [RFC2104], Section 2, hashes such a key first.
            key = bytes(gosthash.new("streebog256", data=bytearray(key)).digest())
        return bytes(gosthmac.new(GOSTCRYPTO_HMAC_NAME, bytearray(key), data=bytearray(message)).digest())
    return hmac.new(key, message, OPENSSL_HASH_NAMES[number]).digest()


def second_hash(number: int, data: bytes) -> bytes:
    """The hash of the suite by an implementation other than tools/cpb_crypto/hashing.py; gostcrypto is
    the only one of GOST R 34.11-2012 here."""
    if number == suites.SUITE_0X0005:
        return streebog256(data)
    if number == suites.SUITE_0X0006:
        return second_sm3(data)
    return hashlib.new(OPENSSL_HASH_NAMES[number], data).digest()


def second_extract(number: int, salt: bytes, input_keying_material: bytes) -> bytes:
    output_length = len(second_hmac(number, b"", b""))
    return second_hmac(number, salt or bytes(output_length), input_keying_material)


def second_expand(number: int, pseudorandom_key: bytes, info: bytes, length: int) -> bytes:
    output = b""
    block = b""
    counter = 1
    while len(output) < length and counter <= HKDF_COUNTER_LIMIT:
        block = second_hmac(number, pseudorandom_key, block + info + bytes([counter]))
        output += block
        counter += 1
    return output[:length]


def second_tlstree(root_key: bytes, index: int) -> bytes:
    """TLSTREE(K_root, i) of [RFC9367], Section 4.1.2, over gostcrypto's HMAC."""
    key = root_key
    for level, mask in enumerate(TLSTREE_MASKS, start=1):
        seed = (index & mask).to_bytes(TLSTREE_INDEX_LENGTH, "big")
        label = TLSTREE_LEVEL_LABEL + str(level).encode()
        message = GOST_KDF_PREFIX + label + GOST_KDF_SEPARATOR + seed + GOST_KDF_LENGTH_FIELD
        key = second_hmac(suites.SUITE_0X0005, key, message)
    return key


def second_record_key(number: int, key: bytes, sequence_number: int) -> bytes:
    """The key that seals one packet (format.md, Sections 4.7 and 9.2)."""
    return second_tlstree(key, sequence_number) if number == suites.SUITE_0X0005 else key


def second_packet_nonce(iv: bytes, sequence_number: int) -> bytes:
    """The sequence number in network byte order, padded on the left with zeros to Nn bytes and
    XORed with the IV (format.md, Section 9.2)."""
    padded = sequence_number.to_bytes(len(iv), "big")
    return bytes(left ^ right for left, right in zip(iv, padded, strict=True))


def streebog256(data: bytes) -> bytes:
    return bytes(gosthash.new(STREEBOG256_NAME, data=bytearray(data)).digest())


def length_prefixed(part: bytes) -> bytes:
    return len(part).to_bytes(LENGTH_PREFIX_BYTES, "little") + part


def nist_curve(curve: curves.PrimeCurve) -> SecondCurve:
    """A curve of SPAKE2+ with the parameters of [FIPS186-5] as curves.py writes them; the points of
    its arithmetic are not that file's."""
    return SecondCurve(
        curve.name, curve.p, curve.a, curve.b, curve.generator, curve.order, curve.cofactor, curve.element_length
    )


SPAKE2PLUS_CURVES = {
    pake.P256_SHA256.name: nist_curve(curves.P256_CURVE),
    pake.P384_SHA512.name: nist_curve(curves.P384_CURVE),
}
SESPAKE_CURVE = second_arithmetic.from_parameters(
    SESPAKE_CURVE_NAME, gost_signature.CURVES_R_1323565_1_024_2019[SESPAKE_CURVE_NAME], SESPAKE_ELEMENT_LENGTH
)


def spake2plus_points() -> dict[str, tuple[bytes, bytes]]:
    """M and N of each ciphersuite as [RFC9383], Appendix C, writes them in its transcripts."""
    points = {}
    for case in source_cases("rfc9383"):
        transcript = raw(case["TT"])
        parts = []
        while transcript:
            length = int.from_bytes(transcript[:LENGTH_PREFIX_BYTES], "little")
            parts.append(transcript[LENGTH_PREFIX_BYTES : LENGTH_PREFIX_BYTES + length])
            transcript = transcript[LENGTH_PREFIX_BYTES + length :]
        name = case["ciphersuite"].removeprefix(SPAKE2PLUS_CIPHERSUITE_PREFIX)
        points[name] = (parts[TRANSCRIPT_POINT_M], parts[TRANSCRIPT_POINT_N])
    return points


def spake2plus_registration(run: dict[str, Any], code: str) -> tuple[int, int]:
    """w0 and w1 of a code (format.md, Section 8.6; [RFC9383], Section 3.2)."""
    order = SPAKE2PLUS_CURVES[run["exchange"]].order
    password = b"".join(length_prefixed(part) for part in (code.encode(), b"", b""))
    output = hashlib.pbkdf2_hmac(
        SPAKE2PLUS_HASH_NAMES[run["exchange"]],
        password,
        raw(run["pbkdf_salt"]),
        run["pbkdf_iterations"],
        SPAKE2PLUS_EXCHANGES[run["exchange"]].registration_length,
    )
    half = len(output) // 2
    return int.from_bytes(output[:half], "big") % order, int.from_bytes(output[half:], "big") % order


def spake2plus_of_host(run: dict[str, Any], code: str, share_p: bytes, share_v: bytes) -> dict[str, str]:
    """What the host, the Prover, computes from the code typed on it and the two shares, by the names
    of the run ([RFC9383], Sections 3.3 and 3.4)."""
    curve = SPAKE2PLUS_CURVES[run["exchange"]]
    name = SPAKE2PLUS_HASH_NAMES[run["exchange"]]
    w0, w1 = spake2plus_registration(run, code)
    encoded_m, encoded_n = spake2plus_points()[run["exchange"]]
    masked = curve.multiply(w0, curve.from_big_endian(encoded_n))
    base = curve.sum(curve.from_big_endian(share_v), curve.negate(masked))
    x = int.from_bytes(raw(run["x"]), "big")
    z, v = (curve.big_endian(curve.multiply(curve.cofactor * scalar, base)) for scalar in (x, w1))
    identities = (raw(run["context"]), raw(run["host_key_ref"]), raw(run["new_device_key_ref"]))
    parts = (*identities, encoded_m, encoded_n, share_p, share_v, z, v, w0.to_bytes(curve.element_length, "big"))
    transcript = b"".join(length_prefixed(part) for part in parts)
    main = hashlib.new(name, transcript).digest()
    prk = hmac.new(bytes(len(main)), main, name).digest()
    confirm_p = hmac.new(prk, b"ConfirmationKeys" + b"\x01", name).digest()
    confirm_v = hmac.new(prk, confirm_p + b"ConfirmationKeys" + b"\x02", name).digest()
    return {
        "Z": z.hex(),
        "V": v.hex(),
        "TT": transcript.hex(),
        "K_main": main.hex(),
        "K_confirmP": confirm_p.hex(),
        "K_confirmV": confirm_v.hex(),
        "confirm_v": hmac.new(confirm_v, share_p, name).hexdigest(),
        "confirm_p": hmac.new(confirm_p, share_v, name).hexdigest(),
        "K_shared": hmac.new(prk, b"SharedKey" + b"\x01", name).hexdigest(),
    }


def sespake_point_q1() -> tuple[int, int]:
    """Q_1 of [RFC8133], Appendix A.1, as its example prints it."""
    case = source_cases("rfc8133")[0]
    return (int(case["q_ind"]["x"], HEXADECIMAL), int(case["q_ind"]["y"], HEXADECIMAL))


def sespake_key(point: second_arithmetic.Affine, scalar: int) -> tuple[bytes, bool]:
    """K = HASH(BYTES((m/q * scalar mod q) * Q)) of [RFC8133], Section 4.3, Steps 12-13 and 17-18,
    and whether Q was of small order, the case z = 1 in which Q becomes scalar * P."""
    curve = SESPAKE_CURVE
    small = curve.multiply(curve.cofactor, point) is None
    if small:
        point = curve.multiply(scalar, curve.base)
    shared = curve.multiply(curve.cofactor * scalar % curve.order, point)
    if shared is None:
        raise AssertionError("SESPAKE: the shared point is the point at infinity")
    return streebog256(curve.little_endian(shared)), small


class SecondArithmetic(unittest.TestCase):
    """The checks of this file that compute points do it with second_arithmetic.py; here it gives
    the values of the published examples."""

    def test_rfc9383_values(self) -> None:
        for case in source_cases("rfc9383"):
            name = case["ciphersuite"].removeprefix(SPAKE2PLUS_CIPHERSUITE_PREFIX)
            with self.subTest(ciphersuite=name):
                curve = SPAKE2PLUS_CURVES[name]
                point_m, point_n = (curve.from_big_endian(point) for point in spake2plus_points()[name])
                w0, w1, x, y = (int(case[key], HEXADECIMAL) for key in ("w0", "w1", "x", "y"))
                share_p = curve.sum(curve.multiply(x, curve.base), curve.multiply(w0, point_m))
                share_v = curve.sum(curve.multiply(y, curve.base), curve.multiply(w0, point_n))
                self.assertEqual(curve.big_endian(share_p).hex(), case["share_p"])
                self.assertEqual(curve.big_endian(share_v).hex(), case["share_v"])
                record = curve.multiply(w1, curve.base)
                self.assertEqual(curve.big_endian(record).hex(), case["L"])
                base = curve.sum(share_v, curve.negate(curve.multiply(w0, point_n)))
                self.assertEqual(curve.big_endian(curve.multiply(x, base)).hex(), case["Z"])
                self.assertEqual(curve.big_endian(curve.multiply(w1, base)).hex(), case["V"])

    def test_rfc8133_keys(self) -> None:
        case = source_cases("rfc8133")[0]
        curve = SESPAKE_CURVE

        def point(name: str) -> tuple[int, int]:
            return (int(case[name]["x"], HEXADECIMAL), int(case[name]["y"], HEXADECIMAL))

        alpha, beta = int(case["alpha"], HEXADECIMAL), int(case["beta"], HEXADECIMAL)
        password_point = point("q_pw")
        self.assertEqual(curve.sum(curve.multiply(alpha, curve.base), curve.negate(password_point)), point("u_1"))
        self.assertEqual(curve.sum(curve.multiply(beta, curve.base), password_point), point("u_2"))
        key_b, _ = sespake_key(curve.sum(point("u_1"), password_point), beta)
        key_a, _ = sespake_key(curve.sum(point("u_2"), curve.negate(password_point)), alpha)
        self.assertEqual((key_a.hex(), key_b.hex()), (case["k_a"], case["k_b"]))

    def test_rfc9367_tlstree(self) -> None:
        for case in source_cases("rfc9367", "tlstree"):
            with self.subTest(root=case["root"], index=case["index"]):
                self.assertEqual(second_tlstree(raw(case["root_key"]), case["index"]).hex(), case["key"])


class BusVectors(unittest.TestCase):
    schema = load()

    def read(self, number: int, type_name: str, data: bytes) -> dict[str, Any]:
        return codec.decode(type_name, data, codec.Context(number), self.schema)

    def test_lengths_are_those_of_the_schema(self) -> None:
        for number, document in vector_files():
            with self.subTest(suite=suite_name(number)):
                expected = {name: self.schema.suite_length(number, name) for name in document["lengths"]}
                self.assertEqual(document["lengths"], expected)
                self.assertEqual(suites.SUITES[number].lengths, expected)

    def test_expand_with_label(self) -> None:
        for number, document in vector_files():
            for case in document["expand_with_label"]:
                with self.subTest(suite=suite_name(number), label=case["label"], context=len(case["context"])):
                    kdf_label = raw(case["kdf_label"])
                    fields = self.read(number, "KDFLabel", kdf_label)
                    self.assertEqual(
                        (fields["length"], fields["label"], fields["context"]),
                        (case["length"], KDF_LABEL_PREFIX + case["label"].encode(), raw(case["context"])),
                    )
                    self.assertTrue(fields["label"].startswith(KDF_LABEL_PREFIX))
                    output = second_expand(number, raw(case["secret"]), kdf_label, case["length"])
                    self.assertEqual(output.hex(), case["output"])

    def test_ref_hash(self) -> None:
        for number, document in vector_files():
            for case in document["ref_hash"]:
                with self.subTest(suite=suite_name(number), label=case["label"]):
                    fields = self.read(number, "RefHashInput", raw(case["ref_hash_input"]))
                    self.assertEqual((fields["label"], fields["value"]), (case["label"].encode(), raw(case["value"])))
                    self.assertEqual(second_hash(number, raw(case["ref_hash_input"])).hex(), case["hash"])

    def test_packet_keys(self) -> None:
        for number, document in vector_files():
            for case in document["packet_keys"]:
                with self.subTest(suite=suite_name(number), exchange=case["exchange"], direction=case["direction"]):
                    context = self.read(number, "KeyContext", raw(case["key_context"]))
                    self.check_key_context(number, document, case, context)
                    self.check_encapsulations(number, document, case, context)
                    ikm = raw(case["secret_of_sender"]) + raw(case["secret_of_receiver"]) + raw(case["third_part"])
                    self.assertEqual(ikm.hex(), case["ikm"])
                    prk = second_extract(number, b"", ikm)
                    self.assertEqual(prk.hex(), case["prk"])
                    for name, label, length_name in PACKET_KEY_OUTPUTS:
                        length = self.schema.suite_length(number, length_name) or self.schema.numbers[length_name]
                        kdf_label = codec.write(
                            "KDFLabel",
                            {"length": length, "label": KDF_LABEL_PREFIX + label, "context": raw(case["key_context"])},
                            codec.Context(number),
                            self.schema,
                        )
                        self.assertEqual(second_expand(number, prk, kdf_label, length).hex(), case[name])

    def check_key_context(
        self, number: int, document: dict[str, Any], case: dict[str, Any], context: dict[str, Any]
    ) -> None:
        """Every value of KeyContext is that of the exchange, the suite, the group and the two devices
        the direction names (format.md, Section 10.2)."""
        self.assertEqual(context["exchange"], case["exchange"])
        self.assertEqual(context["cipher_suite"], self.schema.enum_names("CipherSuite")[number])
        self.assertEqual(context["group"], self.group_of(document))
        devices = document["keys"]["devices"]
        for side, name in zip(SIDES, case["direction"].split(DIRECTION_SEPARATOR), strict=True):
            device = devices[name]
            self.assertEqual(context[side], raw(device["key_ref"]))
            self.assertEqual(context[f"{side}_session"], raw(device["session_ref"]))
            self.assertEqual(context[f"{side}_boot_count"], device["boot_count"])

    @staticmethod
    def group_of(document: dict[str, Any]) -> dict[str, Any]:
        """The Group of the file, as the reader gives it."""
        group = document["keys"]["group"]
        return {
            "owner_key": raw(group["owner_key"]),
            "epoch": group["epoch"],
            "next_owner_key_hash": raw(group["next_owner_key_hash"]),
        }

    def check_encapsulations(
        self, number: int, document: dict[str, Any], case: dict[str, Any], context: dict[str, Any]
    ) -> None:
        """KeyContext names each encapsulation by its EncapsulationRef, and each encapsulation opens to
        the secret of its side under the session key pair of the other device (Section 10.2)."""
        suite = suites.SUITES[number]
        sender, receiver = case["direction"].split(DIRECTION_SEPARATOR)
        devices = document["keys"]["devices"]
        for side, opener in (("sender", receiver), ("receiver", sender)):
            encapsulation = raw(case[f"encapsulation_of_{side}"])
            ref_input = codec.write(
                "RefHashInput",
                {"label": ENCAPSULATION_REFERENCE_LABEL, "value": encapsulation},
                codec.Context(number),
                self.schema,
            )
            self.assertEqual(context[f"{side}_encapsulation"], second_hash(number, ref_input))
            secret = suite.kem.decap(encapsulation, raw(devices[opener]["session_private_key"]))
            self.assertEqual(secret, raw(case[f"secret_of_{side}"]))

    def test_directions_differ(self) -> None:
        """The two directions of one exchange derive different keys, IVs and pointers (Section 10.2)."""
        for number, document in vector_files():
            by_exchange: dict[str, list[dict[str, Any]]] = {}
            for case in document["packet_keys"]:
                by_exchange.setdefault(case["exchange"], []).append(case)
            for exchange, cases in by_exchange.items():
                with self.subTest(suite=suite_name(number), exchange=exchange):
                    first, second = cases
                    for name in ("key", "iv", "key_pointer"):
                        self.assertNotEqual(first[name], second[name])

    def test_binders(self) -> None:
        for number, document in vector_files():
            for case in document["binders"]:
                with self.subTest(suite=suite_name(number), boot_count=case["boot_count"]):
                    fields = self.read(number, "BinderInput", raw(case["binder_input"]))
                    self.assertEqual(
                        (fields["label"], fields["device_key"], fields["session_key"], fields["boot_count"]),
                        (BINDER_LABEL, raw(case["device_key"]), raw(case["session_key"]), case["boot_count"]),
                    )
                    binder = second_hmac(number, raw(case["code_secret"]), raw(case["binder_input"]))
                    self.assertEqual(binder.hex(), case["binder"])

    def test_signatures(self) -> None:
        for number, document in vector_files():
            suite = suites.SUITES[number]
            keys = {
                "device": document["keys"]["devices"]["A"]["public_key"],
                "owner": document["keys"]["owner_public_key"],
            }
            for case in document["signatures"]:
                with self.subTest(suite=suite_name(number), signer=case["signer"], description=case["description"]):
                    content = raw(case["signature_content"])
                    fields = self.read(number, "SignatureContent", content)
                    if case["result"] == VALID:
                        self.assertEqual(case["public_key"], keys[case["signer"]])
                        self.assertEqual(fields["cipher_suite"], self.schema.enum_names("CipherSuite")[number])
                        self.assertEqual(fields["group"], self.group_of(document))
                    scheme = suite.device_signature if case["signer"] == "device" else suite.owner_signature
                    accepted = scheme.verify(raw(case["public_key"]), content, raw(case["signature"]))
                    self.assertIn(case["result"], {VALID, INVALID})
                    self.assertEqual(accepted, case["result"] == VALID)

    def test_key_encapsulation(self) -> None:
        for number, document in vector_files():
            kem = suites.SUITES[number].kem
            for case in document["key_encapsulation"]:
                with self.subTest(
                    suite=suite_name(number), operation=case["operation"], description=case["description"]
                ):
                    if case["operation"] == "Encap":
                        randomness = hashlib.shake_256(ORDINARY_RANDOMNESS_LABEL).digest(kem.randomness_length)
                        with self.assertRaises(KemError):
                            kem.encap(raw(case["public_key"]), randomness)
                        continue
                    secret = kem.decap(raw(case["encapsulation"]), raw(case["private_key"]))
                    if case["result"] == VALID:
                        self.assertEqual(secret.hex(), case["shared_secret"])
                    else:
                        self.assertIsNone(secret)

    def test_packets(self) -> None:
        for number, document in vector_files():
            packet_aead = suites.SUITES[number].packet_aead
            header_length = len(codec.write("PacketHeader", self.packet_header(), codec.Context(number), self.schema))
            pair = next(
                case
                for case in document["packet_keys"]
                if (case["exchange"], case["direction"]) == ("pair", "A" + DIRECTION_SEPARATOR + "B")
            )
            for case in document["packets"]:
                with self.subTest(
                    suite=suite_name(number), number=case["sequence_number"], description=case["description"]
                ):
                    self.assertEqual((case["key"], case["iv"]), (pair["key"], pair["iv"]))
                    packet = raw(case["packet"])
                    header = self.read(number, "PacketHeader", packet[:header_length])
                    self.assertEqual(header["sequence_number"], case["sequence_number"])
                    if case["result"] == VALID:
                        self.assertEqual(header["key_pointer"], raw(pair["key_pointer"]))
                    nonce = second_packet_nonce(raw(case["iv"]), case["sequence_number"])
                    self.assertEqual(nonce.hex(), case["nonce"])
                    record_key = second_record_key(number, raw(case["key"]), case["sequence_number"])
                    self.assertEqual(record_key.hex(), case["record_key"])
                    opened = packet_aead.aead.open(record_key, nonce, packet[:header_length], packet[header_length:])
                    if case["result"] == VALID:
                        self.assertEqual(opened.hex(), case["content"])
                    else:
                        self.assertIsNone(opened)

    @staticmethod
    def packet_header() -> dict[str, Any]:
        return {
            "major_version": codec.MAJOR_VERSION,
            "minor_version": codec.MINOR_VERSION,
            "kind": "packet",
            "key_pointer": bytes(suites.KEY_POINTER_LENGTH),
            "sequence_number": 0,
        }

    def test_owner_requests(self) -> None:
        for number, document in vector_files():
            suite = suites.SUITES[number]
            for case in document["owner_requests"]:
                with self.subTest(suite=suite_name(number), description=case["description"]):
                    info = self.read(number, "OwnerRequestInfo", raw(case["owner_request_info"]))
                    self.assertEqual(info["label"], OWNER_REQUEST_LABEL)
                    request = raw(case["owner_request"])
                    fields = self.read(number, "OwnerRequest", request)
                    aad = raw(case["aad"])
                    self.assertEqual(request[: len(aad)], aad)
                    context = suite.hpke.setup_base_receiver(
                        fields["enc"], raw(case["recipient_private_key"]), raw(case["owner_request_info"])
                    )
                    if case["result"] == INVALID:
                        with self.assertRaises(hpke.HpkeError):
                            context.open(aad, fields["ciphertext"])
                        continue
                    content = context.open(aad, fields["ciphertext"])
                    self.assertEqual(content.hex(), case["content"])
                    self.read(number, "OwnerRequestContent", content)
                    self.check_host_response(number, case, context, fields["enc"])
                    self.check_admission_requests(number, document["keys"]["devices"], case)

    def check_host_response(self, number: int, case: dict[str, Any], context: hpke.Context, enc: bytes) -> None:
        """The tool's side of Section 11.4: the same secret from the context, then the response opens."""
        suite = suites.SUITES[number]
        response = case["host_response"]
        lengths = suite.lengths
        secret = context.export(HOST_RESPONSE_LABEL, lengths["Nr"])
        self.assertEqual(secret.hex(), response["secret"])
        host_response = raw(response["host_response"])
        fields = self.read(number, "HostResponse", host_response)
        self.assertEqual(fields["request_ref"], suite.ref_hash(REQUEST_REFERENCE_LABEL, enc))
        # Section 11.4: the bytes of HostResponse from major_version to the end of response_nonce; the
        # ciphertext runs to the end of the message.
        aad = host_response[: len(host_response) - len(fields["ciphertext"])]
        self.assertTrue(aad.endswith(fields["response_nonce"]))
        self.assertEqual(aad.hex(), response["aad"])
        prk = second_extract(number, enc + fields["response_nonce"], secret)
        key = suite.expand_with_label(prk, b"response key", b"", lengths["Nk"])
        nonce = suite.expand_with_label(prk, b"response nonce", b"", lengths["Nn"])
        self.assertEqual((prk.hex(), key.hex(), nonce.hex()), (response["prk"], response["key"], response["nonce"]))
        opened = suite.aead.open(key, nonce, aad, fields["ciphertext"])
        self.assertEqual(opened.hex(), response["content"])

    def check_admission_requests(self, number: int, devices: dict[str, Any], case: dict[str, Any]) -> None:
        """The tool takes an AdmissionRequest of the response only if its cipher suite and Group are
        those of OwnerRequestInfo of the request, its host is the recipient of the request, and its
        host_signature verifies with the recipient's key (Section 11.4)."""
        suite = suites.SUITES[number]
        info = self.read(number, "OwnerRequestInfo", raw(case["owner_request_info"]))
        content = raw(case["host_response"]["content"])
        listed = self.read(number, "HostResponseContent", content)["admission_requests"]
        recipient_key = next(
            raw(device["public_key"]) for device in devices.values() if raw(device["key_ref"]) == info["recipient"]
        )
        entries = case["host_response"]["admission_requests"]
        self.assertEqual(len(listed), len(entries))
        for entry, value in zip(entries, listed, strict=True):
            data = raw(entry["admission_request"])
            self.assertEqual(self.read(number, ADMISSION_REQUEST, data), value)
            to_be_signed = data[: len(data) - suite.lengths["Nsd"]]
            signature_content = codec.write(
                "SignatureContent",
                {"cipher_suite": info["cipher_suite"], "group": info["group"], "to_be_signed": to_be_signed},
                codec.Context(number),
                self.schema,
            )
            taken = (value["cipher_suite"], value["group"], value["host"]) == (
                info["cipher_suite"],
                info["group"],
                info["recipient"],
            ) and suite.device_signature.verify(recipient_key, signature_content, value["host_signature"])
            self.assertEqual(taken, entry["taken"], entry["description"])


class ShortCodeVectors(unittest.TestCase):
    """The exchange of the short bootstrapping code: every hash, KDF, MAC and PBKDF2 value computed
    again by Python's hashlib and hmac, or by gostcrypto, and each refused case refused."""

    def test_short_code_runs(self) -> None:
        for number, document in vector_files():
            if "short_code" not in document:
                self.assertEqual(number, suites.SUITE_0X0006)
                continue
            run = document["short_code"]["run"]
            with self.subTest(suite=suite_name(number)):
                self.assertEqual(run["result"], VALID)
                third = {case["exchange"]: case["third_part"] for case in document["packet_keys"]}
                self.assertEqual(third["short_code"], run["K_shared"])
                if number == suites.SUITE_0X0005:
                    self.check_sespake(run)
                else:
                    self.check_spake2plus(run)

    def check_spake2plus(self, run: dict[str, Any]) -> None:
        curve = SPAKE2PLUS_CURVES[run["exchange"]]
        w0, w1 = spake2plus_registration(run, run["code"])
        self.assertEqual(
            (w0.to_bytes(curve.element_length, "big").hex(), w1.to_bytes(curve.element_length, "big").hex()),
            (run["w0"], run["w1"]),
        )
        point_m, point_n = (curve.from_big_endian(point) for point in spake2plus_points()[run["exchange"]])
        x, y = int.from_bytes(raw(run["x"]), "big"), int.from_bytes(raw(run["y"]), "big")
        record = curve.multiply(w1, curve.base)
        share_p = curve.sum(curve.multiply(x, curve.base), curve.multiply(w0, point_m))
        share_v = curve.sum(curve.multiply(y, curve.base), curve.multiply(w0, point_n))
        self.assertEqual(
            (curve.big_endian(record).hex(), curve.big_endian(share_p).hex(), curve.big_endian(share_v).hex()),
            (run["L"], run["share_p"], run["share_v"]),
        )
        # [RFC9383], Section 3.3: Z and V of the Verifier come from y and L.
        verifier_base = curve.sum(share_p, curve.negate(curve.multiply(w0, point_m)))
        of_verifier = [curve.multiply(curve.cofactor * y, point) for point in (verifier_base, record)]
        self.assertEqual([curve.big_endian(point).hex() for point in of_verifier], [run["Z"], run["V"]])
        host = spake2plus_of_host(run, run["code_typed_on_host"], raw(run["share_p"]), raw(run["share_v"]))
        self.assertEqual(host, {name: run[name] for name in host})

    def check_sespake(self, run: dict[str, Any]) -> None:
        """[RFC8133], Section 4.3, from the scalars alpha and beta and the password point: the shares,
        then K_A and K_B (Steps 13 and 18), then MAC_A and MAC_B over them."""
        curve = SESPAKE_CURVE
        salt = raw(run["pbkdf_salt"])
        derived = gostpbkdf.new(bytearray(run["code"].encode()), salt=bytearray(salt), counter=run["pbkdf_iterations"])
        scalar = int.from_bytes(bytes(derived.derive(pake.SESPAKE_F_LENGTH)), "little")
        password_point = curve.multiply(scalar, sespake_point_q1())
        self.assertEqual(curve.little_endian(password_point).hex(), run["Q_PW"])
        alpha = int.from_bytes(raw(run["alpha"]), "little")
        beta = int.from_bytes(raw(run["beta"]), "little")
        share_a = curve.sum(curve.multiply(alpha, curve.base), curve.negate(password_point))
        share_b = curve.sum(curve.multiply(beta, curve.base), password_point)
        self.assertEqual(
            (curve.little_endian(share_a).hex(), curve.little_endian(share_b).hex()), (run["u_1"], run["u_2"])
        )
        key_b, small_b = sespake_key(curve.sum(share_a, password_point), beta)
        key_a, small_a = sespake_key(curve.sum(share_b, curve.negate(password_point)), alpha)
        self.assertEqual((small_a, small_b), (False, False))
        self.assertEqual((key_a.hex(), key_b.hex(), key_a.hex()), (run["K_A"], run["K_B"], run["K_shared"]))
        shares = raw(run["u_1"]) + raw(run["u_2"])
        tail = raw(run["ind"]) + salt + shares + raw(run["context"])
        mac_a = gosthmac.new(
            GOST_MAC_NAME, bytearray(key_a), data=bytearray(SESPAKE_MAC_A_PREFIX + raw(run["host_key_ref"]) + tail)
        ).digest()
        mac_b = gosthmac.new(
            GOST_MAC_NAME,
            bytearray(key_b),
            data=bytearray(SESPAKE_MAC_B_PREFIX + raw(run["new_device_key_ref"]) + tail),
        ).digest()
        self.assertEqual((bytes(mac_a).hex(), bytes(mac_b).hex()), (run["MAC_A"], run["MAC_B"]))

    def test_refused_cases(self) -> None:
        for number, document in vector_files():
            if "short_code" not in document:
                continue
            run = document["short_code"]["run"]
            sides = set()
            for case in document["short_code"]["refused"]:
                with self.subTest(suite=suite_name(number), case=case["description"]):
                    sides.add(case["refused_by"])
                    if number == suites.SUITE_0X0005:
                        self.assertTrue(self.sespake_refused(run, case))
                    else:
                        self.assertTrue(self.spake2plus_refused(run, case["case"]))
            with self.subTest(suite=suite_name(number)):
                self.assertEqual(sides, {"host", "new device"})

    def sespake_refused(self, run: dict[str, Any], refused: dict[str, Any]) -> bool:
        """Whether the side the case names refuses it ([RFC8133], Section 4.3): the new device B at
        Step 10 (u_1 not on the curve), 23 (MAC_A on its own K_B) or 24 (z_B = 1); the host A at
        Step 15 (u_2 not on the curve) or 29 (z_A = 1). A key the case gives is the one that side
        computes, the substitute point of z = 1 included."""
        curve = SESPAKE_CURVE
        case = refused["case"]
        password_point = curve.from_little_endian(raw(run["Q_PW"]))
        if "MAC_B" in case:
            tail = raw(run["ind"]) + raw(run["pbkdf_salt"]) + raw(run["u_1"]) + raw(run["u_2"]) + raw(run["context"])
            message = SESPAKE_MAC_B_PREFIX + raw(run["new_device_key_ref"]) + tail
            expected = gosthmac.new(GOST_MAC_NAME, bytearray(raw(run["K_A"])), data=bytearray(message)).digest()
            return bytes(expected) != raw(case["MAC_B"])
        if refused["refused_by"] == "host":
            share_b = curve.from_little_endian(raw(case["u_2"]))
            if share_b is None:
                return True
            key_a, small_a = sespake_key(curve.sum(share_b, curve.negate(password_point)), self.scalar(run, "alpha"))
            self.assertEqual(key_a.hex(), case.get("K_A", key_a.hex()))
            return small_a
        share_a = curve.from_little_endian(raw(case["u_1"]))
        if share_a is None:
            return True
        key_b, small_b = sespake_key(curve.sum(share_a, password_point), self.scalar(run, "beta"))
        self.assertEqual(key_b.hex(), case.get("K_B", key_b.hex()))
        if small_b or "MAC_A" not in case:
            return small_b
        tail = raw(run["ind"]) + raw(run["pbkdf_salt"]) + raw(case["u_1"]) + raw(case["u_2"]) + raw(run["context"])
        message = SESPAKE_MAC_A_PREFIX + raw(run["host_key_ref"]) + tail
        expected = bytes(gosthmac.new(GOST_MAC_NAME, bytearray(key_b), data=bytearray(message)).digest())
        return expected != raw(case["MAC_A"])

    @staticmethod
    def scalar(run: dict[str, Any], name: str) -> int:
        return int.from_bytes(raw(run[name]), "little")

    @staticmethod
    def spake2plus_refused(run: dict[str, Any], case: dict[str, str]) -> bool:
        """Whether the side the case names refuses it ([RFC9383], Sections 3.3, 3.4 and 6): a share
        that is no point of the curve, a share that makes Z the point at infinity, or a confirmation
        that is not the one the side computes from the code it has."""
        curve = SPAKE2PLUS_CURVES[run["exchange"]]
        hash_name = SPAKE2PLUS_HASH_NAMES[run["exchange"]]
        if "confirm_p" in case:
            expected = hmac.new(raw(run["K_confirmP"]), raw(run["share_v"]), hash_name)
            return expected.hexdigest() != case["confirm_p"]
        if "confirm_v" in case:
            host = spake2plus_of_host(run, case["code_typed_on_host"], raw(case["share_p"]), raw(case["share_v"]))
            return host["confirm_v"] != case["confirm_v"]
        encoded_m, encoded_n = spake2plus_points()[run["exchange"]]
        masking_point = encoded_m if "share_p" in case else encoded_n
        share = curve.from_big_endian(raw(case.get("share_p") or case["share_v"]))
        if share is None:
            return True
        w0 = int.from_bytes(raw(run["w0"]), "big")
        masked = curve.multiply(w0, curve.from_big_endian(masking_point))
        return curve.sum(share, curve.negate(masked)) is None


if __name__ == "__main__":
    unittest.main()
