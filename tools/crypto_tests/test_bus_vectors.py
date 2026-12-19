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

from cpb_crypto import hpke, pake, suites
from cpb_crypto.curves import PointError
from cpb_format import codec
from cpb_format.schema import load, parse_suite_name, suite_name
from gostcrypto import gosthash, gosthmac, gostpbkdf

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
            hash_function = suites.SUITES[number].hash_function
            for case in document["ref_hash"]:
                with self.subTest(suite=suite_name(number), label=case["label"]):
                    fields = self.read(number, "RefHashInput", raw(case["ref_hash_input"]))
                    self.assertEqual((fields["label"], fields["value"]), (case["label"].encode(), raw(case["value"])))
                    self.assertEqual(hash_function.digest(raw(case["ref_hash_input"])).hex(), case["hash"])

    def test_packet_keys(self) -> None:
        for number, document in vector_files():
            for case in document["packet_keys"]:
                with self.subTest(suite=suite_name(number), exchange=case["exchange"], direction=case["direction"]):
                    context = self.read(number, "KeyContext", raw(case["key_context"]))
                    self.assertEqual(context["exchange"], case["exchange"])
                    self.check_encapsulations(number, document, case, context)
                    ikm = raw(case["secret_of_sender"]) + raw(case["secret_of_receiver"]) + raw(case["third_part"])
                    self.assertEqual(ikm.hex(), case["ikm"])
                    prk = second_extract(number, b"", ikm)
                    self.assertEqual(prk.hex(), case["prk"])
                    for name, label in (("key", b"packet key"), ("iv", b"packet iv"), ("key_pointer", b"key pointer")):
                        length = len(raw(case[name]))
                        kdf_label = codec.write(
                            "KDFLabel",
                            {"length": length, "label": KDF_LABEL_PREFIX + label, "context": raw(case["key_context"])},
                            codec.Context(number),
                            self.schema,
                        )
                        self.assertEqual(second_expand(number, prk, kdf_label, length).hex(), case[name])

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
            self.assertEqual(context[f"{side}_encapsulation"], suite.hash_function.digest(ref_input))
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
                        (fields["device_key"], fields["session_key"], fields["boot_count"]),
                        (raw(case["device_key"]), raw(case["session_key"]), case["boot_count"]),
                    )
                    binder = second_hmac(number, raw(case["code_secret"]), raw(case["binder_input"]))
                    self.assertEqual(binder.hex(), case["binder"])

    def test_signatures(self) -> None:
        for number, document in vector_files():
            suite = suites.SUITES[number]
            for case in document["signatures"]:
                with self.subTest(suite=suite_name(number), signer=case["signer"], description=case["description"]):
                    content = raw(case["signature_content"])
                    self.read(number, "SignatureContent", content)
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
                        with self.assertRaises(Exception):  # noqa: B017 (KemError or the length check)
                            kem.encap(raw(case["public_key"]), bytes(kem.randomness_length))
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
            for case in document["packets"]:
                with self.subTest(
                    suite=suite_name(number), number=case["sequence_number"], description=case["description"]
                ):
                    packet = raw(case["packet"])
                    header = self.read(number, "PacketHeader", packet[:header_length])
                    self.assertEqual(header["sequence_number"], case["sequence_number"])
                    nonce = packet_aead.nonce(raw(case["iv"]), case["sequence_number"])
                    self.assertEqual(nonce.hex(), case["nonce"])
                    opened = packet_aead.aead.open(
                        raw(case["record_key"]), nonce, packet[:header_length], packet[header_length:]
                    )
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
        secret = context.export(b"CPB host response", lengths["Nr"])
        self.assertEqual(secret.hex(), response["secret"])
        fields = self.read(number, "HostResponse", raw(response["host_response"]))
        self.assertEqual(fields["request_ref"], suite.ref_hash(b"CPB request reference", enc))
        prk = second_extract(number, enc + fields["response_nonce"], secret)
        key = suite.expand_with_label(prk, b"response key", b"", lengths["Nk"])
        nonce = suite.expand_with_label(prk, b"response nonce", b"", lengths["Nn"])
        self.assertEqual((prk.hex(), key.hex(), nonce.hex()), (response["prk"], response["key"], response["nonce"]))
        opened = suite.aead.open(key, nonce, raw(response["aad"]), fields["ciphertext"])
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
        exchange = SPAKE2PLUS_EXCHANGES[run["exchange"]]
        name = SPAKE2PLUS_HASH_NAMES[run["exchange"]]
        prefix = b"".join(
            len(part).to_bytes(LENGTH_PREFIX_BYTES, "little") + part for part in (run["code"].encode(), b"", b"")
        )
        output = hashlib.pbkdf2_hmac(
            name, prefix, raw(run["pbkdf_salt"]), run["pbkdf_iterations"], exchange.registration_length
        )
        half = len(output) // 2
        order = exchange.curve.order
        w0 = int.from_bytes(output[:half], "big") % order
        w1 = int.from_bytes(output[half:], "big") % order
        self.assertEqual((exchange.scalar_bytes(w0).hex(), exchange.scalar_bytes(w1).hex()), (run["w0"], run["w1"]))
        transcript = raw(run["TT"])
        head = b"".join(
            len(part).to_bytes(LENGTH_PREFIX_BYTES, "little") + part
            for part in (raw(run["context"]), raw(run["host_key_ref"]), raw(run["new_device_key_ref"]))
        )
        self.assertTrue(transcript.startswith(head))
        self.assertTrue(
            transcript.endswith(len(raw(run["w0"])).to_bytes(LENGTH_PREFIX_BYTES, "little") + raw(run["w0"]))
        )
        main = hashlib.new(name, transcript).digest()
        self.assertEqual(main.hex(), run["K_main"])
        prk = hmac.new(bytes(len(main)), main, name).digest()
        confirmation = b""
        block = b""
        for counter in (1, 2):
            block = hmac.new(prk, block + b"ConfirmationKeys" + bytes([counter]), name).digest()
            confirmation += block
        self.assertEqual(confirmation.hex(), run["K_confirmP"] + run["K_confirmV"])
        shared = hmac.new(prk, b"SharedKey" + b"\x01", name).digest()
        self.assertEqual(shared.hex(), run["K_shared"])
        self.assertEqual(hmac.new(raw(run["K_confirmV"]), raw(run["share_p"]), name).hexdigest(), run["confirm_v"])
        self.assertEqual(hmac.new(raw(run["K_confirmP"]), raw(run["share_v"]), name).hexdigest(), run["confirm_p"])

    def check_sespake(self, run: dict[str, Any]) -> None:
        exchange = pake.SESPAKE_GC256A
        salt = raw(run["pbkdf_salt"])
        derived = gostpbkdf.new(bytearray(run["code"].encode()), salt=bytearray(salt), counter=run["pbkdf_iterations"])
        point = exchange.curve.multiply(
            int.from_bytes(bytes(derived.derive(pake.SESPAKE_F_LENGTH)), "little"), exchange.point_q1
        )
        self.assertEqual(exchange.encode(point).hex(), run["Q_PW"])
        self.assertEqual(run["K_A"], run["K_B"])
        shares = raw(run["u_1"]) + raw(run["u_2"])
        tail = raw(run["ind"]) + salt + shares + raw(run["context"])
        key = bytearray(raw(run["K_A"]))
        mac_a = gosthmac.new(GOST_MAC_NAME, key, data=bytearray(b"\x01" + raw(run["host_key_ref"]) + tail)).digest()
        mac_b = gosthmac.new(
            GOST_MAC_NAME, key, data=bytearray(b"\x02" + raw(run["new_device_key_ref"]) + tail)
        ).digest()
        self.assertEqual((bytes(mac_a).hex(), bytes(mac_b).hex()), (run["MAC_A"], run["MAC_B"]))

    def test_refused_cases(self) -> None:
        for number, document in vector_files():
            if "short_code" not in document:
                continue
            run = document["short_code"]["run"]
            for case in document["short_code"]["refused"]:
                with self.subTest(suite=suite_name(number), case=case["description"]):
                    self.assertTrue(self.refused(number, run, case["case"]))

    def refused(self, number: int, run: dict[str, Any], case: dict[str, str]) -> bool:
        """Whether the side the case names refuses it, by the implementation of tools/cpb_crypto."""
        if number == suites.SUITE_0X0005:
            exchange = pake.SESPAKE_GC256A
            if "MAC_A" in case:
                return case["MAC_A"] != run["MAC_A"]
            try:
                point = exchange.decode(raw(case["u_1"]))
            except pake.PakeError:
                return True
            return (
                exchange.curve.multiply(
                    exchange.curve.cofactor, exchange.curve.add(point, exchange.decode(raw(run["Q_PW"])))
                )
                is None
            )
        spake = SPAKE2PLUS_EXCHANGES[run["exchange"]]
        if "confirm_v" in case:
            w0, w1 = spake.registration(
                case["code_typed_on_host"].encode(), raw(run["pbkdf_salt"]), run["pbkdf_iterations"]
            )
            x = int.from_bytes(raw(run["x"]), "big")
            values = spake.prover_values(w0, w1, x, raw(case["share_v"]))
            identities = (raw(run["context"]), raw(run["host_key_ref"]), raw(run["new_device_key_ref"]))
            keys = spake.key_schedule(
                spake.transcript(*identities, (raw(case["share_p"]), raw(case["share_v"])), values, w0)
            )
            return spake.confirmation(keys.confirm_v, raw(case["share_p"])).hex() != case["confirm_v"]
        share = case.get("share_p") or case["share_v"]
        try:
            spake.decode_share(raw(share))
        except (pake.PakeError, PointError):
            return True
        return False


if __name__ == "__main__":
    unittest.main()
