# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks that every accepted signed structure of vectors/format/ carries a signature that verifies:
over the content the vector names, which ends with the bytes of the structure up to its signature,
under the signing key of the file the vector names.

    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cpb_crypto import suites
from cpb_format import codec
from cpb_format.schema import load, parse_suite_name, suite_name

VECTOR_DIRECTORY = Path(__file__).resolve().parents[2] / "vectors" / "format"
ACCEPT = "accept"
OWNER_ROLES = frozenset({"owner", "next_owner"})
SIGNATURE_CONTENT = "SignatureContent"
UNNAMED_CONTENT = "NewDeviceContentUnnamed"
NAMED_CONTENT = "NewDeviceContentNamed"
UNNAMED_TYPES = frozenset({"NewDeviceAnnouncement", "ShortCodeAnnouncement"})
# The kinds of a code the host issues: a new device announcement for one signs the Group it names.
NAMED_CODE_KINDS = frozenset({"bootstrapping_code", "bootstrapping_code_named_device"})
NEXT_OWNER_KEY = "NextOwnerKey"
REF_HASH_INPUT = "RefHashInput"
NEXT_OWNER_KEY_LABEL = b"CPB next owner key"


def raw(text: str) -> bytes:
    return bytes.fromhex(text)


def vector_files() -> list[tuple[int, dict[str, Any]]]:
    return [
        (parse_suite_name(path.stem), json.loads(path.read_text(encoding="utf-8")))
        for path in sorted(VECTOR_DIRECTORY.glob("0x*.json"))
    ]


class FormatSignatures(unittest.TestCase):
    schema = load()

    def test_every_signed_vector_verifies(self) -> None:
        for number, document in vector_files():
            suite = suites.SUITES[number]
            keys = {role: raw(key) for role, key in document["signing_keys"].items()}
            file_group = {
                name: raw(value) if isinstance(value, str) else value for name, value in document["group"].items()
            }
            signed = [vector for vector in document["vectors"] if "signer" in vector]
            self.assertTrue(signed, suite_name(number))
            for vector in signed:
                with self.subTest(suite=suite_name(number), vector=vector["id"]):
                    scheme = suite.owner_signature if vector["signer"] in OWNER_ROLES else suite.device_signature
                    data = raw(vector["bytes"])
                    content = raw(vector["signature_content"])
                    to_be_signed, signature = data[: -scheme.signature_length], data[-scheme.signature_length :]
                    self.assertTrue(content.endswith(to_be_signed))
                    group = self.group_of_message(number, vector["type"], data) or file_group
                    self.check_content_head(number, vector["type"], content, to_be_signed, group)
                    self.assertTrue(scheme.verify(keys[vector["signer"]], content, signature))

    def test_the_group_of_the_file_is_that_of_its_keys(self) -> None:
        """The Group of the file holds the owner key and the hash of the NextOwnerKey of the next
        owner key (Sections 5 and 10.4), computed here from the signing keys."""
        for number, document in vector_files():
            with self.subTest(suite=suite_name(number)):
                keys = document["signing_keys"]
                context = codec.Context(number)
                suite_value = self.schema.enum_names("CipherSuite")[number]
                next_owner_key = codec.write(
                    NEXT_OWNER_KEY,
                    {"cipher_suite": suite_value, "owner_key": raw(keys["next_owner"])},
                    context,
                    self.schema,
                )
                reference = codec.write(
                    REF_HASH_INPUT, {"label": NEXT_OWNER_KEY_LABEL, "value": next_owner_key}, context, self.schema
                )
                expected = suites.SUITES[number].hash_function.digest(reference)
                group = document["group"]
                self.assertEqual((group["owner_key"], group["next_owner_key_hash"]), (keys["owner"], expected.hex()))

    def group_of_message(self, number: int, type_name: str, data: bytes) -> dict[str, Any] | None:
        """The Group a message carries: its signature content holds the same values again (Section 3.4)."""
        if type_name in UNNAMED_TYPES:
            return None
        return codec.decode(type_name, data, codec.Context(number), self.schema).get("group")

    def check_content_head(
        self, number: int, type_name: str, content: bytes, to_be_signed: bytes, group: dict[str, Any]
    ) -> None:
        """The content is that of Section 3.4 over the whole Group, or that of Section 8.2: unnamed for
        a code the new device issued, named for a code the host issued over the Group it names."""
        context = codec.Context(number)
        content_type = UNNAMED_CONTENT if type_name in UNNAMED_TYPES else SIGNATURE_CONTENT
        fields = codec.decode(content_type, content, context, self.schema)
        if content_type == UNNAMED_CONTENT and fields["code_kind"] in NAMED_CODE_KINDS:
            self.assertEqual(type_name, "NewDeviceAnnouncement")
            content_type = NAMED_CONTENT
            fields = codec.decode(content_type, content, context, self.schema)
        self.assertEqual(fields["to_be_signed"], to_be_signed)
        if content_type in {SIGNATURE_CONTENT, NAMED_CONTENT}:
            self.assertEqual(fields["cipher_suite"], self.schema.enum_names("CipherSuite")[number])
            self.assertEqual(fields["group"], group)

    def test_every_signing_key_is_a_key_of_its_scheme(self) -> None:
        for number, document in vector_files():
            suite = suites.SUITES[number]
            with self.subTest(suite=suite_name(number)):
                lengths = {
                    "owner": suite.owner_signature.public_key_length,
                    "next_owner": suite.owner_signature.public_key_length,
                    "device": suite.device_signature.public_key_length,
                }
                self.assertEqual({role: len(raw(key)) for role, key in document["signing_keys"].items()}, lengths)


if __name__ == "__main__":
    unittest.main()
