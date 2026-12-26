# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks that every accepted signed structure of vectors/format/ carries a signature that verifies:
over the content the vector names, which ends with the bytes of the structure up to its signature,
under the key of the role that signs its type; and that the signatures of the structures and
announcements inside an accepted vector verify over the Group that the text gives each of them.

    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import json
import sys
import unittest
from collections.abc import Iterator
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cpb_crypto import suites
from cpb_format import codec
from cpb_format.schema import load, parse_suite_name, suite_name

VECTOR_DIRECTORY = Path(__file__).resolve().parents[2] / "vectors" / "format"
ACCEPT = "accept"
OWNER = "owner"
RECOVERY = "recovery"
DEVICE = "device"
CONFIRMING = "confirming"
OWNER_ROLES = frozenset({OWNER, CONFIRMING, RECOVERY})
# format.md, Section 1.3: who signs a structure, by its type; a device signs every other one. The key
# that signs an owner key update or a group closure is in the structure (Sections 6.5 and 6.6), that of a
# group state in the owner key confirmation inside it (Section 6.1); that of a recovery key proof is not,
# and the Group in it names it by its hash (Section 6.9).
SIGNER_OF_TYPE = {
    "GroupState": OWNER,
    "OwnerKeyConfirmation": CONFIRMING,
    "OwnerKeyUpdate": RECOVERY,
    "GroupClosure": RECOVERY,
    "RecoveryKeyProof": RECOVERY,
}
# The names of the group owner's keys in a file: those of the Group of the file, and the owner key and the
# recovery key of the epoch an owner key update reaches, whose confirming key is the recovery key.
SIGNING_KEYS_OF_THE_OWNER = (OWNER, CONFIRMING, RECOVERY, "owner_after_update", "recovery_after_update")
KEY_IN_THE_STRUCTURE = {"OwnerKeyUpdate": "confirming_key", "GroupClosure": "closing_key"}
SIGNATURE_FIELD_SUFFIX = "_signature"
# The code_kind of a new device's own announcement (Section 8.2), by its type.
UNNAMED_CODE_KIND_OF_TYPE = {
    "NewDeviceAnnouncement": "bootstrapping_code_from_device",
    "ShortCodeAnnouncement": "short_code_announcement",
}
# The structures whose `announcement` is a whole message that runs to their end (Sections 7.3, 7.5, 7.6).
HOLDERS_OF_AN_ANNOUNCEMENT = frozenset({"AnnouncedSession", "AnnouncementWithLine", "AnnouncementWithState"})
# A packet whose sealed bytes are written as one byte repeated: nothing in it can be read.
REPEATED_PART = "then_repeated"
READ_AS_PACKET_CONTENT = "packet_content"
READ_AS_MESSAGE = "message"
# The signed structures that stand inside others in the accepted vectors of each file.
NESTED_TYPES = frozenset(
    {
        "GroupState",
        "OwnerKeyConfirmation",
        "GroupStateCertificate",
        "OwnerKeyUpdate",
        "SessionAnnouncement",
        "RecoveryKeyProof",
    }
)
SIGNATURE_CONTENT = "SignatureContent"
UNNAMED_CONTENT = "NewDeviceContentUnnamed"
NAMED_CONTENT = "NewDeviceContentNamed"
UNNAMED_TYPES = frozenset(UNNAMED_CODE_KIND_OF_TYPE)
# The kinds of a code the host issues: a new device announcement for one signs the Group it names.
NAMED_CODE_KINDS = frozenset({"bootstrapping_code", "bootstrapping_code_named_device"})
RECOVERY_KEY = "RecoveryKey"
REF_HASH_INPUT = "RefHashInput"
RECOVERY_KEY_LABEL = b"CPB recovery key"


def raw(text: str) -> bytes:
    return bytes.fromhex(text)


def group_named_by(value: dict[str, Any]) -> dict[str, Any] | None:
    """The Group a structure names; a group state holds it in its owner key confirmation (Section 6.1)."""
    return value.get("owner_key_confirmation", value).get("group")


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
                    self.assertEqual(vector["outcome"], ACCEPT)
                    self.assertEqual(vector["signer"], SIGNER_OF_TYPE.get(vector["type"], DEVICE))
                    scheme = suite.owner_signature if vector["signer"] in OWNER_ROLES else suite.device_signature
                    data = raw(vector["bytes"])
                    content = raw(vector["signature_content"])
                    to_be_signed, signature = data[: -scheme.signature_length], data[-scheme.signature_length :]
                    self.assertTrue(content.endswith(to_be_signed))
                    group = self.group_of_message(number, vector["type"], data) or file_group
                    self.check_content_head(number, vector["type"], content, to_be_signed, group)
                    self.assertTrue(scheme.verify(keys[vector["signer"]], content, signature))

    def test_every_nested_signature_verifies(self) -> None:
        for number, document in vector_files():
            file_group = {
                name: raw(value) if isinstance(value, str) else value for name, value in document["group"].items()
            }
            found = set()
            for vector in document["vectors"]:
                if vector["outcome"] != ACCEPT or vector.get("type") is None or REPEATED_PART in vector:
                    continue
                type_name, value = self.value_of(number, vector)
                for inner_type, inner, group in self.signed_inside(number, type_name, value, file_group):
                    found.add(inner_type)
                    with self.subTest(suite=suite_name(number), vector=vector["id"], inside=inner_type):
                        self.check_inner_signature(number, document["signing_keys"], inner_type, inner, group)
            with self.subTest(suite=suite_name(number)):
                self.assertLessEqual(NESTED_TYPES, found)

    def value_of(self, number: int, vector: dict[str, Any]) -> tuple[str, Any]:
        """The type and the value of an accepted vector, read as the vector says."""
        context = codec.Context(number, vector["receiver_minor_version"])
        data = raw(vector["bytes"])
        if vector["read_as"] == READ_AS_PACKET_CONTENT:
            return codec.read_packet_content(data, context, self.schema)
        if vector["read_as"] == READ_AS_MESSAGE:
            return codec.read_any_message(data, context, self.schema)
        return vector["type"], codec.decode(vector["type"], data, context, self.schema)

    def signed_inside(
        self, number: int, type_name: str, value: Any, group: dict[str, Any]
    ) -> Iterator[tuple[str, dict[str, Any], dict[str, Any]]]:
        """Each signed structure inside `value`, not `value` itself, with the Group it is signed over:
        its own if it carries one, the one beside an announcement in an AnnouncedSession (Section
        7.3), or else the Group of the file. Checks the Group reached by owner key updates on the way."""
        if not isinstance(value, dict):
            return
        self.check_group_reached(value)
        for field in self.schema.types[type_name].get("fields", []):
            item = value.get(field["name"])
            parts = [(field["type"], part) for part in (item if isinstance(item, list) else [item])]
            if type_name in HOLDERS_OF_AN_ANNOUNCEMENT and field["name"] == "announcement":
                parts = [codec.read_any_message(item, codec.Context(number), self.schema)]
            for part_type, part in parts:
                if not isinstance(part, dict):
                    continue
                signed_over = group_named_by(part) or (value["group"] if type_name == "AnnouncedSession" else group)
                if self.signature_field(part_type) is not None:
                    yield part_type, part, signed_over
                yield from self.signed_inside(number, part_type, part, group)

    def signature_field(self, type_name: str) -> str | None:
        """The last field of a signed structure (Section 3.4); None for a structure without a signature."""
        fields = self.schema.types[type_name].get("fields", [])
        return fields[-1]["name"] if fields and fields[-1]["name"].endswith(SIGNATURE_FIELD_SUFFIX) else None

    def check_group_reached(self, value: dict[str, Any]) -> None:
        """The group state, and the certificate beside it, are of the Group that the last owner key
        update beside them reaches (Sections 6.5, 7.4 and 9.7). In a group copy the recovery key proof
        is of that Group, and the group state either of that Group too or of the one where the first
        update begins (Section 11.5)."""
        if not value.get("owner_key_updates"):
            return
        last = value["owner_key_updates"][-1]
        reached = {
            "confirming_key": last["confirming_key"]["public_key"],
            "epoch": last["group"]["epoch"] + 1,
            "recovery_key_hash": last["recovery_key_hash"],
        }
        if "full_group_state" in value:
            begins_at = value["owner_key_updates"][0]["group"]
            self.assertIn(group_named_by(value["full_group_state"]["group_state"]), (reached, begins_at))
        for name in ("group_state", "group_state_certificate", "recovery_key_proof"):
            if name in value:
                self.assertEqual(group_named_by(value[name]), reached, name)

    def check_inner_signature(
        self, number: int, signing_keys: dict[str, str], type_name: str, value: dict[str, Any], group: dict[str, Any]
    ) -> None:
        suite = suites.SUITES[number]
        role = SIGNER_OF_TYPE.get(type_name, DEVICE)
        if role == OWNER:
            key = value["owner_key_confirmation"]["owner_key"]
        elif role == CONFIRMING:
            key = group["confirming_key"]
        elif role == RECOVERY and type_name not in KEY_IN_THE_STRUCTURE:
            named = group["recovery_key_hash"]
            key = next(key for key in map(raw, signing_keys.values()) if self.recovery_key_hash(number, key) == named)
        elif role == RECOVERY:
            key = value[KEY_IN_THE_STRUCTURE[type_name]]["public_key"]
            self.assertEqual(self.recovery_key_hash(number, key).hex(), group["recovery_key_hash"].hex())
        else:
            key = raw(signing_keys[DEVICE])
        self.assertIn(key.hex(), signing_keys.values())
        scheme = suite.owner_signature if role in OWNER_ROLES else suite.device_signature
        data = codec.write(type_name, value, codec.Context(number), self.schema)
        content = codec.write(
            SIGNATURE_CONTENT,
            {
                "cipher_suite": self.schema.enum_names("CipherSuite")[number],
                "group": group,
                "to_be_signed": data[: -scheme.signature_length],
            },
            codec.Context(number),
            self.schema,
        )
        self.assertTrue(scheme.verify(key, content, value[self.signature_field(type_name)]))

    def recovery_key_hash(self, number: int, public_key: bytes) -> bytes:
        """RefHash of the RecoveryKey of a public key (Sections 5 and 10.4)."""
        context = codec.Context(number)
        recovery_key = codec.write(
            RECOVERY_KEY,
            {"cipher_suite": self.schema.enum_names("CipherSuite")[number], "public_key": public_key},
            context,
            self.schema,
        )
        reference = codec.write(
            REF_HASH_INPUT, {"label": RECOVERY_KEY_LABEL, "value": recovery_key}, context, self.schema
        )
        return suites.SUITES[number].hash_function.digest(reference)

    def test_the_group_of_the_file_is_that_of_its_keys(self) -> None:
        """The Group of the file holds the confirming key and the hash of the RecoveryKey of the
        recovery key (Sections 5 and 10.4), computed here from the signing keys."""
        for number, document in vector_files():
            with self.subTest(suite=suite_name(number)):
                keys = document["signing_keys"]
                expected = self.recovery_key_hash(number, raw(keys["recovery"]))
                group = document["group"]
                self.assertEqual(
                    (group["confirming_key"], group["recovery_key_hash"]), (keys["confirming"], expected.hex())
                )

    def group_of_message(self, number: int, type_name: str, data: bytes) -> dict[str, Any] | None:
        """The Group a message carries: its signature content holds the same values again (Section 3.4)."""
        if type_name in UNNAMED_TYPES:
            return None
        return group_named_by(codec.decode(type_name, data, codec.Context(number), self.schema))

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
        if content_type == UNNAMED_CONTENT:
            self.assertEqual(fields["code_kind"], UNNAMED_CODE_KIND_OF_TYPE[type_name])
        self.assertEqual(fields["to_be_signed"], to_be_signed)
        if content_type in {SIGNATURE_CONTENT, NAMED_CONTENT}:
            self.assertEqual(fields["cipher_suite"], self.schema.enum_names("CipherSuite")[number])
            self.assertEqual(fields["group"], group)

    def test_every_signing_key_is_a_key_of_its_scheme(self) -> None:
        for number, document in vector_files():
            suite = suites.SUITES[number]
            with self.subTest(suite=suite_name(number)):
                lengths = dict.fromkeys(SIGNING_KEYS_OF_THE_OWNER, suite.owner_signature.public_key_length)
                lengths[DEVICE] = suite.device_signature.public_key_length
                self.assertEqual({role: len(raw(key)) for role, key in document["signing_keys"].items()}, lengths)


if __name__ == "__main__":
    unittest.main()
