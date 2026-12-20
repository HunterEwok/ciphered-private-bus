# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The messages of one cipher suite as a device writes, signs, seals and reads them: the second
reader and writer of tools/cpb_format with the algorithms of tools/cpb_crypto (format.md, Sections
3.4, 9.1, 9.2, 10 and 11)."""

from __future__ import annotations

import copy
import hashlib
from typing import Any

from cpb_crypto import suites
from cpb_crypto.suites import CipherSuite
from cpb_format import codec, rules
from cpb_format.schema import Schema, load

KEY_REFERENCE = b"CPB key reference"
SESSION_REFERENCE = b"CPB session reference"
CODE_NUMBER = b"CPB code number"
DISPLAY_NAME = b"CPB display name"
GROUP_NAME = b"CPB group name"
GROUP_STATE = b"CPB group state"
CERTIFICATE = b"CPB group state certificate"
NEXT_OWNER_KEY = b"CPB next owner key"
REQUEST_REFERENCE = b"CPB request reference"
ENCAPSULATION_REFERENCE = b"CPB encapsulation reference"
BINDER_LABEL = b"CPB binder"
OWNER_REQUEST_LABEL = b"CPB owner request"
HOST_RESPONSE_LABEL = b"CPB host response"
RESPONSE_KEY = b"response key"
RESPONSE_NONCE = b"response nonce"
PACKET_HEADER = "PacketHeader"
SIGNATURE_CONTENT = "SignatureContent"
NEW_DEVICE_CONTENT_NAMED = "NewDeviceContentNamed"
NEW_DEVICE_CONTENT_UNNAMED = "NewDeviceContentUnnamed"
# The two announcements of a new device and the content their signature covers (Section 8.2).
NEW_DEVICE_SIGNED = frozenset({"NewDeviceAnnouncement", "ShortCodeAnnouncement"})
RESERVED_SUITE = 0


class RandomSource:
    """Bytes for keys, encapsulations and nonces, fixed by a seed and a label: a run of the tests
    is the same every time."""

    def __init__(self, seed: bytes) -> None:
        self.seed = seed
        self.counter = 0

    def take(self, label: str, length: int) -> bytes:
        self.counter += 1
        return hashlib.shake_256(self.seed + f"/{label}/{self.counter}".encode()).digest(length)


class Wire:
    """Writing and reading the messages of one cipher suite."""

    def __init__(self, suite_number: int, schema: Schema | None = None) -> None:
        self.suite_number = suite_number
        self.suite: CipherSuite = suites.SUITES[suite_number]
        self.schema = schema or load()
        self.context = codec.Context(suite_number)
        self.lengths = self.suite.lengths

    @property
    def suite_name(self) -> str:
        return self.schema.enum_names(codec.CIPHER_SUITE_TYPE)[self.suite_number]

    def write(self, type_name: str, value: dict[str, Any]) -> bytes:
        return codec.write(type_name, value, self.context, self.schema)

    def read(self, type_name: str, data: bytes) -> dict[str, Any]:
        return codec.decode(type_name, data, self.context, self.schema)

    def read_any(self, data: bytes) -> tuple[str, dict[str, Any]]:
        return codec.read_any_message(data, self.context, self.schema)

    def ref(self, label: bytes, value: bytes) -> bytes:
        return self.suite.ref_hash(label, value)

    def key_reference(self, device_key: bytes) -> bytes:
        return self.ref(KEY_REFERENCE, device_key)

    def session_reference(self, session_key: bytes) -> bytes:
        return self.ref(SESSION_REFERENCE, session_key)

    def digest(self, data: bytes) -> bytes:
        return self.suite.hash_function.digest(data)

    def signature_length(self, type_name: str) -> int:
        last = self.schema.types[type_name]["fields"][-1]
        return codec.field_length(self.schema, last, self.suite_number)

    def to_be_signed(self, type_name: str, data: bytes) -> bytes:
        return data[: len(data) - self.signature_length(type_name)]

    def signature_content(self, type_name: str, data: bytes, group: dict[str, Any], code_kind: str = "") -> bytes:
        """What a signature covers (Section 3.4), or for the announcement of a new device the content
        of Section 8.2: named by `code_kind` with the group of the code, unnamed without a group."""
        to_be_signed = self.to_be_signed(type_name, data)
        if type_name in NEW_DEVICE_SIGNED:
            if group:
                content = {
                    "no_suite": RESERVED_SUITE,
                    "code_kind": code_kind,
                    "cipher_suite": self.suite_number,
                    "group": group,
                    "to_be_signed": to_be_signed,
                }
                return self.write(NEW_DEVICE_CONTENT_NAMED, content)
            content = {"no_suite": RESERVED_SUITE, "code_kind": code_kind, "to_be_signed": to_be_signed}
            return self.write(NEW_DEVICE_CONTENT_UNNAMED, content)
        content = {"cipher_suite": self.suite_number, "group": group, "to_be_signed": to_be_signed}
        return self.write(SIGNATURE_CONTENT, content)

    def signed(
        self,
        type_name: str,
        value: dict[str, Any],
        private_key: bytes,
        group: dict[str, Any],
        *,
        by_owner: bool = False,
        code_kind: str = "",
    ) -> bytes:
        """The bytes of a signed message with a signature that verifies over `group`."""
        last = self.schema.types[type_name]["fields"][-1]["name"]
        unsigned = dict(copy.deepcopy(value), **{last: bytes(self.signature_length(type_name))})
        data = self.write(type_name, unsigned)
        scheme = self.suite.owner_signature if by_owner else self.suite.device_signature
        signature = scheme.sign(private_key, self.signature_content(type_name, data, group, code_kind))
        return self.to_be_signed(type_name, data) + signature

    def verifies(
        self,
        type_name: str,
        data: bytes,
        public_key: bytes,
        group: dict[str, Any],
        *,
        by_owner: bool = False,
        code_kind: str = "",
    ) -> bool:
        scheme = self.suite.owner_signature if by_owner else self.suite.device_signature
        signature = data[len(data) - self.signature_length(type_name) :]
        return scheme.verify(public_key, self.signature_content(type_name, data, group, code_kind), signature)

    # Packets (Sections 9.1, 9.2 and 10.2).

    def key_context(self, fields: dict[str, Any]) -> bytes:
        return self.write("KeyContext", fields)

    def direction_keys(self, input_keying_material: bytes, key_context: bytes) -> dict[str, bytes]:
        return self.suite.packet_keys(input_keying_material, key_context)

    def packet_header(self, key_pointer: bytes, sequence_number: int) -> bytes:
        value = {
            "major_version": codec.MAJOR_VERSION,
            "minor_version": codec.MINOR_VERSION,
            "kind": rules.MESSAGE_KINDS[rules.PACKET_TYPE],
            "key_pointer": key_pointer,
            "sequence_number": sequence_number,
        }
        return self.write(PACKET_HEADER, value)

    def seal(self, key: bytes, iv: bytes, key_pointer: bytes, sequence_number: int, content: bytes) -> bytes:
        header = self.packet_header(key_pointer, sequence_number)
        return header + self.suite.packet_aead.seal(key, iv, sequence_number, header, content)

    def open(self, key: bytes, iv: bytes, packet: bytes) -> bytes | None:
        header_length = codec.HEADER_PREFIX_LENGTH + suites.KEY_POINTER_LENGTH + suites.SEQUENCE_NUMBER_LENGTH
        header = packet[:header_length]
        sequence_number = int.from_bytes(header[-suites.SEQUENCE_NUMBER_LENGTH :], "big")
        return self.suite.packet_aead.open(key, iv, sequence_number, header, packet[header_length:])

    @staticmethod
    def packet_pointer(packet: bytes) -> bytes:
        return packet[codec.HEADER_PREFIX_LENGTH : codec.HEADER_PREFIX_LENGTH + suites.KEY_POINTER_LENGTH]

    @staticmethod
    def packet_sequence_number(packet: bytes) -> int:
        start = codec.HEADER_PREFIX_LENGTH + suites.KEY_POINTER_LENGTH
        return int.from_bytes(packet[start : start + suites.SEQUENCE_NUMBER_LENGTH], "big")

    def read_packet_content(self, content: bytes) -> tuple[str, dict[str, Any]]:
        return codec.read_packet_content(content, self.context, self.schema)

    # Binder (Section 10.3).

    def binder(self, code_secret: bytes, device_key: bytes, session_key: bytes, boot_count: int) -> bytes:
        binder_input = self.write(
            "BinderInput",
            {"label": BINDER_LABEL, "device_key": device_key, "session_key": session_key, "boot_count": boot_count},
        )
        return self.suite.hmac(code_secret, binder_input)
