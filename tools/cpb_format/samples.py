# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Well-formed sample values of every structure of the format, the same on every run.

A sample is well formed: the reader of this package takes it without a discard. Its bytes are
not keys, hashes or signatures that verify; they come from SHAKE256 of a label, so that the
vectors are the same on every run and on every machine.
"""

from __future__ import annotations

import hashlib
from typing import Any

from cpb_format import codec, rules
from cpb_format.schema import Schema, load

# One element in a list whose floor allows none, so that every element type is written once.
ONE_ELEMENT = 1
# The bytes of a sample payload, ciphertext and sealed packet.
SAMPLE_OPAQUE_LENGTH = 16
SAMPLE_DISPLAY_NAME = b"Kitchen sensor"
FIRST_LINE = 0
END_OF_TRANSFER = 1
FIRST_SEQUENCE_NUMBER = 1
SAMPLE_NUMBER = 1
SAMPLE_APPLICATION_PROTOCOL = 0xF000
LINE_INDEX_TYPE = "LineIndex"
DISPLAY_NAME_TYPE = "DisplayName"
# Lists that stay empty in a sample, because a value in them would need others to agree with it.
EMPTY_LISTS = frozenset(
    {
        ("LineSet", "list"),
        ("LineSet", "runs"),
        ("LineSet", "bitmap"),
        ("KeyAbsenceProof", "neighbors"),
    }
)
# Kinds of the bootstrapping code that a new device announcement names (Section 8.2).
CODE_KINDS = {
    "NewDeviceContentNamed": "bootstrapping_code_named_device",
    "NewDeviceContentUnnamed": "bootstrapping_code_from_device",
}
# The message an `announcement` field holds (Sections 7.3, 7.5 and 7.6).
ANNOUNCEMENT_TYPE = "SessionAnnouncement"


class UndefinedInSuiteError(Exception):
    """The cipher suite sets no length for a field of the structure, so the structure has no sample."""


class SampleMaker:
    """Builds sample values for one cipher suite; `label` keeps the bytes of two samples apart."""

    def __init__(self, suite: int, label: str, schema: Schema | None = None) -> None:
        self.schema = schema or load()
        self.suite = suite
        self.label = label
        self.counter = 0

    def filler(self, length: int) -> bytes:
        self.counter += 1
        seed = f"{self.label}/{self.suite:#06x}/{self.counter}".encode()
        return hashlib.shake_256(seed).digest(length)

    def structure(self, type_name: str) -> dict[str, Any]:
        """A sample of a structure or a message; a message gets its header without `length`."""
        value: dict[str, Any] = {}
        for field in self.schema.types[type_name]["fields"]:
            value[field["name"]] = self.field(type_name, field)
        return self.fix(type_name, value)

    def field(self, owner: str, field: dict[str, Any]) -> Any:
        kind = field["kind"]
        if kind == "number":
            return SAMPLE_NUMBER
        if kind == "enum":
            return self.enum(owner, field)
        if kind == "bytes":
            return self.filler(self.length(field))
        if kind == "alias":
            if field["type"] == LINE_INDEX_TYPE:
                return FIRST_LINE
            return self.field(owner, codec.element_type(self.schema, field["type"]))
        if kind == "list":
            return self.list(owner, field)
        if kind == "rest":
            return self.rest(owner, field)
        if field["type"] == codec.MESSAGE_HEADER:
            return {"major_version": codec.MAJOR_VERSION, "minor_version": codec.MINOR_VERSION}
        if field["type"] == "PacketHeader":
            return {
                "major_version": codec.MAJOR_VERSION,
                "minor_version": codec.MINOR_VERSION,
                "kind": rules.MESSAGE_KINDS[rules.PACKET_TYPE],
                "key_pointer": self.filler(self.schema.numbers["Nkp"]),
                "sequence_number": FIRST_SEQUENCE_NUMBER,
            }
        return self.structure(field["type"])

    def length(self, field: dict[str, Any]) -> int:
        try:
            return codec.field_length(self.schema, field, self.suite)
        except codec.FormatError as error:
            raise UndefinedInSuiteError(error.detail) from error

    def enum(self, owner: str, field: dict[str, Any]) -> str | int:
        type_name = field["type"]
        if type_name == codec.CIPHER_SUITE_TYPE:
            if field["name"] == rules.NO_SUITE_FIELD:
                return rules.RESERVED_SUITE_NAME
            return self.schema.enum_names(type_name)[self.suite]
        if type_name == codec.PACKET_KIND_TYPE:
            return rules.PACKET_CONTENTS[owner]
        if type_name == codec.MESSAGE_KIND_TYPE:
            return CODE_KINDS[owner]
        if type_name in rules.ENUMS_TAKING_EVERY_VALUE:
            return SAMPLE_APPLICATION_PROTOCOL
        names = self.schema.enum_names(type_name)
        return next(name for name in names.values() if not rules.is_range_bound(name))

    def list(self, owner: str, field: dict[str, Any]) -> Any:
        if (owner, field["name"]) in EMPTY_LISTS:
            return b"" if field["type"] == "opaque" else []
        if (owner, field["name"]) == (codec.OWNER_REQUEST_CONTENT, "messages"):
            authorization = self.structure(rules.REQUEST_AUTHORIZATION)
            return codec.write(rules.REQUEST_AUTHORIZATION, authorization, self.context(), self.schema)
        if field["type"] == "opaque":
            if field["name"] == DISPLAY_NAME_TYPE:
                return SAMPLE_DISPLAY_NAME
            return self.filler(max(field["floor"], SAMPLE_OPAQUE_LENGTH))
        description = codec.element_type(self.schema, field["type"])
        return [self.field(owner, description) for _ in range(ONE_ELEMENT)]

    def rest(self, owner: str, field: dict[str, Any]) -> bytes:
        if (owner, field["name"]) in rules.REST_HOLDS_MESSAGE:
            return codec.write(ANNOUNCEMENT_TYPE, self.structure(ANNOUNCEMENT_TYPE), self.context(), self.schema)
        return self.filler(SAMPLE_OPAQUE_LENGTH)

    def context(self) -> codec.Context:
        return codec.Context(self.suite)

    def fix(self, type_name: str, value: dict[str, Any]) -> dict[str, Any]:
        """The values the comments of a structure and Section 13.1 require beyond the field widths."""
        if type_name == "DataPacketContent":
            value["end_of_transfer"] = END_OF_TRANSFER
        if type_name == "ShortCodeAnnouncement":
            if self.suite == rules.SESPAKE_SUITE:
                value["pbkdf_iterations"] = rules.SESPAKE_ITERATIONS
            else:
                value["pbkdf_iterations"] = self.schema.numbers["min_pbkdf_iterations"]
        return value


def sample(type_name: str, suite: int, label: str = "", schema: Schema | None = None) -> dict[str, Any]:
    """A well-formed sample of a structure in a cipher suite."""
    return SampleMaker(suite, label or type_name, schema).structure(type_name)
