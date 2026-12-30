#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes the message vectors in vectors/format/, one file for each cipher suite.

Each vector is bytes and what a receiver does with them: takes them, with the value it reads, or
discards them, with the check of api.md Appendix A.5 the text names and the section of format.md
that says so. The expected outcome of every vector is written here by hand from the text; the
reader in tools/cpb_format must agree with each one, or nothing is written. Every accepted signed
structure is signed by tools/cpb_crypto, so the generator runs with the libraries of
tools/requirements.txt.

    python3 tools/make_vectors.py           writes the files
    python3 tools/make_vectors.py --check   fails if a file differs from what it would write
"""

from __future__ import annotations

import argparse
import copy
import functools
import hashlib
import json
import re
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cpb_crypto import suites as crypto_suites
from cpb_format import codec, rules, samples
from cpb_format.errors import FormatError
from cpb_format.schema import ROOT, Schema, load, load_format_data, suite_name

VECTOR_DIRECTORY = ROOT / "vectors" / "format"
VECTOR_SCHEMA = "../schema.json"
JSON_INDENT = 1
# The seeds of the signing keys are SHAKE256 of this prefix, the suite and the role of the key.
SEED_PREFIX = "CPB message vectors: "

# How a receiver comes to read the bytes of a vector.
READ_AS_MESSAGE = "message"  # bytes from the transport: the kind in the header says what they are
READ_AS_PACKET_CONTENT = "packet_content"  # the plaintext of a packet: `packet_kind` says what it is
READ_AS_STRUCTURE = "structure"  # a structure the core builds itself, such as a signed input
ACCEPT = "accept"
DISCARD = "discard"

# The receiver's own minor version in every vector; a vector with a tail has a later one.
RECEIVER_MINOR_VERSION = codec.MINOR_VERSION
LATER_MINOR_VERSION = RECEIVER_MINOR_VERSION + 1
TAIL = b"\x00\x01\x02"
# Header bytes (Section 3.1).
MAJOR_VERSION_OFFSET = 0
MINOR_VERSION_OFFSET = 1
KIND_OFFSET = codec.KIND_OFFSET
EARLIER_MAJOR_VERSION = codec.MAJOR_VERSION - 1
LATER_MAJOR_VERSION = codec.MAJOR_VERSION + 1
# Kinds no message has: the reserved values of Section 16.1, and the first and the last unassigned.
RESERVED_KINDS = (0x00, 0x06, 0x11, 0x13, 0x14, 0x15, 0x16)
UNASSIGNED_KINDS = (0x23, 0xFF)
# Cipher suites no implementation of this version has: the first unassigned value and private use.
UNASSIGNED_SUITE = 0x0007
PRIVATE_USE_SUITE = 0xF000
# Packet kinds no packet content has: the reserved 0 and the first unassigned value (Section 9.4).
RESERVED_PACKET_KIND = 0x00
UNASSIGNED_PACKET_KIND = 0x0C
# Where named_party stands in the content of a display name packet, after packet_kind and group_state_number, and
# the values beside those of NamedParty (Section 9.15).
NAMED_PARTY_OFFSET = 5
UNASSIGNED_NAMED_PARTIES = (0x00, 0x04)
# The suite whose vectors carry the cases of values, which do not depend on the suite: the other
# files keep to the cases whose bytes the suite changes, so that they stay small.
FIRST_SUITE = 0x0001
# Messages whose header, tail and cipher suite cases every file has: one signed by the group owner, one by a
# device, one by the host and one unsigned, since the tail stands before a signature (Section 3.3)
# whose length the suite sets. The first suite has these cases for every message.
CASES_IN_EVERY_SUITE = ("GroupState", "SessionAnnouncement", "GroupStateCertificate", "KeyNotInGroup")
# The value below the first of the numbers that have no case of their own elsewhere (Section 13.1).
BELOW_THE_FIRST = {"host_number": rules.FIRST_HOST_NUMBER - 1, "boot_count": rules.FIRST_BOOT_COUNT - 1}
# Values beyond the ranges of Section 13.1 and of the structures.
END_OF_TRANSFER_OUT_OF_RANGE = 2
BELOW_MIN_PBKDF_ITERATIONS = -1
ABOVE_MAX_PBKDF_ITERATIONS = 1
# Line sets of a group state of more lines, to show each form of Section 5.
LINES_FOR_LIST_AND_RUNS = 64
LINES_FOR_BITMAP = 16
LINES_WITH_SPARE_BITS = 12
HOST_LINE = 0
MEMBER_LINE = 1
TWO_LINES = 2
THREE_LINES = 3
# The byte that fills the sealed part of a packet too long to write out.
FILLER_BYTE = 0
HIGHEST_BYTE = 0xFF
SET_FOR_LIST = (5,)
RUN_FIRST_LINE = 1
RUN_LINES = 10
SET_FOR_RUNS = tuple(range(RUN_FIRST_LINE, RUN_FIRST_LINE + RUN_LINES))
SET_FOR_BITMAP = (1, 3, 5)
BIT_ABOVE_LINE_COUNT = 13
# Every message and packet content that names a group state by its group_state_number (Section 13.1).
GROUP_STATE_NUMBER_TYPES = (
    "GroupState",
    "GroupStateCertificate",
    "AnnouncementWithLine",
    "SetupPacketContent",
    "DataPacketContent",
    "GroupStateUpdatePacketContent",
    "StateRequestPacketContent",
    "LinePacketContent",
    "DisplayNamePacketContent",
)
# A bitmap of one byte with no line in it: an empty set in a form that is not empty (Section 5).
EMPTY_BITMAP = bytes(1)
# Every second line, from line 1 on: a set whose one encoding is a bitmap at any line_count.
EVERY_SECOND_LINE = 2
ONE_TOO_MANY = 1
SHORT_HASH_BY = 1
# The kinds of a code the host issues, which a new device announcement signs with the Group the code
# names (Section 8.2).
CODES_ISSUED_BY_THE_HOST = {
    "code-issued-by-the-host": "bootstrapping_code",
    "code-naming-the-device": "bootstrapping_code_named_device",
}


@dataclass(frozen=True)
class Repeated:
    """Bytes too many to write out: `count` copies of `byte` after the written bytes of a vector."""

    byte: int
    count: int


@dataclass
class Vector:
    """One case: the bytes, how they are read, and what the receiver does."""

    identifier: str
    read_as: str
    type_name: str | None
    data: bytes
    outcome: str
    section: str
    requirements: tuple[str, ...]
    description: str
    check: str | None = None
    minor_version: int = RECEIVER_MINOR_VERSION
    value: Any = None
    signer: str | None = None
    signature_content: bytes | None = None
    repeated: Repeated | None = None
    # The kind of a code the host issued, for a new device announcement signed over the Group the
    # code names; None for one signed over NewDeviceContentUnnamed.
    named_code_kind: str | None = None

    def whole(self) -> bytes:
        """The bytes a receiver is given: `data`, then the repeated bytes, if any."""
        if self.repeated is None:
            return self.data
        return self.data + bytes([self.repeated.byte]) * self.repeated.count

    def as_json(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "id": self.identifier,
            "read_as": self.read_as,
            "type": self.type_name,
            "receiver_minor_version": self.minor_version,
            "bytes": self.data.hex(),
        }
        if self.repeated is not None:
            entry["then_repeated"] = {"byte": bytes([self.repeated.byte]).hex(), "count": self.repeated.count}
        entry["outcome"] = self.outcome
        if self.outcome == ACCEPT:
            if self.repeated is None:
                # The value of bytes too many to write out would hold them all; it is left out.
                entry["value"] = to_json(self.value)
            if self.signature_content is not None:
                entry["signer"] = self.signer
                entry["signature_content"] = self.signature_content.hex()
        else:
            entry["check"] = self.check
        entry["section"] = self.section
        entry["requirements"] = list(self.requirements)
        entry["description"] = self.description
        return entry


def to_json(value: Any) -> Any:
    """Bytes become lowercase hexadecimal; the schema says which strings are bytes."""
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {name: to_json(item) for name, item in value.items()}
    if isinstance(value, list):
        return [to_json(item) for item in value]
    return value


def read(read_as: str, type_name: str | None, data: bytes, context: codec.Context, schema: Schema) -> Any:
    """What this package's reader makes of a vector, as a receiver would come to read it."""
    if read_as == READ_AS_MESSAGE:
        return codec.read_any_message(data, context, schema)[1]
    if read_as == READ_AS_PACKET_CONTENT:
        return codec.read_packet_content(data, context, schema)[1]
    if type_name is None:
        raise ValueError("a structure vector names its type")
    return codec.decode(type_name, data, context, schema)


SIGNER_ROLES = (
    samples.OWNER,
    samples.CONFIRMING,
    samples.RECOVERY,
    samples.OWNER_AFTER_UPDATE,
    samples.RECOVERY_AFTER_UPDATE,
    samples.DEVICE,
)


class SuiteSigner:
    """The signing keys of the vectors of one cipher suite, each from a seed fixed by its
    label, and the signatures they make, each made once."""

    def __init__(self, suite: int) -> None:
        self.suite = crypto_suites.SUITES[suite]
        self.keys = {}
        for role in SIGNER_ROLES:
            scheme = self.scheme(role)
            seed = hashlib.shake_256(f"{SEED_PREFIX}{suite_name(suite)} {role}".encode()).digest(scheme.seed_length)
            self.keys[role] = scheme.key_pair(seed)

    def scheme(self, role: str) -> Any:
        return self.suite.device_signature if role == samples.DEVICE else self.suite.owner_signature

    def public_key(self, role: str) -> bytes:
        return self.keys[role][1]

    @functools.cache  # noqa: B019 - one signer for each suite lives as long as the run
    def sign(self, role: str, content: bytes) -> bytes:
        return self.scheme(role).sign(self.keys[role][0], content)

    def ref_hash(self, label: bytes, value: bytes) -> bytes:
        return self.suite.ref_hash(label, value)

    def verifies(self, content: bytes, signature: bytes) -> bool:
        """Whether the signature verifies over `content` under one of the signing keys."""
        return any(
            self.scheme(role).verify(self.public_key(role), content, signature)
            for role in SIGNER_ROLES
            if len(signature) == len(self.sign(role, b""))
        )


def nested_structures(schema: Schema, type_name: str, value: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Each structure that a field of `value` holds as a structure or a list of structures, with
    its type."""
    for field_description in schema.types[type_name].get("fields", []):
        item = value.get(field_description["name"])
        if field_description["kind"] == "struct" and isinstance(item, dict):
            yield field_description["type"], item
        if field_description["kind"] == "list" and isinstance(item, list):
            for element in item:
                if isinstance(element, dict):
                    yield field_description["type"], element


def structures_within(
    schema: Schema, type_name: str, value: dict[str, Any], path: str = ""
) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """The structure `value` and each structure inside it, with its type and its place."""
    yield path, type_name, value
    for field_description in schema.types[type_name].get("fields", []):
        name = field_description["name"]
        for field_type, item in nested_structures(schema, type_name, {name: value.get(name)}):
            yield from structures_within(schema, field_type, item, f"{path}{name}.")


def split_messages(data: bytes) -> list[bytes]:
    """Whole messages one after another, each as long as the `length` of its header says."""
    messages = []
    while data:
        end = codec.HEADER_LENGTH + length_of(data)
        messages.append(data[:end])
        data = data[end:]
    return messages


@dataclass
class SuiteVectors:
    """The vectors of one cipher suite, each checked against the reader as it is added."""

    suite: int
    schema: Schema
    signer: SuiteSigner
    vectors: list[Vector] = field(default_factory=list)

    def context(self, minor_version: int = RECEIVER_MINOR_VERSION) -> codec.Context:
        return codec.Context(self.suite, minor_version)

    def add(self, vector: Vector) -> None:
        if any(known.identifier == vector.identifier for known in self.vectors):
            raise ValueError(f"two vectors {vector.identifier}")
        context = self.context(vector.minor_version)
        if vector.outcome == ACCEPT and vector.type_name and samples.is_signed(self.schema, vector.type_name):
            self.sign(vector, context)
        try:
            value = read(vector.read_as, vector.type_name, vector.whole(), context, self.schema)
        except FormatError as error:
            # A null check leaves the name open: the reader may name any check of that section.
            named = vector.check is None or error.check == vector.check
            if vector.outcome != DISCARD or not named or error.section != vector.section:
                raise ValueError(
                    f"{suite_name(self.suite)} {vector.identifier}: the reader discards: {error}"
                ) from error
        else:
            if vector.outcome != ACCEPT:
                raise ValueError(f"{suite_name(self.suite)} {vector.identifier}: the reader takes it")
            if vector.value is not None and value != vector.value:
                raise ValueError(f"{suite_name(self.suite)} {vector.identifier}: the reader reads another value")
            vector.value = value
            self.check_signatures(vector, value)
        self.vectors.append(vector)

    def check_signatures(self, vector: Vector, value: Any) -> None:
        """Every signature in an accepted vector verifies under one of the signing keys of the file:
        the outer one over the content the vector names, each inner one over the content of
        Section 3.4 (Section 8.2 for the announcements of a new device)."""
        if vector.type_name is None or not isinstance(value, dict):
            return
        type_name = vector.type_name
        if vector.read_as == READ_AS_PACKET_CONTENT:
            type_name = codec.read_packet_content(vector.whole(), self.context(vector.minor_version), self.schema)[0]
        for inner_type, inner, outer in self.signed_parts(type_name, value):
            last = self.schema.types[inner_type]["fields"][-1]["name"]
            if outer and vector.signature_content is not None:
                content = vector.signature_content
            else:
                data = codec.write(inner_type, inner, self.context(), self.schema)
                content = samples.signature_content(self.schema, self.suite, inner_type, data, inner, self.signer)
            if not self.signer.verifies(content, inner[last]):
                raise ValueError(
                    f"{suite_name(self.suite)} {vector.identifier}: the {inner_type} in it does not verify"
                )
        for link_type, holder in self.holders_of_links(type_name, value):
            self.check_group_reached(f"{suite_name(self.suite)} {vector.identifier}: the {link_type}", holder)

    def holders_of_links(self, type_name: str, value: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        """`value` and each structure inside it that holds owner key updates beside a group state, or,
        in a group copy, beside the full group state that holds it."""
        if value.get(samples.LINKS_FIELD) and value.keys() & {samples.LINKED_STATE_FIELD, samples.FULL_STATE_FIELD}:
            yield type_name, value
        for field_type, item in nested_structures(self.schema, type_name, value):
            yield from self.holders_of_links(field_type, item)

    def check_group_reached(self, place: str, holder: dict[str, Any]) -> None:
        """The group state, and the certificate and the recovery key proof beside it, are of the Group
        the last owner key update reaches, and the owner key that the confirming key of that Group
        confirmed signed the group state (Sections 6.1, 6.5, 7.4, 9.7 and 11.5). In a group copy the
        updates may also go on from the Group of the group state; the proof is of the Group the last one
        reaches all the same."""
        links = holder[samples.LINKS_FIELD]
        reached = samples.group_reached(links[-1])
        with_state = holder.get(samples.FULL_STATE_FIELD, holder)
        state = with_state[samples.LINKED_STATE_FIELD]
        goes_on = with_state is not holder and samples.group_of(state) == links[0]["group"]
        for part in (holder, with_state):
            for name in samples.FIELDS_OF_THE_GROUP_REACHED:
                of_the_state = part is with_state and goes_on
                if name in part and samples.group_of(part[name]) != (links[0]["group"] if of_the_state else reached):
                    raise ValueError(f"{place} holds a {name} of another Group than its owner key updates reach")
        data = codec.write(GROUP_STATE_TYPE, state, self.context(), self.schema)
        content = samples.signature_content(self.schema, self.suite, GROUP_STATE_TYPE, data, state, self.signer)
        owner_key = state[samples.CONFIRMATION_FIELD]["owner_key"]
        if not self.signer.scheme(samples.OWNER).verify(owner_key, content, state["owner_signature"]):
            raise ValueError(f"{place} holds a group state that the owner key confirmed in it did not sign")

    def signed_parts(self, type_name: str, value: dict[str, Any], *, outer: bool = True) -> Iterator[Any]:
        """Each signed structure in `value`, the messages held as bytes included, with whether it is
        `value` itself."""
        for field_type, item in nested_structures(self.schema, type_name, value):
            yield from self.signed_parts(field_type, item, outer=False)
        for name, data in value.items():
            if (type_name, name) in rules.REST_HOLDS_MESSAGE:
                for message in split_messages(data):
                    inner_type, inner = codec.read_any_message(message, self.context(), self.schema)
                    yield from self.signed_parts(inner_type, inner, outer=False)
        if samples.is_signed(self.schema, type_name):
            yield type_name, value, outer

    def sign(self, vector: Vector, context: codec.Context) -> None:
        """Gives an accepted signed structure a signature that verifies over its bytes as they stand,
        a tail included (Section 3.4)."""
        type_name = vector.type_name or ""
        value = read(vector.read_as, type_name, vector.data, context, self.schema)
        if vector.named_code_kind is None:
            content = samples.signature_content(self.schema, self.suite, type_name, vector.data, value, self.signer)
        else:
            content = samples.named_signature_content(
                self.schema, self.suite, type_name, vector.data, vector.named_code_kind, self.signer
            )
        last = self.schema.types[type_name]["fields"][-1]["name"]
        role = samples.signer_of(type_name, last)
        length = samples.signature_length(self.schema, self.suite, type_name)
        vector.data = vector.data[: len(vector.data) - length] + self.signer.sign(role, content)
        vector.signer = role
        vector.signature_content = content

    def accept(self, identifier: str, read_as: str, type_name: str, data: bytes, **details: Any) -> None:
        self.add(Vector(identifier, read_as, type_name, data, ACCEPT, **details))

    def discard(self, identifier: str, read_as: str, type_name: str | None, data: bytes, **details: Any) -> None:
        self.add(Vector(identifier, read_as, type_name, data, DISCARD, **details))

    def group(self) -> dict[str, Any]:
        """The Group in which the receiver reads every vector: the one a signed structure that
        carries no Group signs in (Section 3.4)."""
        maker = samples.SampleMaker(self.suite, samples.GROUP_TYPE, self.schema, self.signer)
        return hex_values(maker.structure(samples.GROUP_TYPE))

    def document(self) -> dict[str, Any]:
        return {
            "$schema": VECTOR_SCHEMA,
            "specification_version": self.schema.version,
            "cipher_suite": suite_name(self.suite),
            "signing_keys": {role: self.signer.public_key(role).hex() for role in SIGNER_ROLES},
            "group": self.group(),
            "vectors": [vector.as_json() for vector in self.vectors],
        }


def hex_values(value: dict[str, Any]) -> dict[str, Any]:
    return {name: item.hex() if isinstance(item, bytes) else item for name, item in value.items()}


def identifier_part(name: str) -> str:
    """A name of a field or a type as a part of a vector identifier: lowercase words joined by hyphens,
    those of a field inside other structures too."""
    return re.sub("(?<=[a-z0-9])(?=[A-Z])|[_.]", "-", name).lower()


def length_prefixes(type_name: str, data: bytes, context: codec.Context, schema: Schema) -> list[tuple[int, int, str]]:
    """Every length prefix of a list that the reader reads in a message, nested messages included:
    where it stands in `data`, its width and the name of its field.

    The reader is watched as it reads: each part it takes keeps the place it was taken from, so a
    prefix read in a part is placed in the whole message.
    """
    found: list[tuple[int, int, str]] = []
    places: dict[int, int] = {id(data): 0}
    kept: list[bytes] = [data]
    take = codec.Cursor.take
    read_list = codec.Reader.read_list

    def placed_take(cursor: codec.Cursor, count: int, what: str) -> bytes:
        start = cursor.position
        part = take(cursor, count, what)
        base = places.get(id(cursor.data))
        if base is not None and id(part) not in places:
            places[id(part)] = base + start
            kept.append(part)
        return part

    def placed_read_list(
        reader: codec.Reader, cursor: codec.Cursor, list_field: dict[str, Any], suite_box: list[int]
    ) -> list[Any] | bytes:
        base = places.get(id(cursor.data))
        if base is not None:
            found.append((base + cursor.position, list_field["length_width"], list_field["name"]))
        return read_list(reader, cursor, list_field, suite_box)

    codec.Cursor.take = placed_take  # type: ignore[method-assign]
    codec.Reader.read_list = placed_read_list  # type: ignore[method-assign]
    try:
        codec.decode(type_name, data, context, schema)
    finally:
        codec.Cursor.take = take  # type: ignore[method-assign]
        codec.Reader.read_list = read_list  # type: ignore[method-assign]
    return sorted(set(found))


def same_key_at_another_index(value: dict[str, Any]) -> None:
    """The group member's own line carries the host's key under a line index other than the host's."""
    own = value["own_line"][0]["line"]
    own["line"]["member_key"] = value["host_line"]["line"]["member_key"]
    other_index = value["host_line"]["proof"]["line_index"] + 1
    own["proof"]["line_index"] = other_index
    value["group_state"]["line_count"] = max(value["group_state"]["line_count"], other_index + 1)


def read_as_of(type_name: str) -> str:
    if type_name in rules.MESSAGE_KINDS:
        return READ_AS_MESSAGE
    if type_name in rules.PACKET_CONTENTS:
        return READ_AS_PACKET_CONTENT
    return READ_AS_STRUCTURE


# The places where a message stands inside a message or a packet content: the outer structure,
# its field, and the message in it.
NESTED_PLACES = (
    ("GroupState", "owner_key_confirmation", "OwnerKeyConfirmation"),
    ("FullGroupState", "group_state", "GroupState"),
    ("FullGroupState", "display_names", "DisplayNames"),
    ("HostLine", "owner_key_updates", "OwnerKeyUpdate"),
    ("HostLine", "group_state", "GroupState"),
    ("AnnouncementWithState", "group_state", "GroupState"),
    ("AnnouncementWithState", "announcement", "SessionAnnouncement"),
    ("AnnouncementWithLine", "announcement", "SessionAnnouncement"),
    ("CopiedKeyEvidence", "first", "SessionAnnouncement"),
    ("CopiedKeyEvidence", "second", "SessionAnnouncement"),
    ("CertificatePacketContent", "group_state_certificate", "GroupStateCertificate"),
    ("GroupStateUpdatePacketContent", "owner_key_updates", "OwnerKeyUpdate"),
    ("GroupStateUpdatePacketContent", "group_state", "GroupState"),
    ("GroupStateUpdatePacketContent", "group_state_certificate", "GroupStateCertificate"),
    ("BootstrapPacketContent", "group_state", "GroupState"),
    ("EvidencePacketContent", "evidence", "CopiedKeyEvidence"),
    ("GroupCopy", "owner_key_updates", "OwnerKeyUpdate"),
    ("GroupCopy", "full_group_state", "FullGroupState"),
    ("GroupCopy", "recovery_key_proof", "RecoveryKeyProof"),
)
# The fields that are an AnnouncedSession, whose announcement is a whole message (Section 7.3).
ANNOUNCED_SESSIONS = frozenset({"first", "second"})
# The byte a message inside another carries beyond its last field.
EXTRA_BYTE = b"\x00"

HOST_LINE_TYPE = "HostLine"
GROUP_STATE_TYPE = "GroupState"
GROUP_COPY_TYPE = "GroupCopy"
NEW_DEVICE_ANNOUNCEMENT = "NewDeviceAnnouncement"

# The first message of the short bootstrapping code (Section 8.6): a suite that cannot write it has no
# short code.
SHORT_CODE_ANNOUNCEMENT = "ShortCodeAnnouncement"


def section_of(type_name: str) -> str:
    """The section of the message format that defines a structure."""
    section: str = load_format_data()["types"][type_name]["section"]
    return section


def with_length(data: bytes, length: int) -> bytes:
    return (
        data[: codec.HEADER_PREFIX_LENGTH]
        + length.to_bytes(codec.LENGTH_FIELD_WIDTH, codec.BYTE_ORDER)
        + data[codec.HEADER_LENGTH :]
    )


def length_of(data: bytes) -> int:
    return int.from_bytes(data[codec.HEADER_PREFIX_LENGTH : codec.HEADER_LENGTH], codec.BYTE_ORDER)


def bitmap_of(indexes: tuple[int, ...], line_count: int) -> bytes:
    """A LineSet bitmap: line i is bit 7 - (i mod 8) of byte floor(i / 8) (Section 5)."""
    bitmap = bytearray(-(-line_count // rules.BITS_PER_BYTE))
    for index in indexes:
        bitmap[index // rules.BITS_PER_BYTE] |= 1 << (rules.TOP_BIT - index % rules.BITS_PER_BYTE)
    return bytes(bitmap)


def host_line_permission(value: dict[str, Any], group_state: dict[str, Any], permissions: dict[str, Any]) -> None:
    """A group state of two lines whose host line holds a permission for line 1, in its one encoding."""
    group_state["line_count"] = TWO_LINES
    permissions.update(bitmap=bitmap_of((HOST_LINE + 1,), TWO_LINES))


def with_byte(data: bytes, offset: int, value: int) -> bytes:
    return data[:offset] + bytes([value]) + data[offset + 1 :]


def with_tail(schema: Schema, type_name: str, data: bytes, suite: int) -> bytes:
    """The message of a later minor version, with a tail before its signature or at its end (3.3)."""
    last = schema.types[type_name]["fields"][-1]
    cut = len(data)
    if last["name"].endswith(rules.SIGNATURE_SUFFIX):
        cut -= codec.field_length(schema, last, suite)
    longer = data[:cut] + TAIL + data[cut:]
    longer = with_byte(longer, MINOR_VERSION_OFFSET, LATER_MINOR_VERSION)
    return with_length(longer, length_of(data) + len(TAIL))


class Cases:
    """The cases of one cipher suite."""

    def __init__(self, suite: int, schema: Schema) -> None:
        self.suite = suite
        self.schema = schema
        self.signer = SuiteSigner(suite)
        self.out = SuiteVectors(suite, schema, self.signer)

    def sample(self, type_name: str, label: str = "") -> dict[str, Any]:
        return samples.sample(type_name, self.suite, label or type_name, self.schema, self.signer)

    def write(self, type_name: str, value: dict[str, Any]) -> bytes:
        return codec.write(type_name, value, codec.Context(self.suite), self.schema)

    def defined(self, type_name: str) -> bool:
        # Section 4.2: a suite that gives no length to the short bootstrapping code defines nothing that
        # uses it, such as the context of the code, which has no length of its own that the suite lacks.
        in_short_code = section_of(type_name) == section_of(SHORT_CODE_ANNOUNCEMENT)
        if in_short_code and type_name != SHORT_CODE_ANNOUNCEMENT and not self.defined(SHORT_CODE_ANNOUNCEMENT):
            return False
        try:
            self.sample(type_name)
        except samples.UndefinedInSuiteError:
            return False
        return True

    def build(self) -> SuiteVectors:
        for type_name, entry in self.schema.types.items():
            if entry["kind"] == "struct" and type_name not in {codec.MESSAGE_HEADER, "PacketHeader"}:
                self.well_formed(type_name)
        for type_name in rules.MESSAGE_KINDS:
            in_this_suite = self.suite == FIRST_SUITE or type_name in CASES_IN_EVERY_SUITE
            if type_name != rules.PACKET_TYPE and in_this_suite and self.defined(type_name):
                self.header_cases(type_name)
                self.tail_cases(type_name)
        self.packet_cases()
        self.path_cases()
        self.application_data_hash_cases()
        self.suite_cases()
        self.short_code_cases()
        self.undefined_kind_cases()
        if self.suite == FIRST_SUITE:
            self.length_field_cases()
            self.value_cases()
            self.number_cases()
            self.line_set_cases()
            self.reading_cases()
        else:
            # Each suite writes the messages inside messages with its own lengths.
            self.nested_beyond_cases()
        if self.suite == rules.SESPAKE_SUITE:
            self.heavier_packet_case()
        return self.out

    def well_formed(self, type_name: str) -> None:
        if not self.defined(type_name):
            return
        value = self.sample(type_name)
        description = f"a well-formed {type_name}"
        if value.get(samples.LINKS_FIELD):
            description += ": its group_state is signed by the owner key of the epoch its link reaches"
        data = self.write(type_name, value)
        self.out.accept(
            f"{type_name}/well-formed",
            read_as_of(type_name),
            type_name,
            data,
            section=section_of(type_name),
            requirements=(),
            description=description,
        )
        if type_name == NEW_DEVICE_ANNOUNCEMENT:
            for name, code_kind in CODES_ISSUED_BY_THE_HOST.items():
                self.out.add(
                    Vector(
                        f"{type_name}/{name}",
                        READ_AS_MESSAGE,
                        type_name,
                        data,
                        ACCEPT,
                        section="8.2",
                        requirements=(),
                        description=f"a {type_name} that answers a code of kind {code_kind}, which the host "
                        "issued: its signature covers the NewDeviceContentNamed of the Group the code names",
                        named_code_kind=code_kind,
                    )
                )

    def header_cases(self, type_name: str) -> None:
        data = self.write(type_name, self.sample(type_name))
        for major in (EARLIER_MAJOR_VERSION, LATER_MAJOR_VERSION):
            self.out.discard(
                f"{type_name}/major-version-{major}",
                READ_AS_MESSAGE,
                type_name,
                with_byte(data, MAJOR_VERSION_OFFSET, major),
                check=rules.CHECK_MAJOR_VERSION,
                section="3.2",
                requirements=("F-002", "R-001", "R-003"),
                description=f"major_version {major}, not the receiver's {codec.MAJOR_VERSION}",
            )
        self.out.discard(
            f"{type_name}/major-version-and-kind",
            READ_AS_MESSAGE,
            None,
            with_byte(with_byte(data, MAJOR_VERSION_OFFSET, LATER_MAJOR_VERSION), KIND_OFFSET, UNASSIGNED_KINDS[0]),
            check=rules.CHECK_MAJOR_VERSION,
            section="3.2",
            requirements=("F-002", "R-001", "R-003"),
            description=f"major_version {LATER_MAJOR_VERSION} and kind {UNASSIGNED_KINDS[0]:#04x}: the major version "
            "is read first (Section 3.6)",
        )
        for kind in RESERVED_KINDS + UNASSIGNED_KINDS:
            self.out.discard(
                f"{type_name}/kind-{kind:#04x}",
                READ_AS_MESSAGE,
                None,
                with_byte(data, KIND_OFFSET, kind),
                check=rules.CHECK_UNKNOWN_KIND,
                section="3.5",
                requirements=("F-001", "R-003"),
                description=f"kind {kind:#04x}, which no message has",
            )
        length = length_of(data)
        wrong_lengths = {
            "length-one-more": (with_length(data, length + 1), "a length one more than the bytes after it"),
            "length-one-less": (with_length(data, length - 1), "a length one less than the bytes after it"),
            "last-byte-missing": (data[:-1], "the last byte not delivered"),
        }
        for name, (wrong, description) in wrong_lengths.items():
            self.out.discard(
                f"{type_name}/{name}",
                READ_AS_MESSAGE,
                type_name,
                wrong,
                check=rules.CHECK_LENGTH,
                section="3.5",
                requirements=("R-005", "R-068"),
                description=description,
            )

    def tail_cases(self, type_name: str) -> None:
        if type_name in rules.NO_TAIL:
            return
        value = self.sample(type_name)
        data = self.write(type_name, value)
        extra = with_length(data + TAIL, length_of(data) + len(TAIL))
        self.out.discard(
            f"{type_name}/bytes-beyond-last-field",
            READ_AS_MESSAGE,
            type_name,
            extra,
            check=rules.CHECK_MALFORMED,
            section="3.3",
            requirements=("R-002", "R-006"),
            description="bytes after the last field in the receiver's own minor version",
        )
        self.out.accept(
            f"{type_name}/tail-of-later-minor-version",
            READ_AS_MESSAGE,
            type_name,
            with_tail(self.schema, type_name, data, self.suite),
            section="3.3",
            requirements=(),
            description="a tail of a later minor version, which the receiver skips",
        )

    def packet_cases(self) -> None:
        sample = self.sample(rules.PACKET_TYPE)
        packet = self.write(rules.PACKET_TYPE, sample)
        tag_length = int(self.schema.suites[self.suite]["Nt"] or 0)
        header = packet[: len(packet) - len(sample["sealed"])]
        self.out.discard(
            "Packet/sealed-holds-only-a-tag",
            READ_AS_MESSAGE,
            rules.PACKET_TYPE,
            header + bytes(tag_length),
            check=rules.CHECK_MALFORMED,
            section="9.1",
            requirements=("R-102",),
            description=f"sealed of {tag_length} bytes, Nt: no plaintext before the tag, while the plaintext of a "
            "packet is at least 1 byte; malformed before any key is looked up, and not counted under Section 9.10",
        )
        self.out.discard(
            "Packet/major-version-2",
            READ_AS_MESSAGE,
            rules.PACKET_TYPE,
            with_byte(packet, MAJOR_VERSION_OFFSET, LATER_MAJOR_VERSION),
            check=rules.CHECK_MAJOR_VERSION,
            section="3.2",
            requirements=("F-002", "R-001", "R-003"),
            description="a packet of another major version",
        )
        content = self.write("UpdateUnavailablePacketContent", self.sample("UpdateUnavailablePacketContent"))
        self.out.discard(
            "UpdateUnavailablePacketContent/bytes-beyond-last-field",
            READ_AS_PACKET_CONTENT,
            "UpdateUnavailablePacketContent",
            content + TAIL,
            check=rules.CHECK_MALFORMED,
            section="3.5",
            requirements=("R-006",),
            description="packet content has no tail: bytes after its last field",
        )
        for kind in (RESERVED_PACKET_KIND, UNASSIGNED_PACKET_KIND):
            self.out.discard(
                f"PacketContent/packet-kind-{kind:#04x}",
                READ_AS_PACKET_CONTENT,
                None,
                bytes([kind]) + content[1:],
                check=rules.CHECK_UNKNOWN_KIND,
                section="9.4",
                requirements=(),
                description=f"packet_kind {kind:#04x}, which no packet content has",
            )

    def suite_cases(self) -> None:
        for type_name in rules.MESSAGE_KINDS:
            fields = self.schema.types[type_name]["fields"]
            if not any(field["name"] == rules.SUITE_FIELD for field in fields) or not self.defined(type_name):
                continue
            if self.suite != FIRST_SUITE and type_name not in CASES_IN_EVERY_SUITE:
                continue
            for suite in (PRIVATE_USE_SUITE, UNASSIGNED_SUITE):
                value = self.sample(type_name)
                data = self.write(type_name, value)
                offset = self.suite_offset(type_name, value)
                width = self.schema.types[codec.CIPHER_SUITE_TYPE]["width"]
                wrong = data[:offset] + suite.to_bytes(width, codec.BYTE_ORDER) + data[offset + width :]
                self.out.discard(
                    f"{type_name}/cipher-suite-{suite:#06x}",
                    READ_AS_MESSAGE,
                    type_name,
                    wrong,
                    check=rules.CHECK_CIPHER_SUITE,
                    section="3.5",
                    requirements=("F-001", "R-004"),
                    description=f"cipher_suite {suite:#06x}, which the receiver does not implement",
                )
            self.out.discard(
                f"{type_name}/cipher-suite-{UNASSIGNED_SUITE:#06x}-and-length",
                READ_AS_MESSAGE,
                type_name,
                with_length(wrong, length_of(wrong) + 1),
                check=None,
                section="3.5",
                requirements=("F-001", "R-004"),
                description=f"cipher_suite {UNASSIGNED_SUITE:#06x} and a length one above the bytes delivered: "
                "CPB_CHECK_CIPHER_SUITE or CPB_CHECK_LENGTH, which of the two is not asserted",
            )

    def suite_offset(self, type_name: str, value: dict[str, Any]) -> int:
        """Where `cipher_suite` stands in the bytes of a message."""
        offset = 0
        for field_description in self.schema.types[type_name]["fields"]:
            if field_description["name"] == rules.SUITE_FIELD:
                return offset
            if field_description["name"] == codec.HEADER_FIELD:
                offset += codec.HEADER_LENGTH
                continue
            writer = codec.Writer(self.schema, codec.Context(self.suite))
            offset += len(writer.write_field(field_description, value[field_description["name"]], [self.suite]))
        raise ValueError(f"{type_name} has no cipher_suite")

    def changed(self, type_name: str, change: Callable[[dict[str, Any]], None]) -> bytes:
        value = copy.deepcopy(self.sample(type_name))
        change(value)
        self.sign_again(type_name, value)
        return self.write(type_name, value)

    def sign_again(self, type_name: str, value: dict[str, Any]) -> None:
        """Signs each signed structure inside `value` again over its fields as they now stand, the
        innermost first, so that a change to a field leaves no signature that does not verify."""
        for field_type, item in nested_structures(self.schema, type_name, value):
            self.sign_again(field_type, item)
            samples.SampleMaker(self.suite, field_type, self.schema, self.signer).sign(field_type, item, self.signer)

    def malformed(self, type_name: str, name: str, change: Callable[[dict[str, Any]], None], **details: Any) -> None:
        if not self.defined(type_name):
            return
        details.setdefault("check", rules.CHECK_MALFORMED)
        self.out.discard(
            f"{type_name}/{name}", read_as_of(type_name), type_name, self.changed(type_name, change), **details
        )

    def length_field_cases(self) -> None:
        """Every length prefix of a list in every message kind set to one more than the bytes that
        follow it and to the largest value of its width (format 2.2, 3.5): the message is discarded."""
        for type_name in rules.MESSAGE_KINDS:
            well_formed = next(
                (vector for vector in self.out.vectors if vector.identifier == f"{type_name}/well-formed"), None
            )
            if well_formed is None:
                continue
            data = well_formed.whole()
            for offset, width, name in length_prefixes(type_name, data, self.out.context(), self.schema):
                following = len(data) - offset - width
                largest = (1 << (width * rules.BITS_PER_BYTE)) - 1
                cases = {"beyond-input": min(following + 1, largest), "at-type-maximum": largest}
                for case, length in cases.items():
                    changed = data[:offset] + length.to_bytes(width, codec.BYTE_ORDER) + data[offset + width :]
                    try:
                        codec.decode(type_name, changed, self.out.context(), self.schema)
                    except FormatError as error:
                        check, section = error.check, error.section
                    else:
                        continue
                    self.out.discard(
                        f"{type_name}/length-of-{identifier_part(name)}-at-{offset}-{case}",
                        READ_AS_MESSAGE,
                        type_name,
                        changed,
                        check=check,
                        section=section,
                        requirements=("R-006",),
                        description=f"the length of {name} set to {length}, with {following} bytes after it",
                    )

    def value_cases(self) -> None:
        numbers = self.schema.numbers
        closure = numbers[rules.LAST_GROUP_STATE_NUMBER_NAME]
        before_first = numbers[rules.FIRST_GROUP_STATE_NUMBER_NAME] - 1
        for type_name in GROUP_STATE_NUMBER_TYPES:
            self.malformed(
                type_name,
                "group-state-number-of-closure",
                lambda value: value.update(group_state_number=closure),
                section="13.1",
                requirements=("R-006", "R-098"),
                description="group_state_number closure_state_number, which only the group closure has",
            )
            self.malformed(
                type_name,
                "group-state-number-before-the-first",
                lambda value: value.update(group_state_number=before_first),
                section="13.1",
                requirements=("R-006", "R-098"),
                description="group_state_number 0, before first_group_state_number of an epoch",
            )
        self.malformed(
            "GroupState",
            "line-count-0",
            lambda value: value.update(line_count=0),
            section="6.1",
            requirements=("R-006",),
            description="a group state of no lines",
        )
        self.malformed(
            "GroupState",
            "host-not-below-line-count",
            lambda value: value.update(host=value["line_count"]),
            section="6.1",
            requirements=("R-006",),
            description="host at line_count, past the last line",
        )
        self.malformed(
            "GroupState",
            "session-lifetime-below-minimum",
            lambda value: value.update(max_session_lifetime=numbers["min_session_lifetime"] - 1),
            section="6.1",
            requirements=("R-013",),
            description="max_session_lifetime below min_session_lifetime",
        )
        self.certificate_cases()
        self.full_group_state_cases()
        self.host_line_cases()
        self.owner_cases()
        self.group_copy_cases()
        self.announcement_cases()
        self.packet_content_cases()
        self.nested_beyond_cases()

    def number_cases(self) -> None:
        """The value below the first in every field of a number that starts at 1, and the line index that no
        group has in every field of a line index, of each message and packet content that has the field."""
        no_line = rules.LAST_LINE_INDEX + 1
        for type_name in (*rules.MESSAGE_KINDS, *rules.PACKET_CONTENTS):
            if type_name == rules.PACKET_TYPE or not self.defined(type_name):
                continue
            places = {
                (path, name): number
                for path, field_type, item in structures_within(self.schema, type_name, self.sample(type_name))
                for name, number in [
                    *BELOW_THE_FIRST.items(),
                    *((name, no_line) for name in rules.line_index_fields(self.schema, field_type)),
                ]
                if name in item
            }
            for (path, name), number in places.items():
                self.number_case(type_name, path, name, number)

    def number_case(self, type_name: str, path: str, name: str, number: int) -> None:
        self.malformed(
            type_name,
            f"{identifier_part(path + name)}-{number}",
            lambda value: self.set_at(type_name, value, path, {name: number}),
            section="13.1" if number == 0 else "5",
            requirements=("R-006",),
            description=f"{path}{name} {number}, "
            + ("which means none" if number == 0 else "a line that no group state has"),
        )

    def set_at(self, type_name: str, value: dict[str, Any], place: str, change: dict[str, Any]) -> None:
        """Changes the first structure of `value` that stands at `place`."""
        found = structures_within(self.schema, type_name, value)
        next(item for path, _, item in found if path == place).update(change)

    def application_data_hash_cases(self) -> None:
        """Any value of application_data_hash is read, also Nh zero bytes, which mean that there is no
        such data (Section 6.1)."""
        length = self.schema.suites[self.suite]["Nh"]
        cases = (
            ("application-data-hash-zero", FILLER_BYTE, "Nh zero bytes: a group state without application data"),
            ("application-data-hash-all-ones", HIGHEST_BYTE, "Nh bytes 0xFF: the bus accepts any value"),
        )
        for name, value_byte, description in cases:
            filler = bytes([value_byte]) * length
            self.out.accept(
                f"{GROUP_STATE_TYPE}/{name}",
                READ_AS_MESSAGE,
                GROUP_STATE_TYPE,
                self.changed(GROUP_STATE_TYPE, lambda value, filler=filler: value.update(application_data_hash=filler)),
                section="6.1",
                requirements=(),
                description=f"application_data_hash of {description}",
            )

    def certificate_cases(self) -> None:
        for name, requirement in (("suspended", "R-020"), ("revoked", "R-021")):
            self.malformed(
                "GroupStateCertificate",
                f"{name}-holds-host",
                lambda value, name=name: value[name].update(list=[value["host"]]),
                section="6.7",
                requirements=(requirement,),
                description=f"{name} holds the host",
            )
        self.malformed(
            "GroupStateCertificate",
            "line-set-in-two-forms",
            lambda value: value["suspended"].update(list=[1], runs=[{"first": 3, "count": 1}]),
            section="5",
            requirements=("R-012",),
            description="a LineSet with list and runs both written",
        )
        self.malformed(
            "GroupStateCertificate",
            "line-set-list-out-of-order",
            lambda value: value["suspended"].update(list=[3, 2]),
            section="5",
            requirements=("R-012",),
            description="a LineSet list not in increasing order",
        )
        self.malformed(
            "GroupStateCertificate",
            "line-set-list-repeated",
            lambda value: value["suspended"].update(list=[2, 2]),
            section="5",
            requirements=("R-012",),
            description="a LineSet list with an index twice",
        )
        self.malformed(
            "GroupStateCertificate",
            "line-set-run-empty",
            lambda value: value["suspended"].update(runs=[{"first": 2, "count": 0}]),
            section="5",
            requirements=("R-012",),
            description="a LineSet run of count 0",
        )
        self.malformed(
            "GroupStateCertificate",
            "line-set-runs-adjacent",
            lambda value: value["suspended"].update(runs=[{"first": 2, "count": 2}, {"first": 4, "count": 1}]),
            section="5",
            requirements=("R-012",),
            description="two LineSet runs with no index between them",
        )
        self.line_set_reading_cases()

    def line_set_reading_cases(self) -> None:
        """The rules of Section 5 that hold at every `line_count` from 1 to `max_members`, which a
        receiver applies when it reads a LineSet, before it knows the group state of the set."""
        lines = self.schema.numbers["max_members"]
        last_run_first = lines - RUN_LINES
        every_second = tuple(range(MEMBER_LINE, lines + 1, EVERY_SECOND_LINE))
        cases = (
            ("line-set-list-holds-line-max-members", {"list": [lines]}, "a LineSet list with index max_members"),
            (
                "line-set-bitmap-holds-line-max-members",
                {"bitmap": bitmap_of(every_second, lines)},
                "a LineSet bitmap of every second line, index max_members with them",
            ),
            (
                "line-set-run-above-last-line",
                {"runs": [{"first": last_run_first + 1, "count": RUN_LINES}]},
                "a LineSet run that reaches index max_members",
            ),
            ("line-set-empty-bitmap", {"bitmap": EMPTY_BITMAP}, "an empty LineSet written as a bitmap of one byte"),
            (
                "line-set-list-of-one-run",
                {"list": list(SET_FOR_RUNS)},
                "a LineSet list of consecutive lines, which runs are shorter than at any line_count",
            ),
            (
                "line-set-run-of-one-line",
                {"runs": [{"first": SET_FOR_LIST[0], "count": 1}]},
                "a LineSet run of one line, which a list is no longer than at any line_count",
            ),
            (
                "line-set-bitmap-longer-than-runs",
                {"bitmap": bitmap_of(SET_FOR_RUNS, LINES_FOR_LIST_AND_RUNS)},
                "a LineSet bitmap of one run, which runs are shorter than",
            ),
            (
                "line-set-bitmap-not-shorter-than-list",
                {"bitmap": bitmap_of(SET_FOR_LIST, LINES_WITH_SPARE_BITS)},
                "a LineSet bitmap of one line, which a list is no longer than",
            ),
        )
        for name, form, description in cases:
            self.malformed(
                "GroupStateCertificate",
                name,
                lambda value, form=form: value["suspended"].update(form),
                section="5",
                requirements=("R-012", "R-099"),
                description=description,
            )
        last_run = {"runs": [{"first": last_run_first, "count": RUN_LINES}]}
        if self.defined("GroupStateCertificate"):
            self.out.accept(
                "GroupStateCertificate/line-set-run-to-last-line",
                read_as_of("GroupStateCertificate"),
                "GroupStateCertificate",
                self.changed("GroupStateCertificate", lambda value: value["suspended"].update(last_run)),
                section="5",
                requirements=("R-012", "R-099"),
                description="a LineSet run that ends at index max_members - 1, the last line of a group state",
            )

    def full_group_state(self, line_count: int, permissions: dict[str, Any] | None = None) -> dict[str, Any]:
        """A FullGroupState of `line_count` lines; the last line gets `permissions` and the host line 0
        none. The sets of these cases do not hold the last line, whose own index its permissions
        never hold (Section 6.2)."""
        value = self.sample("FullGroupState")
        value["group_state"]["line_count"] = line_count
        line = value["lines"][0]
        name = value["display_names"]["member_names"][0]
        maker = samples.SampleMaker(self.suite, f"FullGroupState/{line_count}", self.schema)
        value["lines"] = [
            dict(copy.deepcopy(line), member_key=maker.filler(len(line["member_key"]))) for _ in range(line_count)
        ]
        value["display_names"]["member_names"] = [copy.deepcopy(name) for _ in range(line_count)]
        if permissions is not None:
            value["lines"][line_count - 1]["permissions"] = permissions
        self.sign_again("FullGroupState", value)
        return value

    def full_group_state_case(self, name: str, value: dict[str, Any], **details: Any) -> None:
        data = self.write("FullGroupState", value)
        if details.pop("outcome", DISCARD) == ACCEPT:
            self.out.accept(f"FullGroupState/{name}", READ_AS_MESSAGE, "FullGroupState", data, **details)
            return
        details.setdefault("check", rules.CHECK_MALFORMED)
        self.out.discard(f"FullGroupState/{name}", READ_AS_MESSAGE, "FullGroupState", data, **details)

    def full_group_state_cases(self) -> None:
        two = self.full_group_state(TWO_LINES)
        self.full_group_state_case(
            "two-lines", two, outcome=ACCEPT, section="6.4", requirements=(), description="two lines"
        )
        fewer = copy.deepcopy(two)
        fewer["lines"].pop()
        self.full_group_state_case(
            "fewer-lines-than-line-count",
            fewer,
            section="6.4",
            requirements=("R-006",),
            description="one line for a line_count of 2",
        )
        names = copy.deepcopy(two)
        names["display_names"]["member_names"].pop()
        self.full_group_state_case(
            "fewer-names-than-line-count",
            names,
            section="6.3",
            requirements=("R-006",),
            description="one member name for a line_count of 2",
        )
        same = copy.deepcopy(two)
        same["lines"][1]["member_key"] = same["lines"][0]["member_key"]
        self.full_group_state_case(
            "two-lines-same-key",
            same,
            section="6.2",
            requirements=("R-014",),
            description="two lines with the same member_key",
        )
        host = copy.deepcopy(two)
        host["lines"][HOST_LINE]["permissions"]["bitmap"] = bitmap_of((HOST_LINE + 1,), TWO_LINES)
        self.full_group_state_case(
            "host-line-has-permissions",
            host,
            section="6.2",
            requirements=("F-011",),
            description="the host's line has a permission",
        )

    def line_set_cases(self) -> None:
        """Each form of Section 5 where it is the one encoding, and the same set in another form."""
        list_form = {"list": list(SET_FOR_LIST), "runs": [], "bitmap": b""}
        runs_form = {"list": [], "runs": [{"first": SET_FOR_RUNS[0], "count": len(SET_FOR_RUNS)}], "bitmap": b""}
        bitmap_form = {"list": [], "runs": [], "bitmap": bitmap_of(SET_FOR_BITMAP, LINES_FOR_BITMAP)}
        accepted = (
            ("list", LINES_FOR_LIST_AND_RUNS, list_form),
            ("runs", LINES_FOR_LIST_AND_RUNS, runs_form),
            ("bitmap", LINES_FOR_BITMAP, bitmap_form),
        )
        for name, line_count, form in accepted:
            self.full_group_state_case(
                f"permissions-as-{name}",
                self.full_group_state(line_count, form),
                outcome=ACCEPT,
                section="5",
                requirements=(),
                description=f"a permission set whose one encoding is {name}",
            )
        wrong = (
            (
                "runs-for-list",
                LINES_FOR_LIST_AND_RUNS,
                {"list": [], "runs": [{"first": SET_FOR_LIST[0], "count": 1}], "bitmap": b""},
            ),
            ("list-for-runs", LINES_FOR_LIST_AND_RUNS, {"list": list(SET_FOR_RUNS), "runs": [], "bitmap": b""}),
            ("list-for-bitmap", LINES_FOR_BITMAP, {"list": list(SET_FOR_BITMAP), "runs": [], "bitmap": b""}),
        )
        for name, line_count, form in wrong:
            self.full_group_state_case(
                f"permissions-{name}",
                self.full_group_state(line_count, form),
                section="5",
                requirements=("R-012",),
                description=f"a permission set written as {name.replace('-for-', ' where its one encoding is ')}",
            )
        spare = bitmap_of((*SET_FOR_BITMAP, BIT_ABOVE_LINE_COUNT), LINES_WITH_SPARE_BITS)
        self.full_group_state_case(
            "permissions-bit-above-line-count",
            self.full_group_state(LINES_WITH_SPARE_BITS, {"list": [], "runs": [], "bitmap": spare}),
            section="5",
            requirements=("R-012",),
            description="a bitmap with a bit set at or above line_count",
        )

    def member_line_cases(self, type_name: str, proven_of: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        """The permissions of a group member's line beside the GroupState of the same structure: a set
        without its own index is taken; its own index, or a line at `line_count`, is malformed."""

        def with_permissions(indexes: tuple[int, ...]) -> Callable[[dict[str, Any]], None]:
            def change(value: dict[str, Any]) -> None:
                value["group_state"]["line_count"] = TWO_LINES
                proven = proven_of(value)
                proven["proof"]["line_index"] = MEMBER_LINE
                proven["line"]["permissions"] = {"list": [], "runs": [], "bitmap": bitmap_of(indexes, TWO_LINES)}

            return change

        accepted = self.changed(type_name, with_permissions((HOST_LINE,)))
        self.out.add(
            Vector(
                f"{type_name}/member-line-permission-for-another-line",
                read_as_of(type_name),
                type_name,
                accepted,
                ACCEPT,
                section="6.2",
                requirements=(),
                description="the group member's line has a permission for another line, below line_count",
            )
        )
        self.malformed(
            type_name,
            "member-line-permission-for-itself",
            with_permissions((MEMBER_LINE,)),
            section="6.2",
            requirements=("R-100",),
            description="the permissions of the group member's line hold its own index, proof.line_index",
        )
        self.malformed(
            type_name,
            "member-line-permission-at-line-count",
            with_permissions((TWO_LINES,)),
            section="5",
            requirements=("R-012",),
            description="the permissions of the group member's line name a line at line_count of the group state "
            "beside it",
        )

    def reading_cases(self) -> None:
        """Values the text rules out by its sentences, not by its structures: the permissions of a line
        outside a FullGroupState against the line_count beside it, a line's own index in its
        permissions, and a DisplayNames without member names."""
        self.member_line_cases("HostLine", lambda value: value["own_line"][0])
        self.member_line_cases("AnnouncementWithState", lambda value: value["line"])
        self.member_line_cases("GroupStateUpdatePacketContent", lambda value: value["own_line"][0]["line"])
        own = self.full_group_state(TWO_LINES, {"list": [], "runs": [], "bitmap": bitmap_of((MEMBER_LINE,), TWO_LINES)})
        self.full_group_state_case(
            "permission-for-own-line",
            own,
            section="6.2",
            requirements=("R-100",),
            description="the permissions of line 1 hold its own index",
        )
        self.malformed(
            "DisplayNames",
            "no-member-names",
            lambda value: value.update(member_names=[]),
            section="6.3",
            requirements=("R-006",),
            description="member_names is empty, while line_count of a group state is at least 1",
        )

    def heavier_packet_case(self) -> None:
        """In suite 0x0005 a packet of weight P, the longest of the suite, is read, and one block
        heavier is malformed before any key is looked up (Sections 9.1 and 9.10). The accepted one
        gives no value: it would carry its 30 MB."""
        sample = self.sample(rules.PACKET_TYPE)
        packet = self.write(rules.PACKET_TYPE, sample)
        header = packet[: len(packet) - len(sample["sealed"])]
        tag = int(self.schema.suites[self.suite]["Nt"] or 0)
        at_weight = rules.WEIGHT_BLOCK_LENGTH * (rules.LONGEST_PACKET_WEIGHT_SESPAKE - rules.WEIGHT_BEYOND_PLAINTEXT)
        cases = (
            ("Packet/as-heavy-as-the-longest", ACCEPT, at_weight, None),
            ("Packet/one-block-heavier-than-the-longest", DISCARD, at_weight + 1, rules.CHECK_MALFORMED),
        )
        for identifier, outcome, plaintext, check in cases:
            weight = rules.packet_weight(plaintext + tag, tag)
            relation = "at" if outcome == ACCEPT else "above"
            self.out.add(
                Vector(
                    identifier,
                    READ_AS_MESSAGE,
                    rules.PACKET_TYPE,
                    header,
                    outcome,
                    section="9.1",
                    requirements=(),
                    description=f"a packet whose sealed part holds {plaintext} bytes before its tag, all zero: weight "
                    f"{weight}, {relation} P = {rules.LONGEST_PACKET_WEIGHT_SESPAKE}",
                    check=check,
                    repeated=Repeated(FILLER_BYTE, plaintext + tag),
                )
            )

    def host_line_cases(self) -> None:
        self.malformed(
            "HostLine",
            "own-line-with-neighbors",
            lambda value: value["own_absence"].update(neighbors=[self.sample("ProvenKey")]),
            section="7.4",
            requirements=("R-025",),
            description="own_absence has a neighbor beside own_line",
        )
        self.absence_cases()
        self.malformed(
            "HostLine",
            "no-own-line-no-neighbors",
            lambda value: value.update(own_line=[]),
            section="6.8",
            requirements=("R-022", "R-025"),
            description="neither own_line nor a proof of absence",
        )
        self.malformed(
            "HostLine",
            "two-own-lines",
            lambda value: value.update(own_line=value["own_line"] * 2),
            section="2.2",
            requirements=("R-006",),
            description="own_line with two lines, above its maximum of one",
        )
        self.malformed(
            "HostLine",
            "host-line-has-permissions",
            lambda value: host_line_permission(value, value["group_state"], value["host_line"]["line"]["permissions"]),
            section="6.2",
            requirements=("F-011",),
            description="the host's line has a permission",
        )

    def absence_cases(self) -> None:
        """The shapes of a proof of absence in a group state of three lines (Section 6.8): the first
        or the last key alone, or two keys next to each other, both below `line_count`."""

        def neighbors_at(indexes: tuple[int, ...]) -> Callable[[dict[str, Any]], None]:
            def change(value: dict[str, Any]) -> None:
                value["group_state"]["line_count"] = THREE_LINES
                value["own_line"] = []
                neighbors = [self.sample("ProvenKey", f"ProvenKey/{index}") for index in indexes]
                for neighbor, index in zip(neighbors, indexes, strict=True):
                    neighbor["proof"]["line_index"] = index
                value["own_absence"]["neighbors"] = neighbors

            return change

        for name, indexes, description in (
            ("before-the-first-key", (0,), "the key of leaf 0 alone"),
            ("after-the-last-key", (THREE_LINES - 1,), "the key of the last leaf alone"),
            ("between-two-keys", (1, THREE_LINES - 1), "two adjacent keys, the second the last leaf"),
        ):
            self.out.accept(
                f"HostLine/absent-{name}",
                READ_AS_MESSAGE,
                HOST_LINE_TYPE,
                self.changed(HOST_LINE_TYPE, neighbors_at(indexes)),
                section="6.8",
                requirements=(),
                description=f"a proof of absence that holds {description}",
            )
        for name, indexes, description in (
            ("neighbor-at-line-count", (THREE_LINES - 1, THREE_LINES), "two adjacent keys, the second at line_count"),
            ("neighbor-alone-in-the-middle", (1,), "one key that is neither the first nor the last"),
            ("neighbors-not-adjacent", (0, THREE_LINES - 1), "two keys with a third between them"),
        ):
            self.malformed(
                HOST_LINE_TYPE,
                name,
                neighbors_at(indexes),
                section="6.8",
                requirements=("R-022", "R-025"),
                description=f"a proof of absence that holds {description}",
            )

    def path_cases(self) -> None:
        """An inclusion path of whole hashes up to its maximum, and past either: hashes are Nh bytes,
        so each suite has its own bytes (Sections 2.2, 4.2 and 13.1)."""
        hash_length = self.schema.suites[self.suite]["Nh"]
        maximum = self.schema.numbers["max_path_hashes"]
        self.out.accept(
            "HostLine/path-at-maximum",
            READ_AS_MESSAGE,
            HOST_LINE_TYPE,
            self.changed(
                HOST_LINE_TYPE,
                lambda value: value["host_line"]["proof"].update(path=[b"\x00" * hash_length] * maximum),
            ),
            section="2.2",
            requirements=(),
            description=f"an inclusion proof of max_path_hashes hashes of {hash_length} bytes",
        )
        self.malformed(
            "HostLine",
            "path-above-maximum",
            lambda value: value["host_line"]["proof"].update(path=[b"\x00" * hash_length] * (maximum + ONE_TOO_MANY)),
            section="2.2",
            requirements=("R-006",),
            description="an inclusion proof with more than max_path_hashes hashes",
        )
        self.malformed(
            "HostLine",
            "path-not-whole-hashes",
            lambda value: value["host_line"]["proof"].update(path=[b"\x00" * (hash_length - SHORT_HASH_BY)]),
            section="2.2",
            requirements=("R-006",),
            description="an inclusion proof whose bytes are not a whole number of hashes",
        )

    def owner_cases(self) -> None:
        other = next(suite for suite in self.schema.suites if suite != self.suite)
        other_name = self.schema.enum_names(codec.CIPHER_SUITE_TYPE)[other]
        # The key of another suite has the length that suite sets.
        other_key = {"cipher_suite": other_name, "public_key": bytes(self.schema.suites[other]["Nko"])}
        self.malformed(
            "OwnerKeyUpdate",
            "confirming-key-of-another-suite",
            lambda value: value["confirming_key"].update(other_key),
            check=rules.CHECK_CIPHER_SUITE,
            section="6.5",
            requirements=("F-012",),
            description="confirming_key names another cipher suite than the group",
        )
        self.malformed(
            "GroupClosure",
            "closing-key-of-another-suite",
            lambda value: value["closing_key"].update(other_key),
            check=rules.CHECK_CIPHER_SUITE,
            section="6.6",
            requirements=(),
            description="closing_key names another cipher suite than the group",
        )

    def group_copy_cases(self) -> None:
        """The places of owner key updates in a group copy (Section 11.5): none, or updates that go on
        from the Group of the group state in it; those that lead to it are in the well-formed copy."""
        self.out.accept(
            "GroupCopy/no-owner-key-update",
            READ_AS_MESSAGE,
            GROUP_COPY_TYPE,
            self.write(GROUP_COPY_TYPE, self.group_copy(links=[])),
            section="11.5",
            requirements=(),
            description="a GroupCopy without an owner key update: its proof is of the Group of its group state",
        )
        update = self.sample("OwnerKeyUpdate")
        self.out.accept(
            "GroupCopy/owner-key-update-from-the-group-of-its-state",
            READ_AS_MESSAGE,
            GROUP_COPY_TYPE,
            self.write(GROUP_COPY_TYPE, self.group_copy(links=[update])),
            section="11.5",
            requirements=(),
            description="a GroupCopy whose owner key update begins at the Group of its group state: its proof is of "
            "the Group the update reaches, and the owner key of the earlier Group signed the group state",
        )

    def group_copy(self, links: list[dict[str, Any]]) -> dict[str, Any]:
        """A GroupCopy whose group state is of the Group of the vectors, and `links` go on from it."""
        value = self.sample(GROUP_COPY_TYPE)
        value[samples.LINKS_FIELD] = links
        group = samples.SampleMaker(self.suite, samples.GROUP_TYPE, self.schema, self.signer).structure(
            samples.GROUP_TYPE
        )
        maker = samples.SampleMaker(self.suite, GROUP_COPY_TYPE, self.schema, self.signer)
        state = value[samples.FULL_STATE_FIELD][samples.LINKED_STATE_FIELD]
        maker.move_to(GROUP_STATE_TYPE, state, group, self.signer)
        latest = samples.group_reached(links[-1]) if links else group
        maker.move_to(samples.PROOF_TYPE, value[samples.PROOF_FIELD], latest, self.signer)
        return value

    def announcement_cases(self) -> None:
        addressed = self.write("AddressedSessionAnnouncement", self.sample("AddressedSessionAnnouncement"))
        announcement = self.write("SessionAnnouncement", self.sample("SessionAnnouncement"))
        self.out.accept(
            "AnnouncementWithLine/addressed",
            READ_AS_MESSAGE,
            "AnnouncementWithLine",
            self.changed("AnnouncementWithLine", lambda value: value.update(announcement=addressed)),
            section="7.5",
            requirements=(),
            description="an AnnouncementWithLine that carries an addressed session announcement",
        )
        self.malformed(
            "AnnouncementWithLine",
            "group-state-epoch-after-that-of-the-announcement",
            lambda value: value.update(group_state_epoch=value["group_state_epoch"] + 1),
            check=rules.CHECK_MALFORMED,
            section="7.5",
            requirements=(),
            description="group_state_epoch one above epoch of the inner announcement",
        )
        self.malformed(
            "AnnouncementWithState",
            "addressed-announcement",
            lambda value: value.update(announcement=addressed),
            check=rules.CHECK_MALFORMED,
            section="7.6",
            requirements=(),
            description="announcement holds an addressed session announcement, not a session announcement",
        )
        self.malformed(
            "AnnouncementWithLine",
            "announcement-runs-past-field",
            lambda value: value.update(announcement=with_length(announcement, length_of(announcement) + 1)),
            check=rules.CHECK_LENGTH,
            section="3.5",
            requirements=("R-005",),
            description="the length of the inner announcement runs past the end of the message",
        )
        self.malformed(
            "AnnouncementWithLine",
            "announcement-of-major-version-2",
            lambda value: value.update(announcement=with_byte(announcement, MAJOR_VERSION_OFFSET, LATER_MAJOR_VERSION)),
            check=rules.CHECK_MAJOR_VERSION,
            section="3.2",
            requirements=("R-001",),
            description="the inner announcement is of another major version",
        )
        update = self.write("OwnerKeyUpdate", self.sample("OwnerKeyUpdate"))
        self.nested_runs_past(
            update,
            "owner-key-update-runs-past-list",
            check=rules.CHECK_LENGTH,
            section="3.5",
            requirements=("R-005",),
            description="an owner key update whose length runs past the end of its list",
        )
        self.nested_runs_past(
            with_byte(update, MAJOR_VERSION_OFFSET, LATER_MAJOR_VERSION),
            "owner-key-update-of-major-version-2-runs-past-list",
            check=rules.CHECK_MAJOR_VERSION,
            section="3.2",
            requirements=("R-001",),
            description="an owner key update of another major version whose length runs past the end of its list: "
            "the major version is read first (Section 3.6)",
        )

    def nested_beyond_cases(self) -> None:
        """Each place where a message stands inside a message or a packet content, with one byte
        beyond the last field of the inner message inside its own length: the inner message is
        malformed as any message is (3.3), and the lengths around it are made to hold it."""
        for outer, place, inner in NESTED_PLACES:
            self.out.discard(
                f"{outer}/{place.replace('_', '-')}-has-a-byte-beyond-its-last-field",
                read_as_of(outer),
                outer,
                self.nested_beyond(outer, place, inner),
                check=rules.CHECK_MALFORMED,
                section="3.3",
                requirements=("R-002",),
                description=f"the {inner} in {place} has one byte beyond its last field, inside its own length",
            )

    def nested_beyond(self, outer: str, place: str, inner: str) -> bytes:
        """`outer` whose `inner` at `place` has one byte beyond its last field."""
        value = self.sample(outer)
        nested = self.nested_value(value, place, inner)
        data = self.write(outer, value)
        position = data.find(nested)
        if position < 0:
            raise ValueError(f"{outer}: {place} is not in the bytes written")
        longer = with_length(nested + EXTRA_BYTE, length_of(nested) + len(EXTRA_BYTE))
        data = data[:position] + longer + data[position + len(nested) :]
        if self.field_kind(outer, place) == "list":
            width = self.list_width(outer, place)
            prefix = position - width
            if int.from_bytes(data[prefix:position], codec.BYTE_ORDER) != len(nested):
                raise ValueError(f"{outer}: the length of {place} does not stand before its one element")
            list_length = len(nested) + len(EXTRA_BYTE)
            data = data[:prefix] + list_length.to_bytes(width, codec.BYTE_ORDER) + data[position:]
        if read_as_of(outer) == READ_AS_MESSAGE:
            data = with_length(data, length_of(data) + len(EXTRA_BYTE))
        return data

    def nested_value(self, value: dict[str, Any], field: str, inner: str) -> bytes:
        """The bytes of the one honest `inner` that stands at `field` of `value`; where the field holds
        whole messages as bytes, `inner` is put there first."""
        if field in ANNOUNCED_SESSIONS:
            return value[field]["announcement"]
        kind = self.field_kind_of(value, field)
        if kind == "rest":
            return value[field]
        if kind == "opaque-list":
            value[field] = self.write(inner, self.sample(inner))
            return value[field]
        return self.write(inner, value[field][0] if kind == "list" else value[field])

    def field_kind_of(self, value: dict[str, Any], field: str) -> str:
        """`rest` for whole messages held as the rest of a structure, `opaque-list` for a list of
        bytes that holds whole messages, else the kind of the field in the schema."""
        if isinstance(value[field], bytes) and field == "announcement":
            return "rest"
        if isinstance(value[field], bytes):
            return "opaque-list"
        return "struct" if isinstance(value[field], dict) else "list"

    def field_kind(self, type_name: str, name: str) -> str:
        return next(item["kind"] for item in self.schema.types[type_name]["fields"] if item["name"] == name)

    def list_width(self, type_name: str, name: str) -> int:
        return next(item["length_width"] for item in self.schema.types[type_name]["fields"] if item["name"] == name)

    def nested_runs_past(self, update: bytes, name: str, **details: Any) -> None:
        """An owner key update in a HostLine whose own length runs past the end of the list (3.5)."""
        value = self.sample("HostLine")
        value["owner_key_updates"] = []
        empty = self.write("HostLine", value)
        list_offset = codec.HEADER_LENGTH
        wrong_update = with_length(update, length_of(update) + 1)
        width = self.list_width("HostLine", "owner_key_updates")
        list_length = len(wrong_update).to_bytes(width, codec.BYTE_ORDER)
        body = empty[list_offset + width :]
        data = empty[:list_offset] + list_length + wrong_update + body
        data = with_length(data, len(data) - codec.HEADER_LENGTH)
        self.out.discard(
            f"HostLine/{name}",
            READ_AS_MESSAGE,
            "HostLine",
            data,
            **details,
        )

    def packet_content_cases(self) -> None:
        payload_limit = self.schema.numbers["max_payload_length"]
        content_cases = (
            (
                "DataPacketContent",
                "end-of-transfer-2",
                {"end_of_transfer": END_OF_TRANSFER_OUT_OF_RANGE},
                "9.5",
                ("R-048",),
            ),
            ("DataPacketContent", "transfer-number-0", {"transfer_number": 0}, "13.1", ("R-047",)),
            ("DataPacketContent", "packet-number-0", {"packet_number": 0}, "13.1", ("R-006",)),
            (
                "DataPacketContent",
                "payload-above-maximum",
                {"payload": b"\x00" * (payload_limit + 1)},
                "9.5",
                ("R-006",),
            ),
            ("SetupPacketContent", "transfer-number-0", {"transfer_number": 0}, "13.1", ("R-047",)),
            ("SetupPacketContent", "max-transfer-length-0", {"max_transfer_length": 0}, "13.1", ("R-006",)),
        )
        for type_name, name, change, section, requirements in content_cases:
            self.malformed(
                type_name,
                name,
                lambda value, change=change: value.update(change),
                section=section,
                requirements=requirements,
                description=", ".join(f"{key} out of its range" for key in change),
            )
        self.out.accept(
            "DataPacketContent/payload-at-maximum",
            READ_AS_PACKET_CONTENT,
            "DataPacketContent",
            self.changed("DataPacketContent", lambda value: value.update(payload=b"\x00" * payload_limit)),
            section="9.5",
            requirements=(),
            description="a payload of max_payload_length bytes",
        )
        self.named_party_cases()
        self.malformed(
            "GroupStateUpdatePacketContent",
            "certificate-host-not-below-line-count",
            lambda value: value["group_state_certificate"].update(host=value["group_state"]["line_count"]),
            section="9.6",
            requirements=("R-050",),
            description="the host of group_state_certificate at line_count of group_state",
        )
        self.malformed(
            "GroupStateUpdatePacketContent",
            "own-line-with-neighbors",
            lambda value: value["own_absence"].update(neighbors=[self.sample("ProvenKey")]),
            section="7.4",
            requirements=("R-051",),
            description="own_absence has a neighbor beside own_line",
        )
        self.malformed(
            "GroupStateUpdatePacketContent",
            "two-lines-same-key",
            lambda value: value["host_line"]["line"].update(
                member_key=value["own_line"][0]["line"]["line"]["member_key"]
            ),
            section="6.2",
            requirements=("R-014",),
            description="host_line and own_line with the same member_key",
        )
        self.malformed(
            "GroupStateUpdatePacketContent",
            "two-lines-same-key-two-indexes",
            same_key_at_another_index,
            section="6.2",
            requirements=("R-014",),
            description="own_line with the member_key of host_line under another line index",
        )
        self.malformed(
            "GroupStateUpdatePacketContent",
            "host-line-has-permissions",
            lambda value: host_line_permission(value, value["group_state"], value["host_line"]["line"]["permissions"]),
            section="6.2",
            requirements=("F-011",),
            description="the host's line has a permission",
        )
        self.malformed(
            "BootstrapPacketContent",
            "host-line-has-permissions",
            lambda value: host_line_permission(value, value["group_state"], value["host_line"]["permissions"]),
            section="6.2",
            requirements=("F-011",),
            description="the host's line has a permission",
        )

    def named_party_cases(self) -> None:
        """The three values of NamedParty and the two beside them (Section 9.15)."""
        type_name = "DisplayNamePacketContent"
        for party in ("receiver", "group"):
            self.out.accept(
                f"{type_name}/name-of-the-{party}",
                READ_AS_PACKET_CONTENT,
                type_name,
                self.changed(type_name, lambda value, party=party: value.update(named_party=party)),
                section="9.15",
                requirements=(),
                description=f"the display name of the {party}",
            )
        data = self.changed(type_name, lambda _value: None)
        for number in UNASSIGNED_NAMED_PARTIES:
            self.out.discard(
                f"{type_name}/named-party-{number:#04x}",
                READ_AS_PACKET_CONTENT,
                type_name,
                data[:NAMED_PARTY_OFFSET] + bytes((number,)) + data[NAMED_PARTY_OFFSET + 1 :],
                section="9.15",
                requirements=("R-006", "R-107"),
                description=f"named_party {number:#04x}, which is no value of NamedParty",
            )

    def short_code_cases(self) -> None:
        numbers = self.schema.numbers
        if self.suite == rules.SESPAKE_SUITE:
            wrong = {
                "other-than-2000": numbers["min_pbkdf_iterations"],
                "one-below-2000": rules.SESPAKE_ITERATIONS - 1,
                "one-above-2000": rules.SESPAKE_ITERATIONS + 1,
            }
            self.malformed(
                SHORT_CODE_ANNOUNCEMENT,
                "pbkdf-salt-all-zero",
                lambda value: value.update(pbkdf_salt=bytes(len(value["pbkdf_salt"]))),
                section="8.6",
                requirements=("R-006",),
                description="a pbkdf_salt of zero bytes, while the salt of SESPAKE is in {1, ..., 2^128 - 1}",
            )
        else:
            wrong = {
                "below-minimum": numbers["min_pbkdf_iterations"] + BELOW_MIN_PBKDF_ITERATIONS,
                "above-maximum": numbers["max_pbkdf_iterations"] + ABOVE_MAX_PBKDF_ITERATIONS,
            }
            if self.defined(SHORT_CODE_ANNOUNCEMENT):
                most = numbers["max_pbkdf_iterations"]
                self.out.accept(
                    f"{SHORT_CODE_ANNOUNCEMENT}/pbkdf-iterations-at-maximum",
                    READ_AS_MESSAGE,
                    SHORT_CODE_ANNOUNCEMENT,
                    self.changed(SHORT_CODE_ANNOUNCEMENT, lambda value: value.update(pbkdf_iterations=most)),
                    section="13.1",
                    requirements=(),
                    description=f"pbkdf_iterations {most}, the most a suite with SPAKE2+ allows",
                )
        for name, iterations in wrong.items():
            self.malformed(
                "ShortCodeAnnouncement",
                f"pbkdf-iterations-{name}",
                lambda value, iterations=iterations: value.update(pbkdf_iterations=iterations),
                section="13.1",
                requirements=("R-006",),
                description=f"pbkdf_iterations {iterations}",
            )

    def undefined_kind_cases(self) -> None:
        """A message of a kind this suite does not define, as suite 0x0005, which defines every kind,
        writes it: Section 4.2 defines nothing that uses a length the suite gives as none."""
        for type_name in rules.MESSAGE_KINDS:
            if type_name == rules.PACKET_TYPE or self.defined(type_name):
                continue
            value = samples.sample(type_name, rules.SESPAKE_SUITE, type_name, self.schema)
            data = codec.write(type_name, value, codec.Context(rules.SESPAKE_SUITE), self.schema)
            carries_suite = rules.SUITE_FIELD in value
            named = (
                "CPB_CHECK_UNKNOWN_KIND or CPB_CHECK_CIPHER_SUITE for the suite it carries, which of the two "
                "is not asserted"
                if carries_suite
                else "CPB_CHECK_UNKNOWN_KIND"
            )
            self.out.discard(
                f"{type_name}/not-defined-in-suite",
                READ_AS_MESSAGE,
                None,
                data,
                check=None if carries_suite else rules.CHECK_UNKNOWN_KIND,
                section="4.2",
                requirements=("R-097",),
                description=f"a {type_name} as suite {suite_name(rules.SESPAKE_SUITE)} writes it, "
                f"which suite {suite_name(self.suite)} does not define: a group member or a host names "
                f"{named}; a device without a group names no check that is asserted",
            )
            self.out.discard(
                f"{type_name}/not-defined-in-suite-and-length",
                READ_AS_MESSAGE,
                None,
                with_length(data, length_of(data) + 1),
                check=None,
                section="4.2",
                requirements=("R-097",),
                description=f"the same {type_name} with a length one above the bytes delivered: "
                "CPB_CHECK_UNKNOWN_KIND or CPB_CHECK_LENGTH, which of the two is not asserted",
            )


def build(schema: Schema) -> dict[Path, str]:
    files = {}
    for suite in sorted(schema.suites):
        document = Cases(suite, schema).build().document()
        text = json.dumps(document, indent=JSON_INDENT, ensure_ascii=True) + "\n"
        files[VECTOR_DIRECTORY / f"{suite_name(suite)}.json"] = text
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if a file differs from what would be written")
    arguments = parser.parse_args(argv)
    files = build(load())
    stale = [path for path, text in files.items() if not path.exists() or path.read_text(encoding="utf-8") != text]
    if arguments.check:
        for path in stale:
            print(f"{path.relative_to(ROOT)} differs from what tools/make_vectors.py writes", file=sys.stderr)
        return 1 if stale else 0
    VECTOR_DIRECTORY.mkdir(parents=True, exist_ok=True)
    for path in stale:
        path.write_text(files[path], encoding="utf-8")
        print(f"wrote {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
