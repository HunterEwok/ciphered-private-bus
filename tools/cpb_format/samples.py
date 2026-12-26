# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Well-formed sample values of every structure of the format, the same on every run.

A sample is well formed: the reader of this package takes it without a discard. Its bytes come
from SHAKE256 of a label, so that the vectors are the same on every run and on every machine. Given
a Signer, every signature in a sample verifies, and the fields that name its key hold that key: the
confirming key in each Group, the owner key of its epoch in each owner key confirmation, the recovery
key in each RecoveryKey with its hash in the Group, the hash of the recovery key after that one in each
owner key update, and the key of one device in every key field and line; the other hashes do not match
what they name.
"""

from __future__ import annotations

import hashlib
from typing import Any, Protocol

from cpb_format import codec, rules
from cpb_format.schema import Schema, load

# One element in a list whose floor allows none, so that every element type is written once.
ONE_ELEMENT = 1
# The bytes of a sample payload, and of the plaintext a sample packet seals before its tag: it is at
# least 1 byte (Section 9.1).
SAMPLE_OPAQUE_LENGTH = 16
SEALED_FIELD = "sealed"
TAG_LENGTH_NAME = "Nt"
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


# Who signs each signed structure (Sections 3.4, 6.5, 6.6, 6.9, 6.10 and Appendix A.1): the owner key of
# the epoch, the confirming key, the recovery key, or a device; a host signs with its device key. In the
# epoch an owner key update reaches, the recovery key is the confirming key, the key the update names is
# the recovery key, and the owner key is another one.
OWNER = "owner"
OWNER_AFTER_UPDATE = "owner_after_update"
CONFIRMING = "confirming"
RECOVERY = "recovery"
RECOVERY_AFTER_UPDATE = "recovery_after_update"
DEVICE = "device"
SIGNED_BY_RECOVERY = frozenset({"OwnerKeyUpdate", "GroupClosure", "RecoveryKeyProof"})
ROLE_AFTER_UPDATE = {OWNER: OWNER_AFTER_UPDATE, CONFIRMING: RECOVERY, RECOVERY: RECOVERY_AFTER_UPDATE}
# The two announcements that sign NewDeviceContentUnnamed, and the code kind they name (Sections 8.2
# and 8.6); a new device announcement here answers a code the new device issued.
UNNAMED_CONTENT = "NewDeviceContentUnnamed"
NAMED_CONTENT = "NewDeviceContentNamed"
UNNAMED_CODE_KINDS = {
    "NewDeviceAnnouncement": "bootstrapping_code_from_device",
    "ShortCodeAnnouncement": "short_code_announcement",
}
SIGNATURE_CONTENT = "SignatureContent"
GROUP_TYPE = "Group"
GROUP_FIELD = "group"
STATE_TYPE = "GroupState"
CONFIRMATION_TYPE = "OwnerKeyConfirmation"
# A group state holds its cipher suite and its Group in its owner key confirmation (Section 6.1).
CONFIRMATION_FIELD = "owner_key_confirmation"
RECOVERY_KEY_TYPE = "RecoveryKey"
LINE_TYPE = "GroupStateLine"
# Fields that hold the whole public key, or the key reference, of the device that signs.
DEVICE_KEY_FIELDS = frozenset({"device_key", "member_key"})
# A message that holds the host's line and the device's own line, each with its inclusion proof.
HOST_LINE_FIELD = "host_line"
HOST_AND_OWN_LINE_FIELDS = frozenset({HOST_LINE_FIELD, "own_line"})
DEVICE_REFERENCE_FIELDS = frozenset({"device"})
# A structure that carries owner key updates beside a group state: that group state, and its
# certificate where it stands there too, are of the Group the last update reaches (Sections 7.4, 9.7).
# In a group copy the group state stands inside the full group state, and the recovery key proof is of
# the Group the last update reaches (Section 11.5).
LINKS_FIELD = "owner_key_updates"
LINKED_STATE_FIELD = "group_state"
FULL_STATE_FIELD = "full_group_state"
PROOF_FIELD = "recovery_key_proof"
PROOF_TYPE = "RecoveryKeyProof"
UPDATE_TYPE = "OwnerKeyUpdate"
FIELDS_OF_THE_GROUP_REACHED = {
    LINKED_STATE_FIELD: "GroupState",
    "group_state_certificate": "GroupStateCertificate",
    PROOF_FIELD: PROOF_TYPE,
}
KEY_REFERENCE_LABEL = b"CPB key reference"
RECOVERY_KEY_LABEL = b"CPB recovery key"


class Signer(Protocol):
    """The keys and the signature algorithms of one cipher suite."""

    def public_key(self, role: str) -> bytes: ...

    def sign(self, role: str, content: bytes) -> bytes: ...

    def ref_hash(self, label: bytes, value: bytes) -> bytes: ...


class UndefinedInSuiteError(Exception):
    """The cipher suite sets no length for a field of the structure, so the structure has no sample."""


class SampleMaker:
    """Builds sample values for one cipher suite; `label` keeps the bytes of two samples apart."""

    def __init__(self, suite: int, label: str, schema: Schema | None = None, signer: Signer | None = None) -> None:
        self.schema = schema or load()
        self.suite = suite
        self.label = label
        self.counter = 0
        self.signer = signer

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
        if field["type"] == "opaque":
            if field["name"] == DISPLAY_NAME_TYPE:
                return SAMPLE_DISPLAY_NAME
            return self.filler(max(field["floor"], SAMPLE_OPAQUE_LENGTH))
        description = codec.element_type(self.schema, field["type"])
        return [self.field(owner, description) for _ in range(ONE_ELEMENT)]

    def rest(self, owner: str, field: dict[str, Any]) -> bytes:
        if (owner, field["name"]) in rules.REST_HOLDS_MESSAGE:
            return codec.write(ANNOUNCEMENT_TYPE, self.structure(ANNOUNCEMENT_TYPE), self.context(), self.schema)
        if (owner, field["name"]) == (rules.PACKET_TYPE, SEALED_FIELD):
            return self.filler(SAMPLE_OPAQUE_LENGTH + int(self.schema.suites[self.suite][TAG_LENGTH_NAME] or 0))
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
        if self.signer is not None:
            self.bind_keys(type_name, value, self.signer)
            self.give_host_line_its_own_key(value)
            self.reach_the_group_of_the_last_link(value, self.signer)
            self.sign(type_name, value, self.signer)
        return value

    def give_host_line_its_own_key(self, value: dict[str, Any]) -> None:
        """The host's line beside the device's own line holds another key than the signer's: no two
        lines of a group state have the same `member_key` (Section 6.2)."""
        if not value.keys() >= HOST_AND_OWN_LINE_FIELDS:
            return
        host_line = value[HOST_LINE_FIELD]["line"]
        host_line["member_key"] = self.filler(len(host_line["member_key"]))

    def reach_the_group_of_the_last_link(self, value: dict[str, Any], signer: Signer) -> None:
        """The group state, the certificate and the proof beside owner key updates are of the Group the
        last one reaches, and signed again over it."""
        if not value.get(LINKS_FIELD):
            return
        reached = group_reached(value[LINKS_FIELD][-1])
        for holder in (value, value.get(FULL_STATE_FIELD, {})):
            for name, type_name in FIELDS_OF_THE_GROUP_REACHED.items():
                if name in holder:
                    self.move_to(type_name, holder[name], reached, signer)

    def move_to(self, type_name: str, value: dict[str, Any], group: dict[str, Any], signer: Signer) -> None:
        """A structure that names its Group, moved to `group` and signed again; a group state moves with
        its owner key confirmation, which names the owner key of that epoch (Section 6.10)."""
        if type_name == STATE_TYPE:
            confirmation = value[CONFIRMATION_FIELD]
            confirmation[GROUP_FIELD] = group
            confirmation["owner_key"] = signer.public_key(role_in(group, OWNER, signer))
            self.sign(CONFIRMATION_TYPE, confirmation, signer)
        else:
            value[GROUP_FIELD] = group
        self.sign(type_name, value, signer)

    def bind_keys(self, type_name: str, value: dict[str, Any], signer: Signer) -> None:
        """Puts the signer's keys, and the references to them, in the fields that name them."""
        if type_name == GROUP_TYPE:
            value["confirming_key"] = signer.public_key(CONFIRMING)
            value["recovery_key_hash"] = signer.ref_hash(RECOVERY_KEY_LABEL, self.recovery_key())
        if type_name == RECOVERY_KEY_TYPE:
            value["public_key"] = signer.public_key(RECOVERY)
        if type_name == CONFIRMATION_TYPE:
            value["owner_key"] = signer.public_key(OWNER)
        if type_name == UPDATE_TYPE:
            following = self.recovery_key(RECOVERY_AFTER_UPDATE)
            value["recovery_key_hash"] = signer.ref_hash(RECOVERY_KEY_LABEL, following)
        device = signer.public_key(DEVICE)
        for name in DEVICE_KEY_FIELDS & value.keys():
            value[name] = device
        for name in DEVICE_REFERENCE_FIELDS & value.keys():
            value[name] = signer.ref_hash(KEY_REFERENCE_LABEL, device)

    def recovery_key(self, role: str = RECOVERY) -> bytes:
        """The RecoveryKey of the key of `role`, whose hash names it in a Group (Section 5)."""
        value = {"cipher_suite": self.schema.enum_names(codec.CIPHER_SUITE_TYPE)[self.suite], "public_key": b""}
        if self.signer is not None:
            value["public_key"] = self.signer.public_key(role)
        return codec.write(RECOVERY_KEY_TYPE, value, self.context(), self.schema)

    def sign(self, type_name: str, value: dict[str, Any], signer: Signer) -> None:
        """Replaces the signature of a signed structure with a signature that verifies (Section 3.4)."""
        if not is_signed(self.schema, type_name):
            return
        last = self.schema.types[type_name]["fields"][-1]["name"]
        role = role_in(group_of(value), signer_of(type_name, last), signer)
        value[last] = signer.sign(role, self.signature_content(type_name, value))

    def signature_content(self, type_name: str, value: dict[str, Any]) -> bytes:
        data = codec.write(type_name, value, self.context(), self.schema)
        return signature_content(self.schema, self.suite, type_name, data, value, self.signer)


def signature_length(schema: Schema, suite: int, type_name: str) -> int:
    return codec.field_length(schema, schema.types[type_name]["fields"][-1], suite)


def signature_content(
    schema: Schema, suite: int, type_name: str, data: bytes, value: dict[str, Any], signer: Signer | None
) -> bytes:
    """What the signature of a signed structure covers: its bytes up to the signature, in the
    content of Section 3.4, or of Section 8.2 for the two announcements of a new device. A
    structure that carries no cipher suite and group is signed over the Group of the samples."""
    context = codec.Context(suite)
    to_be_signed = data[: len(data) - signature_length(schema, suite, type_name)]
    if type_name in UNNAMED_CODE_KINDS:
        content = {
            "no_suite": rules.RESERVED_SUITE_NAME,
            "code_kind": UNNAMED_CODE_KINDS[type_name],
            "to_be_signed": to_be_signed,
        }
        return codec.write(UNNAMED_CONTENT, content, context, schema)
    group = group_of(value)
    if group is None or "cipher_suite" not in value.get(CONFIRMATION_FIELD, value):
        group = SampleMaker(suite, GROUP_TYPE, schema, signer).structure(GROUP_TYPE)
    content = {
        "cipher_suite": schema.enum_names(codec.CIPHER_SUITE_TYPE)[suite],
        "group": group,
        "to_be_signed": to_be_signed,
    }
    return codec.write(SIGNATURE_CONTENT, content, context, schema)


def named_signature_content(
    schema: Schema, suite: int, type_name: str, data: bytes, code_kind: str, signer: Signer | None
) -> bytes:
    """What the signature of a new device announcement covers for a code the host issued: its bytes
    up to the signature in the NewDeviceContentNamed of Section 8.2, with the Group of the samples
    as the Group the code names."""
    context = codec.Context(suite)
    content = {
        "no_suite": rules.RESERVED_SUITE_NAME,
        "code_kind": code_kind,
        "cipher_suite": schema.enum_names(codec.CIPHER_SUITE_TYPE)[suite],
        "group": SampleMaker(suite, GROUP_TYPE, schema, signer).structure(GROUP_TYPE),
        "to_be_signed": data[: len(data) - signature_length(schema, suite, type_name)],
    }
    return codec.write(NAMED_CONTENT, content, context, schema)


def group_of(value: dict[str, Any]) -> dict[str, Any] | None:
    """The Group a structure names: its own field, or, in a group state, that of its owner key
    confirmation (Section 6.1); None where it names none."""
    return value.get(CONFIRMATION_FIELD, value).get(GROUP_FIELD)


def role_in(group: dict[str, Any] | None, role: str, signer: Signer) -> str:
    """Which signing key has `role` in `group`: another one in the Group an owner key update reaches."""
    after_update = group is not None and group["confirming_key"] == signer.public_key(RECOVERY)
    return ROLE_AFTER_UPDATE.get(role, role) if after_update else role


def is_signed(schema: Schema, type_name: str) -> bool:
    fields = schema.types.get(type_name, {}).get("fields", [])
    return bool(fields) and fields[-1]["name"].endswith(rules.SIGNATURE_SUFFIX)


def signer_of(type_name: str, signature_field: str) -> str:
    """Which key signs a structure, by its type and the name of its signature field."""
    if signature_field == "owner_signature":
        return RECOVERY if type_name in SIGNED_BY_RECOVERY else OWNER
    if signature_field == "confirming_signature":
        return CONFIRMING
    return DEVICE


def sample(
    type_name: str, suite: int, label: str = "", schema: Schema | None = None, signer: Signer | None = None
) -> dict[str, Any]:
    """A well-formed sample of a structure in a cipher suite; with a signer, its signatures verify."""
    return SampleMaker(suite, label or type_name, schema, signer).structure(type_name)


def group_reached(link: dict[str, Any]) -> dict[str, Any]:
    """The Group of the epoch after an owner key update: the key that signed it as the confirming key, the
    next epoch and the hash of the recovery key it names (Section 6.5)."""
    return {
        "confirming_key": link["confirming_key"]["public_key"],
        "epoch": link["group"]["epoch"] + 1,
        "recovery_key_hash": link["recovery_key_hash"],
    }
