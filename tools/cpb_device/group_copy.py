# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The checks of a group copy (docs/spec/format.md, Section 11.5) on a device that is to become the
host, in the order of that section.

A device of the attacker needs none of them, since nobody makes it check what it takes: they read the
copies that a host makes.
"""

from __future__ import annotations

import contextlib
from typing import Any

from cpb_format import codec
from cpb_format.errors import FormatError
from cpb_format.rules import CHECK_MALFORMED

from cpb_device.device import Device, group_of, order_of
from cpb_device.wire import RECOVERY_KEY

# A copy that its reader cannot read is discarded before the first check (Section 3.5).
MALFORMED = "malformed"
# The checks, by the number of Section 11.5 and what each is of.
CIPHER_SUITE = "1: cipher suite"
OWNER_KEY_UPDATES = "2: owner key updates"
FULL_GROUP_STATE = "3: full group state"
RECOVERY_KEY_PROOF = "4: recovery key proof"
GROUP_OF_THE_DEVICE = "5: Group of the device"
LINE_OF_THE_DEVICE = "6: line of the device"
# The rule for every Group a device takes, whatever message brings it.
REUSED_RECOVERY_KEY = "Section 6.5: the recovery key of a Group is its confirming key"


def failed_check(device: Device, data: bytes, recovery_key: bytes) -> str | None:
    """The first check that the group copy `data`, given with the public `recovery_key`, fails on
    `device`, or None. The device takes nothing of the copy."""
    try:
        copied = device.wire.read("GroupCopy", data)
    except FormatError:
        return MALFORMED
    full = copied["full_group_state"]
    if copied["cipher_suite"] != device.wire.suite_name:
        return CIPHER_SUITE
    groups = groups_of(device, copied["owner_key_updates"], group_of(full["group_state"]))
    if groups is None:
        return OWNER_KEY_UPDATES
    if any(reuses_its_confirming_key(device, group) for group in groups):
        return REUSED_RECOVERY_KEY
    # The owner key of the copy may differ from that of the group state the device holds.
    if not device.full_group_state_holds(full, group_of(full["group_state"]), of_a_copy=True):
        return FULL_GROUP_STATE
    if not proves(device, copied["recovery_key_proof"], groups[-1], recovery_key):
        return RECOVERY_KEY_PROOF
    if device.group is not None and device.group not in groups:
        return GROUP_OF_THE_DEVICE
    if was_removed(device, full):
        return LINE_OF_THE_DEVICE
    return None


def lines_named(device: Device, data: bytes) -> int | None:
    """How many lines the group state of the group copy `data` has; None if the copy cannot be read."""
    try:
        return len(device.wire.read("GroupCopy", data)["full_group_state"]["lines"])
    except FormatError:
        return None


class TailReader(codec.Reader):
    """Reads the fields of a message in order, and notes a message inside it that ends with the tail of a
    later minor version (Section 3.3)."""

    found = False

    def read_nested_message(self, cursor: codec.Cursor, type_name: str, suite_box: list[int]) -> dict[str, Any]:
        header = codec.read_expected_header(type_name, cursor.data[cursor.position :], self.schema)
        prefix = cursor.data[cursor.position : cursor.position + codec.HEADER_LENGTH]
        length = int.from_bytes(prefix[codec.HEADER_PREFIX_LENGTH :], codec.BYTE_ORDER)
        whole = cursor.take(codec.HEADER_LENGTH + length, type_name)
        known = codec.fixed_size(self.schema, type_name, suite_box[0]) or self.length_of_fields(
            type_name, whole, suite_box[0]
        )
        is_later = header["minor_version"] > self.context.minor_version
        if len(whole) < known or (len(whole) > known and not is_later):
            raise FormatError(CHECK_MALFORMED, "3.3", f"{type_name} is not as long as its fields")
        self.found |= len(whole) > known
        return header

    def length_of_fields(self, type_name: str, data: bytes, suite: int) -> int:
        """How many bytes of `data` the fields of the message take, each message among them whole."""
        cursor, suite_box = codec.Cursor(data), [suite]
        for field in self.schema.types[type_name]["fields"]:
            self.read_field(cursor, field, suite_box, owner=type_name)
        return cursor.position


def holds_a_later_tail(device: Device, data: bytes) -> bool:
    """Whether a message inside the group copy `data` is of a later minor version than the device reads and
    longer than the fields it knows, but ends within the list, the message or the copy that holds it. The rest
    of the copy may be wrong: this looks at the messages up to the first that cannot be read."""
    reader = TailReader(device.wire.schema, device.wire.context)
    with contextlib.suppress(FormatError):
        codec.read_expected_header("GroupCopy", data, reader.schema)
        reader.length_of_fields("GroupCopy", data, device.wire.suite_number)
    return reader.found


def groups_of(
    device: Device, updates: list[dict[str, Any]], group_of_state: dict[str, Any]
) -> list[dict[str, Any]] | None:
    """The Groups of a copy in order of epoch, the latest last: those its owner key updates begin at and
    the one the last of them reaches. None if an update is no link, or none of them is at the Group of
    the group state."""
    if not updates:
        return [group_of_state]
    groups = [updates[0]["group"]]
    for update in updates:
        reached = device.next_group(groups[-1], update)
        if reached is None:
            return None
        groups.append(reached)
    return groups if group_of_state in groups else None


def reuses_its_confirming_key(device: Device, group: dict[str, Any]) -> bool:
    """Whether `group` names its own confirming key as its recovery key (Section 6.5)."""
    wire = device.wire
    revealed = wire.write("RecoveryKey", {"cipher_suite": wire.suite_name, "public_key": group["confirming_key"]})
    return wire.ref(RECOVERY_KEY, revealed) == group["recovery_key_hash"]


def proves(device: Device, proof: dict[str, Any], latest: dict[str, Any], recovery_key: bytes) -> bool:
    """Whether `proof` is the recovery key proof of the Group `latest` (Section 6.9)."""
    wire = device.wire
    named = wire.write("RecoveryKey", {"cipher_suite": wire.suite_name, "public_key": recovery_key})
    data = wire.write("RecoveryKeyProof", proof)
    return (
        proof["cipher_suite"] == wire.suite_name
        and proof["group"] == latest
        and wire.ref(RECOVERY_KEY, named) == latest["recovery_key_hash"]
        and wire.verifies("RecoveryKeyProof", data, recovery_key, latest, by_owner=True)
    )


def was_removed(device: Device, full: dict[str, Any]) -> bool:
    """Whether the device was named by the group state it holds and is not by the later one of `full`."""
    held = device.group_state
    if held is None or device.own_line is None or order_of(full["group_state"]) <= order_of(held):
        return False
    return all(line["member_key"] != device.public_key for line in full["lines"])
