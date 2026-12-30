# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""What docs/spec/format.md says of the bytes that docs/spec/format-schema.json does not hold.

Each table and check names the section of the format it comes from.
"""

from __future__ import annotations

import itertools
from typing import Any

from cpb_format.errors import FormatError
from cpb_format.schema import Schema, number_of_the_format

# The checks of the interface (docs/spec/api.md, Appendix A.5) that a reader of bytes applies.
CHECK_MAJOR_VERSION = "CPB_CHECK_MAJOR_VERSION"
CHECK_UNKNOWN_KIND = "CPB_CHECK_UNKNOWN_KIND"
CHECK_CIPHER_SUITE = "CPB_CHECK_CIPHER_SUITE"
CHECK_LENGTH = "CPB_CHECK_LENGTH"
CHECK_MALFORMED = "CPB_CHECK_MALFORMED"

PACKET_TYPE = "Packet"
SIGNATURE_SUFFIX = "_signature"

# The kind of each message: the comment `kind = ...` beside the header of each structure
# (Sections 6 to 8 and 11) and the one kind of every packet (Section 9.1).
MESSAGE_KINDS = {
    "GroupState": "group_state",
    "DisplayNames": "display_names",
    "FullGroupState": "full_group_state",
    "OwnerKeyUpdate": "owner_key_update",
    "GroupClosure": "group_closure",
    "GroupStateCertificate": "group_state_certificate",
    "SessionAnnouncement": "session_announcement",
    "AddressedSessionAnnouncement": "addressed_session_announcement",
    "CopiedKeyEvidence": "copied_key_evidence",
    "HostLine": "host_line",
    "AnnouncementWithLine": "announcement_with_line",
    "KeyNotInGroup": "key_not_in_group",
    "AnnouncementWithState": "announcement_with_state",
    "BootstrappingCode": "bootstrapping_code",
    "BootstrappingCodeNamedDevice": "bootstrapping_code_named_device",
    "BootstrappingCodeFromDevice": "bootstrapping_code_from_device",
    "NewDeviceAnnouncement": "new_device_announcement",
    "BootstrapHostAnnouncement": "bootstrap_host_announcement",
    "BootstrapDeviceAnnouncement": "bootstrap_device_announcement",
    "ShortCodeAnnouncement": "short_code_announcement",
    "ShortCodeHostAnnouncement": "short_code_host_announcement",
    "ShortCodeDeviceAnnouncement": "short_code_device_announcement",
    "ShortCodeConfirmation": "short_code_confirmation",
    "ShortCodeDeviceConfirmation": "short_code_device_confirmation",
    "GroupCopy": "group_copy",
    "RecoveryKeyProof": "recovery_key_proof",
    "OwnerKeyConfirmation": "owner_key_confirmation",
    PACKET_TYPE: "packet",
}

# The kind of each packet content: the comment beside `packet_kind` (Sections 9.5 to 9.14).
PACKET_CONTENTS = {
    "SetupPacketContent": "setup",
    "DataPacketContent": "data",
    "CertificatePacketContent": "certificate",
    "GroupStateUpdatePacketContent": "group_state_update",
    "UpdateUnavailablePacketContent": "update_unavailable",
    "BootstrapPacketContent": "bootstrap",
    "BootstrapAckPacketContent": "bootstrap_ack",
    "StateRequestPacketContent": "state_request",
    "LinePacketContent": "line",
    "EvidencePacketContent": "evidence",
    "DisplayNamePacketContent": "display_name",
}

# Fields `opaque name[...]` that hold a whole message and end where its `length` says (Section 2.2):
# the section that describes the field and the messages its comment names.
ANNOUNCEMENTS = ("SessionAnnouncement", "AddressedSessionAnnouncement")
REST_HOLDS_MESSAGE = {
    ("AnnouncedSession", "announcement"): ("7.3", ANNOUNCEMENTS),
    ("AnnouncementWithLine", "announcement"): ("7.5", ANNOUNCEMENTS),
    ("AnnouncementWithState", "announcement"): ("7.6", ("SessionAnnouncement",)),
}

# Where `epoch` stands in a SessionAnnouncement and an AddressedSessionAnnouncement: after the message
# header (Sections 3.1, 7.1 and 7.2).
MESSAGE_HEADER_LENGTH = 7
EPOCH_LENGTH = 2
ANNOUNCEMENT_EPOCH = slice(MESSAGE_HEADER_LENGTH, MESSAGE_HEADER_LENGTH + EPOCH_LENGTH)

# The one message whose last field runs to its end, so that it has no tail (Section 3.3).
NO_TAIL = frozenset({PACKET_TYPE})

# An application protocol takes every value (Sections 3.5 and 5).
ENUMS_TAKING_EVERY_VALUE = frozenset({"ApplicationProtocol"})
ENUM_SECTIONS = {
    "MessageKind": "3.5",
    "PacketKind": "9.4",
    "Exchange": "10.2",
    "CipherSuite": "4.1",
    "NamedParty": "9.15",
}
RANGE_BOUND_SUFFIXES = ("_first", "_last")
# The field of NewDeviceContentNamed and NewDeviceContentUnnamed that holds the reserved suite 0x0000.
NO_SUITE_FIELD = "no_suite"
NO_SUITE = 0
RESERVED_SUITE_NAME = "reserved"
SUITE_FIELD = "cipher_suite"
# The message that names the cipher suite of the message that holds it (Section 6.1).
SUITE_CARRIER_TYPE = "OwnerKeyConfirmation"

# The ranges of Section 13.1 and the comments of the structures, beyond what the width allows.
FIRST_GROUP_STATE_NUMBER_NAME = "first_group_state_number"
LAST_GROUP_STATE_NUMBER_NAME = "closure_state_number"
FIRST_NUMBER = 1
FIRST_HOST_NUMBER = number_of_the_format("first_host_number")
FIRST_BOOT_COUNT = number_of_the_format("first_boot_count")
LAST_LINE_INDEX = number_of_the_format("last_line_index")
# The first value of the numbers for which 0 stands for none, beside `group_state_number`.
FIRST_VALUES = {
    "transfer_number": FIRST_NUMBER,
    "packet_number": FIRST_NUMBER,
    "max_transfer_length": FIRST_NUMBER,
    "host_number": FIRST_HOST_NUMBER,
    "boot_count": FIRST_BOOT_COUNT,
    "sender_boot_count": FIRST_BOOT_COUNT,
    "receiver_boot_count": FIRST_BOOT_COUNT,
}
LINE_INDEX_TYPE = "LineIndex"
END_OF_TRANSFER_VALUES = (0, 1)
# SESPAKE fixes the iterations of F (format 8.6 and 13.1; RFC 8133, Section 4.1).
SESPAKE_SUITE = 0x0005
# The weight of a packet: 2 + ceil((length of sealed - Nt) / 16) blocks (Section 9.10).
WEIGHT_BEYOND_PLAINTEXT = 2
WEIGHT_BLOCK_LENGTH = 16
# P, the weight of the longest packet in suite 0x0005, a group state update packet (Section 9.2): a
# heavier packet of that suite is malformed and is not opened (Sections 9.1 and 9.10).
LONGEST_PACKET_WEIGHT_SESPAKE = 1_889_940
SESPAKE_ITERATIONS = 2000
# A proof of absence between two leaves (Section 6.8).
TWO_NEIGHBORS = 2
# A bitmap of a LineSet: line i is bit 7 - (i mod 8) of byte floor(i / 8) (Section 5).
BITS_PER_BYTE = 8
TOP_BIT = BITS_PER_BYTE - 1
# The sizes that choose the form of a LineSet: 2k bytes of a list, 4r of runs (Section 5).
LIST_BYTES_PER_INDEX = 2
RUNS_BYTES_PER_RUN = 4


def is_range_bound(name: str) -> bool:
    return name.endswith(RANGE_BOUND_SUFFIXES)


def cipher_suite_value(schema: Schema, field: str, number: int, suite_box: list[int]) -> str:
    """The name of a cipher suite a field holds; a suite this reader does not implement is discarded."""
    if field == NO_SUITE_FIELD and number == NO_SUITE:
        return RESERVED_SUITE_NAME
    if number not in schema.suites:
        raise FormatError(CHECK_CIPHER_SUITE, "3.5", f"{field} names suite {number:#06x}")
    if field == SUITE_FIELD:
        suite_box[0] = number
    return schema.enum_names("CipherSuite")[number]


def _malformed(section: str, detail: str) -> ValueError:
    return FormatError(CHECK_MALFORMED, section, detail)


def line_set_members(line_set: dict[str, Any]) -> list[int]:
    """The line indexes of a LineSet, in the form it is written in (Section 5)."""
    if line_set["list"]:
        return list(line_set["list"])
    if line_set["runs"]:
        return [run["first"] + offset for run in line_set["runs"] for offset in range(run["count"])]
    return [
        index * BITS_PER_BYTE + bit
        for index, byte in enumerate(line_set["bitmap"])
        for bit in range(BITS_PER_BYTE)
        if byte >> (TOP_BIT - bit) & 1
    ]


def check_line_set_alone(line_set: dict[str, Any], line_limit: int) -> None:
    """What Section 5 says of a LineSet of a group state with at most `line_limit` lines, whatever its
    `line_count`: `max_members` where the group state is not known yet, its `line_count` where it is."""
    written = [name for name in ("list", "runs", "bitmap") if line_set[name]]
    if len(written) > 1:
        raise _malformed("5", f"a LineSet with {' and '.join(written)} both written")
    indexes = list(line_set["list"])
    if any(later <= earlier for earlier, later in itertools.pairwise(indexes)):
        raise _malformed("5", "the list of a LineSet is not in increasing order without repetition")
    end = -1
    for run in line_set["runs"]:
        if run["count"] < FIRST_NUMBER or run["first"] <= end:
            raise _malformed("5", "a run of a LineSet is empty, out of order or next to the one before it")
        end = run["first"] + run["count"]
        if end > line_limit:
            raise _malformed("5", f"a run of a LineSet reaches above line {line_limit - 1}")
    members = line_set_members(line_set)
    if any(index >= line_limit for index in members):
        raise _malformed("5", f"a LineSet names a line above line {line_limit - 1}")
    if written and not members:
        raise _malformed("5", f"an empty LineSet written as {written[0]}")
    if written:
        _check_form_ever_chosen(written[0], members, len(line_set["bitmap"]))


def _check_form_ever_chosen(written: str, members: list[int], bitmap_bytes: int) -> None:
    """A form that Section 5 chooses for these indexes at some `line_count`: a list only when 2k <= 4r,
    runs only when 2k > 4r, a bitmap of b bytes only when 4r >= b and not both 2k <= 4r and 2k <= b."""
    present = set(members)
    runs = sum(1 for index in present if index - 1 not in present)
    list_bytes, runs_bytes = LIST_BYTES_PER_INDEX * len(present), RUNS_BYTES_PER_RUN * runs
    never = {
        "list": list_bytes > runs_bytes,
        "runs": list_bytes <= runs_bytes,
        "bitmap": runs_bytes < bitmap_bytes or (list_bytes <= runs_bytes and list_bytes <= bitmap_bytes),
    }
    if never[written]:
        raise _malformed("5", f"a LineSet of {len(members)} lines in {runs} runs written as {written}")


def check_line_set_form(line_set: dict[str, Any], line_count: int) -> None:
    """The one encoding of a set of lines of a group state with `line_count` lines (Section 5)."""
    check_line_set_alone(line_set, line_count)
    members = set(line_set_members(line_set))
    bitmap_bytes = -(-line_count // BITS_PER_BYTE)
    if line_set["bitmap"] and len(line_set["bitmap"]) != bitmap_bytes:
        raise _malformed("5", f"a bitmap of {len(line_set['bitmap'])} bytes, not {bitmap_bytes}")
    count = len(members)
    runs = sum(1 for index in members if index - 1 not in members)
    list_bytes, runs_bytes = LIST_BYTES_PER_INDEX * count, RUNS_BYTES_PER_RUN * runs
    if not members:
        expected = None
    elif list_bytes <= runs_bytes and list_bytes <= bitmap_bytes:
        expected = "list"
    elif runs_bytes < bitmap_bytes:
        expected = "runs"
    else:
        expected = "bitmap"
    written = next((name for name in ("list", "runs", "bitmap") if line_set[name]), None)
    if written != expected:
        raise _malformed("5", f"a LineSet written as {written}, whose one form is {expected}")


def line_set_of(members: list[int], line_count: int) -> dict[str, Any]:
    """The one encoding of a set of lines of a group state with `line_count` lines (Section 5)."""
    ordered = sorted(set(members))
    runs = [
        {"first": index, "count": next(end for end in range(index, line_count + 1) if end not in ordered) - index}
        for index in ordered
        if index - 1 not in ordered
    ]
    bitmap_bytes = -(-line_count // BITS_PER_BYTE)
    list_bytes, runs_bytes = LIST_BYTES_PER_INDEX * len(ordered), RUNS_BYTES_PER_RUN * len(runs)
    empty: dict[str, Any] = {"list": [], "runs": [], "bitmap": b""}
    if not ordered:
        return empty
    if list_bytes <= runs_bytes and list_bytes <= bitmap_bytes:
        return empty | {"list": ordered}
    if runs_bytes < bitmap_bytes:
        return empty | {"runs": runs}
    bitmap = bytearray(bitmap_bytes)
    for index in ordered:
        bitmap[index // BITS_PER_BYTE] |= 1 << (TOP_BIT - index % BITS_PER_BYTE)
    return empty | {"bitmap": bytes(bitmap)}


def line_index_fields(schema: Schema, type_name: str) -> list[str]:
    """The fields of a structure that hold one line index."""
    return [
        field["name"]
        for field in schema.types[type_name].get("fields", [])
        if field.get("type") == LINE_INDEX_TYPE and field["kind"] != "list"
    ]


def check_values(schema: Schema, type_name: str, value: dict[str, Any], suite: int) -> None:
    """The values each field of a structure allows (Section 13.1 and the comments of the structures)."""
    last_group_state_number = schema.numbers[LAST_GROUP_STATE_NUMBER_NAME] - 1
    if "group_state_number" in value and value["group_state_number"] > last_group_state_number:
        raise _malformed("13.1", f"{type_name}.group_state_number is the number of the group closure")
    first_group_state_number = schema.numbers[FIRST_GROUP_STATE_NUMBER_NAME]
    if "group_state_number" in value and value["group_state_number"] < first_group_state_number:
        raise _malformed("13.1", f"{type_name}.group_state_number is before the first of an epoch")
    for name, first in FIRST_VALUES.items():
        if name in value and value[name] < first:
            raise _malformed("13.1", f"{type_name}.{name} is below {first}")
    for name in line_index_fields(schema, type_name):
        if name in value and value[name] > LAST_LINE_INDEX:
            raise _malformed("5", f"{type_name}.{name} is above the last line of the largest group")
    checks = {
        "GroupState": _check_group_state,
        PACKET_TYPE: _check_packet,
        "LineSet": lambda: check_line_set_alone(value, schema.numbers["max_members"]),
        "GroupStateCertificate": _check_certificate,
        "DataPacketContent": _check_data_packet,
        "ShortCodeAnnouncement": _check_short_code_announcement,
        "HostLine": _check_host_line,
        "AnnouncementWithLine": _check_announcement_with_line,
        "AnnouncementWithState": _check_announcement_with_state,
        "DisplayNames": _check_display_names,
        "GroupStateUpdatePacketContent": _check_group_state_update,
        "BootstrapPacketContent": _check_bootstrap_packet,
        "FullGroupState": _check_full_group_state,
        "OwnerKeyUpdate": _check_owner_key_update,
        "GroupClosure": _check_group_closure,
    }
    check = checks.get(type_name)
    if check is None:
        return
    if type_name == "LineSet":
        check()
    else:
        check(schema, value, suite)


def packet_weight(sealed_length: int, tag_length: int) -> int:
    """The blocks a packet weighs (Section 9.10)."""
    return WEIGHT_BEYOND_PLAINTEXT + -(-(sealed_length - tag_length) // WEIGHT_BLOCK_LENGTH)


def _check_packet(schema: Schema, value: dict[str, Any], suite: int) -> None:
    tag_length = int(schema.suites[suite]["Nt"] or 0)
    if len(value["sealed"]) <= tag_length:
        raise _malformed("9.1", f"a sealed part of {len(value['sealed'])} bytes, no plaintext before its tag")
    if suite != SESPAKE_SUITE:
        return
    weight = packet_weight(len(value["sealed"]), tag_length)
    if weight > LONGEST_PACKET_WEIGHT_SESPAKE:
        raise _malformed("9.1", f"a packet of weight {weight}, above the longest of the suite")


def _check_group_state(schema: Schema, value: dict[str, Any], _suite: int) -> None:
    if not FIRST_NUMBER <= value["line_count"] <= schema.numbers["max_members"]:
        raise _malformed("6.1", f"line_count {value['line_count']}")
    if value["host"] >= value["line_count"]:
        raise _malformed("6.1", "host is not below line_count")
    if value["max_session_lifetime"] < schema.numbers["min_session_lifetime"]:
        raise _malformed("6.1", "max_session_lifetime below min_session_lifetime")


def _check_certificate(_schema: Schema, value: dict[str, Any], _suite: int) -> None:
    for name in ("suspended", "revoked"):
        if value["host"] in line_set_members(value[name]):
            raise _malformed("6.7", f"{name} holds the host")


def _check_data_packet(schema: Schema, value: dict[str, Any], _suite: int) -> None:
    if value["end_of_transfer"] not in END_OF_TRANSFER_VALUES:
        raise _malformed("9.5", f"end_of_transfer {value['end_of_transfer']}")
    if len(value["payload"]) > schema.numbers["max_payload_length"]:
        raise _malformed("9.5", f"a payload of {len(value['payload'])} bytes")


def _check_short_code_announcement(schema: Schema, value: dict[str, Any], suite: int) -> None:
    iterations = value["pbkdf_iterations"]
    if suite == SESPAKE_SUITE:
        allowed = iterations == SESPAKE_ITERATIONS
    else:
        allowed = schema.numbers["min_pbkdf_iterations"] <= iterations <= schema.numbers["max_pbkdf_iterations"]
    if not allowed:
        raise _malformed("13.1", f"pbkdf_iterations {iterations} in suite {suite:#06x}")
    if suite == SESPAKE_SUITE and not any(value["pbkdf_salt"]):
        raise _malformed("8.6", "an all-zero pbkdf_salt, which the salt of SESPAKE is never")


def _check_own_line(_schema: Schema, value: dict[str, Any], _suite: int) -> None:
    """`own_absence` has no neighbors beside an own line, and one of the shapes of Section 6.8 otherwise."""
    neighbors = value["own_absence"]["neighbors"]
    line_count = value["group_state"]["line_count"]
    if value["own_line"]:
        if neighbors:
            raise _malformed("7.4", "own_absence has neighbors beside own_line")
        return
    positions = [neighbor["proof"]["line_index"] for neighbor in neighbors]
    one_alone = len(positions) == 1 and positions[0] in {0, line_count - 1}
    two_next = len(positions) == TWO_NEIGHBORS and positions[0] + 1 == positions[1] < line_count
    if not (one_alone or two_next):
        raise _malformed("6.8", f"a KeyAbsenceProof with neighbors at {positions}")


EMPTY_LINE_SET = {"list": [], "runs": [], "bitmap": b""}


def _check_host_permissions(permissions: dict[str, Any]) -> None:
    """The host's line has no permissions (Section 6.2)."""
    if permissions != EMPTY_LINE_SET:
        raise _malformed("6.2", "the host's line has permissions")


def check_permissions_of_line(permissions: dict[str, Any], own_index: int, line_count: int) -> None:
    """The permissions of a line beside the GroupState of the same structure: the one encoding of a
    set of lines below its `line_count` (Section 5), without the line's own index (Section 6.2)."""
    check_line_set_form(permissions, line_count)
    if own_index in line_set_members(permissions):
        raise _malformed("6.2", f"the permissions of line {own_index} contain its own index")


def _check_proven_line(proven: dict[str, Any], line_count: int) -> None:
    check_permissions_of_line(proven["line"]["permissions"], proven["proof"]["line_index"], line_count)


def _check_host_line(schema: Schema, value: dict[str, Any], suite: int) -> None:
    _check_own_line(schema, value, suite)
    _check_host_permissions(value["host_line"]["line"]["permissions"])
    line_count = value["group_state"]["line_count"]
    for proven in value["own_line"]:
        _check_proven_line(proven, line_count)


def _check_announcement_with_line(_schema: Schema, value: dict[str, Any], _suite: int) -> None:
    """The group state of the line is of no later epoch than the announcement (Section 7.5)."""
    announced = int.from_bytes(value["announcement"][ANNOUNCEMENT_EPOCH], "big")
    if value["group_state_epoch"] > announced:
        detail = f"group_state_epoch {value['group_state_epoch']} is later than epoch {announced} of announcement"
        raise _malformed("7.5", detail)


def _check_announcement_with_state(_schema: Schema, value: dict[str, Any], _suite: int) -> None:
    _check_proven_line(value["line"], value["group_state"]["line_count"])


def _check_display_names(_schema: Schema, value: dict[str, Any], _suite: int) -> None:
    """`member_names` has `line_count` entries, and `line_count` is at least 1 (Sections 6.1, 6.3)."""
    if not value["member_names"]:
        raise _malformed("6.3", "member_names is empty")


def _check_group_state_update(schema: Schema, value: dict[str, Any], suite: int) -> None:
    _check_own_line(schema, value, suite)
    _check_host_permissions(value["host_line"]["line"]["permissions"])
    line_count = value["group_state"]["line_count"]
    for named in value["own_line"]:
        _check_proven_line(named["line"], line_count)
    keys = [value["host_line"]["line"]["member_key"]] + [
        named["line"]["line"]["member_key"] for named in value["own_line"]
    ]
    if len(set(keys)) != len(keys):
        raise _malformed("6.2", "two lines have the same member_key")
    certificate = value["group_state_certificate"]
    if certificate["host"] >= line_count:
        raise _malformed("9.6", "the host of group_state_certificate is not below line_count")
    check_line_set_form(certificate["suspended"], line_count)
    check_line_set_form(certificate["revoked"], line_count)


def _check_bootstrap_packet(_schema: Schema, value: dict[str, Any], _suite: int) -> None:
    _check_host_permissions(value["host_line"]["permissions"])


def _check_owner_key_update(_schema: Schema, value: dict[str, Any], _suite: int) -> None:
    if value["confirming_key"]["cipher_suite"] != value["cipher_suite"]:
        raise FormatError(CHECK_CIPHER_SUITE, "6.5", "confirming_key names another cipher suite than the group")


def _check_group_closure(_schema: Schema, value: dict[str, Any], _suite: int) -> None:
    if value["closing_key"]["cipher_suite"] != value["cipher_suite"]:
        raise FormatError(CHECK_CIPHER_SUITE, "6.6", "closing_key names another cipher suite than the group")


def _check_full_group_state(_schema: Schema, value: dict[str, Any], _suite: int) -> None:
    line_count = value["group_state"]["line_count"]
    if len(value["lines"]) != line_count:
        raise _malformed("6.4", f"{len(value['lines'])} lines for line_count {line_count}")
    if len(value["display_names"]["member_names"]) != line_count:
        raise _malformed("6.3", "member_names does not have line_count entries")
    keys = [line["member_key"] for line in value["lines"]]
    if len(set(keys)) != len(keys):
        raise _malformed("6.2", "two lines have the same member_key")
    _check_host_permissions(value["lines"][value["group_state"]["host"]]["permissions"])
    for index, line in enumerate(value["lines"]):
        check_permissions_of_line(line["permissions"], index, line_count)
