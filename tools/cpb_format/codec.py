# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Reading and writing every structure of the message format.

A value is a dict of its fields in the order of the structure: a number is an int, an enumeration
the name of its value, a byte string bytes, a list a list and a structure a dict. A message keeps
its header as the field `header`, a dict of the four header fields; `write` computes `length`
unless the header gives it.

`read` raises FormatError with the check of the interface (docs/spec/api.md, Appendix A.6) that a
receiver applies, and the section of the format that states it. It checks what the bytes and the
schema show and the values each field allows (Sections 2.2, 3.3, 3.5 and the comments of each
structure); it checks no signature, hash or proof.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cpb_format import rules
from cpb_format.errors import FormatError
from cpb_format.schema import Schema, load, suite_name

BYTE_ORDER = "big"
MESSAGE_HEADER = "MessageHeader"
HEADER_FIELD = "header"
SUITE_FIELD = "cipher_suite"
CIPHER_SUITE_TYPE = "CipherSuite"
MESSAGE_KIND_TYPE = "MessageKind"
PACKET_KIND_TYPE = "PacketKind"
OWNER_REQUEST_CONTENT = "OwnerRequestContent"
# The bytes of a message header before `length`: major_version, minor_version and kind.
HEADER_PREFIX_LENGTH = 3
# Where `kind` stands in the header (Section 3.1).
KIND_OFFSET = 2
LENGTH_FIELD_WIDTH = 4
HEADER_LENGTH = HEADER_PREFIX_LENGTH + LENGTH_FIELD_WIDTH
# The specification version this implementation reads (format.md, Section 1).
MAJOR_VERSION = 1
MINOR_VERSION = 0


@dataclass
class Cursor:
    """Bytes being read, and where the reading stands."""

    data: bytes
    position: int = 0

    def remaining(self) -> int:
        return len(self.data) - self.position

    def take(self, count: int, what: str) -> bytes:
        if count > self.remaining():
            raise FormatError(rules.CHECK_MALFORMED, "2.2", f"{what} needs {count} bytes, {self.remaining()} remain")
        chunk = self.data[self.position : self.position + count]
        self.position += count
        return chunk


@dataclass(frozen=True)
class Context:
    """What a reader or writer knows besides the bytes: the cipher suite and its own minor version."""

    suite: int
    minor_version: int = MINOR_VERSION


def field_length(schema: Schema, field: dict[str, Any], suite: int) -> int:
    """The length of a byte string of a fixed length, in the cipher suite of the reading."""
    by_suite = field.get("length_in_suite")
    if by_suite is None:
        length = field["length"]
        return length if isinstance(length, int) else schema.numbers[length]
    length = by_suite.get(suite_name(suite))
    if length is None:
        raise FormatError(
            rules.CHECK_CIPHER_SUITE, "4.2", f"{field['name']} has no length in suite {suite_name(suite)}"
        )
    return length


def is_message(schema: Schema, type_name: str) -> bool:
    fields = schema.types.get(type_name, {}).get("fields", [])
    return bool(fields) and fields[0]["name"] == HEADER_FIELD and fields[0]["type"] == MESSAGE_HEADER


def element_type(schema: Schema, type_name: str) -> dict[str, Any]:
    """The field description of one element of a list or of an alias."""
    entry = schema.types.get(type_name)
    if entry is not None and entry["kind"] == "alias":
        return dict(entry["of"], name=type_name)
    if entry is not None and entry["kind"] == "enum":
        return {"name": type_name, "type": type_name, "kind": "enum", "width": entry["width"]}
    if entry is not None:
        return {"name": type_name, "type": type_name, "kind": "struct"}
    return {"name": type_name, "type": type_name, "kind": "number", "width": 1}


class Reader:
    """Reads one structure, and every structure inside it, from bytes."""

    def __init__(self, schema: Schema, context: Context) -> None:
        self.schema = schema
        self.context = context

    def read_number(self, cursor: Cursor, width: int, what: str) -> int:
        return int.from_bytes(cursor.take(width, what), BYTE_ORDER)

    def read_enum(self, cursor: Cursor, field: dict[str, Any], suite_box: list[int]) -> str | int:
        number = self.read_number(cursor, field["width"], field["name"])
        names = self.schema.enum_names(field["type"])
        if field["type"] == CIPHER_SUITE_TYPE:
            return rules.cipher_suite_value(self.schema, field["name"], number, suite_box)
        if number in names and not rules.is_range_bound(names[number]):
            return names[number]
        if field["type"] in rules.ENUMS_TAKING_EVERY_VALUE:
            return number
        checks = {MESSAGE_KIND_TYPE: rules.CHECK_UNKNOWN_KIND, PACKET_KIND_TYPE: rules.CHECK_UNKNOWN_KIND}
        raise FormatError(
            checks.get(field["type"], rules.CHECK_MALFORMED),
            rules.ENUM_SECTIONS.get(field["type"], "3.5"),
            f"{field['name']} = {number} is no value of {field['type']}",
        )

    def read_list(self, cursor: Cursor, field: dict[str, Any], suite_box: list[int]) -> list[Any] | bytes:
        length = self.read_number(cursor, field["length_width"], f"length of {field['name']}")
        if length < field["floor"] or length > field["ceiling"]:
            raise FormatError(rules.CHECK_MALFORMED, "2.2", f"{field['name']} has {length} bytes")
        body = Cursor(cursor.take(length, field["name"]))
        maximum = field.get("maximum", {})
        if field["type"] == "opaque":
            if length > maximum.get("bytes", length):
                raise FormatError(rules.CHECK_MALFORMED, "2.2", f"{field['name']} exceeds {maximum['bytes']} bytes")
            return body.data
        elements = []
        description = element_type(self.schema, field["type"])
        while body.remaining():
            elements.append(self.read_field(body, description, suite_box))
        if len(elements) > maximum.get("elements", len(elements)):
            raise FormatError(rules.CHECK_MALFORMED, "2.2", f"{field['name']} has {len(elements)} elements")
        return elements

    def read_rest(self, cursor: Cursor, owner: str, field: dict[str, Any]) -> bytes:
        held = rules.REST_HOLDS_MESSAGE.get((owner, field["name"]))
        if held is None:
            return cursor.take(cursor.remaining(), field["name"])
        section, allowed = held
        start = cursor.position
        header = cursor.data[start : start + HEADER_LENGTH]
        if len(header) < HEADER_LENGTH:
            raise FormatError(rules.CHECK_LENGTH, "3.5", f"{field['name']} holds no whole message header")
        kind = read_header(header, self.schema)["kind"]
        inner = next((name for name in allowed if rules.MESSAGE_KINDS[name] == kind), None)
        if inner is None:
            raise FormatError(rules.CHECK_MALFORMED, section, f"{field['name']} holds a message of kind {kind}")
        length = int.from_bytes(header[HEADER_PREFIX_LENGTH:], BYTE_ORDER)
        if HEADER_LENGTH + length > cursor.remaining():
            raise FormatError(rules.CHECK_LENGTH, "3.5", f"{inner} runs past the end of {field['name']}")
        whole = cursor.take(HEADER_LENGTH + length, field["name"])
        read_message(inner, whole, self.context, self.schema)
        body = strip_tail(inner, whole, read_header(whole, self.schema), self.context, self.schema)
        check_whole(inner, body, self.context, self.schema)
        return whole

    def read_field(self, cursor: Cursor, field: dict[str, Any], suite_box: list[int], owner: str = "") -> Any:
        kind = field["kind"]
        if kind == "number":
            return self.read_number(cursor, field["width"], field["name"])
        if kind == "enum":
            return self.read_enum(cursor, field, suite_box)
        if kind == "bytes":
            return cursor.take(field_length(self.schema, field, suite_box[0]), field["name"])
        if kind == "alias":
            return self.read_field(cursor, element_type(self.schema, field["type"]), suite_box)
        if kind == "list":
            return self.read_list(cursor, field, suite_box)
        if kind == "rest":
            return self.read_rest(cursor, owner, field)
        if is_message(self.schema, field["type"]):
            return self.read_nested_message(cursor, field["type"], suite_box)
        return self.read_struct(cursor, field["type"], [suite_box[0]])

    def read_nested_message(self, cursor: Cursor, type_name: str, suite_box: list[int]) -> dict[str, Any]:
        context = Context(suite_box[0], self.context.minor_version)
        rest = cursor.data[cursor.position :]
        # The order of Section 3.5: the major version and the kind, the cipher suite, then the length.
        read_expected_header(type_name, rest, self.schema)
        check_suite_before_length(type_name, rest, context, self.schema)
        if len(rest) < HEADER_LENGTH:
            raise FormatError(rules.CHECK_LENGTH, "3.5", f"{type_name} runs past the end of its field")
        length = int.from_bytes(rest[HEADER_PREFIX_LENGTH:HEADER_LENGTH], BYTE_ORDER)
        if HEADER_LENGTH + length > cursor.remaining():
            raise FormatError(rules.CHECK_LENGTH, "3.5", f"{type_name} runs past the end of the enclosing field")
        whole = cursor.take(HEADER_LENGTH + length, type_name)
        value = read_message(type_name, whole, context, self.schema)
        # A message inside another fills its own length exactly, as any message does (Section 3.3).
        body = strip_tail(type_name, whole, read_header(whole, self.schema), context, self.schema)
        check_whole(type_name, body, context, self.schema)
        return value

    def read_struct(self, cursor: Cursor, type_name: str, suite_box: list[int]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        fields = self.schema.types[type_name]["fields"]
        for field in fields:
            value[field["name"]] = self.read_field(cursor, field, suite_box, owner=type_name)
        rules.check_values(self.schema, type_name, value, suite_box[0])
        if type_name == OWNER_REQUEST_CONTENT:
            self.read_request_messages(value["messages"], suite_box[0])
        return value

    def read_request_messages(self, data: bytes, suite: int) -> None:
        """`messages` of an OwnerRequestContent: whole messages of four kinds, each by its own header (11.3).
        A message that fails a check of Section 3.5 makes the whole content malformed."""
        try:
            self.read_each_request_message(data, suite)
        except FormatError as error:
            raise FormatError(rules.CHECK_MALFORMED, error.section, f"messages: {error.detail}") from error

    def read_each_request_message(self, data: bytes, suite: int) -> None:
        cursor = Cursor(data)
        authorizations = 0
        kinds = self.schema.enum_names(MESSAGE_KIND_TYPE)
        while cursor.remaining():
            # A message of a kind 11.3 does not allow is malformed, whether the kind is known or not.
            kind_byte = cursor.data[cursor.position + KIND_OFFSET : cursor.position + KIND_OFFSET + 1]
            kind = kinds.get(kind_byte[0]) if kind_byte else None
            inner = next((name for name in rules.REQUEST_MESSAGES if rules.MESSAGE_KINDS[name] == kind), None)
            if inner is None:
                raise FormatError(rules.CHECK_MALFORMED, "11.3", f"messages holds a message of kind {kind_byte.hex()}")
            authorizations += inner == rules.REQUEST_AUTHORIZATION
            if authorizations > 1:
                raise FormatError(rules.CHECK_MALFORMED, "11.3", "messages holds more than one authorization")
            self.read_nested_message(cursor, inner, [suite])


def read_header(data: bytes, schema: Schema) -> dict[str, Any]:
    """The header of a message, with the checks of Sections 3.2 and 3.6 that need only its bytes."""
    if len(data) < HEADER_PREFIX_LENGTH:
        raise FormatError(rules.CHECK_MALFORMED, "3.6", "fewer than three bytes")
    major, minor, kind = data[0], data[1], data[2]
    if major != MAJOR_VERSION:
        raise FormatError(rules.CHECK_MAJOR_VERSION, "3.2", f"major_version {major}")
    names = schema.enum_names(MESSAGE_KIND_TYPE)
    if kind not in names:
        raise FormatError(rules.CHECK_UNKNOWN_KIND, "3.5", f"kind {kind}")
    return {"major_version": major, "minor_version": minor, "kind": names[kind]}


def read_expected_header(type_name: str, data: bytes, schema: Schema) -> dict[str, Any]:
    """The header of a message whose structure the receiver knows from where the message stands."""
    header = read_header(data, schema)
    expected = rules.MESSAGE_KINDS.get(type_name)
    if expected is None:
        raise ValueError(f"{type_name} is not a message")
    if header["kind"] != expected:
        raise FormatError(rules.CHECK_UNKNOWN_KIND, "3.5", f"{type_name} has kind {expected}, not {header['kind']}")
    return header


def read_message(type_name: str, data: bytes, context: Context, schema: Schema | None = None) -> dict[str, Any]:
    """Reads one whole message of a known structure, as a receiver that expects it."""
    schema = schema or load()
    header = read_expected_header(type_name, data, schema)
    if type_name == rules.PACKET_TYPE:
        return Reader(schema, context).read_struct(Cursor(data), type_name, [context.suite])
    check_suite_before_length(type_name, data, context, schema)
    if len(data) < HEADER_LENGTH:
        raise FormatError(rules.CHECK_LENGTH, "3.5", "the header has no whole length")
    length = int.from_bytes(data[HEADER_PREFIX_LENGTH:HEADER_LENGTH], BYTE_ORDER)
    if HEADER_LENGTH + length != len(data):
        raise FormatError(rules.CHECK_LENGTH, "3.5", f"length {length} and {len(data) - HEADER_LENGTH} bytes after it")
    body = strip_tail(type_name, data, header, context, schema)
    return Reader(schema, context).read_struct(Cursor(body), type_name, [context.suite])


def suite_offset(schema: Schema, type_name: str, suite: int) -> int | None:
    """Where the first cipher_suite field of a structure starts, if only fields of a fixed length
    stand before it; None otherwise."""
    offset = 0
    for field in schema.types[type_name]["fields"]:
        if field["name"] == rules.SUITE_FIELD:
            return offset
        kind = field["kind"]
        if kind in {"number", "enum"}:
            offset += field["width"]
        elif kind == "bytes":
            offset += field_length(schema, field, suite)
        elif kind == "struct":
            inner = suite_offset(schema, field["type"], suite)
            if inner is not None:
                return offset + inner
            size = fixed_size(schema, field["type"], suite)
            if size is None:
                return None
            offset += size
        else:
            return None
    return None


def fixed_size(schema: Schema, type_name: str, suite: int) -> int | None:
    """The size of a structure whose every field has a fixed length; None for any other."""
    size = 0
    for field in schema.types[type_name]["fields"]:
        kind = field["kind"]
        if kind in {"number", "enum"}:
            size += field["width"]
        elif kind == "bytes":
            size += field_length(schema, field, suite)
        elif kind == "struct":
            inner = fixed_size(schema, field["type"], suite)
            if inner is None:
                return None
            size += inner
        else:
            return None
    return size


def check_suite_before_length(type_name: str, data: bytes, context: Context, schema: Schema) -> None:
    """The checks of Section 3.5 in the order it lists them: a cipher suite the reader does not
    implement is named before a length that does not match, when its bytes were delivered."""
    offset = suite_offset(schema, type_name, context.suite)
    if offset is None:
        return
    width = schema.types[CIPHER_SUITE_TYPE]["width"]
    if len(data) < offset + width:
        return
    number = int.from_bytes(data[offset : offset + width], BYTE_ORDER)
    rules.cipher_suite_value(schema, rules.SUITE_FIELD, number, [context.suite])


def strip_tail(type_name: str, data: bytes, header: dict[str, Any], context: Context, schema: Schema) -> bytes:
    """The bytes the receiver reads: a later minor version's tail removed (Section 3.3).

    The tail stands before the signature of a signed message and at the end of an unsigned one.
    The reader then requires that the fields it knows fill the rest exactly.
    """
    if header["minor_version"] <= context.minor_version or type_name in rules.NO_TAIL:
        return data
    known, suite = measure(type_name, data, context, schema)
    fields = schema.types[type_name]["fields"]
    last = fields[-1]
    if last["name"].endswith(rules.SIGNATURE_SUFFIX):
        signature_length = field_length(schema, last, suite)
        return data[: known - signature_length] + data[len(data) - signature_length :]
    return data[:known]


def measure(type_name: str, data: bytes, context: Context, schema: Schema) -> tuple[int, int]:
    """How many bytes the fields this receiver knows take, the signature included, and the cipher
    suite that sets their lengths: the one the message names, else that of the reading."""
    reader = Reader(schema, context)
    cursor = Cursor(data)
    suite_box = [context.suite]
    for field in schema.types[type_name]["fields"]:
        reader.read_field(cursor, field, suite_box, owner=type_name)
    return cursor.position, suite_box[0]


def check_whole(type_name: str, data: bytes, context: Context, schema: Schema) -> None:
    """Bytes beyond the last field make the message malformed (Section 3.3)."""
    known, _ = measure(type_name, data, context, schema)
    if known != len(data):
        raise FormatError(rules.CHECK_MALFORMED, "3.3", f"{type_name} has bytes beyond its last field")


def decode(type_name: str, data: bytes, context: Context, schema: Schema | None = None) -> dict[str, Any]:
    """Reads a message or a structure and requires that it fills the bytes exactly."""
    schema = schema or load()
    if type_name in rules.MESSAGE_KINDS:
        value = read_message(type_name, data, context, schema)
        body = strip_tail(type_name, data, read_header(data, schema), context, schema)
        check_whole(type_name, body, context, schema)
        return value
    cursor = Cursor(data)
    value = Reader(schema, context).read_struct(cursor, type_name, [context.suite])
    if cursor.remaining():
        raise FormatError(rules.CHECK_MALFORMED, "3.5", f"{type_name} has {cursor.remaining()} bytes beyond it")
    return value


class Writer:
    """Writes one structure, and every structure inside it, as bytes."""

    def __init__(self, schema: Schema, context: Context) -> None:
        self.schema = schema
        self.context = context

    def write_field(self, field: dict[str, Any], value: Any, suite_box: list[int]) -> bytes:
        kind = field["kind"]
        writers: dict[str, Callable[[], bytes]] = {
            "number": lambda: int(value).to_bytes(field["width"], BYTE_ORDER),
            "enum": lambda: self.write_enum(field, value, suite_box),
            "bytes": lambda: bytes(value),
            "alias": lambda: self.write_field(element_type(self.schema, field["type"]), value, suite_box),
            "list": lambda: self.write_list(field, value, suite_box),
            "rest": lambda: bytes(value),
        }
        if kind in writers:
            return writers[kind]()
        if is_message(self.schema, field["type"]):
            return write(field["type"], value, Context(suite_box[0], self.context.minor_version), self.schema)
        return self.write_struct(field["type"], value, [suite_box[0]])

    def write_enum(self, field: dict[str, Any], value: str | int, suite_box: list[int]) -> bytes:
        if value == rules.RESERVED_SUITE_NAME and field["name"] == rules.NO_SUITE_FIELD:
            number = rules.NO_SUITE
        else:
            number = value if isinstance(value, int) else self.schema.enum_values(field["type"])[value]
        if field["type"] == CIPHER_SUITE_TYPE and field["name"] == SUITE_FIELD and number in self.schema.suites:
            suite_box[0] = number
        return number.to_bytes(field["width"], BYTE_ORDER)

    def write_list(self, field: dict[str, Any], value: Any, suite_box: list[int]) -> bytes:
        if field["type"] == "opaque":
            body = bytes(value)
        else:
            description = element_type(self.schema, field["type"])
            body = b"".join(self.write_field(description, element, suite_box) for element in value)
        return len(body).to_bytes(field["length_width"], BYTE_ORDER) + body

    def write_struct(self, type_name: str, value: dict[str, Any], suite_box: list[int]) -> bytes:
        return b"".join(
            self.write_field(field, value[field["name"]], suite_box) for field in self.schema.types[type_name]["fields"]
        )


def write(type_name: str, value: dict[str, Any], context: Context, schema: Schema | None = None) -> bytes:
    """The bytes of a message or a structure; a message gets its `length` unless the header names one."""
    schema = schema or load()
    writer = Writer(schema, context)
    if type_name not in rules.MESSAGE_KINDS or type_name == rules.PACKET_TYPE:
        if type_name == rules.PACKET_TYPE:
            header = value[HEADER_FIELD]
            fields = dict(value, header=dict(header, kind=rules.MESSAGE_KINDS[type_name]))
            return writer.write_struct(type_name, fields, [context.suite])
        return writer.write_struct(type_name, value, [context.suite])
    header = value.get(HEADER_FIELD, {})
    rest_fields = schema.types[type_name]["fields"][1:]
    suite_box = [context.suite]
    body = b"".join(writer.write_field(field, value[field["name"]], suite_box) for field in rest_fields)
    kind = schema.enum_values(MESSAGE_KIND_TYPE)[header.get("kind", rules.MESSAGE_KINDS[type_name])]
    length = header.get("length", len(body))
    return (
        bytes([header.get("major_version", MAJOR_VERSION), header.get("minor_version", MINOR_VERSION), kind])
        + length.to_bytes(LENGTH_FIELD_WIDTH, BYTE_ORDER)
        + body
    )


def field_without_length(schema: Schema, type_name: str, suite: int) -> str | None:
    """The first field of a structure, at any depth, whose length the cipher suite does not define,
    or None. Section 4.2: where a length is none, neither it nor anything that uses it is defined in
    that suite, so a message with such a field is not a message of that suite."""
    entry = schema.types.get(type_name)
    if entry is None:
        return None
    for field in entry.get("fields", []) + ([entry["of"]] if "of" in entry else []):
        lengths = field.get("length_in_suite")
        if lengths is not None and suite_name(suite) not in lengths:
            return f"{type_name}.{field['name']}"
        inner = field_without_length(schema, field["type"], suite) if field["type"] != type_name else None
        if inner is not None:
            return inner
    return None


def read_any_message(data: bytes, context: Context, schema: Schema | None = None) -> tuple[str, dict[str, Any]]:
    """Reads bytes from the transport: the kind in the header says which message they are (3.5).
    A kind that the cipher suite of the reading does not define is discarded right after the header,
    before any other check, as a kind the receiver does not know (Sections 3.5 and 4.2)."""
    schema = schema or load()
    kind = read_header(data, schema)["kind"]
    type_name = next(name for name, message_kind in rules.MESSAGE_KINDS.items() if message_kind == kind)
    undefined = field_without_length(schema, type_name, context.suite)
    if undefined is not None:
        raise FormatError(
            rules.CHECK_UNKNOWN_KIND, "4.2", f"{kind} is not defined in suite {suite_name(context.suite)}: {undefined}"
        )
    return type_name, decode(type_name, data, context, schema)


def read_packet_content(data: bytes, context: Context, schema: Schema | None = None) -> tuple[str, dict[str, Any]]:
    """Reads the plaintext of a packet: `packet_kind`, its first byte, says which content it is (9.4)."""
    schema = schema or load()
    if not data:
        raise FormatError(rules.CHECK_MALFORMED, "9.1", "a packet content of no bytes")
    kind = schema.enum_names(PACKET_KIND_TYPE).get(data[0])
    type_name = next((name for name, packet_kind in rules.PACKET_CONTENTS.items() if packet_kind == kind), None)
    if type_name is None:
        raise FormatError(rules.CHECK_UNKNOWN_KIND, "9.4", f"packet_kind {data[0]}")
    return type_name, decode(type_name, data, context, schema)
