# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""A reader and writer of the bodies of docs/spec/object-transfer.md, written from its text.

`read` takes a message of the protocol, whose form cpb_application_protocols reads, and gives it with its
body in fields; `write` gives its bytes. A response says nothing of its request, so the reader is told which
request it answers. A message that a receiver does not take raises ObjectError, which says what the receiver
does with it. `read_application_data` and `write_application_data` do the same for the list of Section 6.1.
"""

from __future__ import annotations

import dataclasses
import enum
import struct
from dataclasses import dataclass

import cpb_application_protocols as form
from cpb_application_protocols import BodyError, Message, MessageError, Notification, Reader, Response

OBJECT_TRANSFER = 0x0004
# Named numbers (Section 2.2).
READ_RESPONSE_HEADER_LENGTH = 17
MAX_APPLICATION_DATA_LENGTH = 65_569
NSALT = 32
UINT64 = struct.Struct(">Q")
ENTRY_VALUE_LENGTH = form.UINT16


class Operation(enum.IntEnum):
    """ObjectOperation (Section 10.1)."""

    OFFER = 1
    READ = 2
    RESULT = 3


class Answer(enum.IntEnum):
    """OfferAnswer (Section 10.2)."""

    NOTED = 1
    STORED_ALREADY = 2
    DECLINED = 3
    TOO_LONG = 4


class Result(enum.IntEnum):
    """ObjectResult (Section 10.3)."""

    STORED = 1
    MISMATCH = 2
    ABANDONED = 3


class Code(enum.IntEnum):
    """The errors of the protocol (Section 10.4)."""

    OBJECT_NOT_AVAILABLE = 0x8001
    RANGE_NOT_SATISFIABLE = 0x8002


class Fate(enum.StrEnum):
    """What a receiver does with a message or with application data it does not take."""

    DISCARD = "discard"  # without an answer (Section 3.4)
    NOT_SUPPORTED = "not_supported"  # answers with this error (Section 3)
    MALFORMED_REQUEST = "malformed_request"  # answers with this error (Section 3)
    NOT_UNDERSTOOD = "response_not_understood"  # the outcome of the exchange (Section 3.2)
    MALFORMED = "malformed"  # gives no entry of the data (Sections 6.1 and 6.4)


class ObjectError(ValueError):
    """What a receiver does not take: what it does, and the section that says so."""

    def __init__(self, fate: Fate, section: str, detail: str) -> None:
        super().__init__(f"{fate} (object-transfer {section}): {detail}")
        self.fate = fate
        self.section = section


@dataclass(frozen=True)
class Offer:
    """OfferRequestBody (Section 3.1)."""

    object: bytes
    object_length: int
    name: str = ""
    media_type: str = ""


@dataclass(frozen=True)
class Read:
    """ReadRequestBody (Section 3.2)."""

    object: bytes
    offset: int
    length: int


@dataclass(frozen=True)
class Ended:
    """ResultRequestBody (Section 3.3)."""

    object: bytes
    result: Result


@dataclass(frozen=True)
class Range:
    """ReadResponseBody (Section 3.2)."""

    object_length: int
    data: bytes


Body = Offer | Read | Ended | Answer | Range | bytes


@dataclass(frozen=True)
class Entry:
    """ApplicationDataEntry (Section 6.1)."""

    name: str
    value: bytes


@dataclass(frozen=True)
class ApplicationData:
    """ApplicationData (Section 6.1)."""

    salt: bytes
    entries: tuple[Entry, ...] = ()


def write_body(body: Body) -> bytes:
    """The bytes of a body."""
    match body:
        case bytes():
            return body
        case Answer():
            return bytes([body])
        case Range():
            return UINT64.pack(body.object_length) + body.data
        case Offer():
            texts = (body.name.encode(), body.media_type.encode("ascii"))
            written = b"".join(map(form.write_short_string, texts))
            return bytes([Operation.OFFER]) + body.object + UINT64.pack(body.object_length) + written
        case Read():
            numbers = UINT64.pack(body.offset) + form.UINT32.pack(body.length)
            return bytes([Operation.READ]) + body.object + numbers
        case Ended():
            return bytes([Operation.RESULT]) + body.object + bytes([body.result])


def write(message: Message, body: Body = b"") -> bytes:
    """The bytes of a message with this body; `message` gives the other fields."""
    return form.write(message) + write_body(body)


def uint64(reader: Reader) -> int:
    """The next eight bytes as a number."""
    return int(UINT64.unpack(reader.take(UINT64.size))[0])


def text(reader: Reader, encoding: str) -> str:
    """The next string with a length of one byte, as text."""
    data = reader.short_string()
    try:
        return data.decode(encoding)
    except UnicodeDecodeError as error:
        raise BodyError(reader.section, f"a text that is not {encoding}") from error


def read_offer(data: bytes, hash_length: int) -> Offer:
    """OfferRequestBody after its operation; the bytes after it are skipped (Section 3)."""
    reader = Reader(data, "3.1")
    return Offer(reader.take(hash_length), uint64(reader), text(reader, "utf-8"), text(reader, "ascii"))


def read_read(data: bytes, hash_length: int) -> Read:
    """ReadRequestBody after its operation; the bytes after it are skipped (Section 3)."""
    reader = Reader(data, "3.2")
    asked = Read(reader.take(hash_length), uint64(reader), reader.uint32())
    if asked.length == 0:
        raise BodyError("4", "a range of no bytes")
    return asked


def read_ended(data: bytes, hash_length: int) -> Ended:
    """ResultRequestBody after its operation: a result that is not assigned is read as abandoned (Section 3.3)."""
    reader = Reader(data, "3.3")
    content, value = reader.take(hash_length), reader.take(1)[0]
    return Ended(content, Result(value) if value in set(Result) else Result.ABANDONED)


READERS = {Operation.OFFER: read_offer, Operation.READ: read_read, Operation.RESULT: read_ended}


def read_request(data: bytes, hash_length: int) -> Body:
    """The body of a request (Section 3)."""
    if not data:
        raise ObjectError(Fate.MALFORMED_REQUEST, "3", "a request without an operation")
    if data[0] not in READERS:
        raise ObjectError(Fate.NOT_SUPPORTED, "3", f"the operation {data[0]:#04x}, which is not assigned")
    try:
        return READERS[Operation(data[0])](data[1:], hash_length)
    except BodyError as error:
        raise ObjectError(Fate.MALFORMED_REQUEST, error.section, str(error)) from error


def read_answer(data: bytes) -> Answer:
    """OfferResponseBody: an answer that is not assigned is read as noted (Section 3.1)."""
    value = Reader(data, "3.1").take(1)[0]
    return Answer(value) if value in set(Answer) else Answer.NOTED


def read_range(data: bytes, asked: Read) -> Range:
    """ReadResponseBody, the answer to `asked`, whose end is the end of the message (Section 3.2)."""
    reader = Reader(data, "3.2")
    given = Range(uint64(reader), reader.left)
    left = given.object_length - asked.offset
    if left < 0 or len(given.data) > min(left, asked.length):
        raise BodyError("3.2", "data beyond the range asked for or beyond the end of the object")
    if left and not given.data:
        raise BodyError("3.2", "no data where the object has some")
    return given


def read_response(data: bytes, asked: Body) -> Body:
    """The body of the response to `asked`."""
    try:
        match asked:
            case Offer():
                return read_answer(data)
            case Read():
                return read_range(data, asked)
            case _:
                if data:
                    raise BodyError("3.3", f"{len(data)} bytes where the body is empty")
                return data
    except BodyError as error:
        raise ObjectError(Fate.NOT_UNDERSTOOD, error.section, str(error)) from error


def read(data: bytes, hash_length: int, asked: Body = b"") -> tuple[Message, Body]:
    """The message in the payloads of a whole transfer of the protocol, without its body, and the body."""
    try:
        message = form.read(OBJECT_TRANSFER, data)
    except MessageError as error:
        raise ObjectError(Fate(error.fate), error.section, str(error)) from error
    match message:
        case Notification():
            raise ObjectError(Fate.DISCARD, "3.4", "a notification, of which the protocol has none")
        case form.Error():
            return message, b""
        case Response():
            body = read_response(bytes(form.write_body(message.body)), asked)
        case _:
            body = read_request(bytes(form.write_body(message.body)), hash_length)
    return dataclasses.replace(message, body=b""), body


def write_application_data(data: ApplicationData) -> bytes:
    """The bytes of application data."""
    entries = b"".join(
        form.write_short_string(entry.name.encode("ascii")) + ENTRY_VALUE_LENGTH.pack(len(entry.value)) + entry.value
        for entry in data.entries
    )
    return data.salt + form.UINT16.pack(len(entries)) + entries


def read_entry(list_of_entries: Reader) -> Entry:
    """One ApplicationDataEntry, with the rule of its name."""
    name = list_of_entries.short_string()
    if not form.PRIVATE_NAME.fullmatch(name):
        raise BodyError("6.1", f"the name {name!r} of an entry")
    return Entry(name.decode(), list_of_entries.take(list_of_entries.uint16()))


def read_application_data(data: bytes) -> ApplicationData:
    """Application data: their entries in increasing order of name, and nothing after them (Section 6.1)."""
    reader = Reader(data, "6.1")
    try:
        salt, entries = reader.take(NSALT), Reader(reader.take(reader.uint16()), "6.1")
        if reader.left:
            raise BodyError("6.1", f"{len(reader.left)} bytes after the entries")
        read_entries: list[Entry] = []
        while entries.left:
            entry = read_entry(entries)
            if read_entries and read_entries[-1].name >= entry.name:
                raise BodyError("6.1", f"{entry.name} after {read_entries[-1].name}")
            read_entries.append(entry)
    except BodyError as error:
        raise ObjectError(Fate.MALFORMED, error.section, str(error)) from error
    return ApplicationData(salt, tuple(read_entries))


def packets_of_range(length: int) -> int:
    """The data packets that carry a range of `length` bytes (Section 5.1)."""
    return -(-(length + READ_RESPONSE_HEADER_LENGTH) // form.MAX_PAYLOAD_LENGTH)


def range_of_packets(data_packets: int) -> int:
    """The bytes of a range that fills `data_packets` data packets (Section 5.1)."""
    return data_packets * form.MAX_PAYLOAD_LENGTH - READ_RESPONSE_HEADER_LENGTH
