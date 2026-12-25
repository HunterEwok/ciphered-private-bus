# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""A reader and writer of the messages of docs/spec/application-protocols.md, written from its text.

`write` gives the bytes of a message and `read` takes them, for the form Request and Response of
Section 3 and the bodies of Echo, Device Description and Transfer Receipt (Sections 4, 5 and 6). A
message that a receiver does not take raises MessageError, which says what the receiver does with it.
A body of any other protocol stays bytes.
"""

from __future__ import annotations

import enum
import re
import struct
from dataclasses import dataclass

# Named numbers (Section 2.2).
EXCHANGE_HEADER_LENGTH = 9
REQUEST_HEADER_LENGTH = 17
MAX_DIAGNOSTIC_LENGTH = 255
MAX_DESCRIPTION_TEXT_LENGTH = 128
MAX_ASKED_PROTOCOLS = 127
APPEARANCE_NOT_STATED = 0
MAX_OS_NAME_LENGTH = 32
MAX_OS_VERSION_LENGTH = 32
# The payload of a data packet ([FORMAT], Section 2.4).
MAX_PAYLOAD_LENGTH = 1024
# Numbers of application protocols ([FORMAT], Section 16.3).
ECHO = 0x0001
DEVICE_DESCRIPTION = 0x0002
TRANSFER_RECEIPT = 0x0003
PRIVATE_USE_FIRST = 0xF000
PRIVATE_NAME = re.compile(rb"[A-Za-z0-9.-]+")
OS_NAME = re.compile(rb"[a-z0-9._-]*")

UINT16 = struct.Struct(">H")
UINT32 = struct.Struct(">I")
MAX_UINT8 = 0xFF


class Kind(enum.IntEnum):
    """ExchangeMessageKind (Section 10.1)."""

    REQUEST = 1
    RESPONSE = 2
    ERROR = 3
    NOTIFICATION = 4


class Receipt(enum.IntEnum):
    """The state of a transfer (Section 6.1)."""

    COMPLETE = 1
    INCOMPLETE = 2
    UNKNOWN = 3


class Fate(enum.StrEnum):
    """What a receiver does with a message it does not take."""

    DISCARD = "discard"  # without an answer (Sections 3.2, 3.6 line 1 and 3.8)
    MALFORMED_REQUEST = "malformed_request"  # answers with this error (Section 3.6, line 9)
    NOT_UNDERSTOOD = "response_not_understood"  # the outcome of the exchange (Section 3.5)


class MessageError(ValueError):
    """A message a receiver does not take: what it does, and the section that says so."""

    def __init__(self, fate: Fate, section: str, detail: str) -> None:
        super().__init__(f"{fate} (application-protocols {section}): {detail}")
        self.fate = fate
        self.section = section


class BodyError(ValueError):
    """A body that breaks its structure, with the section it breaks."""

    def __init__(self, section: str, detail: str) -> None:
        super().__init__(detail)
        self.section = section


@dataclass(frozen=True)
class ExchangeId:
    """ExchangeId (Section 3.1)."""

    boot_count: int
    exchange_number: int


@dataclass(frozen=True)
class DescriptionRequest:
    """DescriptionRequestBody (Section 5.1)."""

    asked: tuple[int, ...] = ()


@dataclass(frozen=True)
class ProtocolEntry:
    """ProtocolEntry (Section 5.1)."""

    number: int
    max_transfer_length: int
    private_name: str = ""


@dataclass(frozen=True)
class DeviceDescription:
    """DeviceDescription (Section 5.1)."""

    manufacturer: str = ""
    model: str = ""
    software_version: str = ""
    protocols: tuple[ProtocolEntry, ...] = ()
    appearance: int = APPEARANCE_NOT_STATED
    os_name: str = ""
    os_version: str = ""


@dataclass(frozen=True)
class TransferName:
    """The transfer a receipt is asked about (Section 6.1)."""

    boot_count: int
    group_state_number: int
    transfer_number: int


Body = bytes | DescriptionRequest | DeviceDescription | TransferName | Receipt


@dataclass(frozen=True)
class Request:
    """RequestMessage (Section 3.1)."""

    exchange: ExchangeId
    responder_boot_count: int
    max_response_length: int
    body: Body


@dataclass(frozen=True)
class Response:
    """ResponseMessage (Section 3.1)."""

    exchange: ExchangeId
    body: Body


@dataclass(frozen=True)
class Error:
    """ErrorMessage (Section 3.1); no diagnostic where a receiver ignores the one it was sent (Section 3.9)."""

    exchange: ExchangeId
    code: int
    diagnostic: str | None = ""


@dataclass(frozen=True)
class Notification:
    """NotificationMessage (Section 3.1)."""

    exchange: ExchangeId
    body: Body


Message = Request | Response | Error | Notification


class Reader:
    """Takes fields from the start of bytes, each length compared with the bytes left (Section 9.5)."""

    def __init__(self, data: bytes, section: str) -> None:
        self.left = data
        self.section = section

    def take(self, length: int) -> bytes:
        if length > len(self.left):
            raise BodyError(self.section, f"{length} bytes wanted, {len(self.left)} left")
        taken, self.left = self.left[:length], self.left[length:]
        return taken

    def uint16(self) -> int:
        return int(UINT16.unpack(self.take(UINT16.size))[0])

    def uint32(self) -> int:
        return int(UINT32.unpack(self.take(UINT32.size))[0])

    def short_string(self) -> bytes:
        """`opaque name<0..2^8-1>`."""
        return self.take(self.take(1)[0])

    def text(self, longest: int) -> str:
        """A text of a description: UTF-8 of at most `longest` bytes."""
        data = self.short_string()
        if len(data) > longest:
            raise BodyError(self.section, f"a text of {len(data)} bytes")
        try:
            return data.decode()
        except UnicodeDecodeError as error:
            raise BodyError(self.section, "a text that is not UTF-8") from error


def write_short_string(data: bytes) -> bytes:
    """`opaque name<0..2^8-1>`."""
    if len(data) > MAX_UINT8:
        raise ValueError(f"{len(data)} bytes where one byte holds the length")
    return bytes([len(data)]) + data


def write_body(body: Body) -> bytes:
    """The bytes of a body."""
    match body:
        case bytes():
            return body
        case Receipt():
            return bytes([body])
        case TransferName():
            numbers = (body.boot_count, body.group_state_number, body.transfer_number)
            return b"".join(map(UINT32.pack, numbers))
        case DescriptionRequest():
            return write_short_string(b"".join(map(UINT16.pack, body.asked)))
        case DeviceDescription():
            texts = (body.manufacturer, body.model, body.software_version)
            entries = b"".join(
                UINT16.pack(entry.number)
                + UINT32.pack(entry.max_transfer_length)
                + write_short_string(entry.private_name.encode())
                for entry in body.protocols
            )
            described = b"".join(write_short_string(text.encode()) for text in texts)
            system = write_short_string(body.os_name.encode()) + write_short_string(body.os_version.encode())
            return described + UINT16.pack(len(entries)) + entries + UINT16.pack(body.appearance) + system


def write(message: Message) -> bytes:
    """The bytes of a message: the payloads of the data packets of its transfer, one after another."""
    exchange = UINT32.pack(message.exchange.boot_count) + UINT32.pack(message.exchange.exchange_number)
    match message:
        case Request():
            numbers = UINT32.pack(message.responder_boot_count) + UINT32.pack(message.max_response_length)
            return bytes([Kind.REQUEST]) + exchange + numbers + write_body(message.body)
        case Response():
            return bytes([Kind.RESPONSE]) + exchange + write_body(message.body)
        case Error():
            return bytes([Kind.ERROR]) + exchange + UINT16.pack(message.code) + (message.diagnostic or "").encode()
        case Notification():
            return bytes([Kind.NOTIFICATION]) + exchange + write_body(message.body)


def packets(message: bytes) -> list[bytes]:
    """The payloads of the data packets of a message: all full but the last, at least one (Section 3.2)."""
    starts = range(0, max(len(message), 1), MAX_PAYLOAD_LENGTH)
    return [message[start : start + MAX_PAYLOAD_LENGTH] for start in starts]


def read_description_request(data: bytes) -> DescriptionRequest:
    """DescriptionRequestBody; the bytes after it are skipped (Section 2.3)."""
    asked = Reader(data, "5.1").short_string()
    if len(asked) % UINT16.size:
        raise BodyError("5.1", f"a list of numbers of {len(asked)} bytes")
    return DescriptionRequest(tuple(number for (number,) in UINT16.iter_unpack(asked)))


def read_entry(entries: Reader) -> ProtocolEntry:
    """One ProtocolEntry, with the rule of its name."""
    number, longest, name = entries.uint16(), entries.uint32(), entries.short_string()
    if (number >= PRIVATE_USE_FIRST) != bool(name):
        raise BodyError("5.1", f"the protocol {number:#06x} with a name of {len(name)} bytes")
    if name and not PRIVATE_NAME.fullmatch(name):
        raise BodyError("5.1", "a name of other characters than letters, digits, hyphens and periods")
    return ProtocolEntry(number, longest, name.decode())


def read_entries(data: bytes) -> tuple[ProtocolEntry, ...]:
    """The list of ProtocolEntry, in increasing order of number."""
    entries = Reader(data, "5.1")
    protocols: list[ProtocolEntry] = []
    while entries.left:
        entry = read_entry(entries)
        if protocols and protocols[-1].number >= entry.number:
            raise BodyError("5.1", f"{entry.number:#06x} after {protocols[-1].number:#06x}")
        protocols.append(entry)
    return tuple(protocols)


def read_os_name(reader: Reader) -> str:
    """The name of an operating system, with the rule of its characters."""
    name = reader.text(MAX_OS_NAME_LENGTH)
    if not OS_NAME.fullmatch(name.encode()):
        raise BodyError("5.1", f"the name {name!r} of an operating system")
    return name


def read_description(data: bytes) -> DeviceDescription:
    """DeviceDescription; the bytes after it are skipped (Section 2.3). Any `appearance` is taken."""
    reader = Reader(data, "5.1")
    return DeviceDescription(
        manufacturer=reader.text(MAX_DESCRIPTION_TEXT_LENGTH),
        model=reader.text(MAX_DESCRIPTION_TEXT_LENGTH),
        software_version=reader.text(MAX_DESCRIPTION_TEXT_LENGTH),
        protocols=read_entries(reader.take(reader.uint16())),
        appearance=reader.uint16(),
        os_name=read_os_name(reader),
        os_version=reader.text(MAX_OS_VERSION_LENGTH),
    )


def read_transfer_name(data: bytes) -> TransferName:
    """The body of a request for a receipt; the bytes after it are skipped (Section 2.3)."""
    reader = Reader(data, "6.1")
    return TransferName(reader.uint32(), reader.uint32(), reader.uint32())


def read_receipt(data: bytes) -> Receipt:
    """The body of a receipt: a value that is not defined is read as unknown (Section 6.1)."""
    value = Reader(data, "6.1").take(1)[0]
    return Receipt(value) if value in set(Receipt) else Receipt.UNKNOWN


def read_body(protocol: int, kind: Kind, data: bytes) -> Body:
    """The body of a message in a protocol of this document; that of Echo and of any other protocol stays bytes."""
    if protocol == DEVICE_DESCRIPTION:
        return read_description_request(data) if kind == Kind.REQUEST else read_description(data)
    if protocol == TRANSFER_RECEIPT:
        return read_transfer_name(data) if kind == Kind.REQUEST else read_receipt(data)
    return data


def read_error(exchange: ExchangeId, reader: Reader) -> Error:
    """The part of an ErrorMessage after its header; a diagnostic that breaks its rule is ignored (Section 3.9)."""
    code = reader.uint16()
    if len(reader.left) > MAX_DIAGNOSTIC_LENGTH:
        return Error(exchange, code, None)
    try:
        return Error(exchange, code, reader.left.decode())
    except UnicodeDecodeError:
        return Error(exchange, code, None)


# What a receiver does with a message of each kind whose fields after the header it cannot read.
FATES = {
    Kind.REQUEST: Fate.MALFORMED_REQUEST,
    Kind.RESPONSE: Fate.NOT_UNDERSTOOD,
    Kind.ERROR: Fate.NOT_UNDERSTOOD,
    Kind.NOTIFICATION: Fate.DISCARD,
}


def read(protocol: int, data: bytes) -> Message:
    """The message in the payloads of a whole transfer of `protocol`, as a receiver takes it."""
    if len(data) < EXCHANGE_HEADER_LENGTH:
        raise MessageError(Fate.DISCARD, "3.2", f"{len(data)} bytes, shorter than the header")
    if data[0] not in set(Kind):
        raise MessageError(Fate.DISCARD, "3.2", f"the kind {data[0]:#04x}, which is not assigned")
    kind = Kind(data[0])
    reader = Reader(data[1:], "3.1")
    exchange = ExchangeId(reader.uint32(), reader.uint32())
    if kind == Kind.REQUEST and len(data) < REQUEST_HEADER_LENGTH:
        raise MessageError(Fate.DISCARD, "3.6", f"a request of {len(data)} bytes")
    if kind == Kind.NOTIFICATION and protocol in {ECHO, TRANSFER_RECEIPT}:
        raise MessageError(Fate.DISCARD, "3.8", "a notification in a protocol that defines none")
    try:
        return read_fields(protocol, kind, exchange, reader)
    except BodyError as error:
        raise MessageError(FATES[kind], error.section, str(error)) from error


def read_fields(protocol: int, kind: Kind, exchange: ExchangeId, reader: Reader) -> Message:
    """The fields of a message after its header."""
    match kind:
        case Kind.REQUEST:
            responder_boot_count, max_response_length = reader.uint32(), reader.uint32()
            if max_response_length == 0:
                raise MessageError(Fate.DISCARD, "3.6", "a request that takes no response")
            return Request(exchange, responder_boot_count, max_response_length, read_body(protocol, kind, reader.left))
        case Kind.RESPONSE:
            return Response(exchange, read_body(protocol, kind, reader.left))
        case Kind.ERROR:
            return read_error(exchange, reader)
        case Kind.NOTIFICATION:
            return Notification(exchange, read_body(protocol, kind, reader.left))
