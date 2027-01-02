# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""A reader and writer of the bodies of docs/spec/membership-request.md, written from its text.

`read` takes a message of the protocol, whose form cpb_application_protocols reads, and gives it with its
body in fields; `write` gives its bytes. The bootstrapping codes in it are read by cpb_format. A response says
nothing of its request, so the reader is told which operation it answers. A message that a receiver does not
take raises MembershipError, which says what the receiver does with it. Who may ask, and what the host holds at
the moment (Section 4), is not looked at: it does not follow from the bytes.
"""

from __future__ import annotations

import dataclasses
import enum
from dataclasses import dataclass

import cpb_application_protocols as form
from cpb_application_protocols import BodyError, ExchangeId, Message, MessageError, Notification, Reader, Response
from cpb_format.codec import Context, decode
from cpb_format.errors import FormatError
from cpb_format.schema import load_format_data, number_of_the_format, suite_name

MEMBERSHIP_REQUEST = 0x0005
CODE_OF_THE_HOST = "BootstrappingCode"
CODE_OF_A_NEW_DEVICE = "BootstrappingCodeFromDevice"


class Operation(enum.IntEnum):
    """MembershipOperation (Section 9.1)."""

    CONVEY_CODE = 1
    ISSUE_CODE = 2
    CODE_STATE = 3
    LEAVE = 4


class CodeForm(enum.IntEnum):
    """ConveyedCodeForm (Section 9.2)."""

    DEVICE_CODE = 1
    SHORT_CODE = 2


class State(enum.IntEnum):
    """CodeState (Section 9.3)."""

    OPEN = 1
    AWAITING_DECISION = 2
    ADMITTED = 3
    REFUSED = 4
    EXPIRED = 5
    CHECKS_FAILED = 6
    REVOKED = 7
    UNKNOWN = 8


class Fate(enum.StrEnum):
    """What a receiver does with a message it does not take."""

    DISCARD = "discard"  # without an answer (Section 3.5)
    NOT_SUPPORTED = "not_supported"  # answers with this error (Sections 3, 3.1 and 3.5)
    MALFORMED_REQUEST = "malformed_request"  # answers with this error (Section 3.5)
    NOT_UNDERSTOOD = "response_not_understood"  # the outcome of the exchange


class MembershipError(ValueError):
    """What a receiver does not take: what it does, and the section that says so."""

    def __init__(self, fate: Fate, section: str, detail: str) -> None:
        super().__init__(f"{fate} (membership-request {section}): {detail}")
        self.fate = fate
        self.section = section


@dataclass(frozen=True)
class ConveyCode:
    """ConveyCodeRequestBody (Section 3.1)."""

    form: CodeForm
    code: bytes


@dataclass(frozen=True)
class AskState:
    """CodeStateRequestBody (Section 3.3)."""

    code: ExchangeId


@dataclass(frozen=True)
class IssuedCode:
    """IssueCodeResponseBody (Section 3.2)."""

    code: bytes


# A request of an operation without fields is the operation, and the empty body of a response has no bytes.
Body = ConveyCode | AskState | Operation | IssuedCode | State | bytes


@dataclass(frozen=True)
class ShortCodes:
    """The short bootstrapping codes of a cipher suite (format.md 8.6)."""

    digits: int
    excluded: frozenset[str]


def short_codes(suite: int) -> ShortCodes | None:
    """The short codes of a cipher suite, or None if it has none."""
    data = load_format_data()
    exchange = data["suites"][suite_name(suite)].get("short_code")
    if exchange is None:
        return None
    chosen = data["short_code"][exchange["exchange"]]
    return ShortCodes(number_of_the_format(chosen["digits"]), frozenset(chosen["excluded"]))


def write_body(body: Body) -> bytes:
    """The bytes of a body."""
    match body:
        case bytes():
            return body
        case Operation() | State():
            return bytes([body])
        case ConveyCode():
            return bytes([Operation.CONVEY_CODE, body.form]) + body.code
        case AskState():
            numbers = (body.code.boot_count, body.code.exchange_number)
            return bytes([Operation.CODE_STATE]) + b"".join(map(form.UINT32.pack, numbers))
        case IssuedCode():
            return body.code


def write(message: Message, body: Body = b"") -> bytes:
    """The bytes of a message with this body; `message` gives the other fields."""
    return form.write(message) + write_body(body)


def check_code(kind: str, code: bytes, suite: int, section: str) -> None:
    """Refuses bytes that are no whole code of this kind."""
    try:
        decode(kind, code, Context(suite))
    except FormatError as error:
        raise BodyError(section, f"no {kind}: {error}") from error


def check_digits(digits: bytes, known: ShortCodes) -> None:
    """Refuses bytes that are no short code of the cipher suite."""
    if len(digits) != known.digits or not digits.isdigit():
        raise BodyError("3.1", f"{digits!r} where a short code has {known.digits} digits")
    if digits.decode("ascii") in known.excluded:
        raise BodyError("3.1", f"{digits!r}, which is no short code")


def read_conveyed(reader: Reader, suite: int) -> ConveyCode:
    """ConveyCodeRequestBody after its operation: it ends with the code (Section 7)."""
    if not reader.left:
        raise MembershipError(Fate.NOT_SUPPORTED, "3.5", "a code without its form")
    value, code = reader.take(1)[0], reader.left
    known = short_codes(suite)
    if value == CodeForm.DEVICE_CODE:
        check_code(CODE_OF_A_NEW_DEVICE, code, suite, "3.1")
    elif value != CodeForm.SHORT_CODE:
        raise MembershipError(Fate.NOT_SUPPORTED, "3.1", f"the form {value:#04x}, which is not assigned")
    elif known is None:
        raise MembershipError(Fate.NOT_SUPPORTED, "3.1", "a short code where the cipher suite has none")
    else:
        check_digits(code, known)
    return ConveyCode(CodeForm(value), code)


def read_request(data: bytes, suite: int) -> Body:
    """The body of a request; the bytes after the fields of all but the first operation are skipped (Section 3)."""
    if not data:
        raise MembershipError(Fate.NOT_SUPPORTED, "3.5", "a request without an operation")
    if data[0] not in set(Operation):
        raise MembershipError(Fate.NOT_SUPPORTED, "3", f"the operation {data[0]:#04x}, which is not assigned")
    operation = Operation(data[0])
    reader = Reader(data[1:], "3.1" if operation == Operation.CONVEY_CODE else "3.3")
    try:
        match operation:
            case Operation.CONVEY_CODE:
                return read_conveyed(reader, suite)
            case Operation.CODE_STATE:
                return AskState(ExchangeId(reader.uint32(), reader.uint32()))
            case _:
                return operation
    except BodyError as error:
        raise MembershipError(Fate.MALFORMED_REQUEST, error.section, str(error)) from error


def read_response(data: bytes, suite: int, answered: Operation) -> Body:
    """The body of the response to a request of the operation `answered`."""
    try:
        match answered:
            case Operation.ISSUE_CODE:
                check_code(CODE_OF_THE_HOST, data, suite, "3.2")
                return IssuedCode(data)
            case Operation.CODE_STATE:
                value = Reader(data, "3.3").take(1)[0]
                return State(value) if value in set(State) else State.UNKNOWN
            case _:
                if data:
                    section = "3.1" if answered == Operation.CONVEY_CODE else "3.4"
                    raise BodyError(section, f"{len(data)} bytes where the body is empty")
                return data
    except BodyError as error:
        raise MembershipError(Fate.NOT_UNDERSTOOD, error.section, str(error)) from error


def read(data: bytes, suite: int, answered: Operation = Operation.LEAVE) -> tuple[Message, Body]:
    """The message in the payloads of a whole transfer of the protocol, without its body, and the body."""
    try:
        message = form.read(MEMBERSHIP_REQUEST, data)
    except MessageError as error:
        raise MembershipError(Fate(error.fate), error.section, str(error)) from error
    match message:
        case Notification():
            raise MembershipError(Fate.DISCARD, "3.5", "a notification, of which the protocol has none")
        case form.Error():
            return message, b""
        case Response():
            body = read_response(bytes(form.write_body(message.body)), suite, answered)
        case _:
            body = read_request(bytes(form.write_body(message.body)), suite)
    return dataclasses.replace(message, body=b""), body
