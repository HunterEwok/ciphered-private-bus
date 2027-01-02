#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes vectors/application-protocols/membership-request.json, the vectors of docs/spec/membership-request.md.

Each vector is a message of the protocol in one cipher suite and what a receiver does with it. The examples of
Appendix A are read from the document itself, and the bootstrapping codes are those of the vectors of the
message format. The outcome of every other vector is written here by hand from the text, and the reader in
cpb_membership_request must agree with each one, or nothing is written.

    python3 tools/make_membership_request_vectors.py           writes the file
    python3 tools/make_membership_request_vectors.py --check   fails if it differs from what it would write
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from collections.abc import Iterator
from functools import cache
from pathlib import Path
from typing import Any

import cpb_application_protocols as form
import cpb_membership_request as membership
from cpb_application_protocols import Error, ExchangeId, Message, Notification, Request, Response
from cpb_membership_request import (
    AskState,
    Body,
    CodeForm,
    ConveyCode,
    Fate,
    IssuedCode,
    MembershipError,
    Operation,
    State,
)

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = ROOT / "docs" / "spec" / "membership-request.md"
FORMAT_VECTORS = ROOT / "vectors" / "format"
VECTOR_FILE = ROOT / "vectors" / "application-protocols" / "membership-request.json"
VECTOR_SCHEMA = "../membership-request-schema.json"
JSON_INDENT = 1
ACCEPT = "accept"

# The devices, the exchanges and the codes of Appendix A.
REQUESTER_BOOT_COUNT = 7
HOST_BOOT_COUNT = 3
ONE_PACKET = 1
THREE_PACKETS = 3
CONVEYED, SECOND, ASKED, LEFT = 60, 61, 62, 64
EXAMPLE_LENGTH = 32
FIRST_OF_THE_KEY_REFERENCE = 0xA0
EXAMPLE_SECRET = bytes(range(EXAMPLE_LENGTH))
EXAMPLE_KEY_REFERENCE = bytes(FIRST_OF_THE_KEY_REFERENCE + number for number in EXAMPLE_SECRET)
EXAMPLE_HEADER = bytes.fromhex("01 00 0d 00000040")
EXAMPLE_DIGITS = b"31415926"
EXAMPLE_SUITE = 0x0001
EXCHANGE = ExchangeId(REQUESTER_BOOT_COUNT, LEFT + 1)
MAX_UINT32 = 0xFFFF_FFFF
EXCHANGE_ID_LENGTH = 8
# A cipher suite with each length of a short code, the one without them, and one whose codes need three packets.
EXAMINED_SUITES = (0x0001, 0x0004, 0x0005, 0x0006)
ADDED_FIELD = b"\x00\x01\x02"
UNASSIGNED_OPERATIONS = (0x00, 0x05, 0xFF)
UNASSIGNED_FORMS = (0x00, 0x03, 0xFF)
UNASSIGNED_STATES = (0x00, 0x09, 0xFF)
# The errors that the document names and those that the form gives to a request of any protocol.
ERRORS = {
    "malformed-request": 0x0001,
    "not-supported": 0x0002,
    "not-allowed": 0x0003,
    "busy": 0x0005,
    "execution-failed": 0x0007,
}
# The header of a bootstrapping code: the versions, the kind and the length of what follows (format.md 3).
MAJOR_VERSION_AT = 0
MINOR_VERSION_AT = 1
KIND_AT = 2
LENGTH_AT = slice(3, 7)
DIGITS_OF_PI = b"31415926535"

# The sections of Appendix A with their fields.
EXAMPLE_SECTION = re.compile(r"^### (A\.\d+)\. .*?^```text\n(.*?)^```", re.MULTILINE | re.DOTALL)
EXAMPLE_FIELD = re.compile(r"^(\w+):((?:\s+[0-9a-f]+\b)+)", re.MULTILINE)


@dataclasses.dataclass(frozen=True)
class Vector:
    """The bytes of one message, the operation it answers if it is an answer, and what a receiver does with it."""

    name: str
    section: str
    suite: int
    data: bytes
    outcome: str
    value: tuple[Message, Body] | None = None
    answers: Operation | None = None


@cache
def code_of_the_format(suite: int, kind: str) -> bytes:
    """The bootstrapping code of this kind among the vectors of the message format."""
    content = json.loads((FORMAT_VECTORS / f"{suite:#06x}.json").read_text(encoding="utf-8"))
    return next(
        bytes.fromhex(vector["bytes"]) for vector in content["vectors"] if vector["id"] == f"{kind}/well-formed"
    )


def with_a_later_field(code: bytes, field: bytes = ADDED_FIELD) -> bytes:
    """A code as a later minor version of the format writes it, with a field at its end (format.md 3.3)."""
    changed = bytearray(code + field)
    changed[MINOR_VERSION_AT] += 1
    length = int(form.UINT32.unpack(code[LENGTH_AT])[0])
    changed[LENGTH_AT] = form.UINT32.pack(length + len(field))
    return bytes(changed)


def of_a_later_major_version(code: bytes) -> bytes:
    """A code of a major version that nobody reads yet."""
    changed = bytearray(code)
    changed[MAJOR_VERSION_AT] += 1
    return bytes(changed)


def of_the_kind_of(code: bytes, other: bytes) -> bytes:
    """A code that says it is of the kind of another one."""
    changed = bytearray(code)
    changed[KIND_AT] = other[KIND_AT]
    return bytes(changed)


def examples() -> dict[tuple[str, str], bytes]:
    """The fields of Appendix A by their section and name, out of the document."""
    found = {}
    for section, block in EXAMPLE_SECTION.findall(DOCUMENT.read_text(encoding="utf-8")):
        for name, digits in EXAMPLE_FIELD.findall(block):
            found[section, name] = bytes.fromhex("".join(digits.split()))
    return found


def request_in(number: int) -> Request:
    """A request of Appendix A without its body."""
    return Request(ExchangeId(REQUESTER_BOOT_COUNT, number), HOST_BOOT_COUNT, ONE_PACKET, b"")


def example_values() -> dict[tuple[str, str], tuple[Message, Body]]:
    """What Appendix A says in words of each of its messages."""
    code = ConveyCode(CodeForm.DEVICE_CODE, EXAMPLE_HEADER + EXAMPLE_SECRET + EXAMPLE_KEY_REFERENCE)
    short, state = ConveyCode(CodeForm.SHORT_CODE, EXAMPLE_DIGITS), AskState(request_in(CONVEYED).exchange)
    return {
        ("A.1", "request"): (request_in(CONVEYED), code),
        ("A.1", "response"): (Response(request_in(CONVEYED).exchange, b""), b""),
        ("A.2", "request"): (request_in(SECOND), short),
        ("A.2", "error"): (Error(request_in(SECOND).exchange, ERRORS["busy"]), b""),
        ("A.3", "request"): (request_in(ASKED), state),
        ("A.3", "response"): (Response(request_in(ASKED).exchange, b""), State.AWAITING_DECISION),
        ("A.4", "request"): (request_in(LEFT), Operation.LEAVE),
        ("A.4", "response"): (Response(request_in(LEFT).exchange, b""), b""),
    }


def operation_of(body: Body) -> Operation:
    """The operation of the body of a request."""
    match body:
        case ConveyCode():
            return Operation.CONVEY_CODE
        case AskState():
            return Operation.CODE_STATE
        case Operation():
            return body
        case _:
            raise TypeError(f"{body!r} is no request")


def example_vectors() -> Iterator[Vector]:
    """The vectors of the messages of Appendix A."""
    values = example_values()
    for (section, name), data in examples().items():
        answers = None if name == "request" else operation_of(values[section, "request"][1])
        value = values[section, name]
        yield Vector(f"example-{section.lower()}-{name}", section, EXAMPLE_SUITE, data, ACCEPT, value, answers)


class Messages:
    """The vectors of messages in one cipher suite."""

    def __init__(self, suite: int) -> None:
        self.suite = suite
        self.device_code = code_of_the_format(suite, membership.CODE_OF_A_NEW_DEVICE)
        self.host_code = code_of_the_format(suite, membership.CODE_OF_THE_HOST)
        self.short_codes = membership.short_codes(suite)

    def taken_request(self, name: str, section: str, body: Body, added: bytes = b"", packets: int = 1) -> Vector:
        """A request the host takes, with bytes a later version added after its fields."""
        message = dataclasses.replace(request_in(LEFT), exchange=EXCHANGE, max_response_length=packets)
        data = membership.write(message, body) + added
        return Vector(f"{name}-{self.suite:#06x}", section, self.suite, data, ACCEPT, (message, body))

    def refused_request(self, name: str, section: str, data: bytes, fate: Fate = Fate.MALFORMED_REQUEST) -> Vector:
        """A request whose body is `data`, which the host does not take."""
        message = dataclasses.replace(request_in(LEFT), exchange=EXCHANGE)
        return Vector(f"{name}-{self.suite:#06x}", section, self.suite, form.write(message) + data, fate)

    def response(self, name: str, section: str, answers: Operation, data: bytes, body: Body | None = None) -> Vector:
        """A response whose body is `data`, read as `body`; without one it is not understood."""
        message = Response(EXCHANGE, b"")
        value, fate = (None, str(Fate.NOT_UNDERSTOOD)) if body is None else ((message, body), ACCEPT)
        data = form.write(message) + data
        return Vector(f"{name}-{self.suite:#06x}", section, self.suite, data, fate, value, answers)

    def device_codes(self) -> Iterator[Vector]:
        """Codes of new devices and the response (Section 3.1)."""
        later = with_a_later_field(self.device_code)
        for name, code in {"a-device-code": self.device_code, "a-device-code-with-a-later-field": later}.items():
            yield self.taken_request(f"convey-{name}", "3.1", ConveyCode(CodeForm.DEVICE_CODE, code))
        operation_and_form = bytes([Operation.CONVEY_CODE, CodeForm.DEVICE_CODE])
        for name, code in {
            "nothing": b"",
            "a-device-code-cut-short": self.device_code[:-1],
            "a-device-code-with-a-byte-after-it": self.device_code + b"\0",
            "a-device-code-of-a-later-major-version": of_a_later_major_version(self.device_code),
            "a-code-of-the-kind-of-the-host": of_the_kind_of(self.device_code, self.host_code),
        }.items():
            yield self.refused_request(f"convey-{name}", "3.1", operation_and_form + code)
        operation = bytes([Operation.CONVEY_CODE])
        yield self.refused_request("convey-without-a-form", "3.5", operation, Fate.NOT_SUPPORTED)
        for value in UNASSIGNED_FORMS:
            body = operation + bytes([value]) + self.device_code
            yield self.refused_request(f"convey-in-the-form-{value:#04x}", "3.1", body, Fate.NOT_SUPPORTED)
        yield self.response("convey-answered", "3.1", Operation.CONVEY_CODE, b"", b"")
        yield self.response("convey-answered-with-a-byte", "3.1", Operation.CONVEY_CODE, b"\0")

    def digits(self) -> Iterator[Vector]:
        """Short codes (Section 3.1)."""
        operation_and_form = bytes([Operation.CONVEY_CODE, CodeForm.SHORT_CODE])
        if self.short_codes is None:
            for name, digits in {"digits": EXAMPLE_DIGITS, "no-digits": b""}.items():
                body = operation_and_form + digits
                yield self.refused_request(f"convey-{name}", "3.1", body, Fate.NOT_SUPPORTED)
            return
        count = self.short_codes.digits
        good = DIGITS_OF_PI[:count]
        rising = bytes(ord("0") + number % 10 for number in range(count + 1))
        for name, digits in {
            "digits": good,
            "digits-with-zeros-first": b"1".rjust(count, b"0"),
            "digits-in-order-from-0": rising[:count],
        }.items():
            yield self.taken_request(f"convey-{name}", "3.1", ConveyCode(CodeForm.SHORT_CODE, digits))
        for name, digits in {
            "no-digits": b"",
            "a-digit-too-few": good[1:],
            "a-digit-too-many": good + b"0",
            "a-letter-among-the-digits": good[1:] + b"a",
            "the-values-of-the-digits": bytes(digit - ord("0") for digit in good),
            "only-zeros": b"0" * count,
            "only-nines": b"9" * count,
            "digits-in-order-from-1": rising[1:],
            "digits-in-order-down-to-1": bytes(reversed(rising[1:])),
        }.items():
            yield self.refused_request(f"convey-{name}", "3.1", operation_and_form + digits)

    def issued(self) -> Iterator[Vector]:
        """Requests for a code and the response (Section 3.2)."""
        packets = ONE_PACKET if len(self.host_code) < form.MAX_PAYLOAD_LENGTH else THREE_PACKETS
        for name, added in {"issue": b"", "issue-with-an-added-field": ADDED_FIELD}.items():
            yield self.taken_request(name, "3.2", Operation.ISSUE_CODE, added, packets)
        later = with_a_later_field(self.host_code)
        for name, code in {"a-code": self.host_code, "a-code-with-a-later-field": later}.items():
            yield self.response(f"issue-answered-with-{name}", "3.2", Operation.ISSUE_CODE, code, IssuedCode(code))
        for name, code in {
            "nothing": b"",
            "a-code-cut-short": self.host_code[:-1],
            "a-code-with-a-byte-after-it": self.host_code + b"\0",
            "a-code-of-a-later-major-version": of_a_later_major_version(self.host_code),
            "a-code-of-a-new-device": self.device_code,
        }.items():
            yield self.response(f"issue-answered-with-{name}", "3.2", Operation.ISSUE_CODE, code)

    def states(self) -> Iterator[Vector]:
        """Questions about a code and the states (Section 3.3)."""
        for name, code in {"a-code": EXCHANGE, "the-last-exchange": ExchangeId(MAX_UINT32, MAX_UINT32)}.items():
            yield self.taken_request(f"state-of-{name}", "3.3", AskState(code))
        yield self.taken_request("state-with-an-added-field", "3.3", AskState(EXCHANGE), ADDED_FIELD)
        whole = membership.write_body(AskState(EXCHANGE))
        for length in (0, EXCHANGE_ID_LENGTH - 1):
            yield self.refused_request(f"state-with-{length}-bytes-of-its-exchange", "3.3", whole[: 1 + length])
        for state in State:
            name = f"state-{state.name.lower().replace('_', '-')}"
            yield self.response(name, "3.3", Operation.CODE_STATE, bytes([state]), state)
        for value in UNASSIGNED_STATES:
            yield self.response(f"state-{value:#04x}", "3.3", Operation.CODE_STATE, bytes([value]), State.UNKNOWN)
        added = bytes([State.ADMITTED]) + ADDED_FIELD
        yield self.response("state-answered-with-an-added-field", "3.3", Operation.CODE_STATE, added, State.ADMITTED)
        yield self.response("state-answered-with-nothing", "3.3", Operation.CODE_STATE, b"")

    def others(self) -> Iterator[Vector]:
        """Leaving, requests of no operation of the document, errors and a notification."""
        for name, added in {"leave": b"", "leave-with-an-added-field": ADDED_FIELD}.items():
            yield self.taken_request(name, "3.4", Operation.LEAVE, added)
        yield self.response("leave-answered", "3.4", Operation.LEAVE, b"", b"")
        yield self.response("leave-answered-with-a-byte", "3.4", Operation.LEAVE, b"\0")
        yield self.refused_request("request-without-an-operation", "3.5", b"", Fate.NOT_SUPPORTED)
        for value in UNASSIGNED_OPERATIONS:
            name = f"request-of-the-operation-{value:#04x}"
            yield self.refused_request(name, "3", bytes([value]) + self.device_code, Fate.NOT_SUPPORTED)
        for name, code in ERRORS.items():
            message = Error(EXCHANGE, code)
            value, answers = (message, b""), Operation.CONVEY_CODE
            full_name = f"error-{name}-{self.suite:#06x}"
            yield Vector(full_name, "3.5", self.suite, form.write(message), ACCEPT, value, answers)
        news = form.write(Notification(EXCHANGE, bytes([Operation.LEAVE])))
        yield Vector(f"notification-{self.suite:#06x}", "3.5", self.suite, news, Fate.DISCARD)


def messages() -> list[Vector]:
    """Every vector, those of the document first."""
    found = list(example_vectors())
    for suite in EXAMINED_SUITES:
        made = Messages(suite)
        for group in (made.device_codes(), made.digits(), made.issued(), made.states(), made.others()):
            found.extend(group)
    return found


def body_to_json(body: Body) -> Any:
    """A body as the file has it."""
    match body:
        case bytes():
            return body.hex()
        case State():
            return {"state": body.name.lower()}
        case IssuedCode():
            return {"code": body.code.hex()}
        case ConveyCode():
            fields = {"form": body.form.name.lower(), "code": body.code.hex()}
            if body.form == CodeForm.SHORT_CODE:
                fields = {"form": body.form.name.lower(), "digits": body.code.decode("ascii")}
            return {"operation": Operation.CONVEY_CODE.name.lower(), **fields}
        case AskState():
            return {"operation": Operation.CODE_STATE.name.lower(), "code": dataclasses.asdict(body.code)}
        case Operation():
            return {"operation": body.name.lower()}


def message_to_json(value: tuple[Message, Body]) -> dict[str, Any]:
    """An accepted message as the file has it."""
    message, body = value
    fields = {field.name: getattr(message, field.name) for field in dataclasses.fields(message)}
    fields["exchange"] = dataclasses.asdict(message.exchange)
    if "body" in fields:
        fields["body"] = body_to_json(body)
    return {"kind": form.Kind[type(message).__name__.upper()].name.lower(), **fields}


def disagreement(vector: Vector) -> str | None:
    """What the reader does that the vector does not say, or None."""
    try:
        value = membership.read(vector.data, vector.suite, vector.answers or Operation.LEAVE)
    except MembershipError as error:
        if (error.fate, error.section) == (vector.outcome, vector.section):
            return None
        return f"{vector.name}: the reader says {error}"
    return None if value == vector.value else f"{vector.name}: the reader reads {value}"


def entry_of(vector: Vector) -> dict[str, Any]:
    """A vector as the file has it."""
    entry: dict[str, Any] = {"id": vector.name, "section": vector.section, "cipher_suite": vector.suite}
    if vector.answers is not None:
        entry["answers"] = vector.answers.name.lower()
    entry |= {"bytes": vector.data.hex(), "outcome": str(vector.outcome)}
    if vector.value is not None:
        entry["value"] = message_to_json(vector.value)
    return entry


def document() -> str:
    """The text of the file."""
    every = messages()
    wrong = [told for told in map(disagreement, every) if told]
    names = [vector.name for vector in every]
    wrong += [f"{name}: a name of two vectors" for name in sorted({name for name in names if names.count(name) > 1})]
    if wrong:
        raise ValueError("\n".join(wrong))
    content = {"$schema": VECTOR_SCHEMA, "messages": [entry_of(vector) for vector in every]}
    return json.dumps(content, indent=JSON_INDENT, ensure_ascii=True) + "\n"


def main(arguments: list[str] | None = None) -> int:
    """Writes or checks the file; gives the exit status."""
    parser = argparse.ArgumentParser(description="Write the vectors of Membership Request.")
    parser.add_argument("--check", action="store_true", help="fail if the file differs")
    options = parser.parse_args(arguments)
    text = document()
    if not options.check:
        VECTOR_FILE.write_text(text, encoding="utf-8")
        return 0
    if VECTOR_FILE.is_file() and VECTOR_FILE.read_text(encoding="utf-8") == text:
        return 0
    print(f"{VECTOR_FILE.relative_to(ROOT)} differs: run {Path(__file__).name}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
