#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes vectors/application-protocols/messages.json, the vectors of docs/spec/application-protocols.md.

Each vector is the bytes of one message, as the data packets of its transfer carry them, and what a
receiver does with them: takes them, with the value it reads, or does what `outcome` names. The
examples of Appendix A are read from the document itself. The outcome of every other vector is written
here by hand from the text, and the reader in cpb_application_protocols must agree with each one, or
nothing is written.

    python3 tools/make_application_protocol_vectors.py           writes the file
    python3 tools/make_application_protocol_vectors.py --check   fails if it differs from what it would write
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import cpb_application_protocols as protocols
from cpb_application_protocols import (
    DEVICE_DESCRIPTION,
    ECHO,
    MAX_ASKED_PROTOCOLS,
    MAX_DESCRIPTION_TEXT_LENGTH,
    MAX_DIAGNOSTIC_LENGTH,
    MAX_OS_NAME_LENGTH,
    MAX_OS_VERSION_LENGTH,
    MAX_PAYLOAD_LENGTH,
    PRIVATE_USE_FIRST,
    REQUEST_HEADER_LENGTH,
    TRANSFER_RECEIPT,
    DescriptionRequest,
    DeviceDescription,
    Error,
    ExchangeId,
    Fate,
    Kind,
    Notification,
    ProtocolEntry,
    Receipt,
    Request,
    Response,
    TransferName,
)

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = ROOT / "docs" / "spec" / "application-protocols.md"
VECTOR_FILE = ROOT / "vectors" / "application-protocols" / "messages.json"
VECTOR_SCHEMA = "../application-protocols-schema.json"
JSON_INDENT = 1
ACCEPT = "accept"

# The devices of every vector are those of Appendix A.
REQUESTER_BOOT_COUNT = 7
RESPONDER_BOOT_COUNT = 3
GROUP_STATE_NUMBER = 12
TRANSFER_NUMBER = 5
EXCHANGE_NUMBER = 42
EXCHANGE = ExchangeId(REQUESTER_BOOT_COUNT, EXCHANGE_NUMBER)
ONE_PACKET = 1
# A private protocol that uses the form, whose bodies the reader leaves as they are.
PRIVATE_PROTOCOL = 0xF001
PRIVATE_NAME = "com.example.lamp"
ECHO_DATA = bytes.fromhex("cafe")
MAX_UINT32 = 0xFFFF_FFFF
MAX_UINT16 = 0xFFFF
LONGEST_NAME = 0xFF
ADDED_FIELD = b"\x00\x01\x02"
BUSY = 0x0005
UNASSIGNED_CODE = 0x000A
PROTOCOL_SPECIFIC_FIRST = 0x8000
UNASSIGNED_KINDS = (0x00, 0x05, 0xFF)
UNDEFINED_RECEIPTS = (0x00, 0x04, 0xFF)
NAME = TransferName(REQUESTER_BOOT_COUNT, GROUP_STATE_NUMBER, TRANSFER_NUMBER)
# Values of the registry Appearance Values: the desk light of A.2, a value with no subcategory assigned and one
# of a category that is not assigned either.
DESK_LIGHT = 0x0585
UNASSIGNED_APPEARANCES = (0x00BF, 0xFFFF)
# The appearance, the name and the version of an operating system, none of them stated.
NOTHING_STATED = "0000 00 00"
# Every character a name of an operating system can have, and those beside them in ASCII among others it cannot.
OS_NAME_CHARACTERS = "abcdefghijklmnopqrstuvwxyz0123456789._-"
OTHER_CHARACTERS = "\0 ,/:@AZ[^`{\x7f"
ONE_ENTRY = DeviceDescription(protocols=(ProtocolEntry(ECHO, ONE_PACKET),))

# The sections of Appendix A, each with the protocol of its messages.
EXAMPLES = {"A.1": ECHO, "A.2": DEVICE_DESCRIPTION, "A.3": TRANSFER_RECEIPT, "A.4": PRIVATE_PROTOCOL}
EXAMPLE_SECTION = re.compile(r"^### (A\.\d+)\. .*?^```text\n(.*?)^```", re.MULTILINE | re.DOTALL)
EXAMPLE_MESSAGE = re.compile(r"^(\w+):([0-9a-f\s]+)", re.MULTILINE)


@dataclasses.dataclass(frozen=True)
class Vector:
    """The bytes of one message of a protocol and what a receiver does with them."""

    name: str
    section: str
    protocol: int
    data: bytes
    outcome: str
    message: protocols.Message | None = None


def examples() -> dict[tuple[str, str], bytes]:
    """The messages of Appendix A by their section and name, out of the document."""
    found = {}
    for section, block in EXAMPLE_SECTION.findall(DOCUMENT.read_text(encoding="utf-8")):
        for name, digits in EXAMPLE_MESSAGE.findall(block):
            found[section, name] = bytes.fromhex("".join(digits.split()))
    return found


def example_values() -> dict[tuple[str, str], protocols.Message]:
    """What Appendix A says in words of each of its messages."""

    def exchange(number: int) -> ExchangeId:
        return ExchangeId(REQUESTER_BOOT_COUNT, number)

    def request(number: int, body: protocols.Body) -> Request:
        return Request(exchange(number), RESPONDER_BOOT_COUNT, ONE_PACKET, body)

    echo, description, receipt, error = EXCHANGE_NUMBER, 44, 43, 46
    lamp_length = 4
    device = DeviceDescription(
        manufacturer="Example",
        model="Lamp 2",
        protocols=(
            ProtocolEntry(ECHO, ONE_PACKET),
            ProtocolEntry(DEVICE_DESCRIPTION, ONE_PACKET),
            ProtocolEntry(PRIVATE_PROTOCOL, lamp_length, PRIVATE_NAME),
        ),
        appearance=DESK_LIGHT,
        os_name="linux",
        os_version="6.12",
    )
    return {
        ("A.1", "request"): request(echo, ECHO_DATA),
        ("A.1", "response"): Response(exchange(echo), ECHO_DATA),
        ("A.2", "request"): request(description, DescriptionRequest()),
        ("A.2", "response"): Response(exchange(description), device),
        ("A.3", "request"): request(receipt, NAME),
        ("A.3", "response"): Response(exchange(receipt), Receipt.COMPLETE),
        ("A.4", "error"): Error(exchange(error), BUSY),
    }


def example_vectors() -> Iterator[Vector]:
    """The vectors of Appendix A."""
    values = example_values()
    for (section, name), data in examples().items():
        yield Vector(
            f"example-{section.lower()}-{name}", section, EXAMPLES[section], data, ACCEPT, values[section, name]
        )


def request_of(body: protocols.Body, max_response_length: int = ONE_PACKET) -> Request:
    """A request in the exchange of the vectors."""
    return Request(EXCHANGE, RESPONDER_BOOT_COUNT, max_response_length, body)


def written(name: str, section: str, protocol: int, message: protocols.Message, added: bytes = b"") -> Vector:
    """A message a receiver takes, with bytes a later version added after its fields."""
    return Vector(name, section, protocol, protocols.write(message) + added, ACCEPT, message)


def form_vectors() -> Iterator[Vector]:
    """Messages of the form Request and Response (Section 3)."""
    longest = bytes(MAX_PAYLOAD_LENGTH - REQUEST_HEADER_LENGTH)
    private = PRIVATE_PROTOCOL
    yield written("request-without-a-body", "3.1", private, request_of(b""))
    yield written("request-that-fills-its-packet", "3.2", private, request_of(longest))
    yield written("request-of-two-packets", "3.2", private, request_of(longest + ADDED_FIELD))
    yield written(
        "request-with-the-greatest-numbers",
        "3.1",
        private,
        Request(ExchangeId(MAX_UINT32, MAX_UINT32), MAX_UINT32, MAX_UINT32, b""),
    )
    yield written("response-without-a-body", "3.1", private, Response(EXCHANGE, b""))
    yield written("notification-without-a-body", "3.1", private, Notification(EXCHANGE, b""))
    yield written("notification-with-a-body", "3.1", private, Notification(EXCHANGE, ECHO_DATA))
    yield written("error-with-a-diagnostic", "3.9", private, Error(EXCHANGE, BUSY, "no room"))
    yield written(
        "error-with-the-longest-diagnostic", "3.9", private, Error(EXCHANGE, BUSY, "d" * MAX_DIAGNOSTIC_LENGTH)
    )
    yield written("error-with-a-code-that-is-not-assigned", "3.9", private, Error(EXCHANGE, UNASSIGNED_CODE))
    yield written("error-of-the-protocol", "3.9", private, Error(EXCHANGE, PROTOCOL_SPECIFIC_FIRST))
    ignored = Error(EXCHANGE, BUSY, None)
    plain = protocols.write(Error(EXCHANGE, BUSY))
    too_long = b"d" * (MAX_DIAGNOSTIC_LENGTH + 1)
    yield Vector("error-with-a-diagnostic-too-long", "3.9", private, plain + too_long, ACCEPT, ignored)
    yield Vector("error-with-a-diagnostic-not-utf-8", "3.9", private, plain + b"\xff", ACCEPT, ignored)
    for left in (0, 1):
        data = plain[: len(plain) - protocols.UINT16.size + left]
        yield Vector(f"error-with-{left}-bytes-of-its-code", "3.1", private, data, Fate.NOT_UNDERSTOOD)


def discarded_vectors() -> Iterator[Vector]:
    """Messages a receiver discards without an answer (Sections 3.2, 3.6 and 3.8)."""
    request = protocols.write(request_of(ECHO_DATA))
    for length in range(protocols.EXCHANGE_HEADER_LENGTH):
        yield Vector(f"message-of-{length}-bytes", "3.2", ECHO, request[:length], Fate.DISCARD)
    for kind in UNASSIGNED_KINDS:
        yield Vector(f"message-of-the-kind-{kind:#04x}", "3.2", ECHO, bytes([kind]) + request[1:], Fate.DISCARD)
    for length in (protocols.EXCHANGE_HEADER_LENGTH, REQUEST_HEADER_LENGTH - 1):
        yield Vector(f"request-of-{length}-bytes", "3.6", ECHO, request[:length], Fate.DISCARD)
    takes_nothing = protocols.write(request_of(ECHO_DATA, max_response_length=0))
    yield Vector("request-that-takes-no-response", "3.6", ECHO, takes_nothing, Fate.DISCARD)
    news = protocols.write(Notification(EXCHANGE, b"\x01"))
    yield Vector("notification-of-echo", "3.8", ECHO, news, Fate.DISCARD)
    yield Vector("notification-of-transfer-receipt", "3.8", TRANSFER_RECEIPT, news, Fate.DISCARD)


def descriptions_of_the_system() -> dict[str, DeviceDescription]:
    """Descriptions that state some of the last three fields and take any appearance (Section 5.1)."""
    stated = {
        "with-the-other-characters-of-an-os-name": DeviceDescription(os_name=OS_NAME_CHARACTERS[MAX_OS_NAME_LENGTH:]),
        "with-an-os-version-alone": DeviceDescription(os_version="24.04 LTS"),
        "with-an-appearance-alone": DeviceDescription(appearance=DESK_LIGHT),
    }
    for value in UNASSIGNED_APPEARANCES:
        stated[f"with-the-appearance-{value:#06x}"] = DeviceDescription(appearance=value)
    return stated


def body_vectors() -> Iterator[Vector]:
    """Bodies of Echo, Device Description and Transfer Receipt that a receiver takes (Sections 4 to 6)."""
    longest_data = bytes(index % (LONGEST_NAME + 1) for index in range(MAX_PAYLOAD_LENGTH - REQUEST_HEADER_LENGTH))
    yield written("echo-without-data", "4", ECHO, request_of(b""))
    yield written("echo-of-the-longest-data", "4", ECHO, request_of(longest_data))
    yield written("echo-response-of-the-longest-data", "4", ECHO, Response(EXCHANGE, longest_data))

    description = DEVICE_DESCRIPTION
    some = DescriptionRequest((PRIVATE_PROTOCOL, ECHO, PRIVATE_PROTOCOL))
    yield written("description-asked-about-some-out-of-order", "5.1", description, request_of(some))
    yield written(
        "description-asked-about-the-most-protocols",
        "5.1",
        description,
        request_of(DescriptionRequest(tuple(range(1, MAX_ASKED_PROTOCOLS + 1)))),
    )
    yield written("description-request-with-an-added-field", "2.3", description, request_of(some), ADDED_FIELD)
    text = "x" * MAX_DESCRIPTION_TEXT_LENGTH
    edge = DeviceDescription(
        text,
        "\u043b\u0430\u043c\u043f\u0430",
        text,
        (
            ProtocolEntry(0, 0),
            ProtocolEntry(PRIVATE_USE_FIRST - 1, MAX_UINT32),
            ProtocolEntry(PRIVATE_USE_FIRST, 0, "x"),
            ProtocolEntry(MAX_UINT16, 1, "n" * LONGEST_NAME),
        ),
        DESK_LIGHT,
        OS_NAME_CHARACTERS[:MAX_OS_NAME_LENGTH],
        "\u043b" * (MAX_OS_VERSION_LENGTH // len("\u043b".encode())),
    )
    yield written("description-of-nothing", "5.1", description, Response(EXCHANGE, DeviceDescription()))
    yield written("description-at-the-edges-of-its-rules", "5.1", description, Response(EXCHANGE, edge))
    for name, stated in descriptions_of_the_system().items():
        yield written(f"description-{name}", "5.1", description, Response(EXCHANGE, stated))
    yield written("description-as-a-notification", "5.2", description, Notification(EXCHANGE, ONE_ENTRY))
    yield written("description-with-an-added-field", "2.3", description, Response(EXCHANGE, ONE_ENTRY), ADDED_FIELD)

    for receipt in Receipt:
        name = f"receipt-{receipt.name.lower()}"
        yield written(name, "6.1", TRANSFER_RECEIPT, Response(EXCHANGE, receipt))
    unknown = Response(EXCHANGE, Receipt.UNKNOWN)
    header = protocols.write(Response(EXCHANGE, b""))
    for value in UNDEFINED_RECEIPTS:
        name = f"receipt-of-the-value-{value:#04x}"
        yield Vector(name, "6.1", TRANSFER_RECEIPT, header + bytes([value]), ACCEPT, unknown)
    yield written(
        "receipt-with-an-added-field", "2.3", TRANSFER_RECEIPT, Response(EXCHANGE, Receipt.COMPLETE), ADDED_FIELD
    )
    yield written("receipt-request-with-an-added-field", "2.3", TRANSFER_RECEIPT, request_of(NAME), ADDED_FIELD)


def malformed_request_vectors() -> Iterator[Vector]:
    """Requests whose body breaks its structure: the responder answers malformed_request (Section 3.6, line 9)."""
    bodies = {
        "description-request-without-a-list": ("5.1", DEVICE_DESCRIPTION, ""),
        "description-request-cut-short": ("5.1", DEVICE_DESCRIPTION, "04 0001"),
        "description-request-with-half-a-number": ("5.1", DEVICE_DESCRIPTION, "03 0001 00"),
        "receipt-request-without-a-name": ("6.1", TRANSFER_RECEIPT, ""),
        "receipt-request-cut-short": ("6.1", TRANSFER_RECEIPT, "00000007 0000000c 000000"),
    }
    header = protocols.write(request_of(b""))
    for name, (section, protocol, digits) in bodies.items():
        yield Vector(name, section, protocol, header + bytes.fromhex(digits), Fate.MALFORMED_REQUEST)


def malformed_descriptions() -> dict[str, bytes]:
    """Descriptions that break Section 5.1, each in one way."""

    def described(*entries: str, after: str = NOTHING_STATED) -> bytes:
        data = bytes.fromhex("".join(entries))
        return bytes(3) + protocols.UINT16.pack(len(data)) + data + bytes.fromhex(after)

    echo, receipt = "0001 00000001 00", "0003 00000001 00"
    lamp = "f001 00000004 10 636f6d2e6578616d706c652e6c616d70"
    too_long = (b"x" * (MAX_OS_NAME_LENGTH + 1)).hex()
    long_text = bytes([MAX_DESCRIPTION_TEXT_LENGTH + 1]) + b"x" * (MAX_DESCRIPTION_TEXT_LENGTH + 1)
    return {
        "without-a-byte": b"",
        "with-a-text-cut-short": bytes.fromhex("07 4578"),
        "with-a-text-too-long": long_text + bytes(4) + bytes.fromhex(NOTHING_STATED),
        "with-a-text-not-utf-8": bytes.fromhex("01 ff 00 00 0000" + NOTHING_STATED),
        "without-a-list": bytes(3),
        "with-half-the-length-of-its-list": bytes(4),
        "with-a-list-cut-short": described(lamp, after="")[:-1],
        "with-a-list-that-ends-inside-an-entry": described("0001 000000"),
        "with-an-entry-without-a-name-field": described("0001 00000001"),
        "with-a-name-beyond-its-list": described(lamp.replace(" 10 ", " 11 "), after="78" + NOTHING_STATED),
        "with-a-repeated-number": described(echo, echo),
        "with-decreasing-numbers": described(receipt, echo),
        "with-a-private-number-without-a-name": described("f000 00000001 00"),
        "with-the-last-private-number-without-a-name": described("ffff 00000001 00"),
        "with-a-name-for-a-public-number": described("efff 00000001 01 78"),
        "with-a-space-in-a-name": described("f001 00000001 03 612062"),
        "with-an-underscore-in-a-name": described("f001 00000001 03 615f62"),
        "with-a-name-not-ascii": described("f001 00000001 02 c3a4"),
        "without-an-appearance": described(echo, after=""),
        "with-half-an-appearance": described(echo, after="05"),
        "without-an-os-name": described(echo, after="0585"),
        "with-an-os-name-cut-short": described(echo, after="0585 05 6c696e75"),
        "without-an-os-version": described(echo, after="0585 05 6c696e7578"),
        "with-an-os-version-cut-short": described(echo, after="0585 05 6c696e7578 04 362e31"),
        "with-an-os-name-too-long": described(echo, after=f"0585 21 {too_long} 00"),
        "with-an-os-version-too-long": described(echo, after=f"0585 00 21 {too_long}"),
        "with-an-os-name-not-ascii": described(echo, after="0585 02 c3a4 00"),
        "with-an-os-name-not-utf-8": described(echo, after="0585 01 ff 00"),
        "with-an-os-version-not-utf-8": described(echo, after="0585 00 01 ff"),
        **{
            f"with-the-character-{ord(character):#04x}-in-an-os-name": described(
                echo, after=f"0585 03 61{ord(character):02x}62 00"
            )
            for character in OTHER_CHARACTERS
        },
    }


def malformed_answer_vectors() -> Iterator[Vector]:
    """Responses that are not understood (Section 3.5), and notifications that are discarded."""
    response = protocols.write(Response(EXCHANGE, b""))
    notification = protocols.write(Notification(EXCHANGE, b""))
    for name, body in malformed_descriptions().items():
        yield Vector(f"description-{name}", "5.1", DEVICE_DESCRIPTION, response + body, Fate.NOT_UNDERSTOOD)
        yield Vector(f"unasked-description-{name}", "5.1", DEVICE_DESCRIPTION, notification + body, Fate.DISCARD)
    yield Vector("receipt-without-a-value", "6.1", TRANSFER_RECEIPT, response, Fate.NOT_UNDERSTOOD)


def vectors() -> list[Vector]:
    """Every vector, those of the document first."""
    groups = (
        example_vectors(),
        form_vectors(),
        body_vectors(),
        discarded_vectors(),
        malformed_request_vectors(),
        malformed_answer_vectors(),
    )
    return [vector for group in groups for vector in group]


def body_to_json(body: protocols.Body) -> Any:
    """A body as the file has it: hexadecimal for bytes, a name for a receipt, fields for the others."""
    match body:
        case bytes():
            return body.hex()
        case Receipt():
            return body.name.lower()
        case _:
            return dataclasses.asdict(body)


def to_json(message: protocols.Message) -> dict[str, Any]:
    """The value of an accepted message as the file has it."""
    fields = {field.name: getattr(message, field.name) for field in dataclasses.fields(message)}
    fields["exchange"] = dataclasses.asdict(message.exchange)
    if "body" in fields:
        fields["body"] = body_to_json(fields["body"])
    return {"kind": Kind[type(message).__name__.upper()].name.lower(), **fields}


def disagreement(vector: Vector) -> str | None:
    """What the reader does that the vector does not say, or None."""
    try:
        message = protocols.read(vector.protocol, vector.data)
    except protocols.MessageError as error:
        if (error.fate, error.section) == (vector.outcome, vector.section):
            return None
        return f"{vector.name}: the reader says {error}"
    if message != vector.message:
        return f"{vector.name}: the reader reads {message}"
    return None


def document() -> str:
    """The text of the file."""
    every = vectors()
    wrong = [text for text in map(disagreement, every) if text]
    names = [vector.name for vector in every]
    wrong += [f"{name}: a name of two vectors" for name in sorted({name for name in names if names.count(name) > 1})]
    if wrong:
        raise ValueError("\n".join(wrong))
    entries = []
    for vector in every:
        entry: dict[str, Any] = {
            "id": vector.name,
            "section": vector.section,
            "application_protocol": vector.protocol,
            "bytes": vector.data.hex(),
            "outcome": str(vector.outcome),
        }
        if vector.message is not None:
            entry["value"] = to_json(vector.message)
        entries.append(entry)
    content = {"$schema": VECTOR_SCHEMA, "vectors": entries}
    return json.dumps(content, indent=JSON_INDENT, ensure_ascii=True) + "\n"


def main(arguments: list[str] | None = None) -> int:
    """Writes or checks the file; gives the exit status."""
    parser = argparse.ArgumentParser(description="Write the vectors of the application protocols.")
    parser.add_argument("--check", action="store_true", help="fail if the file differs")
    options = parser.parse_args(arguments)
    text = document()
    if not options.check:
        VECTOR_FILE.parent.mkdir(parents=True, exist_ok=True)
        VECTOR_FILE.write_text(text, encoding="utf-8")
        return 0
    if VECTOR_FILE.is_file() and VECTOR_FILE.read_text(encoding="utf-8") == text:
        return 0
    print(f"{VECTOR_FILE.relative_to(ROOT)} differs: run {Path(__file__).name}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
