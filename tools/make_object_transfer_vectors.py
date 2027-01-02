#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes vectors/application-protocols/object-transfer.json, the vectors of docs/spec/object-transfer.md.

The file has three lists: messages of the protocol and what a receiver does with each, application data and
whether they are malformed, and the object hash of a few contents in every cipher suite, which tools/cpb_crypto
computes. The examples of Appendix A are read from the document itself. The outcome of every other vector is
written here by hand from the text, and the reader in cpb_object_transfer must agree with each one, or nothing
is written.

    python3 tools/make_object_transfer_vectors.py           writes the file
    python3 tools/make_object_transfer_vectors.py --check   fails if it differs from what it would write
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

import cpb_application_protocols as form
import cpb_object_transfer as transfer
from cpb_application_protocols import Error, ExchangeId, Message, Notification, Request, Response
from cpb_crypto import suites
from cpb_object_transfer import (
    NSALT,
    Answer,
    ApplicationData,
    Body,
    Code,
    Ended,
    Entry,
    Fate,
    ObjectError,
    Offer,
    Operation,
    Range,
    Read,
    Result,
)

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = ROOT / "docs" / "spec" / "object-transfer.md"
VECTOR_FILE = ROOT / "vectors" / "application-protocols" / "object-transfer.json"
VECTOR_SCHEMA = "../object-transfer-schema.json"
JSON_INDENT = 1
ACCEPT = "accept"

# The devices, the exchanges and the object of Appendix A.
REQUESTER_BOOT_COUNT = 7
RESPONDER_BOOT_COUNT = 3
FIRST_EXCHANGE = 50
ONE_PACKET = 1
CONTENT = b"Hello from the lamp.\n"
NAME = "hello.txt"
MEDIA_TYPE = "text/plain"
OFFSET = 6
ONE_PACKET_RANGE = 1007
LAMP_ENTRY = Entry("com.example.lamp", b"\x02")
CHAT_ENTRY = Entry("org.example.chat", b"en")
SALT = bytes(range(NSALT))
EXCHANGE = ExchangeId(REQUESTER_BOOT_COUNT, FIRST_EXCHANGE + 10)
MAX_UINT64 = 0xFFFF_FFFF_FFFF_FFFF
MAX_UINT32 = 0xFFFF_FFFF
LONGEST_TEXT = 0xFF
BYTE_VALUES = 0x100
UINT64_AND_LENGTH = transfer.UINT64.size + form.UINT32.size
ADDED_FIELD = b"\x00\x01\x02"
NOT_UTF_8 = b"lamp\xc3"
UNASSIGNED_OPERATIONS = (0x00, 0x04, 0xFF)
UNASSIGNED_ANSWERS = (0x00, 0x05, 0xFF)
UNASSIGNED_RESULTS = (0x00, 0x04, 0xFF)
# The cipher suites whose hashes have 32 and 48 bytes, for the messages that carry one.
HASHING_SUITES = (suites.SUITE_0X0001, suites.SUITE_0X0004)
# Contents that a hash function takes in no block, in one, and in several.
LONG_CONTENT = bytes(range(BYTE_VALUES)) * 9

# The sections of Appendix A with their fields, and the object before them.
EXAMPLE_SECTION = re.compile(r"^### (A\.\d+)\. .*?^```text\n(.*?)^```", re.MULTILINE | re.DOTALL)
EXAMPLE_FIELD = re.compile(r"^(\w+):((?:\s+[0-9a-f]+\b)+)", re.MULTILINE)
CONTENT_FIELDS = re.compile(r"^content: +([0-9a-f]+)\nobject hash: +([0-9a-f]+)$", re.MULTILINE)
DATA_SECTION = "A.5"


@dataclasses.dataclass(frozen=True)
class Vector:
    """The bytes of one message, the request it answers if it is a response, and what a receiver does with it."""

    name: str
    section: str
    hash_length: int
    data: bytes
    outcome: str
    value: tuple[Message, Body] | None = None
    answers: Body = b""


@dataclasses.dataclass(frozen=True)
class DataVector:
    """Application data and whether they are malformed."""

    name: str
    section: str
    data: bytes
    outcome: str
    value: ApplicationData | None = None


def digest(suite: int, content: bytes) -> bytes:
    """The object hash of a content in a cipher suite (Section 2.3)."""
    return suites.SUITES[suite].hash_function.digest(content)


def examples() -> dict[tuple[str, str], bytes]:
    """The fields of Appendix A by their section and name, out of the document."""
    found = {}
    for section, block in EXAMPLE_SECTION.findall(DOCUMENT.read_text(encoding="utf-8")):
        for name, digits in EXAMPLE_FIELD.findall(block):
            found[section, name] = bytes.fromhex("".join(digits.split()))
    return found


def request_in(number: int) -> Request:
    """A request of Appendix A without its body."""
    return Request(ExchangeId(REQUESTER_BOOT_COUNT, number), RESPONDER_BOOT_COUNT, ONE_PACKET, b"")


def example_values() -> dict[tuple[str, str], tuple[Message, Body]]:
    """What Appendix A says in words of each of its messages."""
    content = digest(suites.SUITE_0X0001, CONTENT)
    bodies: dict[str, tuple[Body, Body]] = {
        "A.1": (Offer(content, len(CONTENT), NAME, MEDIA_TYPE), Answer.NOTED),
        "A.2": (Read(content, OFFSET, ONE_PACKET_RANGE), Range(len(CONTENT), CONTENT[OFFSET:])),
        "A.3": (Ended(content, Result.STORED), b""),
    }
    values: dict[tuple[str, str], tuple[Message, Body]] = {}
    for number, (section, (asked, answered)) in enumerate(bodies.items(), FIRST_EXCHANGE):
        request = request_in(number)
        values[section, "request"] = (request, asked)
        values[section, "response"] = (Response(request.exchange, b""), answered)
    refused = request_in(FIRST_EXCHANGE + len(bodies)).exchange
    values["A.4", "error"] = (Error(refused, Code.OBJECT_NOT_AVAILABLE), b"")
    return values


def example_vectors() -> Iterator[Vector]:
    """The vectors of the messages of Appendix A."""
    values, length = example_values(), suites.SUITES[suites.SUITE_0X0001].hash_function.output_length
    for (section, name), data in examples().items():
        if (section, name) in values:
            answers = values[section, "request"][1] if name == "response" else b""
            value = values[section, name]
            yield Vector(f"example-{section.lower()}-{name}", section, length, data, ACCEPT, value, answers)


class Messages:
    """The vectors of messages for the hash of one cipher suite."""

    def __init__(self, suite: int) -> None:
        self.content = digest(suite, CONTENT)
        self.nothing = digest(suite, b"")
        self.length = len(self.content)

    def taken_request(self, name: str, section: str, body: Body, added: bytes = b"") -> Vector:
        """A request a receiver takes, with bytes a later version added after its fields."""
        message = dataclasses.replace(request_in(FIRST_EXCHANGE), exchange=EXCHANGE)
        data = transfer.write(message, body) + added
        return Vector(f"{name}-{self.length}", section, self.length, data, ACCEPT, (message, body))

    def refused_request(self, name: str, section: str, data: bytes, fate: Fate) -> Vector:
        """A request whose body is `data`, which a responder does not take."""
        message = dataclasses.replace(request_in(FIRST_EXCHANGE), exchange=EXCHANGE)
        return Vector(f"{name}-{self.length}", section, self.length, form.write(message) + data, fate)

    def response(
        self, name: str, section: str, asked: Body, data: bytes, body: Body | None = None, fate: str = ACCEPT
    ) -> Vector:
        """A response whose body is `data`, read as `body`."""
        message = Response(EXCHANGE, b"")
        value = None if body is None else (message, body)
        return Vector(f"{name}-{self.length}", section, self.length, form.write(message) + data, fate, value, asked)

    def offers(self) -> Iterator[Vector]:
        """Offers and their answers (Section 3.1)."""
        longest = "n" * LONGEST_TEXT
        lamp = Offer(self.content, len(CONTENT), NAME, MEDIA_TYPE)
        yield self.taken_request("offer-without-a-name-and-a-type", "3.1", Offer(self.nothing, 0))
        edge = Offer(self.content, MAX_UINT64, longest, "t" * LONGEST_TEXT)
        yield self.taken_request("offer-at-the-edges-of-its-fields", "3.1", edge)
        other = Offer(self.content, len(CONTENT), "\u043b\u0430\u043c\u043f\u0430.txt")
        yield self.taken_request("offer-with-a-name-in-other-letters", "3.1", other)
        yield self.taken_request("offer-with-an-added-field", "3", lamp, ADDED_FIELD)
        data = transfer.write_body(lamp)
        for name, length in {
            "without-its-type": len(data) - len(MEDIA_TYPE) - 1,
            "with-a-type-cut-short": len(data) - 1,
            "without-its-name": 1 + self.length + transfer.UINT64.size,
            "with-half-a-length": 1 + self.length + 4,
            "with-a-hash-cut-short": self.length,
            "without-fields": 1,
        }.items():
            yield self.refused_request(f"offer-{name}", "3.1", data[:length], Fate.MALFORMED_REQUEST)
        fields = data[: 1 + self.length + transfer.UINT64.size]
        for name, texts in {
            "with-a-name-not-in-utf-8": form.write_short_string(NOT_UTF_8) + form.write_short_string(b""),
            "with-a-type-not-in-ascii": form.write_short_string(b"lamp") + form.write_short_string("\u00e9".encode()),
        }.items():
            yield self.refused_request(f"offer-{name}", "3.1", fields + texts, Fate.MALFORMED_REQUEST)
        for answer in Answer:
            name = f"offer-answered-{answer.name.lower().replace('_', '-')}"
            yield self.response(name, "3.1", lamp, bytes([answer]), answer)
        for value in UNASSIGNED_ANSWERS:
            yield self.response(f"offer-answered-{value:#04x}", "3.1", lamp, bytes([value]), Answer.NOTED)
        declined = bytes([Answer.DECLINED]) + ADDED_FIELD
        yield self.response("offer-answered-with-an-added-field", "3", lamp, declined, Answer.DECLINED)
        yield self.response("offer-answered-with-nothing", "3.1", lamp, b"", fate=Fate.NOT_UNDERSTOOD)

    def reads(self) -> Iterator[Vector]:
        """Reads and their ranges (Section 3.2)."""
        whole = Read(self.content, 0, len(CONTENT))
        yield self.taken_request("read-of-one-byte", "3.2", Read(self.content, 0, 1))
        edge = Read(self.content, MAX_UINT64, MAX_UINT32)
        yield self.taken_request("read-whose-end-is-above-uint64", "3.2", edge)
        yield self.taken_request("read-with-an-added-field", "3", whole, ADDED_FIELD)
        no_bytes = transfer.write_body(Read(self.content, 0, 0))
        yield self.refused_request("read-of-no-bytes", "4", no_bytes, Fate.MALFORMED_REQUEST)
        data = transfer.write_body(whole)
        for name, length in {"with-half-a-length": len(data) - 2, "without-an-offset": 1 + self.length}.items():
            yield self.refused_request(f"read-{name}", "3.2", data[:length], Fate.MALFORMED_REQUEST)
        # Each response to a read: what was asked for, the length it states and its data.
        size = len(CONTENT)
        some = Read(self.content, OFFSET, 10)
        taken = {
            "the-whole-object": (whole, size, CONTENT),
            "one-byte-of-more": (whole, size, CONTENT[:1]),
            "as-many-bytes-as-asked-for": (some, size, CONTENT[OFFSET : OFFSET + some.length]),
            "the-last-byte": (Read(self.content, size - 1, MAX_UINT32), size, CONTENT[-1:]),
            "nothing-at-the-end": (Read(self.content, size, 1), size, b""),
            "an-object-of-no-bytes": (Read(self.nothing, 0, 1), 0, b""),
        }
        for name, (asked, length, given) in taken.items():
            body = Range(length, given)
            yield self.response(f"range-with-{name}", "3.2", asked, transfer.write_body(body), body)
        refused = {
            "a-byte-more-than-asked-for": (some, size, CONTENT[OFFSET : OFFSET + some.length + 1]),
            "a-byte-beyond-the-end": (Read(self.content, OFFSET, ONE_PACKET_RANGE), size, CONTENT[OFFSET:] + b"\0"),
            "a-byte-of-an-object-of-no-bytes": (Read(self.nothing, 0, 1), 0, b"\0"),
            "nothing-before-the-end": (whole, size, b""),
            "a-length-below-its-offset": (some, OFFSET - 1, b""),
        }
        for name, (asked, length, given) in refused.items():
            body = transfer.write_body(Range(length, given))
            yield self.response(f"range-with-{name}", "3.2", asked, body, fate=Fate.NOT_UNDERSTOOD)
        for length in (0, transfer.UINT64.size - 1):
            name = f"range-with-{length}-bytes-of-its-length"
            yield self.response(name, "3.2", whole, bytes(length), fate=Fate.NOT_UNDERSTOOD)

    def results(self) -> Iterator[Vector]:
        """Results and their responses (Section 3.3)."""
        for result in Result:
            yield self.taken_request(f"result-{result.name.lower()}", "3.3", Ended(self.content, result))
        stored = Ended(self.content, Result.STORED)
        data = transfer.write_body(stored)
        for value in UNASSIGNED_RESULTS:
            taken = self.taken_request(f"result-{value:#04x}", "3.3", Ended(self.content, Result.ABANDONED))
            yield dataclasses.replace(taken, data=taken.data[:-1] + bytes([value]))
        yield self.taken_request("result-with-an-added-field", "3", stored, ADDED_FIELD)
        yield self.refused_request("result-without-its-value", "3.3", data[:-1], Fate.MALFORMED_REQUEST)
        yield self.response("result-answered-with-a-byte", "3.3", stored, b"\0", fate=Fate.NOT_UNDERSTOOD)

    def others(self) -> Iterator[Vector]:
        """Requests of no operation of the document, errors of the protocol and a notification."""
        yield self.refused_request("request-without-an-operation", "3", b"", Fate.MALFORMED_REQUEST)
        fields = self.content + bytes(UINT64_AND_LENGTH)
        for operation in UNASSIGNED_OPERATIONS:
            name = f"request-of-the-operation-{operation:#04x}"
            yield self.refused_request(name, "3", bytes([operation]) + fields, Fate.NOT_SUPPORTED)
        for code in Code:
            message = Error(EXCHANGE, code)
            name = f"error-{code.name.lower().replace('_', '-')}-{self.length}"
            asked = Read(self.content, 0, len(CONTENT))
            yield Vector(name, "3.4", self.length, form.write(message), ACCEPT, (message, b""), asked)
        news = form.write(Notification(EXCHANGE, bytes([Operation.READ]) + fields))
        yield Vector(f"notification-{self.length}", "3.4", self.length, news, Fate.DISCARD)


def messages() -> list[Vector]:
    """Every vector of a message, those of the document first."""
    found = list(example_vectors())
    for suite in HASHING_SUITES:
        made = Messages(suite)
        for group in (made.offers(), made.reads(), made.results(), made.others()):
            found.extend(group)
    return found


def example_data() -> ApplicationData:
    """What Section A.5 says in words of its application data."""
    return ApplicationData(SALT, (LAMP_ENTRY, CHAT_ENTRY))


def application_data() -> list[DataVector]:
    """Every vector of application data (Section 6.1)."""
    fields = examples()
    example = fields[DATA_SECTION, "salt"] + fields[DATA_SECTION, "entries"]
    found = [DataVector("example-a.5", DATA_SECTION, example, ACCEPT, example_data())]
    taken = {
        "without-entries": (),
        "with-an-entry-without-a-value": (Entry("com.example.lamp", b""),),
        "with-a-name-before-a-longer-one": (Entry("com.example", b"\1"), LAMP_ENTRY),
        "with-capital-letters-first": (Entry("com.Example.lamp", b"\1"), LAMP_ENTRY),
        "with-a-hyphen-before-a-period": (Entry("com.example-lamp", b"\1"), LAMP_ENTRY),
        "with-a-name-of-one-letter": (Entry("a", b"\1"),),
        "with-the-longest-name": (Entry("com." + "n" * (LONGEST_TEXT - len("com.")), b"\1"),),
    }
    for name, entries in taken.items():
        data = ApplicationData(SALT, entries)
        found.append(DataVector(name, "6.1", transfer.write_application_data(data), ACCEPT, data))
    malformed = {
        "without-a-byte": b"",
        "with-a-salt-cut-short": example[: NSALT - 1],
        "without-a-list": example[:NSALT],
        "with-half-the-length-of-its-list": example[: NSALT + 1],
        "with-a-list-cut-short": example[:-1],
        "with-a-byte-after-the-entries": example + b"\0",
        "in-another-order": written(CHAT_ENTRY, LAMP_ENTRY),
        "with-two-entries-of-one-name": written(LAMP_ENTRY, Entry(LAMP_ENTRY.name, b"\3")),
        "with-one-entry-twice": written(LAMP_ENTRY, LAMP_ENTRY),
        "with-a-longer-name-first": written(LAMP_ENTRY, Entry("com.example", b"")),
        "with-an-entry-without-a-name": SALT + bytes.fromhex("0004 00 0001 02"),
        "with-a-space-in-a-name": written(Entry("com example", b"\2")),
        "with-an-underscore-in-a-name": written(Entry("com.example_lamp", b"\2")),
        "with-a-letter-outside-ascii-in-a-name": SALT + bytes.fromhex("0006 02 c3a9 0001 02"),
        "with-an-entry-cut-in-its-name": SALT + bytes.fromhex("0003 04 636f"),
        "with-an-entry-without-a-value-field": SALT + bytes.fromhex("0005 04 612e6263"),
        "with-an-entry-cut-in-its-value": SALT + bytes.fromhex("0008 03 612e62 0003 0102"),
    }
    found += [DataVector(name, "6.1", data, Fate.MALFORMED) for name, data in malformed.items()]
    return found


def written(*entries: Entry) -> bytes:
    """The bytes of these entries in this order."""
    return transfer.write_application_data(ApplicationData(SALT, entries))


def hashes() -> list[dict[str, Any]]:
    """The object hash of each content in every cipher suite."""
    contents = {
        "of-no-bytes": b"",
        "of-appendix-a": CONTENT,
        "application-data-of-a.5": transfer.write_application_data(example_data()),
        "of-several-blocks": LONG_CONTENT,
    }
    return [
        {
            "id": f"{name}-in-{suite:#06x}",
            "section": "2.3",
            "cipher_suite": suite,
            "content": content.hex(),
            "object": digest(suite, content).hex(),
        }
        for suite in sorted(suites.SUITES)
        for name, content in contents.items()
    ]


def fields_of(value: Any) -> dict[str, Any]:
    """The fields of a structure as the file has them: bytes in hexadecimal, a registry value by its name."""
    fields = {field.name: getattr(value, field.name) for field in dataclasses.fields(value)}
    return {
        name: field.hex()
        if isinstance(field, bytes)
        else field.name.lower()
        if isinstance(field, (Answer, Result))
        else field
        for name, field in fields.items()
    }


def body_to_json(body: Body) -> Any:
    """A body as the file has it."""
    match body:
        case bytes():
            return body.hex()
        case Answer():
            return {"answer": body.name.lower()}
        case Offer() | Read() | Ended():
            operation = {Offer: Operation.OFFER, Read: Operation.READ, Ended: Operation.RESULT}[type(body)]
            return {"operation": operation.name.lower(), **fields_of(body)}
        case _:
            return fields_of(body)


def message_to_json(value: tuple[Message, Body]) -> dict[str, Any]:
    """An accepted message as the file has it."""
    message, body = value
    fields = {field.name: getattr(message, field.name) for field in dataclasses.fields(message)}
    fields["exchange"] = dataclasses.asdict(message.exchange)
    if "body" in fields:
        fields["body"] = body_to_json(body)
    return {"kind": form.Kind[type(message).__name__.upper()].name.lower(), **fields}


def data_to_json(data: ApplicationData) -> dict[str, Any]:
    """Application data as the file has them."""
    return {"salt": data.salt.hex(), "entries": [fields_of(entry) for entry in data.entries]}


def disagreement(vector: Vector | DataVector) -> str | None:
    """What the reader does that the vector does not say, or None."""
    try:
        if isinstance(vector, DataVector):
            value: Any = transfer.read_application_data(vector.data)
        else:
            value = transfer.read(vector.data, vector.hash_length, vector.answers)
    except ObjectError as error:
        if (error.fate, error.section) == (vector.outcome, vector.section):
            return None
        return f"{vector.name}: the reader says {error}"
    return None if value == vector.value else f"{vector.name}: the reader reads {value}"


def entry_of(vector: Vector | DataVector) -> dict[str, Any]:
    """A vector as the file has it."""
    entry: dict[str, Any] = {"id": vector.name, "section": vector.section}
    if isinstance(vector, Vector):
        entry["hash_length"] = vector.hash_length
        if vector.answers != b"":
            entry["answers"] = body_to_json(vector.answers)
    entry |= {"bytes": vector.data.hex(), "outcome": str(vector.outcome)}
    if isinstance(vector, DataVector) and vector.value is not None:
        entry["value"] = data_to_json(vector.value)
    if isinstance(vector, Vector) and vector.value is not None:
        entry["value"] = message_to_json(vector.value)
    return entry


def document() -> str:
    """The text of the file."""
    every: list[Vector | DataVector] = [*messages(), *application_data()]
    wrong = [told for told in map(disagreement, every) if told]
    names = [vector.name for vector in every]
    wrong += [f"{name}: a name of two vectors" for name in sorted({name for name in names if names.count(name) > 1})]
    found = CONTENT_FIELDS.search(DOCUMENT.read_text(encoding="utf-8"))
    expected = (CONTENT.hex(), digest(suites.SUITE_0X0001, CONTENT).hex())
    if found is None or found.groups() != expected:
        wrong.append("Appendix A: another object or another object hash")
    data_hash = digest(suites.SUITE_0X0001, transfer.write_application_data(example_data()))
    if examples()[DATA_SECTION, "application_data_hash"] != data_hash:
        wrong.append("Section A.5: another application data hash")
    if wrong:
        raise ValueError("\n".join(wrong))
    content = {
        "$schema": VECTOR_SCHEMA,
        "messages": [entry_of(vector) for vector in messages()],
        "application_data": [entry_of(vector) for vector in application_data()],
        "object_hashes": hashes(),
    }
    return json.dumps(content, indent=JSON_INDENT, ensure_ascii=True) + "\n"


def main(arguments: list[str] | None = None) -> int:
    """Writes or checks the file; gives the exit status."""
    parser = argparse.ArgumentParser(description="Write the vectors of Object Transfer.")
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
