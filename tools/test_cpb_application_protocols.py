# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the reader and writer of tools/cpb_application_protocols.py and of the vectors of
vectors/application-protocols/."""

from __future__ import annotations

import dataclasses
import json
import random
import re
import tomllib
import unittest

import cpb_application_protocols as protocols
import make_application_protocol_vectors as vectors
from cpb_application_protocols import DEVICE_DESCRIPTION, ECHO, TRANSFER_RECEIPT, Kind, MessageError

HEADER_FILE = vectors.ROOT / "include" / "cpb_application_protocols.toml"
NAMED_NUMBER = re.compile(r"^\| `(\w+)` \| (\d+) \|", re.MULTILINE)
CHANGED_COPIES = 40
SEED = 20
BYTE_VALUES = 256
SHARE_CUT_SHORT = 0.25


class DocumentTest(unittest.TestCase):
    """The reader and writer agree with the document they are written from."""

    def test_every_example_is_written_as_the_document_has_it(self) -> None:
        examples, values = vectors.examples(), vectors.example_values()
        self.assertEqual(sorted(examples), sorted(values))
        for name, data in examples.items():
            with self.subTest(example=name):
                self.assertEqual(protocols.write(values[name]), data)
                self.assertEqual(protocols.read(vectors.EXAMPLES[name[0]], data), values[name])

    def test_the_named_numbers_are_those_of_the_document(self) -> None:
        named = dict(NAMED_NUMBER.findall(vectors.DOCUMENT.read_text(encoding="utf-8")))
        for name, value in named.items():
            constant = getattr(protocols, name.upper(), None)
            if constant is not None:
                with self.subTest(name=name):
                    self.assertEqual(constant, int(value))
        self.assertIn("max_asked_protocols", named)

    def test_the_kinds_are_those_of_the_document(self) -> None:
        text = vectors.DOCUMENT.read_text(encoding="utf-8")
        for kind in Kind:
            with self.subTest(kind=kind.name):
                self.assertRegex(text, rf"\b{kind.name.lower()}\(0x0{kind.value}\)")
        for receipt in protocols.Receipt:
            with self.subTest(receipt=receipt.name):
                self.assertRegex(text, rf"\b{receipt.name.lower()}\(0x0{receipt.value}\)")

    def test_the_lengths_are_those_of_the_interface(self) -> None:
        constants = {
            constant["name"]: constant["value"]
            for constant in tomllib.loads(HEADER_FILE.read_text(encoding="utf-8"))["constant"]
        }
        names = (
            "MAX_DIAGNOSTIC_LENGTH",
            "MAX_DESCRIPTION_TEXT_LENGTH",
            "MAX_ASKED_PROTOCOLS",
            "APPEARANCE_NOT_STATED",
            "MAX_OS_NAME_LENGTH",
            "MAX_OS_VERSION_LENGTH",
        )
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(constants[f"CPB_{name}"], getattr(protocols, name))


class VectorTest(unittest.TestCase):
    """The file says what the reader does, and the generator writes it as it is."""

    def test_the_file_is_what_the_generator_writes(self) -> None:
        self.assertEqual(vectors.main(["--check"]), 0)

    def test_every_vector_agrees_with_the_reader(self) -> None:
        for vector in json.loads(vectors.VECTOR_FILE.read_text(encoding="utf-8"))["vectors"]:
            with self.subTest(vector=vector["id"]):
                self.check_vector(vector)

    def check_vector(self, vector: dict[str, object]) -> None:
        protocol, data = int(str(vector["application_protocol"])), bytes.fromhex(str(vector["bytes"]))
        if vector["outcome"] == vectors.ACCEPT:
            value = json.loads(json.dumps(vectors.to_json(protocols.read(protocol, data))))
            self.assertEqual(value, vector["value"])
            return
        with self.assertRaises(MessageError) as raised:
            protocols.read(protocol, data)
        self.assertEqual((raised.exception.fate, raised.exception.section), (vector["outcome"], vector["section"]))

    def test_a_vector_the_reader_reads_otherwise_is_found(self) -> None:
        vector = vectors.vectors()[0]
        self.assertIsNone(vectors.disagreement(vector))
        self.assertIsNotNone(
            vectors.disagreement(dataclasses.replace(vector, outcome=protocols.Fate.DISCARD, message=None))
        )
        self.assertIsNotNone(vectors.disagreement(dataclasses.replace(vector, data=b"")))
        self.assertIsNotNone(vectors.disagreement(dataclasses.replace(vector, protocol=TRANSFER_RECEIPT)))


class ReaderTest(unittest.TestCase):
    """The reader takes or refuses every string of bytes."""

    def test_changed_messages_are_read_or_refused(self) -> None:
        chance = random.Random(SEED)  # noqa: S311
        for vector in vectors.vectors():
            for _ in range(CHANGED_COPIES):
                data = bytearray(vector.data)
                if data:
                    data[chance.randrange(len(data))] = chance.randrange(BYTE_VALUES)
                data = data[: chance.randrange(len(data) + 1)] if chance.random() < SHARE_CUT_SHORT else data
                self.read_or_refuse(vector.protocol, bytes(data))

    def read_or_refuse(self, protocol: int, data: bytes) -> None:
        """What is read is written again as the start of the same bytes, where nothing is ignored or unknown."""
        try:
            message = protocols.read(protocol, data)
        except MessageError:
            return
        ignored = isinstance(message, protocols.Error) and message.diagnostic is None
        receipt = protocol == TRANSFER_RECEIPT and isinstance(message, protocols.Response)
        if not ignored and not receipt:
            self.assertTrue(data.startswith(protocols.write(message)), data.hex())

    def test_a_name_of_an_operating_system_has_its_characters_alone(self) -> None:
        allowed = vectors.OS_NAME_CHARACTERS.encode()
        plain = protocols.write_body(protocols.DeviceDescription(os_name="x"))
        for value in range(BYTE_VALUES):
            data = plain.replace(b"x", bytes([value]))
            with self.subTest(value=value):
                if value in allowed:
                    self.assertEqual(protocols.read_description(data).os_name, chr(value))
                else:
                    self.assertRaises(protocols.BodyError, protocols.read_description, data)

    def test_packets_are_full_but_the_last(self) -> None:
        full = protocols.MAX_PAYLOAD_LENGTH
        for length, expected in ((0, [0]), (1, [1]), (full, [full]), (full + 1, [full, 1])):
            with self.subTest(length=length):
                self.assertEqual([len(payload) for payload in protocols.packets(bytes(length))], expected)

    def test_the_numbers_of_the_protocols_differ(self) -> None:
        self.assertEqual([ECHO, DEVICE_DESCRIPTION, TRANSFER_RECEIPT], [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
