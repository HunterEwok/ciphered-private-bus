# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the reader and writer of tools/cpb_object_transfer.py and of the vectors of
vectors/application-protocols/object-transfer.json."""

from __future__ import annotations

import dataclasses
import json
import random
import re
import tomllib
import unittest

import cpb_object_transfer as transfer
import make_object_transfer_vectors as vectors
from cpb_object_transfer import Answer, ApplicationData, Code, Entry, Fate, ObjectError, Operation, Range, Result

HEADER_FILE = vectors.ROOT / "include" / "cpb_application_protocols.toml"
NAMED_NUMBER = re.compile(r"^\| `(\w+)` \| ([\d ]+) \|", re.MULTILINE)
CHANGED_COPIES = 40
SEED = 21
BYTE_VALUES = 256
SHARE_CUT_SHORT = 0.25
# The table of Section 5.1: the data packets of a response and the bytes of the range they carry.
RANGES = {1: 1007, 4: 4079, 16: 16_367, 64: 65_519}


class DocumentTest(unittest.TestCase):
    """The reader and writer agree with the document they are written from."""

    def setUp(self) -> None:
        self.text = vectors.DOCUMENT.read_text(encoding="utf-8")

    def test_every_example_is_written_as_the_document_has_it(self) -> None:
        values = vectors.example_values()
        examples = {name: data for name, data in vectors.examples().items() if name[0] != vectors.DATA_SECTION}
        self.assertEqual(sorted(examples), sorted(values))
        for name, data in examples.items():
            with self.subTest(example=name):
                self.assertEqual(transfer.write(*values[name]), data)

    def test_the_example_of_application_data_is_written_as_in_the_text(self) -> None:
        fields = vectors.examples()
        data = fields[vectors.DATA_SECTION, "salt"] + fields[vectors.DATA_SECTION, "entries"]
        self.assertEqual(transfer.write_application_data(vectors.example_data()), data)
        self.assertEqual(transfer.read_application_data(data), vectors.example_data())
        self.assertIn(f"ApplicationData of {len(data)} bytes", self.text)

    def test_the_named_numbers_are_those_of_the_document(self) -> None:
        named = {name: int(value.replace(" ", "")) for name, value in NAMED_NUMBER.findall(self.text)}
        for name in ("read_response_header_length", "max_application_data_length"):
            with self.subTest(name=name):
                self.assertEqual(getattr(transfer, name.upper()), named[name])

    def test_the_lengths_are_those_of_the_interface(self) -> None:
        constants = {
            constant["name"]: constant["value"]
            for constant in tomllib.loads(HEADER_FILE.read_text(encoding="utf-8"))["constant"]
        }
        self.assertEqual(constants["CPB_APPLICATION_DATA_SALT_LENGTH"], transfer.NSALT)
        self.assertEqual(constants["CPB_MAX_APPLICATION_DATA_LENGTH"], transfer.MAX_APPLICATION_DATA_LENGTH)

    def test_the_registries_are_those_of_the_document(self) -> None:
        for registry in (Operation, Answer, Result):
            for member in registry:
                with self.subTest(name=member.name):
                    self.assertRegex(self.text, rf"\b{member.name.lower()}\(0x0{member.value}\)")
        for code in Code:
            with self.subTest(code=code.name):
                self.assertIn(f"| {code.value:#06x} | `{code.name.lower()}` |".replace("0X", "0x"), self.text)

    def test_a_range_fills_the_packets_of_the_table(self) -> None:
        for packets, length in RANGES.items():
            with self.subTest(packets=packets):
                self.assertRegex(self.text, rf"(?m)^\| {packets} \| {f'{length:,}'.replace(',', ' ?')} \|")
                self.assertEqual(transfer.range_of_packets(packets), length)
                self.assertEqual(transfer.packets_of_range(length), packets)
                self.assertEqual(transfer.packets_of_range(length + 1), packets + 1)


class VectorTest(unittest.TestCase):
    """The file says what the reader does, and the generator writes it as it is."""

    def test_the_file_is_what_the_generator_writes(self) -> None:
        self.assertEqual(vectors.main(["--check"]), 0)

    def test_an_accepted_message_is_written_as_the_vector_has_it(self) -> None:
        for vector in vectors.messages():
            if vector.value is not None:
                with self.subTest(vector=vector.name):
                    of_an_unassigned_value = "0x" in vector.name
                    written = transfer.write(*vector.value)
                    self.assertTrue(of_an_unassigned_value or vector.data.startswith(written))

    def test_a_vector_the_reader_reads_otherwise_is_found(self) -> None:
        message, data = vectors.messages()[0], vectors.application_data()[0]
        for vector in (message, data):
            with self.subTest(vector=vector.name):
                self.assertIsNone(vectors.disagreement(vector))
                self.assertIsNotNone(
                    vectors.disagreement(dataclasses.replace(vector, outcome=Fate.DISCARD, value=None))
                )
                self.assertIsNotNone(vectors.disagreement(dataclasses.replace(vector, data=b"")))

    def test_both_lengths_of_a_hash_have_the_same_cases(self) -> None:
        names: dict[int, list[str]] = {}
        for vector in json.loads(vectors.VECTOR_FILE.read_text(encoding="utf-8"))["messages"]:
            if not vector["id"].startswith("example"):
                name = vector["id"].removesuffix(f"-{vector['hash_length']}")
                names.setdefault(vector["hash_length"], []).append(name)
        first, second = names.values()
        self.assertEqual(first, second)


class ReaderTest(unittest.TestCase):
    """The reader takes or refuses every string of bytes."""

    def changed(self, data: bytes, chance: random.Random) -> bytes:
        changed = bytearray(data)
        if changed:
            changed[chance.randrange(len(changed))] = chance.randrange(BYTE_VALUES)
        cut = chance.random() < SHARE_CUT_SHORT
        return bytes(changed[: chance.randrange(len(changed) + 1)] if cut else changed)

    def test_changed_messages_are_read_or_refused(self) -> None:
        chance = random.Random(SEED)  # noqa: S311
        for vector in vectors.messages():
            for _ in range(CHANGED_COPIES):
                data = self.changed(vector.data, chance)
                try:
                    _, body = transfer.read(data, vector.hash_length, vector.answers)
                except ObjectError:
                    continue
                if isinstance(body, Range):
                    self.assertTrue(data.endswith(transfer.write_body(body)), data.hex())

    def test_changed_application_data_are_read_or_refused(self) -> None:
        chance = random.Random(SEED)  # noqa: S311
        for vector in vectors.application_data():
            for _ in range(CHANGED_COPIES):
                data = self.changed(vector.data, chance)
                try:
                    read = transfer.read_application_data(data)
                except ObjectError:
                    continue
                self.assertEqual(transfer.write_application_data(read), data)

    def test_a_name_of_an_entry_has_its_characters_alone(self) -> None:
        for value in range(BYTE_VALUES):
            character = chr(value)
            data = transfer.write_application_data(ApplicationData(vectors.SALT, (Entry("com.x", b""),)))
            data = data.replace(b"com.x", b"com." + bytes([value]))
            with self.subTest(value=value):
                if character.isascii() and (character.isalnum() or character in "-."):
                    self.assertEqual(transfer.read_application_data(data).entries[0].name, f"com.{character}")
                else:
                    self.assertRaises(ObjectError, transfer.read_application_data, data)


if __name__ == "__main__":
    unittest.main()
