# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the reader and writer of tools/cpb_membership_request.py and of the vectors of
vectors/application-protocols/membership-request.json."""

from __future__ import annotations

import dataclasses
import json
import random
import re
import unittest

import cpb_membership_request as membership
import make_membership_request_vectors as vectors
from cpb_membership_request import (
    CodeForm,
    ConveyCode,
    Fate,
    IssuedCode,
    MembershipError,
    Operation,
    State,
)

CHANGED_COPIES = 40
SEED = 22
BYTE_VALUES = 256
SHARE_CUT_SHORT = 0.25
SUITES = (0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006)
# The table of Section 6.2: the bytes of each message whose length depends on the cipher suite.
SIZE_ROW = r"(?m)^\| `{operation}`{kind} \| ([\d, ]+)[^|]* \|"
SHORT_CODE_SUITES = SUITES[:-1]


def short_codes_of(suite: int) -> membership.ShortCodes:
    """The short codes of a cipher suite that has them."""
    known = membership.short_codes(suite)
    if known is None:
        raise ValueError(f"no short codes in the cipher suite {suite:#06x}")
    return known


class DocumentTest(unittest.TestCase):
    """The reader and writer agree with the document they are written from."""

    def setUp(self) -> None:
        self.text = vectors.DOCUMENT.read_text(encoding="utf-8")

    def sizes(self, operation: str, kind: str) -> list[int]:
        row = re.search(SIZE_ROW.format(operation=operation, kind=kind), self.text)
        self.assertIsNotNone(row, f"no row of {operation}{kind}")
        return [int(size) for size in row[1].split(",")] if row else []

    def size_of(self, body: membership.Body, section: str, name: str) -> int:
        message, _ = vectors.example_values()[section, name]
        return len(membership.write(message, body))

    def test_every_example_is_written_as_the_document_has_it(self) -> None:
        values, examples = vectors.example_values(), vectors.examples()
        self.assertEqual(sorted(examples), sorted(values))
        for name, data in examples.items():
            with self.subTest(example=name):
                self.assertEqual(membership.write(*values[name]), data)

    def test_the_examples_have_the_sizes_the_text_gives(self) -> None:
        examples = vectors.examples()
        for section, sizes in {"A.1": (90, 9), "A.2": (27, 11), "A.3": (26, 10), "A.4": (18, 9)}.items():
            found = tuple(len(data) for (place, _), data in examples.items() if place == section)
            with self.subTest(section=section):
                self.assertEqual(found, sizes)

    def test_the_registries_are_those_of_the_document(self) -> None:
        for registry in (Operation, CodeForm, State):
            for member in registry:
                with self.subTest(name=member.name):
                    self.assertRegex(self.text, rf"\b{member.name.lower()}\(0x0{member.value}\)")
                    self.assertRegex(self.text, rf"(?m)^\| 0x0{member.value} \| `{member.name.lower()}` \|")

    def test_the_sizes_are_those_of_the_table(self) -> None:
        device, issued, digits = [], [], []
        for suite in SUITES:
            code = vectors.code_of_the_format(suite, membership.CODE_OF_A_NEW_DEVICE)
            device.append(self.size_of(ConveyCode(CodeForm.DEVICE_CODE, code), "A.1", "request"))
            code = vectors.code_of_the_format(suite, membership.CODE_OF_THE_HOST)
            issued.append(self.size_of(IssuedCode(code), "A.3", "response"))
        for suite in SHORT_CODE_SUITES:
            known = short_codes_of(suite)
            code = vectors.DIGITS_OF_PI[: known.digits]
            digits.append(self.size_of(ConveyCode(CodeForm.SHORT_CODE, code), "A.2", "request"))
        self.assertEqual(self.sizes("convey_code", " with a device code, request"), device)
        self.assertEqual(self.sizes("convey_code", " with a short code, request"), digits)
        self.assertEqual(self.sizes("issue_code", ", response"), issued)
        self.assertIsNone(membership.short_codes(SUITES[-1]))


class VectorTest(unittest.TestCase):
    """The file says what the reader does, and the generator writes it as it is."""

    def test_the_file_is_what_the_generator_writes(self) -> None:
        self.assertEqual(vectors.main(["--check"]), 0)

    def test_an_accepted_message_is_written_as_the_vector_has_it(self) -> None:
        for vector in vectors.messages():
            if vector.value is not None:
                with self.subTest(vector=vector.name):
                    of_an_unassigned_value = vector.name.startswith("state-0x")
                    written = membership.write(*vector.value)
                    self.assertTrue(of_an_unassigned_value or vector.data.startswith(written))

    def test_a_vector_the_reader_reads_otherwise_is_found(self) -> None:
        vector = vectors.messages()[0]
        self.assertIsNone(vectors.disagreement(vector))
        self.assertIsNotNone(vectors.disagreement(dataclasses.replace(vector, outcome=Fate.DISCARD, value=None)))
        self.assertIsNotNone(vectors.disagreement(dataclasses.replace(vector, data=b"")))

    def test_every_suite_has_the_same_cases_but_for_short_codes(self) -> None:
        names: dict[int, set[str]] = {}
        for vector in json.loads(vectors.VECTOR_FILE.read_text(encoding="utf-8"))["messages"]:
            if not vector["id"].startswith("example") and "digit" not in vector["id"]:
                name = vector["id"].removesuffix(f"-{vector['cipher_suite']:#06x}")
                names.setdefault(vector["cipher_suite"], set()).add(name)
        self.assertEqual(sorted(names), sorted(vectors.EXAMINED_SUITES))
        without_short_codes = names.pop(SUITES[-1])
        first, *others = names.values()
        for other in others:
            self.assertEqual(first, other)
        self.assertEqual(first - without_short_codes, {"convey-only-zeros", "convey-only-nines"})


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
                    _, body = membership.read(data, vector.suite, vector.answers or Operation.LEAVE)
                except MembershipError:
                    continue
                if isinstance(body, (ConveyCode, IssuedCode)):
                    self.assertTrue(data.endswith(membership.write_body(body)), data.hex())

    def test_only_the_numbers_the_format_leaves_out_are_no_short_codes(self) -> None:
        for suite in SHORT_CODE_SUITES:
            known = short_codes_of(suite)
            good = vectors.DIGITS_OF_PI[: known.digits].decode("ascii")
            for digits in (good, *known.excluded):
                body = membership.write_body(ConveyCode(CodeForm.SHORT_CODE, digits.encode()))
                with self.subTest(suite=suite, digits=digits):
                    if digits == good:
                        self.assertEqual(membership.write_body(membership.read_request(body, suite)), body)
                    else:
                        self.assertRaises(MembershipError, membership.read_request, body, suite)


if __name__ == "__main__":
    unittest.main()
