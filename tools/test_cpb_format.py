# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the reader and writer of tools/cpb_format and of the vectors of vectors/format/.

python3 -m unittest discover -s tools/tests
"""

from __future__ import annotations

import json
import unittest

import make_vectors
from cpb_format import codec, rules, samples
from cpb_format.errors import FormatError
from cpb_format.schema import load, suite_name

SUITES = (0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006)
# Line sets of Section 5: lines in the group state, and sets whose one encoding is each form.
MANY_LINES = 64
FEW_LINES = 16
SINGLE_LINE = 5
FIRST_OF_RUN = 1
LINES_IN_RUN = 10
ODD_LINES = (1, 3, 5)
ODD_LINES_BITMAP = bytes([0b01010100, 0])
# The most lines a group state has (format 13.1), and the line index no group state has.
MAX_MEMBERS = 65535
NO_LINE = MAX_MEMBERS
# Bytes that make a bitmap of one run longer than the 4 bytes of the run (format Section 5).
LONGER_THAN_ONE_RUN = 6
HEX_BASE = 16
# The epoch 0 and the group state number 2 as an AnnouncementWithLine writes them (format Section 7.5).
EPOCH_ZERO_NUMBER_TWO = bytes([0, 0, 0, 0, 0, 2])

# The sizes of format.md Section 13.4 for the messages of a fixed size, in suites 0x0001 to 0x0006;
# None where the suite does not define the message.
FIXED_SIZES = {
    "GroupState": (448, 32734, 14628, 14708, 702, 448),
    "OwnerKeyUpdate": (271, 16397, 9888, 9920, 461, 271),
    "GroupClosure": (239, 16365, 9856, 9872, 429, 239),
    "GroupStateCertificate": (194, 2533, 5966, 7300, 257, 194),
    "SessionAnnouncement": (174, 3681, 4570, 6256, 173, 174),
    "AddressedSessionAnnouncement": (303, 4865, 5754, 7920, 301, 303),
    "KeyNotInGroup": (71, 71, 71, 103, 71, 71),
    "BootstrappingCode": (172, 155, 2699, 2731, 235, 172),
    "BootstrappingCodeNamedDevice": (204, 187, 2731, 2779, 267, 204),
    "BootstrappingCodeFromDevice": (71, 71, 71, 87, 71, 71),
    "NewDeviceAnnouncement": (269, 5023, 6552, 8894, 267, 269),
    "BootstrapHostAnnouncement": (467, 6259, 10332, 13154, 527, 467),
    "BootstrapDeviceAnnouncement": (333, 4895, 5784, 7966, 331, 333),
    "ShortCodeAnnouncement": (241, 4995, 6524, 8834, 223, None),
    "ShortCodeHostAnnouncement": (500, 6292, 10365, 13203, 559, None),
    "ShortCodeDeviceAnnouncement": (398, 4960, 5849, 8079, 363, None),
    "ShortCodeConfirmation": (103, 103, 103, 167, 103, None),
    "ShortCodeDeviceConfirmation": (None, None, None, None, 167, None),
    "RecoveryKeyProof": (172, 16315, 7262, 7278, 299, 172),
    "OwnerKeyConfirmation": (237, 16363, 9854, 9870, 427, 237),
}
# GroupCopy is this many bytes, plus its owner key updates and its full group state,
# in suites 0x0001 to 0x0006.
GROUP_COPY_BASE = (185, 16328, 7275, 7291, 312, 185)


def size_in(type_name: str, suite: int) -> int | None:
    try:
        value = samples.sample(type_name, suite)
    except samples.UndefinedInSuiteError:
        return None
    return len(codec.write(type_name, value, codec.Context(suite)))


class SizeTest(unittest.TestCase):
    """The writer gives each message the size the text gives it."""

    def test_fixed_sizes_match_section_13_4(self) -> None:
        for type_name, sizes in FIXED_SIZES.items():
            for suite, size in zip(SUITES, sizes, strict=True):
                with self.subTest(type_name=type_name, suite=suite_name(suite)):
                    self.assertEqual(size_in(type_name, suite), size)

    def test_group_copy_is_base_plus_updates_and_full_group_state(self) -> None:
        for suite, base, update in zip(SUITES, GROUP_COPY_BASE, FIXED_SIZES["OwnerKeyUpdate"], strict=True):
            context = codec.Context(suite)
            value = samples.sample("GroupCopy", suite)
            full_group_state = len(codec.write("FullGroupState", value["full_group_state"], context))
            for updates in ([], value["owner_key_updates"], value["owner_key_updates"] * 2):
                with self.subTest(suite=suite_name(suite), updates=len(updates)):
                    size = len(codec.write("GroupCopy", value | {"owner_key_updates": updates}, context))
                    self.assertEqual(size, base + len(updates) * update + full_group_state)


class RoundTripTest(unittest.TestCase):
    """Every structure in every suite reads back to the value written, and writes back to its bytes."""

    def test_every_structure_in_every_suite(self) -> None:
        schema = load()
        for type_name, entry in schema.types.items():
            if entry["kind"] != "struct" or type_name in {codec.MESSAGE_HEADER, "PacketHeader"}:
                continue
            for suite in SUITES:
                with self.subTest(type_name=type_name, suite=suite_name(suite)):
                    try:
                        value = samples.sample(type_name, suite)
                    except samples.UndefinedInSuiteError:
                        continue
                    context = codec.Context(suite)
                    data = codec.write(type_name, value, context)
                    decoded = codec.decode(type_name, data, context)
                    self.assertEqual(codec.write(type_name, decoded, context), data)


class HeaderTest(unittest.TestCase):
    def test_major_version_is_checked_before_kind(self) -> None:
        with self.assertRaises(FormatError) as raised:
            codec.read_header(bytes([codec.MAJOR_VERSION + 1, 0, 0]), load())
        self.assertEqual(raised.exception.check, rules.CHECK_MAJOR_VERSION)

    def test_fewer_than_three_bytes_are_malformed(self) -> None:
        with self.assertRaises(FormatError) as raised:
            codec.read_header(bytes([codec.MAJOR_VERSION]), load())
        self.assertEqual(raised.exception.check, rules.CHECK_MALFORMED)


class SuiteDefinitionTest(unittest.TestCase):
    """Section 4.2: a message that uses a length the suite gives as none is not defined in it."""

    def test_messages_each_suite_does_not_define(self) -> None:
        schema = load()
        short_code = {
            "ShortCodeAnnouncement",
            "ShortCodeHostAnnouncement",
            "ShortCodeDeviceAnnouncement",
            "ShortCodeConfirmation",
            "ShortCodeDeviceConfirmation",
        }
        expected = {suite: {"ShortCodeDeviceConfirmation"} for suite in SUITES}
        expected[rules.SESPAKE_SUITE] = set()
        expected[SUITES[-1]] = short_code
        for suite in SUITES:
            with self.subTest(suite=suite_name(suite)):
                undefined = {
                    name for name in rules.MESSAGE_KINDS if codec.field_without_length(schema, name, suite) is not None
                }
                self.assertEqual(undefined, expected[suite])


class LineSetTest(unittest.TestCase):
    """The one encoding of a set of lines (format.md Section 5)."""

    def form(self, **fields: object) -> dict[str, object]:
        return {"list": [], "runs": [], "bitmap": b""} | fields

    def test_each_set_has_one_form(self) -> None:
        rules.check_line_set_form(self.form(list=[SINGLE_LINE]), MANY_LINES)
        rules.check_line_set_form(self.form(runs=[{"first": FIRST_OF_RUN, "count": LINES_IN_RUN}]), MANY_LINES)
        rules.check_line_set_form(self.form(bitmap=ODD_LINES_BITMAP), FEW_LINES)
        rules.check_line_set_form(self.form(), MANY_LINES)

    def test_another_form_is_malformed(self) -> None:
        run = list(range(FIRST_OF_RUN, FIRST_OF_RUN + LINES_IN_RUN))
        for form, line_count in (
            (self.form(runs=[{"first": SINGLE_LINE, "count": 1}]), MANY_LINES),
            (self.form(list=run), MANY_LINES),
            (self.form(list=list(ODD_LINES)), FEW_LINES),
        ):
            with self.subTest(form=form), self.assertRaises(FormatError) as raised:
                rules.check_line_set_form(form, line_count)
            self.assertEqual(raised.exception.check, rules.CHECK_MALFORMED)

    def test_rules_without_line_count(self) -> None:
        """What holds at every line_count up to max_members is malformed before the group state is
        known; a set that some line_count encodes so is read."""
        run = list(range(FIRST_OF_RUN, FIRST_OF_RUN + LINES_IN_RUN))
        for form in (
            self.form(list=[NO_LINE]),
            self.form(runs=[{"first": NO_LINE - LINES_IN_RUN + 1, "count": LINES_IN_RUN}]),
            self.form(bitmap=bytes(1)),
            self.form(list=run),
            self.form(runs=[{"first": SINGLE_LINE, "count": 1}]),
            self.form(bitmap=bytes([0b01111111, 0b11100000]) + bytes(LONGER_THAN_ONE_RUN)),
            self.form(bitmap=bytes([0b00000100, 0])),
        ):
            with self.subTest(form=form), self.assertRaises(FormatError) as raised:
                rules.check_line_set_alone(form, MAX_MEMBERS)
            self.assertEqual(raised.exception.check, rules.CHECK_MALFORMED)
        for form in (
            self.form(list=[NO_LINE - 1]),
            self.form(runs=[{"first": NO_LINE - LINES_IN_RUN, "count": LINES_IN_RUN}]),
            self.form(bitmap=ODD_LINES_BITMAP),
            self.form(list=[SINGLE_LINE]),
        ):
            with self.subTest(form=form):
                rules.check_line_set_alone(form, MAX_MEMBERS)
        self.assertEqual(load().numbers["max_members"], MAX_MEMBERS)


class PacketWeightTest(unittest.TestCase):
    """Suite 0x0005: a packet of weight P is read, one block heavier is malformed (format 9.1, 9.10)."""

    def packet_of_weight(self, weight: int, suite: int) -> bytes:
        schema = load()
        sample = samples.sample(rules.PACKET_TYPE, suite, rules.PACKET_TYPE, schema)
        written = codec.write(rules.PACKET_TYPE, sample, codec.Context(suite), schema)
        header = written[: len(written) - len(sample["sealed"])]
        tag = int(schema.suites[suite]["Nt"] or 0)
        plaintext = rules.WEIGHT_BLOCK_LENGTH * (weight - rules.WEIGHT_BEYOND_PLAINTEXT)
        return header + bytes(plaintext + tag)

    def test_a_packet_of_only_a_tag_is_malformed_in_every_suite(self) -> None:
        schema = load()
        for suite in SUITES:
            with self.subTest(suite=suite_name(suite)):
                tag = int(schema.suites[suite]["Nt"] or 0)
                header = self.packet_of_weight(rules.WEIGHT_BEYOND_PLAINTEXT, suite)[:-tag]
                with self.assertRaises(FormatError) as raised:
                    codec.read_any_message(header + bytes(tag), codec.Context(suite), schema)
                self.assertEqual((raised.exception.check, raised.exception.section), (rules.CHECK_MALFORMED, "9.1"))
                codec.read_any_message(header + bytes(tag + 1), codec.Context(suite), schema)

    def test_the_longest_packet_is_read(self) -> None:
        packet = self.packet_of_weight(rules.LONGEST_PACKET_WEIGHT_SESPAKE, rules.SESPAKE_SUITE)
        codec.read_any_message(packet, codec.Context(rules.SESPAKE_SUITE), load())

    def test_a_heavier_packet_is_malformed_only_in_suite_0x0005(self) -> None:
        heavier = rules.LONGEST_PACKET_WEIGHT_SESPAKE + 1
        with self.assertRaises(FormatError) as raised:
            codec.read_any_message(
                self.packet_of_weight(heavier, rules.SESPAKE_SUITE), codec.Context(rules.SESPAKE_SUITE), load()
            )
        self.assertEqual((raised.exception.check, raised.exception.section), (rules.CHECK_MALFORMED, "9.1"))
        codec.read_any_message(self.packet_of_weight(heavier, SUITES[0]), codec.Context(SUITES[0]), load())


class AnnouncementWithLineTest(unittest.TestCase):
    """The group state of the line stands after the header, its epoch before its number (Section 7.5)."""

    def test_the_epoch_and_the_number_follow_the_header(self) -> None:
        value = samples.sample("AnnouncementWithLine", SUITES[0]) | {"group_state_epoch": 0, "group_state_number": 2}
        data = codec.write("AnnouncementWithLine", value, codec.Context(SUITES[0]))
        fields = data[codec.HEADER_LENGTH : codec.HEADER_LENGTH + len(EPOCH_ZERO_NUMBER_TWO)]
        self.assertEqual(fields, EPOCH_ZERO_NUMBER_TWO)
        read = codec.decode("AnnouncementWithLine", data, codec.Context(SUITES[0]))
        self.assertEqual((read["group_state_epoch"], read["group_state_number"]), (0, 2))

    def test_a_group_state_after_the_epoch_announced_is_refused(self) -> None:
        context = codec.Context(SUITES[0])
        value = samples.sample("AnnouncementWithLine", SUITES[0])
        announced = codec.decode("SessionAnnouncement", value["announcement"], context)["epoch"]
        for epoch in (announced, announced + 1):
            data = codec.write("AnnouncementWithLine", value | {"group_state_epoch": epoch}, context)
            with self.subTest(epoch=epoch):
                if epoch == announced:
                    codec.decode("AnnouncementWithLine", data, context)
                    continue
                with self.assertRaises(FormatError) as raised:
                    codec.decode("AnnouncementWithLine", data, context)
                self.assertEqual(raised.exception.section, "7.5")


class VectorFileTest(unittest.TestCase):
    """The files of vectors/format/ say what the reader does, and the generator writes them as they are."""

    def test_files_are_what_the_generator_writes(self) -> None:
        self.assertEqual(make_vectors.main(["--check"]), 0)

    def test_every_vector_agrees_with_the_reader(self) -> None:
        schema = load()
        for path in sorted(make_vectors.VECTOR_DIRECTORY.glob("*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            suite = int(document["cipher_suite"], HEX_BASE)
            for vector in document["vectors"]:
                with self.subTest(file=path.name, vector=vector["id"]):
                    self.check_vector(vector, suite, schema)

    def check_vector(self, vector: dict[str, object], suite: int, schema: object) -> None:
        context = codec.Context(suite, int(vector["receiver_minor_version"]))
        data = bytes.fromhex(str(vector["bytes"]))
        repeated = vector.get("then_repeated")
        if isinstance(repeated, dict):
            data += bytes.fromhex(str(repeated["byte"])) * int(repeated["count"])
        if vector["outcome"] == make_vectors.ACCEPT:
            value = make_vectors.read(str(vector["read_as"]), vector["type"], data, context, schema)
            if "value" in vector or repeated is None:
                self.assertEqual(make_vectors.to_json(value), vector["value"])
            return
        with self.assertRaises(FormatError) as raised:
            make_vectors.read(str(vector["read_as"]), vector["type"], data, context, schema)
        self.assertEqual(raised.exception.section, vector["section"])
        if vector["check"] is not None:
            self.assertEqual(raised.exception.check, vector["check"])

    def test_an_inner_signature_that_no_longer_verifies_is_refused(self) -> None:
        """A field changed after the signature of the GroupState inside a FullGroupState: the
        generator writes no such accepted vector."""
        cases = make_vectors.Cases(SUITES[0], load())
        value = cases.sample("FullGroupState")
        value["group_state"]["group_state_number"] += 1
        with self.assertRaises(ValueError) as raised:
            cases.out.accept(
                "FullGroupState/changed-after-signing",
                make_vectors.READ_AS_MESSAGE,
                "FullGroupState",
                cases.write("FullGroupState", value),
                section="6.4",
                requirements=(),
                description="group_state_number changed after the signature",
            )
        self.assertIn("does not verify", str(raised.exception))

    def test_a_group_state_of_another_epoch_than_its_link_is_refused(self) -> None:
        """A GroupState of the epoch before the owner key update beside it, signed by the owner key of
        that epoch: every signature verifies, and the generator still writes no such accepted vector."""
        cases = make_vectors.Cases(SUITES[0], load())
        for type_name, read_as in (
            ("HostLine", make_vectors.READ_AS_MESSAGE),
            ("GroupStateUpdatePacketContent", make_vectors.READ_AS_PACKET_CONTENT),
        ):
            value = cases.sample(type_name)
            value["group_state"] = cases.sample("GroupState")
            with self.subTest(type_name=type_name), self.assertRaises(ValueError) as raised:
                cases.out.accept(
                    f"{type_name}/group-state-of-the-epoch-before",
                    read_as,
                    type_name,
                    cases.write(type_name, value),
                    section="7.4",
                    requirements=(),
                    description="group_state of the epoch before the update",
                )
            self.assertIn("of another Group", str(raised.exception))

    def test_a_tail_is_cut_by_the_suite_the_message_names(self) -> None:
        """A message of a later minor version that names another cipher suite than the reading: its
        signature, at its end, has the length of the suite it names (Section 3.3)."""
        schema = load()
        for suite, reading in ((SUITES[1], SUITES[0]), (SUITES[0], SUITES[1])):
            data = codec.write("GroupState", samples.sample("GroupState", suite), codec.Context(suite), schema)
            longer = make_vectors.with_tail(schema, "GroupState", data, suite)
            with self.subTest(suite=suite_name(suite)):
                value = codec.decode("GroupState", longer, codec.Context(reading), schema)
                self.assertEqual(value["owner_signature"], samples.sample("GroupState", suite)["owner_signature"])


if __name__ == "__main__":
    unittest.main()
