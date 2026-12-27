# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for format_data.py: the data of the format passes, and each check catches a change.

Run: python3 -m unittest discover -s .github/scripts
"""

import copy
import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_format as c
import format_data as f


def field_of(raw: f.Table, struct: str, name: str) -> f.Table:
    return next(entry for entry in raw["types"][struct]["fields"] if entry["name"] == name)


@unittest.skipUnless(c.DATA.exists(), "docs/spec/format.toml is not present")
class Data(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.right = tomllib.loads(c.DATA.read_text(encoding="utf-8"))

    def setUp(self):
        self.raw = copy.deepcopy(self.right)

    def expect(self, phrase: str) -> None:
        found = f.errors(f.build(self.raw))
        self.assertTrue(any(phrase in e for e in found), f"{phrase!r} is not in {found}")

    def expect_key(self, phrase: str) -> None:
        found: list[str] = []
        f.check_keys(self.raw, found)
        self.assertTrue(any(phrase in e for e in found), f"{phrase!r} is not in {found}")

    def test_data_passes(self):
        found: list[str] = []
        f.check_keys(self.raw, found)
        self.assertEqual(found + f.errors(f.build(self.raw)), [])

    def test_unknown_key(self):
        self.raw["numbers"]["max_epoch"]["remark"] = "text"
        self.expect_key("`remark` is not a key")

    def test_missing_key(self):
        del self.raw["numbers"]["max_epoch"]["origin"]
        self.expect_key("numbers.max_epoch: has no `origin`")

    def test_unknown_section(self):
        self.raw["notes"] = {}
        self.expect_key("section notes is not known")

    def test_unknown_field_key(self):
        field_of(self.raw, "GroupState", "host")["widht"] = "uint16"
        self.expect_key("types.GroupState.host: `widht`")

    def test_undefined_type(self):
        field_of(self.raw, "GroupState", "host")["type"] = "LineNumber"
        self.expect("type LineNumber is not defined")

    def test_undefined_length(self):
        field_of(self.raw, "OwnerKeyUpdate", "recovery_key_hash")["length"] = "Nx"
        self.expect("length Nx is not defined")

    def test_undefined_reference(self):
        field_of(self.raw, "OwnerKeyUpdate", "recovery_key_hash")["reference"] = "other_hash"
        self.expect("reference other_hash is not in [references]")

    def test_undefined_number_of_a_list(self):
        field_of(self.raw, "FullGroupState", "lines")["list"]["most"] = "max_things"
        with self.assertRaises(f.FormatError):
            f.build(self.raw)

    def test_two_forms_of_a_field(self):
        field_of(self.raw, "OwnerKeyUpdate", "recovery_key_hash")["extent"] = f.TO_THE_END
        self.expect("has more than one of length, extent")

    def test_field_without_a_quantity(self):
        field_of(self.raw, "GroupState", "max_session_lifetime")["name"] = "lifetime"
        self.expect("GroupState.lifetime: no quantity")

    def test_quantity_of_another_type(self):
        field_of(self.raw, "GroupState", "max_session_lifetime")["type"] = "uint16"
        self.expect("GroupState.max_session_lifetime: is uint16")

    def test_unused_quantity(self):
        self.raw["quantities"]["other"] = {"type": "uint8", "says": "Nothing."}
        self.expect("quantities.other: no field holds it")

    def test_kind_of_two_structures(self):
        self.raw["types"]["OwnerKeyUpdate"]["message_kind"] = "group_state"
        self.expect("MessageKind.group_state: is the kind of 2 structures")
        self.expect("MessageKind.owner_key_update: is the kind of 0 structures")

    def test_message_without_a_signer(self):
        del self.raw["types"]["OwnerKeyUpdate"]["signature"]
        self.expect("types.OwnerKeyUpdate: needs either")

    def test_signature_of_another_length(self):
        self.raw["types"]["OwnerKeyUpdate"]["signature"]["signer"] = "device"
        self.expect("a signature of the device is Nsd bytes")

    def test_path_of_the_signing_key(self):
        self.raw["types"]["OwnerKeyUpdate"]["signature"]["public_key"] = "group.owner"
        self.expect("group.owner is not a field")

    def test_way_of_travel(self):
        self.raw["types"]["OwnerKeyUpdate"]["sent"] = f.ON_ITS_OWN
        self.expect("types.OwnerKeyUpdate: is sent on its own")

    def test_label_of_two_purposes(self):
        self.raw["labels"]["binder"]["text"] = self.raw["labels"]["short_code"]["text"]
        self.expect("stands for two purposes")

    def test_label_of_another_function(self):
        self.raw["labels"]["binder"]["used_by"] = "RefHash"
        self.expect("labels.binder: says RefHash")

    def test_unused_label(self):
        self.raw["labels"]["other"] = {"text": "CPB other", "used_by": "RefHash"}
        self.expect("labels.other: says RefHash, but None uses it")

    def test_gap_in_a_registry(self):
        self.raw["registries"]["packet_kinds"]["ranges"].pop()
        self.expect("registries.packet_kinds: the ranges do not cover")

    def test_overlap_in_a_registry(self):
        self.raw["registries"]["packet_kinds"]["ranges"][0]["last"] = 1
        self.expect("registries.packet_kinds: 0x1 stands in two ranges")

    def test_value_in_a_reserved_range(self):
        reserved, assigned = self.raw["registries"]["packet_kinds"]["ranges"]
        reserved["last"] += 1
        assigned["first"] += 1
        self.expect("setup has the reserved value 0x1")

    def test_range_of_an_enumeration(self):
        ranges = self.raw["registries"]["application_protocols"]["ranges"]
        ranges[-1]["first"] += 1
        ranges[-2]["last"] += 1
        self.expect("registries.application_protocols: the range")

    def test_number_that_follows_from_another(self):
        self.raw["numbers"]["max_path_hashes"]["value"] += 1
        self.expect("numbers.max_path_hashes: is 17, but follows as 16")

    def test_list_that_does_not_fit_its_length(self):
        field_of(self.raw, "FullGroupState", "lines")["list"]["size"] = "uint16"
        self.expect("FullGroupState.lines")

    def test_limit_that_is_no_power(self):
        self.raw["limits"]["Nfail"]["in_suite"]["0x0001"] = "many"
        self.expect("limits.Nfail: many is not a power of 2")

    def test_encoding_that_is_not_defined(self):
        del self.raw["encodings"]["uncompressed_point"]
        self.expect("[encodings] are not those the suites use: uncompressed_point")

    def test_version_that_is_not_listed(self):
        self.raw["format"]["specification_version"] = "1.0.1"
        self.expect("is not in [[specification_versions]]")


@unittest.skipUnless(c.DATA.exists() and c.DOC.exists(), "the format is not present")
class DocumentAgainstData(unittest.TestCase):
    """The document says what the data says, and each comparison catches a change of the document."""

    @classmethod
    def setUpClass(cls):
        cls.text = c.DOC.read_text(encoding="utf-8")
        cls.data = f.read(c.DATA)

    def expect(self, old: str, new: str, phrase: str) -> None:
        self.assertTrue(old in self.text, f"{old!r} is not in the document")
        found = c.compare(c.build_model(self.text.replace(old, new, 1)), self.data)
        self.assertTrue(any(phrase in e for e in found), f"{phrase!r} is not in {found}")

    def test_document_agrees(self):
        self.assertEqual(c.compare(c.build_model(self.text), self.data), [])

    def test_field(self):
        self.expect("uint32 max_session_lifetime;", "uint64 max_session_lifetime;", "GroupState: the document")

    def test_named_number(self):
        self.expect("| `Nsalt` | 32 |", "| `Nsalt` | 16 |", "named_numbers")

    def test_limit_of_a_suite(self):
        self.expect("Nfail 2^46 (Section 9.10)", "Nfail 2^36 (Section 9.10)", "Section 4.3, Nfail")

    def test_source_of_an_algorithm(self):
        self.expect("ChaCha20-Poly1305 [RFC8439], Section 2.8", "ChaCha20-Poly1305", "names [RFC8439]")

    def test_signer(self):
        self.expect(
            "| group_closure | group owner, recovery key |", "| group_closure | host |", "group_closure, signed"
        )

    def test_way_of_travel(self):
        self.expect("inside a FullGroupState |", "on its own |", "display_names, travels")

    def test_sender_of_a_packet(self):
        self.expect("| state_request | group member | host |", "| state_request | host | host |", "state_request")

    def test_label(self):
        self.expect('| "CPB binder" |', '| "CPB binding" |', "Appendix A.5")

    def test_registry(self):
        self.expect("| 0xF000-0xFFFF | Private Use", "| 0xF000-0xFFFF | Experimental Use", "Section 16.3")


if __name__ == "__main__":
    unittest.main()
