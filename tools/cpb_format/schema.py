# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The structures, named numbers and cipher suites of docs/spec/format-schema.json."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "docs" / "spec" / "format-schema.json"
HEX_BASE = 16


def suite_name(suite: int) -> str:
    """The key of a cipher suite in the schema: 0x0001 for suite 1."""
    return f"0x{suite:04X}"


def parse_suite_name(name: str) -> int:
    return int(name, HEX_BASE)


@dataclass(frozen=True)
class Schema:
    """The parsed schema: types by name, suites by number, named numbers by name."""

    types: dict[str, dict[str, Any]]
    suites: dict[int, dict[str, int | None]]
    numbers: dict[str, int]
    version: str

    def enum_values(self, name: str) -> dict[str, int]:
        return {value["name"]: value["value"] for value in self.types[name]["values"]}

    def enum_names(self, name: str) -> dict[int, str]:
        return {value["value"]: value["name"] for value in self.types[name]["values"]}

    def suite_length(self, suite: int, name: str) -> int | None:
        """A length the cipher suite sets, or None where the suite does not define it."""
        return self.suites[suite].get(name)


# Section 10.2 names in KeyContext the encapsulation that carried each side's secret, by its
# EncapsulationRef (Section 10.4, label "CPB encapsulation reference", value the encapsulation field
# of Nenc bytes). docs/spec/format-schema.json does not carry these two fields yet: this is the one
# place that adds them, and it goes once the schema has them.
ENCAPSULATION_REF = "EncapsulationRef"
KEY_CONTEXT = "KeyContext"
REFERENCE_TEMPLATE = "KeyRef"
ENCAPSULATION_FIELDS_AFTER = {
    "sender_boot_count": "sender_encapsulation",
    "receiver_boot_count": "receiver_encapsulation",
}


def with_encapsulation_references(types: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The types of the schema with EncapsulationRef and the two fields of KeyContext that name it."""
    if ENCAPSULATION_REF in types:
        return types
    template = types[REFERENCE_TEMPLATE]
    reference = copy.deepcopy(template) | {"name": ENCAPSULATION_REF, "section": "10.4"}
    reference["of"] = reference["of"] | {"name": ENCAPSULATION_REF}
    key_context = copy.deepcopy(types[KEY_CONTEXT])
    fields = []
    for field in key_context["fields"]:
        fields.append(field)
        if field["name"] in ENCAPSULATION_FIELDS_AFTER:
            fields.append(
                {
                    "name": ENCAPSULATION_FIELDS_AFTER[field["name"]],
                    "type": ENCAPSULATION_REF,
                    "alias": True,
                    "kind": "alias",
                }
            )
    key_context["fields"] = fields
    key_context.pop("size", None)
    return types | {ENCAPSULATION_REF: reference, KEY_CONTEXT: key_context}


# Section 7.5 names the group state of the line in an AnnouncementWithLine by its epoch and its number.
# docs/spec/format-schema.json does not carry the epoch yet: this is the one place that adds it, and it
# goes once the schema has it.
ANNOUNCEMENT_WITH_LINE = "AnnouncementWithLine"
GROUP_STATE_NUMBER = "group_state_number"
GROUP_STATE_EPOCH_FIELD = {"name": "group_state_epoch", "type": "uint16", "kind": "number", "width": 2}


def with_group_state_epoch(types: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The types of the schema with the epoch of the group state before its number in AnnouncementWithLine."""
    message = copy.deepcopy(types[ANNOUNCEMENT_WITH_LINE])
    names = [field["name"] for field in message["fields"]]
    if GROUP_STATE_EPOCH_FIELD["name"] in names:
        return types
    message["fields"].insert(names.index(GROUP_STATE_NUMBER), dict(GROUP_STATE_EPOCH_FIELD))
    message.pop("size", None)
    return types | {ANNOUNCEMENT_WITH_LINE: message}


@cache
def load(path: Path = SCHEMA) -> Schema:
    raw = json.loads(path.read_text(encoding="utf-8"))
    suites = {parse_suite_name(name): lengths for name, lengths in raw["cipher_suites"].items()}
    return Schema(
        types=with_group_state_epoch(with_encapsulation_references({entry["name"]: entry for entry in raw["types"]})),
        suites=suites,
        numbers=dict(raw["named_numbers"]),
        version=raw["specification_version"],
    )
