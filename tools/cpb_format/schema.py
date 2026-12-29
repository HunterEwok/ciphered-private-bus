# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The structures, named numbers and cipher suites of docs/spec/format-schema.json, and
docs/spec/format.toml, which it is built from, for what the schema leaves out."""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "docs" / "spec" / "format-schema.json"
FORMAT_DATA = ROOT / "docs" / "spec" / "format.toml"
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


@cache
def load(path: Path = SCHEMA) -> Schema:
    raw = json.loads(path.read_text(encoding="utf-8"))
    suites = {parse_suite_name(name): lengths for name, lengths in raw["cipher_suites"].items()}
    return Schema(
        types={entry["name"]: entry for entry in raw["types"]},
        suites=suites,
        numbers=dict(raw["named_numbers"]),
        version=raw["specification_version"],
    )


@cache
def load_format_data(path: Path = FORMAT_DATA) -> dict[str, Any]:
    """The bytes of the message format as docs/spec/format.toml gives them, by section and name."""
    return tomllib.loads(path.read_text(encoding="utf-8"))


def number_of_the_format(name: str) -> int:
    """A number of docs/spec/format.toml, also one that the schema leaves out."""
    value: int = load_format_data()["numbers"][name]["value"]
    return value
