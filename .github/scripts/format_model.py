# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The declarations of the message format, their sizes and the schema file built from them.

check_format.py makes one Model from the text of docs/spec/format.md, and format_data.py another
from docs/spec/format.toml, the source of docs/spec/format-schema.json.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

SUITES = ("0x0001", "0x0002", "0x0003", "0x0004", "0x0005", "0x0006")
NUMBERS = {"uint8": 1, "uint16": 2, "uint24": 3, "uint32": 4, "uint64": 8}
BASE_TYPES = set(NUMBERS) | {"opaque"}
# The longest name a named number may have (the readable-code rule of CONTRIBUTING.md).
MAX_NAME_LENGTH = 64


class FormatError(Exception):
    """A defect of the document that stops the check."""


class UndefinedInSuiteError(FormatError):
    """A length that a suite does not define: what uses it does not exist there."""


@dataclass
class ListMax:
    elements: int | None = None
    bytes: int | None = None


@dataclass
class Field:
    type: str
    name: str
    form: str  # "single", "fixed", "rest", "list"
    length: str | None = None  # for "fixed": a number or a suite length name
    floor: int | None = None
    ceiling: int | None = None
    comment: str = ""
    maximum: ListMax | None = None  # for "list", where the field itself states it


@dataclass
class Decl:
    name: str
    kind: str  # "struct", "enum", "alias"
    section: str
    line: int
    fields: list[Field] = field(default_factory=list)  # struct; alias has one field
    values: list[tuple[str, int]] = field(default_factory=list)  # enum
    enum_max: int = 0
    enum_bytes: int = 0


def enum_width(decl: Decl) -> int:
    return decl.enum_bytes


def range_bounds(decl: Decl) -> dict[str, tuple[int, int]]:
    """Ranges named by their ends, `<range>_first` and `<range>_last` (Section 2.2)."""
    values = dict(decl.values)
    out = {}
    for n, v in decl.values:
        if n.endswith("_first"):
            stem = n[: -len("_first")]
            if f"{stem}_last" not in values:
                raise FormatError(f"{decl.name}: {n} has no {stem}_last")
            out[stem] = (v, values[f"{stem}_last"])
    for n, _v in decl.values:
        if n.endswith("_last") and n[: -len("_last")] not in out:
            raise FormatError(f"{decl.name}: {n} has no {n[: -len('_last')]}_first")
    return out


def named_values(decl: Decl) -> list[tuple[str, int]]:
    """The values of an enumeration that are not the ends of a range."""
    return [(n, v) for n, v in decl.values if not n.endswith(("_first", "_last"))]


@dataclass
class Model:
    """The declarations of the format with everything their sizes need."""

    decls: dict[str, Decl]
    order: list[Decl]
    lengths: dict[str, dict[str, int]]
    named: dict[str, int]
    absent: dict[str, set[str]]
    # Structures of which at most one of the fields named here is not empty.
    exclusive: dict[str, tuple[str, ...]]
    # `[...]` fields that hold a whole message, which gives its own length, and the messages they hold.
    holds: dict[tuple[str, str], tuple[str, ...]]
    # The named number that limits a `[...]` field.
    rest_max: dict[tuple[str, str], str]

    def specification_version(self) -> str:
        raise NotImplementedError

    def decl(self, name: str) -> Decl:
        if name not in self.decls:
            raise FormatError(f"type {name} is not defined")
        return self.decls[name]

    def resolve_length(self, length: str, suite: str) -> int:
        if re.fullmatch(r"\d+", length):
            return int(length)
        if length in self.lengths[suite]:
            return self.lengths[suite][length]
        if length in self.absent.get(suite, set()):
            raise UndefinedInSuiteError(f"length {length} is none in suite {suite}")
        raise FormatError(f"length {length} is not a length of the cipher suites")

    def defined(self, name: str, suite: str) -> bool:
        """Whether the structure exists in the suite, that is, uses no length the suite gives as none."""
        try:
            self.bounds(name, suite)
        except UndefinedInSuiteError:
            return False
        return True

    def element_size(self, struct: str, f: Field, suite: str, which: str) -> int | None:
        if f.type == "opaque":
            return 1
        return self.bounds(f.type, suite)[0 if which == "min" else 1]

    def list_max(self, struct: str, f: Field) -> ListMax | None:
        return f.maximum

    def field_bounds(self, struct: str, f: Field, suite: str) -> tuple[int, int | None]:
        if f.form == "single":
            if f.type in NUMBERS:
                return NUMBERS[f.type], NUMBERS[f.type]
            return self.bounds(f.type, suite)
        if f.form == "fixed":
            n = self.resolve_length(f.length or "", suite)
            return n, n
        if f.form == "rest":
            key = (struct, f.name)
            if key in self.holds:
                sizes = [self.bounds(t, suite) for t in self.holds[key]]
                return min(s[0] for s in sizes), max_or_none([s[1] for s in sizes])
            return 0, self.named[self.rest_max[key]] if key in self.rest_max else None
        # list
        if f.ceiling is None or f.floor is None:
            raise FormatError(f"{struct}.{f.name}: a list without bounds")
        prefix = length_width(f.ceiling)
        maximum = f.ceiling
        lm = self.list_max(struct, f)
        element = self.element_size(struct, f, suite, "max")
        if lm and lm.bytes is not None:
            maximum = min(maximum, lm.bytes)
        if lm and lm.elements is not None and element is not None:
            maximum = min(maximum, lm.elements * element)
        return prefix + f.floor, prefix + maximum

    def bounds(self, name: str, suite: str) -> tuple[int, int | None]:
        if name in NUMBERS:
            return NUMBERS[name], NUMBERS[name]
        d = self.decl(name)
        if d.kind == "enum":
            w = enum_width(d)
            return w, w
        if d.kind == "alias":
            return self.field_bounds(name, d.fields[0], suite)
        low = 0
        high: int | None = 0
        exclusive = self.exclusive.get(name, ())
        excl_bounds = []
        for f in d.fields:
            lo, hi = self.field_bounds(name, f, suite)
            if f.name in exclusive:
                excl_bounds.append((lo, hi))
                continue
            low += lo
            high = None if high is None or hi is None else high + hi
        if excl_bounds:
            # All fields empty is the smallest; the largest has one field at its largest.
            low += sum(b[0] for b in excl_bounds)
            prefixes = sum(b[0] for b in excl_bounds)
            widest = max_or_none([None if b[1] is None else b[1] - b[0] for b in excl_bounds])
            high = None if high is None or widest is None else high + prefixes + widest
        return low, high

    def size(self, name: str, suite: str, fill: dict[str, int]) -> int:
        """The size of one instance; `fill` gives, per "Struct.field", the content bytes of each
        list and `[...]` field that is not empty."""
        if name in NUMBERS:
            return NUMBERS[name]
        d = self.decl(name)
        if d.kind == "enum":
            return enum_width(d)
        if d.kind == "alias":
            return self.field_size(d.fields[0], suite, fill, f"{name}.{d.fields[0].name}")
        return sum(self.field_size(f, suite, fill, f"{name}.{f.name}") for f in d.fields)

    def field_size(self, f: Field, suite: str, fill: dict[str, int], key: str) -> int:
        if f.form == "single":
            if f.type not in NUMBERS and self.decl(f.type).kind == "alias":
                # An aliased field takes its content from the key of the field that uses the alias.
                return self.field_size(self.decl(f.type).fields[0], suite, fill, key)
            return self.size(f.type, suite, fill)
        if f.form == "fixed":
            return self.resolve_length(f.length or "", suite)
        if f.form == "rest":
            return fill.get(key, 0)
        if f.ceiling is None:
            raise FormatError(f"{key}: a field without a ceiling")
        content = fill.get(key, f.floor or 0)
        if not (f.floor or 0) <= content <= f.ceiling:
            raise FormatError(f"{key}: {content} bytes are outside {f.floor}..{f.ceiling}")
        return length_width(f.ceiling) + content


def max_or_none(values: list[int | None]) -> int | None:
    if any(v is None for v in values):
        return None
    return max(v for v in values if v is not None)


def length_width(ceiling: int) -> int:
    for width in (1, 2, 3, 4):
        if ceiling <= 2 ** (8 * width) - 1:
            return width
    raise FormatError(f"a list ceiling of {ceiling} needs more than 4 bytes of length")


def field_width(model: Model, f: Field, suite: str) -> str:
    """How the table of Section 13.1 would write the width of a field."""
    if f.form == "fixed":
        return f"{f.length} bytes"
    if f.form == "single":
        if f.type in NUMBERS:
            return f.type
        if f.type not in model.decls:
            return f"undefined {f.type}"  # check_types reports it
        d = model.decls[f.type]
        if d.kind == "enum":
            return f"uint{8 * enum_width(d)}"
        if d.kind == "alias":
            return field_width(model, d.fields[0], suite)
        return f"struct {f.type}"
    return f"{f.form} of {f.type}"


def field_schema(model: Model, struct: str, f: Field) -> dict[str, object]:
    out: dict[str, object] = {"name": f.name, "type": f.type}
    resolved = f.type
    if f.form == "single" and f.type in model.decls and model.decls[f.type].kind == "alias":
        out["alias"] = True
    if f.form == "single":
        if f.type in NUMBERS:
            out["kind"] = "number"
            out["width"] = NUMBERS[f.type]
        elif model.decls[resolved].kind == "enum":
            out["kind"] = "enum"
            out["width"] = enum_width(model.decls[resolved])
        elif model.decls[resolved].kind == "alias":
            out["kind"] = "alias"
        else:
            out["kind"] = "struct"
    elif f.form == "fixed":
        out["kind"] = "bytes"
        length = f.length or ""
        if length.isdigit():
            out["length"] = int(length)
        else:
            out["length"] = length
            out["length_in_suite"] = {
                suite: model.resolve_length(length, suite) for suite in SUITES if length in model.lengths[suite]
            }
    elif f.form == "rest":
        out["kind"] = "rest"
    else:
        out["kind"] = "list"
        out["floor"] = f.floor
        out["ceiling"] = f.ceiling
        out["length_width"] = length_width(f.ceiling or 0)
        lm = model.list_max(struct, f)
        if lm is not None and lm.elements is not None:
            out["maximum"] = {"elements": lm.elements}
        elif lm is not None and lm.bytes is not None:
            out["maximum"] = {"bytes": lm.bytes}
    return out


def schema_content(model: Model) -> dict[str, Any]:
    """What docs/spec/format-schema.json holds, as Python objects."""
    types = []
    for d in model.order:
        entry: dict[str, object] = {"name": d.name, "kind": d.kind, "section": d.section}
        if d.kind == "enum":
            entry["width"] = enum_width(d)
            entry["values"] = [{"name": n, "value": v} for n, v in d.values]
        elif d.kind == "alias":
            entry["of"] = field_schema(model, d.name, d.fields[0])
        else:
            entry["fields"] = [field_schema(model, d.name, f) for f in d.fields]
        size = {}
        for suite in SUITES:
            if not model.defined(d.name, suite):
                continue
            lo, hi = model.bounds(d.name, suite)
            size[suite] = {"min": lo, "max": hi}
        entry["size"] = size
        types.append(entry)
    return {
        "description": (
            "The structures of the message format of Ciphered Private Bus, built from "
            "docs/spec/format.toml by .github/scripts/check_format.py. Where this file and "
            "format.toml differ, format.toml is right."
        ),
        "specification_version": model.specification_version(),
        "named_numbers": model.named,
        "cipher_suites": {s: {k: v for k, v in model.lengths[s].items() if k not in model.named} for s in SUITES},
        "types": types,
    }


def build_schema(model: Model) -> str:
    return json.dumps(schema_content(model), indent=2, ensure_ascii=True) + "\n"
