#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks docs/spec/format.md and builds docs/spec/format-schema.json from it.

The document is the only source. The program reads its `struct` and `enum` blocks (the notation
of Section 2), the lengths of Section 4.2 and the tables of Sections 9.4, 13.1, 13.4, 16 and
Appendix A, and checks that:

  * every type a field names is defined once, in the document or among the base types of
    Section 2.2, and every field has one of the four kinds of Section 2.2;
  * a field of the form `[...]` is the last field of its structure and is opaque;
  * every list of a message has a named maximum in the list table of Section 13.1, and the two
    tables of Section 13.1 give the widths and length prefixes the declarations have;
  * every length that a cipher suite sets is in the table of Section 4.2;
  * every row of the table of Section 13.4, and every size named in the text that this program
    knows of, equals the size computed from the structures, for both cipher suites, and the
    largest data packet fits one datagram (Section 12);
  * every approximate number of Sections 9.3 and 13.1 ("about 136 years") agrees with the width
    of its field, to the digits it is written with;
  * the values of every enumeration agree with Appendix A, with the tables of Sections 9.4 and 16
    and with the counts of Section 13.1, and every message kind and packet kind is the kind of
    exactly one structure;
  * every reference to a section or appendix of the document names one that exists;
  * Appendix C, Device States, has exactly one row for each pair of a state and an input and lists
    every message kind and packet kind of Appendix A among its inputs; Appendix B.2 names every step
    of the state model models/bus/bus.pyv once, with the rows of Appendix C it does, or none.

Four things the document says in words and the sizes need (a LineSet has one non-empty field, the
payload is at most 1024 bytes, the elements of an inclusion proof are hashes, an announced session
is read by its own header) are held in this program, each with a phrase the document must still
contain; so is the sentence of Section 2 that names the schema file.

It then builds the schema and compares it byte for byte with docs/spec/format-schema.json.

  check_format.py               check the document and the schema file
  check_format.py --write       check the document and write the schema file
  check_format.py --unchecked   also list the sizes in the text that no check covers
  check_format.py --bus PATH    take the steps of the state model from PATH
"""

from __future__ import annotations

import argparse
import functools
import itertools
import json
import math
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs" / "spec" / "format.md"
SCHEMA = ROOT / "docs" / "spec" / "format-schema.json"
BUS_MODEL = ROOT / "models" / "bus" / "bus.pyv"

SUITES = ("0x0001", "0x0002", "0x0003", "0x0004", "0x0005", "0x0006")
NUMBERS = {"uint8": 1, "uint16": 2, "uint24": 3, "uint32": 4, "uint64": 8}
BASE_TYPES = set(NUMBERS) | {"opaque"}
# The longest name a named number may have (the readable-code rule of CONTRIBUTING.md).
MAX_NAME_LENGTH = 64
HEX_BASE = 16
DECIMAL_BASE = 10
# How much text before a match the messages show, and how far back a reference to another
# document ("[RFC8446], Section 4") is looked for.
CONTEXT_BEFORE_SIZE = 50
REFERENCE_LOOKBEHIND = 20
REFERENCE_CONTEXT = 40


class FormatError(Exception):
    """A defect of the document that stops the check."""


class UndefinedInSuiteError(FormatError):
    """A length that Section 4.2 gives as "none" for a suite: what uses it does not exist there."""


# --------------------------------------------------------------------------- document


@dataclass
class Heading:
    number: str
    title: str
    line: int


@dataclass
class Block:
    section: str
    line: int
    text: str


@dataclass
class Document:
    text: str
    headings: list[Heading]
    blocks: list[Block]

    def section_text(self, number: str) -> str:
        """The text of a section, its subsections included."""
        lines = self.text.splitlines()
        start = None
        for i, h in enumerate(self.headings):
            if h.number == number:
                start = h.line
                depth = number.count(".")
                end = len(lines)
                for later in self.headings[i + 1 :]:
                    if later.number.count(".") <= depth:
                        end = later.line - 1
                        break
                return "\n".join(lines[start - 1 : end])
        raise FormatError(f"section {number} not found")

    def tables(self, number: str) -> list[list[list[str]]]:
        """The tables of a section, each as rows of cells, without the header and rule rows."""
        out: list[list[list[str]]] = []
        current: list[list[str]] = []
        for line in [*self.section_text(number).splitlines(), ""]:
            if line.startswith("|"):
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                current.append(cells)
            elif current:
                out.append(current[2:])
                current = []
        return out


HEADING_RE = re.compile(r"^(#{2,3}) (?:Appendix )?([0-9]+(?:\.[0-9]+)*|[A-Z](?:\.[0-9]+)*)\. (.+)$")


def parse_document(text: str) -> Document:
    headings: list[Heading] = []
    blocks: list[Block] = []
    lines = text.splitlines()
    section = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        m = HEADING_RE.match(line)
        if m:
            headings.append(Heading(m.group(2), m.group(3), i + 1))
            section = m.group(2)
        elif line.startswith("```"):
            start = i + 1
            body: list[str] = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                body.append(lines[i])
                i += 1
            blocks.append(Block(section, start + 1, "\n".join(body)))
        i += 1
    return Document(text, headings, blocks)


# --------------------------------------------------------------------------- declarations


@dataclass
class Field:
    type: str
    name: str
    form: str  # "single", "fixed", "rest", "list"
    length: str | None = None  # for "fixed": a number or a suite length name
    floor: int | None = None
    ceiling: int | None = None
    comment: str = ""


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


def parse_number(text: str, named: dict[str, int] | None = None) -> int:
    text = text.strip().replace(" ", "")
    if named and text in named:
        return named[text]
    m = re.fullmatch(r"2\^(\d+)(?:-(\d+))?", text)
    if m:
        return 2 ** int(m.group(1)) - int(m.group(2) or 0)
    return int(text, 0)


FIELD_RE = re.compile(
    r"^(?P<type>[A-Za-z_][A-Za-z0-9_]*)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"(?:\[(?P<fixed>[^\]]+)\]|<(?P<floor>[^.>]+)\.\.(?P<ceiling>[^>]+)>)?;$"
)


def parse_bound(text: str, named: dict[str, int], where: str, ceiling: bool) -> int:
    """A list floor or ceiling: a ceiling is the largest value of a width (2^k-1) or a named
    number (Section 2.2); a floor is a small number or a named number."""
    t = text.strip()
    if t in named:
        return named[t]
    if ceiling and not re.fullmatch(r"2\^\d+-1", t):
        raise FormatError(f"{where}: the ceiling {t} is neither 2^k-1 nor a named number (Sections 2.2 and 2.4)")
    return parse_number(t)


def parse_field(text: str, comment: str, where: str, named: dict[str, int] | None = None) -> Field:
    named = named or {}
    m = FIELD_RE.match(text)
    if not m:
        raise FormatError(f"{where}: cannot read the field '{text}'")
    if m.group("fixed") is not None:
        fixed = m.group("fixed").strip()
        if fixed == "...":
            return Field(m.group("type"), m.group("name"), "rest", comment=comment)
        if re.fullmatch(r"\d+", fixed):
            raise FormatError(f"{where}: the length {fixed} of {m.group('name')} has no name (Section 2.4)")
        return Field(m.group("type"), m.group("name"), "fixed", length=fixed, comment=comment)
    if m.group("floor") is not None:
        return Field(
            m.group("type"),
            m.group("name"),
            "list",
            floor=parse_bound(m.group("floor"), named, where, ceiling=False),
            ceiling=parse_bound(m.group("ceiling"), named, where, ceiling=True),
            comment=comment,
        )
    return Field(m.group("type"), m.group("name"), "single", comment=comment)


def split_statements(block: str) -> list[tuple[str, str, int]]:
    """Statements of a block with their comments, as (code, comment, line offset)."""
    out: list[tuple[str, str, int]] = []
    code_lines = block.splitlines()
    i = 0
    while i < len(code_lines):
        line = code_lines[i]
        comment = ""
        while "/*" in line:
            start = line.index("/*")
            rest = line[start + 2 :]
            j = i
            while "*/" not in rest:
                j += 1
                if j >= len(code_lines):
                    raise FormatError("a comment is not closed")
                rest += " " + code_lines[j].strip()
            end = rest.index("*/")
            comment = (comment + " " + rest[:end].strip()).strip()
            line = line[:start] + rest[end + 2 :]
            i = j
        out.append((line.rstrip(), comment, i))
        i += 1
    return out


ENUM_OPEN = re.compile(r"enum : (uint8|uint16) \{")


def parse_declarations(doc: Document, named: dict[str, int] | None = None) -> list[Decl]:
    named = named or {}
    decls: list[Decl] = []
    for block in doc.blocks:
        statements = split_statements(block.text)
        k = 0
        while k < len(statements):
            code, comment, offset = statements[k]
            stripped = code.strip()
            line = block.line + offset
            where = f"line {line}"
            if not stripped:
                k += 1
                continue
            if re.match(r"enum\s*\{", stripped):
                raise FormatError(
                    f"{where}: an enumeration without its width; write enum : uint8 {{ ... }} (Section 2.2)"
                )
            one_enum = re.fullmatch(r"enum : (uint8|uint16) \{(.*)\} ([A-Za-z_][A-Za-z0-9_]*);", stripped)
            if one_enum:
                decls.append(
                    parse_enum(one_enum.group(3), one_enum.group(2).split(","), block, line, one_enum.group(1))
                )
                k += 1
                continue
            opened = ENUM_OPEN.fullmatch(stripped)
            if stripped.startswith("enum") and not opened:
                raise FormatError(f"{where}: cannot read the enumeration '{stripped}'; its width is uint8 or uint16")
            if stripped == "struct {" or opened:
                kind = "enum" if opened else "struct"
                body: list[tuple[str, str, int]] = []
                k += 1
                while k < len(statements) and not statements[k][0].strip().startswith("}"):
                    body.append(statements[k])
                    k += 1
                if k >= len(statements):
                    raise FormatError(f"{where}: {kind} is not closed")
                end = re.fullmatch(r"\} ([A-Za-z_][A-Za-z0-9_]*);", statements[k][0].strip())
                if not end:
                    raise FormatError(f"{where}: cannot read the end of the {kind}")
                name = end.group(1)
                if kind == "enum":
                    items = [c.strip() for c, _, _ in body]
                    if opened is None:
                        raise FormatError(f"{name}: the enum has no opening line")
                    decls.append(parse_enum(name, items, block, line, opened.group(1)))
                else:
                    fields = []
                    for code2, comment2, off2 in body:
                        if code2.strip():
                            fields.append(parse_field(code2.strip(), comment2, f"line {block.line + off2}", named))
                    decls.append(Decl(name, "struct", block.section, line, fields=fields))
                k += 1
                continue
            alias = FIELD_RE.match(stripped)
            if alias and alias.group("type") in BASE_TYPES:
                f = parse_field(stripped, comment, where, named)
                decls.append(Decl(f.name, "alias", block.section, line, fields=[f]))
            # Any other line of a block is pseudocode (key schedule, sealing), not a declaration.
            k += 1
    return decls


def parse_enum(name: str, items: list[str], block: Block, line: int, width: str) -> Decl:
    decl = Decl(name, "enum", block.section, line)
    decl.enum_bytes = NUMBERS[width]
    decl.enum_max = 2 ** (8 * decl.enum_bytes) - 1
    for raw_item in items:
        item = raw_item.strip().rstrip(",").strip()
        if not item:
            continue
        if re.fullmatch(r"\(\d+\)", item):
            raise FormatError(
                f"line {line}: enumeration {name} gives its width by the bare number {item}; "
                f"write enum : {width} {{ ... }} (Section 2.2)"
            )
        m = re.fullmatch(r"([a-z_][a-z0-9_]*)\((0x[0-9A-Fa-f]+|\d+)\)", item)
        if not m:
            raise FormatError(f"line {line}: cannot read the enumeration item '{item}'")
        decl.values.append((m.group(1), int(m.group(2), 0)))
    for v_name, value in decl.values:
        if value > decl.enum_max:
            raise FormatError(f"line {line}: {name}.{v_name} = {value:#x} does not fit {width}")
    range_bounds(decl)
    return decl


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


# --------------------------------------------------------------------------- named numbers


def parse_named_numbers(doc: Document) -> dict[str, int]:
    """The table of Section 2.4: name to value."""
    out: dict[str, int] = {}
    for row in doc.tables("2.4")[0]:
        m = re.fullmatch(r"`([A-Za-z_][A-Za-z0-9_]*)`", row[0])
        if not m:
            raise FormatError(f"Section 2.4: cannot read the name {row[0]}")
        if m.group(1) in out:
            raise FormatError(f"Section 2.4: {m.group(1)} is named twice")
        if len(m.group(1)) > MAX_NAME_LENGTH:
            raise FormatError(f"Section 2.4: the name {m.group(1)} is longer than {MAX_NAME_LENGTH} characters")
        out[m.group(1)] = parse_number(row[1])
    return out


# --------------------------------------------------------------------------- suite lengths


NO_LENGTH = "none"


def parse_suite_lengths(doc: Document) -> tuple[dict[str, dict[str, int]], dict[str, set[str]]]:
    """The lengths of Section 4.2, per cipher suite, and the lengths a suite gives as "none"; the
    rows that are not lengths are left out."""
    lengths: dict[str, dict[str, int]] = {s: {} for s in SUITES}
    absent: dict[str, set[str]] = {s: set() for s in SUITES}
    tables = doc.tables("4.2")
    if not tables:
        raise FormatError("Section 4.2 has no table of lengths")
    for row in tables[0]:
        name, _meaning, *values = row
        if len(values) != len(SUITES):
            raise FormatError(f"Section 4.2: row {name} does not have a value for each suite")
        given = [v for v in values if v != NO_LENGTH]
        if not given or not all(v.replace(" ", "").isdigit() for v in given):
            continue  # a count such as Nfail, not a length
        for suite, value in zip(SUITES, values, strict=True):
            if value == NO_LENGTH:
                absent[suite].add(name)
            else:
                lengths[suite][name] = int(value.replace(" ", ""))
    return lengths, absent


# --------------------------------------------------------------------------- list maxima


@dataclass
class ListMax:
    elements: int | None = None
    bytes: int | None = None


def parse_list_maxima(doc: Document) -> dict[str, ListMax]:
    """The list table of Section 13.1: field name (or type name) to its named maximum."""
    out: dict[str, ListMax] = {}
    for table in doc.tables("13.1"):
        if not table or len(table[0]) != 4:
            continue
        # The list table is the one whose second column holds maxima.
        for name_cell, maximum, _width, _reason in table:
            if not re.match(r"^(by bytes|\d)", maximum):
                break
            m = re.fullmatch(r"by bytes, up to (.+)", maximum)
            if m:
                lm = ListMax(bytes=parse_number(m.group(1)))
            elif maximum.startswith("by bytes"):
                # Bounded only by the length of the message that holds the list.
                lm = ListMax()
            elif maximum.endswith(" bytes"):
                lm = ListMax(bytes=parse_number(maximum[: -len(" bytes")]))
            else:
                lm = ListMax(elements=parse_number(maximum))
            # "`field` of Type": keyed by the field name; a cell without a field name names a
            # type in words ("display name" is DisplayName).
            names = re.findall(r"`([a-z_]+)`", name_cell) or ["".join(w.capitalize() for w in name_cell.split())]
            for n in names:
                out[n] = lm
    return out


# --------------------------------------------------------------------------- facts


@dataclass
class Fact:
    """Something the document says in words that the sizes need; the anchor must be in the text."""

    anchor: str


# A LineSet has at most one non-empty field (Section 5).
EXCLUSIVE = {"LineSet": ("list", "runs", "bitmap")}
EXCLUSIVE_FACT = Fact("or with more than one field non-empty, is malformed")
# A `[...]` field that is not last in the message it sits in carries a whole message, read by its
# own header and length (Section 7.3).
SELF_DELIMITED = {
    ("AnnouncedSession", "announcement"): ("SessionAnnouncement", "AddressedSessionAnnouncement"),
    ("AnnouncementWithLine", "announcement"): ("SessionAnnouncement", "AddressedSessionAnnouncement"),
}
SELF_DELIMITED_FACT = Fact("`announcement` is read by its own header")
# The payload of a data packet is at most 1024 bytes (Sections 9.5 and 13.1).
REST_MAX = {("DataPacketContent", "payload"): "max_payload_length"}
REST_MAX_FACT = Fact("at most `max_payload_length` bytes in every group")
# The elements of the `path` of an inclusion proof are hashes of Nh bytes (Section 6.2).
# The document says that the schema is built from it and that it takes precedence (Section 2).
SCHEMA_FACT = Fact("where the two differ, this document takes precedence")
FACTS = (EXCLUSIVE_FACT, SELF_DELIMITED_FACT, REST_MAX_FACT, SCHEMA_FACT)


# --------------------------------------------------------------------------- model


@dataclass
class Model:
    doc: Document
    decls: dict[str, Decl]
    order: list[Decl]
    lengths: dict[str, dict[str, int]]
    maxima: dict[str, ListMax]
    named: dict[str, int] = field(default_factory=dict)
    absent: dict[str, set[str]] = field(default_factory=dict)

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
        raise FormatError(f"length {length} is not in the table of Section 4.2")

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
        if f.name in self.maxima:
            return self.maxima[f.name]
        if struct in self.maxima:
            return self.maxima[struct]
        return None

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
            if key in SELF_DELIMITED:
                sizes = [self.bounds(t, suite) for t in SELF_DELIMITED[key]]
                return min(s[0] for s in sizes), max_or_none([s[1] for s in sizes])
            return 0, self.named[REST_MAX[key]] if key in REST_MAX else None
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
        exclusive = EXCLUSIVE.get(name, ())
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


def build_model(text: str) -> Model:
    doc = parse_document(text)
    named = parse_named_numbers(doc)
    order = parse_declarations(doc, named)
    decls: dict[str, Decl] = {}
    for d in order:
        if d.name in decls:
            raise FormatError(f"line {d.line}: {d.name} is defined twice (first at line {decls[d.name].line})")
        decls[d.name] = d
    lengths, absent = parse_suite_lengths(doc)
    for suite in SUITES:
        for name, value in named.items():
            if name.startswith("N"):
                if name in lengths[suite]:
                    raise FormatError(f"{name} is named in both Section 2.4 and Section 4.2")
                lengths[suite][name] = value
    return Model(doc, decls, order, lengths, parse_list_maxima(doc), named, absent)


# --------------------------------------------------------------------------- checks


def check_facts(model: Model, errors: list[str]) -> None:
    flat = " ".join(model.doc.text.split())
    for fact in FACTS:
        if fact.anchor not in flat:
            errors.append(f"the document no longer says '{fact.anchor}', which the sizes rely on")


def roots(model: Model) -> list[str]:
    """Structures that are messages, packet contents or sealed or signed contents."""
    out = []
    for d in model.order:
        if d.kind != "struct" or not d.fields:
            continue
        if d.fields[0].type in ("MessageHeader", "PacketHeader", "PacketKind") or d.name.endswith("Content"):
            out.append(d.name)
    return out


def reachable(model: Model, start: list[str]) -> set[str]:
    seen: set[str] = set()
    stack = list(start)
    while stack:
        name = stack.pop()
        if name in seen or name not in model.decls:
            continue
        seen.add(name)
        for f in model.decls[name].fields:
            stack.append(f.type)
        for key, targets in SELF_DELIMITED.items():
            if key[0] == name:
                stack.extend(targets)
    return seen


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


def fields_named(model: Model, name: str, wire: set[str]) -> list[tuple[str, Field]]:
    return [(d.name, f) for d in model.order if d.name in wire for f in d.fields if f.name == name]


def check_width_tables(model: Model, errors: list[str]) -> None:
    """The two tables of Section 13.1 against the declarations of the fields they name."""
    wire = reachable(model, roots(model))
    tables = [t for t in model.doc.tables("13.1") if t and len(t[0]) == 4]
    if len(tables) < 2:
        errors.append("Section 13.1 does not have its table of widths and its table of lists")
        return
    for name_cell, width, _range, _reason in tables[0]:
        stated = re.sub(r"(, seconds| each)$", "", width)
        # "`name`" or "`name` of Type and of Type" (as "`salt` of DisplayNames").
        for m in re.finditer(r"`([a-z_]+)`((?:(?: and)? of [A-Z][A-Za-z]+)*)", name_cell):
            name, owners = m.group(1), re.findall(r"[A-Z][A-Za-z]+", m.group(2))
            found = [x for x in fields_named(model, name, wire) if not owners or x[0] in owners]
            if not found:
                errors.append(f"Section 13.1: `{name}` is not a field of any message")
            for struct, f in found:
                actual = field_width(model, f, SUITES[0])
                if actual != stated:
                    errors.append(f"Section 13.1: `{name}` is {stated}, but {struct}.{name} is {actual}")
    for name_cell, _maximum, width, _reason in tables[1]:
        names = re.findall(r"`([a-z_]+)`", name_cell)
        if names:
            found = [x for n in names for x in fields_named(model, n, wire) if x[1].form == "list"]
        else:
            alias = "".join(w.capitalize() for w in name_cell.split())
            found = [(alias, model.decl(alias).fields[0])] if alias in model.decls else []
        if not found:
            errors.append(f"Section 13.1: the list '{name_cell}' is not a list of any message")
        for struct, f in found:
            if f.ceiling is None:
                raise FormatError(f"{struct}.{f.name}: a field without a ceiling")
            actual = f"uint{8 * length_width(f.ceiling)}"
            if actual != width:
                errors.append(
                    f"Section 13.1: list '{name_cell}' has a {width} length, but {struct}.{f.name} has {actual}"
                )
            lm = model.list_max(struct, f)
            for suite in SUITES:
                element = model.element_size(struct, f, suite, "max")
                most = lm.bytes if lm and lm.bytes is not None else None
                if lm and lm.elements is not None and element is not None:
                    most = lm.elements * element
                if most is not None and most > f.ceiling:
                    errors.append(
                        f"Section 13.1: list '{name_cell}' reaches {most} bytes in suite {suite}, "
                        f"above the ceiling {f.ceiling} of {struct}.{f.name}"
                    )


def check_types(model: Model, errors: list[str]) -> None:
    wire = reachable(model, roots(model))
    for d in model.order:
        names = [f.name for f in d.fields]
        for n in sorted(set(names)):
            if names.count(n) > 1 and d.kind == "struct":
                errors.append(f"line {d.line}: {d.name} has two fields named {n}")
        for i, f in enumerate(d.fields):
            where = f"line {d.line}: {d.name}.{f.name}"
            if f.type not in BASE_TYPES and f.type not in model.decls:
                errors.append(f"{where}: type {f.type} is not defined")
                continue
            if f.form in ("fixed", "rest") and f.type != "opaque":
                errors.append(f"{where}: only opaque has a fixed length (Section 2.2)")
            if f.form == "single" and f.type == "opaque":
                errors.append(f"{where}: opaque needs a length or a list ceiling (Section 2.2)")
            if f.form == "fixed":
                for suite in SUITES:
                    try:
                        model.resolve_length(f.length or "", suite)
                    except UndefinedInSuiteError:
                        continue
                    except FormatError as exc:
                        errors.append(f"{where}: {exc}")
                        break
            if f.form == "rest" and i != len(d.fields) - 1:
                errors.append(f"{where}: [...] runs to the end, so it must be the last field")
            if f.form == "list":
                if f.floor is None or f.ceiling is None:
                    raise FormatError(f"{where}: a list without bounds")
                if f.floor > f.ceiling:
                    errors.append(f"{where}: floor above ceiling")
                if d.name in wire and model.list_max(d.name, f) is None:
                    errors.append(f"{where}: list has no named maximum in the list table of Section 13.1")
    # A structure that ends in [...] may stand before other fields only if it carries a whole message.
    for d in model.order:
        for i, f in enumerate(d.fields):
            if f.type in model.decls and i != len(d.fields) - 1:
                inner = model.decls[f.type]
                if (
                    inner.kind == "struct"
                    and inner.fields
                    and inner.fields[-1].form == "rest"
                    and (inner.name, inner.fields[-1].name) not in SELF_DELIMITED
                ):
                    errors.append(
                        f"line {d.line}: {d.name}.{f.name}: {inner.name} ends in [...] and "
                        f"is not the last field, so its end cannot be found"
                    )


# 13.4 rows: label to (structure, variables and their sample values, how to fill the structure).
Filler = Callable[[Model, str, dict[str, int]], dict[str, int]]


@dataclass
class Row:
    struct: str
    samples: list[dict[str, int]] = field(default_factory=lambda: [{}])
    fill: Filler = lambda m, s, v: {}
    largest: dict[str, int] | None = None  # the variables at which "at most" is reached


def sealed(content: str, extra: Filler = lambda m, s, v: {}, field_name: str = "Packet.sealed") -> Filler:
    def fill(m: Model, suite: str, v: dict[str, int]) -> dict[str, int]:
        inner = extra(m, suite, v)
        return {field_name: m.size(content, suite, inner) + m.lengths[suite]["Nt"]}

    return fill


def lineset_bytes(p: int, r: int, n: int) -> tuple[int, int, int]:
    """Bytes of `list`, `runs` and `bitmap` of a set of p lines in r runs out of n (Section 5)."""
    b = math.ceil(n / 8)
    if p == 0:
        return 0, 0, 0
    if 2 * p <= 4 * r and 2 * p <= b:
        return 2 * p, 0, 0
    if 4 * r < b:
        return 0, 4 * r, 0
    return 0, 0, b


def line_fill(m: Model, suite: str, v: dict[str, int]) -> dict[str, int]:
    lst, runs, bm = lineset_bytes(v.get("p", 0), v.get("r", 0), v["N"])
    return {"LineSet.list": lst, "LineSet.runs": runs, "LineSet.bitmap": bm}


# Run counts at the edges of the `runs` form: max_line_runs and one more (Section 5).
EDGE_RUNS = (2047, 2048)
# The length of an AEAD block in bytes, for the counts of Sections 9.2 and 9.10.
AEAD_BLOCK = 16


def line_samples(sizes: tuple[int, ...]) -> list[dict[str, int]]:
    """Sets of p lines in r runs out of N; a set of p lines has from 1 to min(p, N - p) runs."""
    out = []
    for n in sizes:
        for p in (0, 1, 2, 4, 5, 100, 4096, 4097, 10_000, n - 1):
            if p >= n:
                continue
            edges = {min(p, e) for e in EDGE_RUNS}
            for r in sorted({0 if p == 0 else 1, min(p, 2), *edges, min(p, max(1, n - p))}):
                if (p == 0) != (r == 0) or r > max(1, n - p):
                    continue
                out.append({"p": p, "r": r, "N": n})
    return out


def proof_fill(m: Model, suite: str, v: dict[str, int]) -> dict[str, int]:
    """`d` hashes in the path of an inclusion proof."""
    return {"InclusionProof.path": v["d"] * m.lengths[suite]["Nh"]}


def host_line_fill(m: Model, suite: str, v: dict[str, int]) -> dict[str, int]:
    """A HostLine with u owner key updates and the receiver's line; every inclusion proof has d hashes.
    The host's line has no permissions (Section 6.2); the receiver's line has p permissions in r runs
    out of N."""
    updates = {"HostLine.owner_key_updates": v.get("u", 0) * m.size("OwnerKeyUpdate", suite, {})}
    own = m.size("ProvenLine", suite, {**line_fill(m, suite, v), **proof_fill(m, suite, v)})
    return {**proof_fill(m, suite, v), **updates, "HostLine.own_line": own}


def named_line_fill(m: Model, suite: str, v: dict[str, int]) -> dict[str, int]:
    return {**line_fill(m, suite, v), **proof_fill(m, suite, v), "SaltedName.name": v["n"]}


def removal_fill(m: Model, suite: str, v: dict[str, int]) -> dict[str, int]:
    """A HostLine that shows a removal: u owner key updates and two neighbors (Section 7.6); every
    inclusion proof has d hashes."""
    neighbor = m.size("ProvenKey", suite, proof_fill(m, suite, v))
    updates = {"HostLine.owner_key_updates": v.get("u", 0) * m.size("OwnerKeyUpdate", suite, {})}
    return {**proof_fill(m, suite, v), **updates, "KeyAbsenceProof.neighbors": TWO_NEIGHBORS * neighbor}


# The most neighbors of a proof of absence (Section 6.8).
TWO_NEIGHBORS = 2


def evidence_fill(m: Model, suite: str, v: dict[str, int]) -> dict[str, int]:
    """Copied key evidence of two session announcements (a = 0) or two addressed ones (a = 1)."""
    kind = "AddressedSessionAnnouncement" if v["a"] else "SessionAnnouncement"
    return {"AnnouncedSession.announcement": m.size(kind, suite, {})}


def largest_host_line(m: Model, suite: str) -> int:
    """A HostLine with as many owner key updates as the host keeps by default and the largest line of
    its receiver (Section 7.4)."""
    largest = {
        **SIZE_ROWS["GroupStateLine"].largest,
        "d": max(PATH_LENGTHS),
        "u": m.named["default_kept_owner_key_updates"],
    }
    return m.size("HostLine", suite, host_line_fill(m, suite, largest))


PATH_LENGTHS = (0, 1, 2, 15, 16)
# Sample sizes of a group for the size table; the largest is max_members of Section 2.4, which
# check_named_numbers compares with the document.
LARGEST_GROUP = 65535
LARGEST_DISPLAY_NAME = 255
# Datagram sizes that Section 12 relies on: the minimum IPv6 MTU ([RFC8200], Section 5), the
# IPv6 and UDP headers, and the smallest datagram QUIC requires of a path ([RFC9000], 8.2.1).
IPV6_MINIMUM_MTU = 1280
IPV6_HEADER_LENGTH = 40
UDP_HEADER_LENGTH = 8
QUIC_MINIMUM_DATAGRAM = 1200
UDP_PAYLOAD_ROOM = IPV6_MINIMUM_MTU - IPV6_HEADER_LENGTH - UDP_HEADER_LENGTH
# The largest length a 3-byte field can hold (Section 3.1).
THREE_BYTE_MAXIMUM = 2**24 - 1
# A sample of a large sealed content in the size table.
ONE_MEBIBYTE = 1_048_576  # 2^20


SIZE_ROWS: dict[str, Row] = {
    "GroupState": Row("GroupState"),
    "GroupStateLine": Row(
        "GroupStateLine",
        line_samples((1, 2, 8, 9, 64, 65, 1000, 16_400, LARGEST_GROUP)),
        line_fill,
        {"p": 32_768, "r": 32_768, "N": LARGEST_GROUP},
    ),
    "InclusionProof": Row("InclusionProof", [{"d": d} for d in PATH_LENGTHS], proof_fill, {"d": 16}),
    "OwnerKeyUpdate": Row("OwnerKeyUpdate"),
    "GroupClosure": Row("GroupClosure"),
    "AnnouncementWithLine with a SessionAnnouncement": Row(
        "AnnouncementWithLine",
        [{**x, "d": d} for x in line_samples((2, 1000, LARGEST_GROUP)) for d in PATH_LENGTHS],
        lambda m, s, v: {
            **line_fill(m, s, v),
            **proof_fill(m, s, v),
            "AnnouncementWithLine.announcement": m.size("SessionAnnouncement", s, {}),
        },
    ),
    "GroupStateCertificate with empty sets": Row("GroupStateCertificate"),
    "SessionAnnouncement": Row("SessionAnnouncement"),
    "AddressedSessionAnnouncement": Row("AddressedSessionAnnouncement"),
    "CopiedKeyEvidence": Row("CopiedKeyEvidence"),
    "HostLine with the receiver's line": Row(
        "HostLine",
        [
            {**x, "d": d, "u": u}
            for x in line_samples((2, 1000, LARGEST_GROUP))
            for d in PATH_LENGTHS
            for u in (0, 1, 255)
        ],
        host_line_fill,
    ),
    "KeyNotInGroup": Row("KeyNotInGroup"),
    "AnnouncementWithState with a SessionAnnouncement": Row(
        "AnnouncementWithState",
        [{**x, "d": d} for x in line_samples((2, 1000, LARGEST_GROUP)) for d in PATH_LENGTHS],
        lambda m, s, v: {
            **line_fill(m, s, v),
            **proof_fill(m, s, v),
            "AnnouncementWithState.announcement": m.size("SessionAnnouncement", s, {}),
        },
    ),
    "HostLine with two neighbors": Row(
        "HostLine",
        [{"d": d, "u": u} for d in PATH_LENGTHS for u in (0, 1, 255)],
        removal_fill,
    ),
    "BootstrappingCode": Row("BootstrappingCode"),
    "BootstrappingCodeNamedDevice": Row("BootstrappingCodeNamedDevice"),
    "BootstrappingCodeFromDevice": Row("BootstrappingCodeFromDevice"),
    "NewDeviceAnnouncement": Row("NewDeviceAnnouncement"),
    "BootstrapHostAnnouncement": Row("BootstrapHostAnnouncement"),
    "BootstrapDeviceAnnouncement": Row("BootstrapDeviceAnnouncement"),
    "ShortCodeAnnouncement": Row("ShortCodeAnnouncement"),
    "ShortCodeHostAnnouncement": Row("ShortCodeHostAnnouncement"),
    "ShortCodeDeviceAnnouncement": Row("ShortCodeDeviceAnnouncement"),
    "ShortCodeConfirmation": Row("ShortCodeConfirmation"),
    "ShortCodeDeviceConfirmation": Row("ShortCodeDeviceConfirmation"),
    "AdmissionRequest": Row(
        "AdmissionRequest",
        [{"n": n} for n in (1, 2, LARGEST_DISPLAY_NAME)],
        lambda m, s, v: {"AdmissionRequest.proposed_display_name": v["n"]},
    ),
    "OwnerRequest": Row(
        "OwnerRequest",
        [{"m": x} for x in (0, 7, 1000, ONE_MEBIBYTE)],
        sealed(
            "OwnerRequestContent", lambda m, s, v: {"OwnerRequestContent.messages": v["m"]}, "OwnerRequest.ciphertext"
        ),
    ),
    "OwnerRequestAuthorization": Row("OwnerRequestAuthorization"),
    "OwnerRequest that asks only for admission requests": Row(
        "OwnerRequest",
        [{}],
        sealed(
            "OwnerRequestContent",
            lambda m, s, v: {"OwnerRequestContent.messages": m.size("OwnerRequestAuthorization", s, {})},
            "OwnerRequest.ciphertext",
        ),
    ),
    "HostResponse": Row(
        "HostResponse",
        [{"a": x} for x in (0, 270, 3856, 10**6)],
        sealed(
            "HostResponseContent",
            lambda m, s, v: {"HostResponseContent.admission_requests": v["a"]},
            "HostResponse.ciphertext",
        ),
    ),
    "Setup packet": Row("Packet", [{}], sealed("SetupPacketContent")),
    "Data packet": Row(
        "Packet",
        [{"payload": x} for x in (0, 1, 1024)],
        sealed("DataPacketContent", lambda m, s, v: {"DataPacketContent.payload": v["payload"]}),
        {"payload": 1024},
    ),
    "Update unavailable packet": Row("Packet", [{}], sealed("UpdateUnavailablePacketContent")),
    "State request packet": Row("Packet", [{}], sealed("StateRequestPacketContent")),
    "Line packet": Row(
        "Packet",
        [{**x, "d": d, "n": n} for x in line_samples((2, 1000, LARGEST_GROUP)) for d in (0, 16) for n in (1, 255)],
        sealed("LinePacketContent", named_line_fill),
    ),
    "Evidence packet": Row("Packet", [{"a": 0}, {"a": 1}], sealed("EvidencePacketContent", evidence_fill)),
}


def formula_to_python(cell: str) -> str:
    text = cell
    text = re.sub(r"(?<=\d) (?=\d{3}\b)", "", text)
    text = text.replace("·", "*").replace("×", "*")
    text = re.sub(r"(\d+) per owner key update", r"\1*u", text)
    text = text.replace("the messages it carries", "m")
    text = text.replace("the admission requests it carries", "a")
    text = re.sub(r"\blog2 ([A-Za-z0-9]+)", r"log2(\1)", text)
    text = re.sub(r"(?<![A-Za-z0-9])(\d+)(?=[A-Za-z(])", r"\1*", text)
    if not re.fullmatch(r"[0-9a-zA-Z_+*/(), .-]+", text):
        raise FormatError(f"cannot read the size formula '{cell}'")
    return text


def evaluate(expression: str, variables: dict[str, int]) -> int:
    names = {"ceil": math.ceil, "log2": lambda x: math.log2(x) if x > 1 else 0, "min": min, "max": max}
    names.update(variables)
    value = eval(expression, {"__builtins__": {}}, names)  # noqa: S307 (the expression is checked above)
    return int(value)


def check_size_table(model: Model, errors: list[str]) -> None:
    tables = model.doc.tables("13.4")
    if not tables:
        errors.append("Section 13.4 has no table of sizes")
        return
    seen = set()
    for label, *cells in tables[0]:
        if label not in SIZE_ROWS:
            errors.append(f"Section 13.4: row '{label}' is not known to this program; add it to SIZE_ROWS")
            continue
        seen.add(label)
        row = SIZE_ROWS[label]
        if len(cells) != len(SUITES):
            errors.append(f"Section 13.4: row '{label}' does not have a value for each suite")
            continue
        previous = ""
        for suite, stated_cell in zip(SUITES, cells, strict=True):
            cell = previous if stated_cell == "the same" else stated_cell
            previous = cell
            check_size_cell(model, label, row, suite, cell, errors)
    for label in SIZE_ROWS:
        if label not in seen:
            errors.append(f"Section 13.4: row '{label}' is missing")


def check_size_cell(model: Model, label: str, row: Row, suite: str, cell: str, errors: list[str]) -> None:
    where = f"Section 13.4, {label}, suite {suite}"
    if not model.defined(row.struct, suite):
        if cell != NO_LENGTH:
            errors.append(f"{where}: says {cell}, but {row.struct} uses a length that is none in this suite")
        return
    if cell == NO_LENGTH:
        errors.append(f"{where}: says none, but {row.struct} is defined in this suite")
        return
    lo, hi = model.bounds(row.struct, suite)
    m = re.fullmatch(r"([\d ]+) to ([\d ]+)", cell)
    if m:
        if row.samples != [{}]:
            # A range over the samples, for a structure whose bounds the sealing hides.
            sizes = [model.size(row.struct, suite, row.fill(model, suite, x)) for x in row.samples]
            lo, hi = min(sizes), max(sizes)
        stated = (parse_number(m.group(1)), parse_number(m.group(2)))
        if stated != (lo, hi):
            errors.append(f"{where}: says {stated[0]} to {stated[1]}, computed {lo} to {hi}")
        return
    at_most = None
    m = re.fullmatch(r"(.+), at most ([\d ]+)", cell)
    if m:
        cell, at_most = m.group(1), parse_number(m.group(2))
    expression = formula_to_python(cell)
    for sample in row.samples:
        computed = model.size(row.struct, suite, row.fill(model, suite, sample))
        stated = evaluate(expression, sample)
        if computed != stated:
            shown = ", ".join(f"{k}={v}" for k, v in sample.items()) or "fixed"
            errors.append(f"{where} ({shown}): says {stated}, computed {computed}")
            return
    if at_most is not None:
        largest = model.size(row.struct, suite, row.fill(model, suite, row.largest or {}))
        if hi is not None and hi != largest:
            errors.append(f"{where}: the bound of the structures is {hi}, the largest instance {largest}")
        if largest != at_most:
            errors.append(f"{where}: says at most {at_most}, computed {largest}")


# Sizes named in the text. Each claim finds its numbers by a pattern in the text (white space
# normalised) and compares them with values computed from the structures.
Claim = tuple[str, str, Callable[[Model], tuple[int, ...]]]


def full_mesh_state(m: Model, suite: str) -> int:
    """The largest FullGroupState: 65 535 members, the permissions of each but the host a bitmap (the
    host's line has none, Section 6.2), longest names."""
    n = m.named["max_members"]
    line = m.size("GroupStateLine", suite, {"LineSet.bitmap": math.ceil(n / 8)})
    host_line = m.size("GroupStateLine", suite, {})
    longest = m.bounds("DisplayName", suite)[1] or 0
    salted = m.bounds("SaltedName", suite)[1] or 0
    return m.size(
        "FullGroupState",
        suite,
        {
            "FullGroupState.lines": (n - 1) * line + host_line,
            "SaltedName.name": longest - 1,
            "DisplayNames.member_names": n * salted,
        },
    )


def all_suites(f: Callable[[str], int]) -> tuple[int, ...]:
    return tuple(f(s) for s in SUITES)


def every_suite(group: str) -> str:
    """A pattern for one number per suite, written "a, b, ... and z"."""
    return ", ".join([group] * (len(SUITES) - 1)) + " and " + group


def text_claims() -> list[Claim]:
    nt = lambda m: m.lengths["0x0001"]["Nt"]  # noqa: E731
    return [
        (
            "3.1",
            r"\(65 535 × (\d+) bytes\), above the ([\d ]+) bytes of a 3-byte length",
            lambda m: (m.lengths["0x0002"]["Nkd"], THREE_BYTE_MAXIMUM),
        ),
        (
            "9.1",
            r"associated data is the (\d+) bytes of `PacketHeader`",
            lambda m: (m.size("PacketHeader", "0x0001", {}),),
        ),
        (
            "9.5",
            r"A setup packet is (\d+) \+ (\d+) \+ (\d+) = (\d+) bytes",
            lambda m: (
                19,
                m.size("SetupPacketContent", "0x0001", {}),
                nt(m),
                m.size("PacketHeader", "0x0001", {}) + m.size("SetupPacketContent", "0x0001", {}) + nt(m),
            ),
        ),
        (
            "9.5",
            r"A data packet is (\d+) \+ (\d+) \+ (\d+) = (\d+) bytes plus the payload, at most (\d+) bytes",
            lambda m: (
                m.size("PacketHeader", "0x0001", {}),
                m.size("DataPacketContent", "0x0001", {}),
                nt(m),
                m.size("PacketHeader", "0x0001", {}) + m.size("DataPacketContent", "0x0001", {}) + nt(m),
                m.size("PacketHeader", "0x0001", {})
                + m.size("DataPacketContent", "0x0001", {})
                + nt(m)
                + m.named["max_payload_length"],
            ),
        ),
        (
            "9.7",
            r"GroupState with an owner signature \(([\d ]+) bytes in suite 0x0002\)",
            lambda m: (m.size("GroupState", "0x0002", {}),),
        ),
        (
            "7.4",
            r"a HostLine is at most ([\d ]+) bytes in suite 0x0001 and ([\d ]+) bytes in suite 0x0002",
            lambda m: (largest_host_line(m, "0x0001"), largest_host_line(m, "0x0002")),
        ),
        (
            "9.11",
            r"A state request packet is (\d+) \+ (\d+) \+ (\d+) = (\d+) bytes",
            lambda m: (
                m.size("PacketHeader", "0x0001", {}),
                m.size("StateRequestPacketContent", "0x0001", {}),
                nt(m),
                m.size("PacketHeader", "0x0001", {}) + m.size("StateRequestPacketContent", "0x0001", {}) + nt(m),
            ),
        ),
        (
            "9.8",
            r"The packet is (\d+) \+ (\d+) \+ (\d+) = (\d+) bytes",
            lambda m: (
                m.size("PacketHeader", "0x0001", {}),
                m.size("UpdateUnavailablePacketContent", "0x0001", {}),
                nt(m),
                m.size("PacketHeader", "0x0001", {}) + m.size("UpdateUnavailablePacketContent", "0x0001", {}) + nt(m),
            ),
        ),
        (
            "12",
            r"A data packet of the largest payload is ([\d ]+) bytes",
            lambda m: (
                m.size("PacketHeader", "0x0001", {})
                + m.size("DataPacketContent", "0x0001", {})
                + nt(m)
                + m.named["max_payload_length"],
            ),
        ),
        (
            "13.1",
            r"at most 65 535 × (\d+) = ([\d ]+) bytes",
            lambda m: (
                m.bounds("SaltedName", "0x0002")[1],
                m.named["max_members"] * (m.bounds("SaltedName", "0x0002")[1] or 0),
            ),
        ),
        (
            "13.1",
            r"ceil\(log2 65 535\) = (\d+) hashes, (\d+) to (\d+) bytes",
            lambda m: (
                math.ceil(math.log2(m.named["max_members"])),
                math.ceil(math.log2(m.named["max_members"])) * min(m.lengths[s]["Nh"] for s in SUITES),
                math.ceil(math.log2(m.named["max_members"])) * max(m.lengths[s]["Nh"] for s in SUITES),
            ),
        ),
        (
            "13.1",
            r"one per epoch; 65 535 × ([\d ]+) = ([\d ]+) bytes in suite 0x0002",
            lambda m: (
                m.size("OwnerKeyUpdate", "0x0002", {}),
                m.named["max_epoch"] * m.size("OwnerKeyUpdate", "0x0002", {}),
            ),
        ),
        (
            "13.1",
            (
                r"is ([\d ]+) bytes in suite 0x0004 \(lines 65 535 × \((\d+) \+ (\d+) \+ (\d+) \+ (\d+)\), "
                r"less the (\d+) bytes of the host's line, which has no permissions \(Section 6.2\); the bitmaps "
                r"alone ([\d ]+)\) and ([\d ]+) bytes in suite 0x0001"
            ),
            lambda m: (
                full_mesh_state(m, "0x0004"),
                m.lengths["0x0004"]["Nkd"],
                m.bounds("LineSet", "0x0004")[0],
                math.ceil(m.named["max_members"] / 8),
                m.lengths["0x0004"]["Nh"],
                math.ceil(m.named["max_members"] / 8),
                (m.named["max_members"] - 1) * math.ceil(m.named["max_members"] / 8),
                full_mesh_state(m, "0x0001"),
            ),
        ),
        (
            "13.3",
            r"In this version each link is at most ([\d ]+) bytes",
            lambda m: (max(m.size("OwnerKeyUpdate", s, {}) for s in SUITES),),
        ),
        (
            "13.3",
            r"in suite 0x0002 an update is ([\d ]+) bytes, so 255 updates are ([\d ]+) bytes",
            lambda m: (
                m.size("OwnerKeyUpdate", "0x0002", {}),
                m.named["default_kept_owner_key_updates"] * m.size("OwnerKeyUpdate", "0x0002", {}),
            ),
        ),
        (
            "13.3",
            r"A Group is `Nko` \+ 2 \+ `Nh` bytes: "
            + every_suite(r"(\d+)")
            + " bytes in suites 0x0001 to "
            + SUITES[-1],
            lambda m: all_suites(lambda s: m.size("Group", s, {})),
        ),
        (
            "13.3",
            r"keeps ([\d ]+) Groups: " + every_suite(r"([\d ]+)") + " bytes in suites 0x0001 to " + SUITES[-1],
            lambda m: (
                m.named["max_epoch"] + 1,
                *all_suites(lambda s: (m.named["max_epoch"] + 1) * m.size("Group", s, {})),
            ),
        ),
        (
            "15",
            (
                r"A full group state can be ([\d ]+) bytes, and the owner key updates of a HostLine or a "
                r"group state update packet up to ([\d ]+) bytes"
            ),
            lambda m: (
                full_mesh_state(m, "0x0004"),
                m.named["max_epoch"] * m.size("OwnerKeyUpdate", "0x0002", {}),
            ),
        ),
    ]


def largest_data_packet(m: Model) -> int:
    return (
        m.size("PacketHeader", "0x0001", {})
        + m.size("DataPacketContent", "0x0001", {})
        + m.lengths["0x0001"]["Nt"]
        + m.named["max_payload_length"]
    )


def check_datagram(model: Model, errors: list[str]) -> None:
    """Section 12: the largest data packet fits one datagram on any IPv6 path and any QUIC path."""
    for suite in SUITES:
        size = (
            model.size("PacketHeader", suite, {})
            + model.size("DataPacketContent", suite, {})
            + model.lengths[suite]["Nt"]
            + model.named["max_payload_length"]
        )
        if size > min(UDP_PAYLOAD_ROOM, QUIC_MINIMUM_DATAGRAM):
            errors.append(
                f"Section 12: a data packet of the largest payload is {size} bytes in suite {suite}, above one datagram"
            )


def number_bits(m: Model, struct: str, name: str) -> int:
    f = next(f for f in m.decl(struct).fields if f.name == name)
    return int(field_width(m, f, SUITES[0])[len("uint") :])


def packet_content_max(m: Model, name: str, suite: str) -> int:
    """The longest content of a packet kind. A group state update packet never has both a non-empty
    own_line and a non-empty own_absence (Section 9.7), and its host_line has no permissions
    (Section 6.2), so the permissions of host_line and own_absence, which is shorter than own_line,
    are left out of the field-by-field bound."""
    top = m.bounds(name, suite)[1] or 0
    if name == "GroupStateUpdatePacketContent":
        for struct in ("LineSet", "KeyAbsenceProof"):
            low, high = m.bounds(struct, suite)
            top -= (high or 0) - low
    return top


def longest_packet_blocks(m: Model, suite: str) -> int:
    """16-byte blocks of associated data and plaintext of the longest packet of a suite (Section 9.10)."""
    header = m.size("PacketHeader", suite, {})
    longest = max(packet_content_max(m, d.name, suite) for d in m.order if d.name.endswith("PacketContent"))
    return math.ceil(header / AEAD_BLOCK) + math.ceil(longest / AEAD_BLOCK)


def extra_claims() -> list[Claim]:
    """Exact sizes from Sections 9.2, 9.3, 9.10, 12 and 13.1 that are not sizes of structures."""
    return [
        (
            "9.2",
            r"With P blocks in the longest packet, ([\d ]+) in that suite",
            lambda m: (longest_packet_blocks(m, "0x0005"),),
        ),
        (
            "9.10",
            r"with P = ([\d ]+) blocks in the longest packet",
            lambda m: (longest_packet_blocks(m, "0x0005"),),
        ),
        (
            "12",
            (
                r"is ([\d ]+) bytes, below ([\d ]+) bytes, the room for a UDP payload in the minimum IPv6 MTU of "
                r"([\d ]+) bytes \(\[RFC8200\], Section 5\) less (\d+) bytes of IPv6 header "
                r"and (\d+) bytes of UDP header, and below the ([\d ]+) bytes QUIC"
            ),
            lambda m: (
                largest_data_packet(m),
                UDP_PAYLOAD_ROOM,
                IPV6_MINIMUM_MTU,
                IPV6_HEADER_LENGTH,
                UDP_HEADER_LENGTH,
                QUIC_MINIMUM_DATAGRAM,
            ),
        ),
        (
            "13.1",
            r"\| (\d) bytes \(([\d ]+)\) is less than the device keys alone of a full group state of ([\d ]+) members",
            lambda m: (
                (3, THREE_BYTE_MAXIMUM, m.named["max_members"])
                if m.named["max_members"] * m.lengths["0x0002"]["Nkd"] > THREE_BYTE_MAXIMUM
                else (-1, -1, -1)
            ),
        ),
        (
            "13.1",
            (
                r"a line index is (\d+) bytes against Nh = (\d+) to (\d+) bytes of a key reference; a set of lines is "
                r"at most ([\d ]+) bytes"
            ),
            lambda m: (
                m.size("LineIndex", "0x0001", {})
                if m.decl("LineIndex").kind != "alias"
                else NUMBERS[m.decl("LineIndex").fields[0].type],
                min(m.lengths[s]["Nh"] for s in SUITES),
                max(m.lengths[s]["Nh"] for s in SUITES),
                m.bounds("LineSet", "0x0001")[1],
            ),
        ),
        (
            "13.1",
            r"a message other than a packet is at most 2\^32 \+ (\d+) bytes",
            lambda m: (m.size("MessageHeader", "0x0001", {}) - 1,),
        ),
        (
            "13.1",
            r"one UDP datagram at the minimum IPv6 MTU with up to (\d+) bytes of extension headers",
            lambda m: (UDP_PAYLOAD_ROOM - largest_data_packet(m),),
        ),
        (
            "12",
            r"IPv6 extension headers \(\[RFC8200\], Section 4\) take from the remaining (\d+) bytes",
            lambda m: (UDP_PAYLOAD_ROOM - largest_data_packet(m),),
        ),
        (
            "9.3",
            r"pairs of (\d+)-byte pointers",
            lambda m: (
                next(
                    m.resolve_length(f.length or "", "0x0001")
                    for f in m.decl("PacketHeader").fields
                    if f.name == "key_pointer"
                ),
            ),
        ),
    ]


# Units of time and data for the approximate numbers the text states.
SECONDS_PER_HOUR = 3_600
SECONDS_PER_DAY = 86_400
DAYS_PER_YEAR = 365.25
YEAR = DAYS_PER_YEAR * SECONDS_PER_DAY
BYTES_PER_TIB = 1_099_511_627_776  # 2^40
BITS_PER_BYTE = 8
# Rates and widths that the text of Section 13.1 and 9.3 takes as examples.
GROUP_STATES_PER_DAY = 10
TRANSFERS_PER_SECOND = 1000
FAST_PACKETS_PER_SECOND = 10**9
SLOW_PACKETS_PER_SECOND = 100_000
SHORT_KEY_POINTER_BYTES = 4
UINT16_BITS = 16
UINT32_BITS = 32
# Approximate numbers: (section, pattern, computed value). A stated "about X" agrees when X is the
# computed value rounded or cut to the digits X is written with.
Approx = tuple[str, str, Callable[[Model], float]]


def approx_claims() -> list[Approx]:
    return [
        (
            "9.3",
            r"for k = 65 535, about (\d+(?:\.\d+)? × 10\^-?\d+)",
            lambda m: m.named["max_members"] ** 2 / 2 / 2 ** (BITS_PER_BYTE * m.lengths["0x0001"]["Nkp"]),
        ),
        (
            "9.3",
            r"with 4 bytes it would be about (\d+(?:\.\d+)?)",
            lambda m: m.named["max_members"] ** 2 / 2 / 2 ** (BITS_PER_BYTE * SHORT_KEY_POINTER_BYTES),
        ),
        (
            "13.1",
            r"one group state a second lasts about (\d+) years",
            lambda m: 2 ** number_bits(m, "GroupState", "group_state_number") / YEAR,
        ),
        (
            "13.1",
            r"2 bytes, at ten group states a day, about (\d+) years",
            lambda m: 2**UINT16_BITS / GROUP_STATES_PER_DAY / DAYS_PER_YEAR,
        ),
        (
            "13.1",
            r"certifying once a second lasts about (\d+) years",
            lambda m: 2 ** number_bits(m, "GroupStateCertificate", "host_number") / YEAR,
        ),
        (
            "13.1",
            r"a new session every second lasts about (\d+) years",
            lambda m: 2 ** number_bits(m, "SessionAnnouncement", "boot_count") / YEAR,
        ),
        (
            "13.1",
            r"every 10 seconds, about (\d+) years",
            lambda m: 10 * 2 ** number_bits(m, "SessionAnnouncement", "boot_count") / YEAR,
        ),
        (
            "13.1",
            r"at 1000 transfers a second it lasts about (\d+(?:\.\d+)?) days",
            lambda m: (
                2 ** number_bits(m, "DataPacketContent", "transfer_number") / TRANSFERS_PER_SECOND / SECONDS_PER_DAY
            ),
        ),
        (
            "13.1",
            r"packets of 1024 bytes carries up to (\d+) TiB",
            lambda m: (
                (2 ** number_bits(m, "DataPacketContent", "packet_number") - 1)
                * m.named["max_payload_length"]
                / BYTES_PER_TIB
            ),
        ),
        (
            "13.1",
            r"at 10\^9 packets a second it lasts about (\d+) years",
            lambda m: 2 ** number_bits(m, "PacketHeader", "sequence_number") / FAST_PACKETS_PER_SECOND / YEAR,
        ),
        (
            "13.1",
            r"uint32 at 100 000 packets a second would end in about (\d+(?:\.\d+)?) hours",
            lambda m: 2**UINT32_BITS / SLOW_PACKETS_PER_SECOND / SECONDS_PER_HOUR,
        ),
    ]


def approx_agrees(stated: str, value: float) -> bool:
    m = re.fullmatch(r"([\d.]+) × 10\^(-?\d+)", stated)
    if m:
        mantissa, exponent = m.group(1), int(m.group(2))
        value /= float(DECIMAL_BASE) ** exponent
        stated = mantissa
    decimals = len(stated.split(".")[1]) if "." in stated else 0
    scale = 10**decimals
    return float(stated) in (round(value * scale) / scale, math.floor(value * scale) / scale)


def check_approx(model: Model, errors: list[str]) -> None:
    flat = " ".join(model.doc.text.split())
    for section, pattern, compute in approx_claims():
        m = re.search(pattern, flat)
        if not m:
            errors.append(f"Section {section}: the statement /{pattern}/ is no longer in the text")
            continue
        value = compute(model)
        if not approx_agrees(m.group(1), value):
            errors.append(f"Section {section}: says about {m.group(1)}, computed {value:.4g} (/{pattern}/)")


def check_text_sizes(model: Model, errors: list[str]) -> None:
    flat = " ".join(model.doc.text.split())
    for section, pattern, compute in text_claims() + extra_claims():
        m = re.search(pattern, flat)
        if not m:
            errors.append(f"Section {section}: the size statement /{pattern}/ is no longer in the text")
            continue
        stated = tuple(parse_number(g) for g in m.groups())
        computed = compute(model)
        if stated != computed:
            errors.append(f"Section {section}: says {stated}, computed {computed} (/{pattern}/)")


def unchecked_sizes(model: Model) -> list[str]:
    """Sizes in the text that no claim covers, for a reader to look at."""
    flat = " ".join(model.doc.text.split())
    covered = []
    for _s, pattern, _c in text_claims() + extra_claims():
        m = re.search(pattern, flat)
        if m:
            covered.append(m.span())
    out = []
    for m in re.finditer(r"\d[\d ]* bytes", flat):
        if not any(a <= m.start() < b for a, b in covered):
            out.append(flat[max(0, m.start() - CONTEXT_BEFORE_SIZE) : m.end()])
    return out


def range_cells(cell: str) -> tuple[int, int]:
    cell = cell.replace("–", "-")
    m = re.fullmatch(r"(0x[0-9A-Fa-f]+)(?:-(0x[0-9A-Fa-f]+))?", cell)
    if not m:
        raise FormatError(f"cannot read the value or range '{cell}'")
    low = int(m.group(1), HEX_BASE)
    return low, int(m.group(2), HEX_BASE) if m.group(2) else low


# Registration status words of [RFC8126], Section 6, used in the value tables.
UNNAMED = ("reserved", "unassigned", "private use")


def check_value_table(name: str, decl: Decl, rows: list[list[str]], errors: list[str]) -> None:
    """A table of values: each named value of the enumeration appears by value and name, each range
    named by its ends is one row named after the range, and the rows together cover 0 to the
    largest value of the width exactly once."""
    covered: dict[int, str] = {}
    named: dict[int, str] = {}
    ranges: dict[tuple[int, int], str] = {}
    for row in rows:
        low, high = range_cells(row[0])
        for v in range(low, high + 1):
            if v in covered:
                errors.append(f"{name}: value {v:#x} is listed twice")
            covered[v] = row[1]
        if low == high and row[1] not in UNNAMED:
            named[low] = row[1]
        else:
            ranges[(low, high)] = row[1]
    full = set(range(decl.enum_max + 1))
    missing = full - set(covered)
    if missing:
        errors.append(f"{name}: values {min(missing):#x} to {max(missing):#x} are not listed")
    values = {v: n for n, v in named_values(decl)}
    for v, n in values.items():
        if v not in named:
            errors.append(f"{name}: {decl.name} value {v:#x} ({n}) is not in the table")
        elif named[v] != n:
            errors.append(f"{name}: value {v:#x} is {named[v]} in the table and {n} in {decl.name}")
    for v, n in named.items():
        if v not in values:
            errors.append(f"{name}: value {v:#x} ({n}) is in the table but not in {decl.name}")
    for stem, span in range_bounds(decl).items():
        if ranges.get(span) != stem.replace("_", " "):
            errors.append(f"{name}: the range {stem} ({span[0]:#x}-{span[1]:#x}) of {decl.name} is not a row")


def check_kind_comments(model: Model, errors: list[str]) -> None:
    """Each message kind and packet kind is named by exactly one structure (`kind = x` or `/* x */`)."""
    users: dict[tuple[str, str], list[str]] = {}
    for d in model.order:
        if d.kind != "struct":
            continue
        for f in d.fields:
            if (f.type == "MessageKind" and d.name == "PacketHeader") or (f.type == "PacketKind" and f is d.fields[0]):
                m = re.fullmatch(r"([a-z_]+)", f.comment.strip())
                if m:
                    users.setdefault((f.type, m.group(1)), []).append(d.name)
        if d.fields and d.fields[0].type == "MessageHeader":
            m = re.fullmatch(r"kind = ([a-z_]+)", d.fields[0].comment.strip())
            if m:
                users.setdefault(("MessageKind", m.group(1)), []).append(d.name)
            else:
                errors.append(f"{d.name}: its header does not say which message kind it is (`kind = ...`)")
    for enum_name in ("MessageKind", "PacketKind"):
        names = {v for v, _n in model.decl(enum_name).values}
        for value in names:
            found = users.get((enum_name, value), [])
            if len(found) != 1:
                errors.append(
                    f"{enum_name} {value} is the kind of {len(found)} structures ({', '.join(found) or 'none'})"
                )
        for (e, value), structs in users.items():
            if e == enum_name and value not in names:
                errors.append(f"{', '.join(structs)}: kind {value} is not a value of {enum_name}")


def check_enums(model: Model, errors: list[str]) -> None:
    doc = model.doc
    kinds = model.decl("MessageKind")
    packets = model.decl("PacketKind")
    suites = model.decl("CipherSuite")
    check_value_table("Appendix A.1", kinds, doc.tables("A.1")[0], errors)
    check_value_table("Appendix A.2", packets, doc.tables("A.2")[0], errors)
    exchanges = model.decl("Exchange")
    protocols = model.decl("ApplicationProtocol")
    check_value_table("Appendix A.3", suites, doc.tables("A.3")[0], errors)
    check_value_table("Appendix A.4", protocols, doc.tables("A.4")[0], errors)
    check_value_table("Appendix A.6", exchanges, doc.tables("A.6")[0], errors)
    check_versions(model, errors)
    # Section 4.2 has a column for each defined suite.
    defined = [f"{v:#06x}" for _n, v in named_values(suites)]
    if defined != list(SUITES):
        errors.append(f"Section 4.1: the suites {defined} are not the columns {list(SUITES)} of Section 4.2")
    # The packet kinds of Section 9.4 name each kind once.
    named = []
    for row in doc.tables("9.4")[0]:
        named += [n.strip() for n in row[0].split(",")]
    for n, _v in packets.values:
        if named.count(n) != 1:
            errors.append(f"Section 9.4: packet kind {n} is named {named.count(n)} times in the table")
    # The registries of Section 16 cover each enumeration from 0 to its largest value.
    for section, decl in (
        ("16.1", kinds),
        ("16.2", packets),
        ("16.3", suites),
        ("16.4", protocols),
        ("16.6", exchanges),
    ):
        rows = doc.tables(section)[0]
        covered: set[int] = set()
        for row in rows:
            low, high = range_cells(row[0])
            covered |= set(range(low, high + 1))
        if covered != set(range(decl.enum_max + 1)):
            errors.append(f"Section {section}: the ranges do not cover 0 to {decl.enum_max:#x} exactly")
    # Section 13.1 counts the kinds in use.
    flat = " ".join(doc.section_text("13.1").split())
    m = re.search(r"\| (\d+) and (\d+) values used \|", flat)
    if not m or (int(m.group(1)), int(m.group(2))) != (len(kinds.values), len(packets.values)):
        errors.append(f"Section 13.1: the count of kinds in use is not {len(kinds.values)} and {len(packets.values)}")


def check_versions(model: Model, errors: list[str]) -> None:
    """Appendix A.7 lists the version of this document as Section 1 states it."""
    version = specification_version(model)
    major, minor, _patch = version.split(".")
    rows = model.doc.tables("A.7")[0]
    if not any(r[0] == major and r[1] == minor and r[2] == version for r in rows):
        errors.append(f"Appendix A.7: specification version {version} ({major}, {minor}) is not in the table")
    flat = " ".join(model.doc.section_text("1").split())
    if f"`major_version = {major}`, `minor_version = {minor}`" not in flat:
        errors.append(f"Section 1: the wire version of {version} is not stated")


def check_named_numbers(model: Model, errors: list[str]) -> None:
    """Each named number of Section 2.4 is used outside that section, by its name, and the sample
    sizes of this program reach the largest of them."""
    for name, sample in (
        ("max_members", LARGEST_GROUP),
        ("max_display_name_length", LARGEST_DISPLAY_NAME),
        ("max_path_hashes", max(PATH_LENGTHS)),
    ):
        if model.named.get(name) != sample:
            errors.append(f"Section 2.4: {name} is {model.named.get(name)}, but this program samples up to {sample}")
    lines = model.doc.text.splitlines()
    start = next(h.line for h in model.doc.headings if h.number == "2.4")
    end = next((h.line for h in model.doc.headings if h.line > start), len(lines))
    rest = "\n".join(lines[: start - 1] + lines[end - 1 :])
    for name in model.named:
        if not re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", rest):
            errors.append(f"Section 2.4: {name} is not used in the document")


def check_contents(model: Model, errors: list[str]) -> None:
    """The Contents list names every heading of Sections 1 to 17 and the appendices, in order, as
    the headings read."""
    lines = model.doc.text.splitlines()
    if "## Contents" not in lines:
        errors.append("the document has no Contents")
        return
    listed = []
    for line in lines[lines.index("## Contents") + 1 :]:
        if line.startswith("#"):
            break
        m = re.fullmatch(r"\s*- (.+)", line)
        if m:
            # A top-level entry escapes its number ("1\. Introduction") so that Markdown does not
            # read it as an ordered list.
            listed.append(re.sub(r"^(\d+)\\\.", r"\1.", m.group(1).strip()))
    headings = []
    for line in model.doc.text.splitlines():
        m = re.fullmatch(r"#{2,3} ((?:\d+(?:\.\d+)*\.|Appendix [A-Z]\.) .+)", line)
        if m and not re.match(r"[A-Z]\.\d", m.group(1)):
            headings.append(m.group(1).strip())
    if listed != headings:
        padded_listed = listed + ["(none)"] * (len(headings) - len(listed))
        padded_headings = headings + ["(none)"] * (len(listed) - len(headings))
        for a, b in zip(padded_listed, padded_headings, strict=True):
            if a != b:
                errors.append(f"Contents: lists '{a}' where the heading is '{b}'")
                break


REF_ITEM = r"(?:[A-Z]|\d+)(?:\.\d+)*(?![A-Za-z0-9])"
REF_RE = re.compile(rf"(Sections?|Appendix) ({REF_ITEM}(?:(?:, | and |-){REF_ITEM})*)")
EXTERNAL_BEFORE = re.compile(r"(\[[A-Za-z0-9\-]+\],?|USB 2\.0,|RFC \d+,?)\s*\(?$")


def check_section_refs(model: Model, errors: list[str]) -> None:
    known = {h.number for h in model.doc.headings}
    flat = " ".join(model.doc.text.split())
    for m in REF_RE.finditer(flat):
        if EXTERNAL_BEFORE.search(flat[max(0, m.start() - REFERENCE_LOOKBEHIND) : m.start()]):
            continue
        for part in re.split(r", | and |-", m.group(2)):
            number = part.strip().rstrip(".")
            if not number or not re.match(r"^([A-Z](\.\d+)*|\d+(\.\d+)*)$", number):
                continue
            if number not in known:
                context = flat[max(0, m.start() - REFERENCE_CONTEXT) : m.end()]
                errors.append(f"reference to {m.group(1).rstrip('s')} {number}, which does not exist: '{context}'")


def check(text: str, bus: Path = BUS_MODEL) -> tuple[Model | None, list[str]]:
    errors: list[str] = []
    try:
        model = build_model(text)
    except FormatError as exc:
        return None, [str(exc)]
    for step in (
        check_facts,
        check_types,
        check_width_tables,
        check_size_table,
        check_text_sizes,
        check_approx,
        check_datagram,
        check_enums,
        check_kind_comments,
        check_section_refs,
        check_named_numbers,
        check_contents,
        functools.partial(check_device_states, bus=bus),
    ):
        try:
            step(model, errors)
        except FormatError as exc:
            errors.append(str(exc))
    return model, list(dict.fromkeys(errors))


# --------------------------------------------------------------------------- device states

STATE_SECTION = "C.1"
INPUT_SECTION = "C.2"
TRANSITION_SECTION = "C.3"
STEP_SECTION = "B.2"
INPUT_KINDS = ("message", "packet", "carried", "event")
NEEDS_ROWS = ("message", "packet", "event")
SAME_STATE = "the same"
NO_ROW = "none"
TRANSITION_RE = re.compile(r"^transition ([a-z_0-9]+)\(", re.MULTILINE)
CODE_NAME_RE = re.compile(r"`([a-z_0-9]+)`")


def split_names(cell: str) -> list[str]:
    """A cell that names one or more states, separated by commas."""
    return [n.strip().strip("*") for n in cell.split(",") if n.strip()]


def device_inputs(doc: Document, kinds: list[str], packets: list[str], errors: list[str]) -> dict[str, str]:
    """The inputs of Appendix C.2 by name, with their kind; every message and packet kind is one."""
    inputs: dict[str, str] = {}
    for row in doc.tables(INPUT_SECTION)[0]:
        names = CODE_NAME_RE.findall(row[0])
        if len(names) != 1:
            errors.append(f"Appendix {INPUT_SECTION}: the input cell {row[0]!r} does not name one input")
            continue
        if names[0] in inputs:
            errors.append(f"Appendix {INPUT_SECTION}: input {names[0]} is listed twice")
        if row[1] not in INPUT_KINDS:
            errors.append(f"Appendix {INPUT_SECTION}: input {names[0]} has kind {row[1]!r}, not one of {INPUT_KINDS}")
        inputs[names[0]] = row[1]
    for name in kinds:
        if inputs.get(name) not in ("message", "carried"):
            errors.append(f"Appendix {INPUT_SECTION}: message kind {name} is not an input of kind message or carried")
    for name in packets:
        if inputs.get(name) != "packet":
            errors.append(f"Appendix {INPUT_SECTION}: packet kind {name} is not an input of kind packet")
    for name, kind in inputs.items():
        if kind in ("message", "carried") and name not in kinds:
            errors.append(f"Appendix {INPUT_SECTION}: {name} is not a message kind of Appendix A.1")
        if kind == "packet" and name not in packets:
            errors.append(f"Appendix {INPUT_SECTION}: {name} is not a packet kind of Appendix A.2")
    return inputs


Pair = tuple[str, str]


def transition_rows(doc: Document, states: list[str], inputs: dict[str, str], errors: list[str]) -> set[Pair]:
    """The pairs of state and input that Appendix C.3 gives a row, each of which must have exactly one."""
    rows: dict[Pair, int] = {}
    for row in doc.tables(TRANSITION_SECTION)[0]:
        row_states = split_names(row[0])
        row_inputs = CODE_NAME_RE.findall(row[1])
        where = f"Appendix {TRANSITION_SECTION}: row {row[0]} / {row[1]}"
        errors.extend(f"{where}: {s} is not a state of Appendix {STATE_SECTION}" for s in row_states if s not in states)
        for i in row_inputs:
            if inputs.get(i) not in NEEDS_ROWS:
                errors.append(f"{where}: {i} is not an input of Appendix {INPUT_SECTION} that takes rows")
        if not row_states or not row_inputs:
            errors.append(f"{where}: names no state or no input")
        for pair in itertools.product(row_states, row_inputs):
            rows[pair] = rows.get(pair, 0) + 1
        for nxt in split_names(row[3]):
            if nxt != SAME_STATE and nxt not in states:
                errors.append(f"{where}: next state {nxt} is not a state of Appendix {STATE_SECTION}")
    for s in states:
        for i, kind in inputs.items():
            if kind in NEEDS_ROWS and rows.get((s, i), 0) != 1:
                errors.append(
                    f"Appendix {TRANSITION_SECTION}: state {s} and input {i} have {rows.get((s, i), 0)} rows, not one"
                )
    return set(rows)


def model_step_errors(doc: Document, rows: set[Pair], bus: str) -> list[str]:
    """Appendix B.2: one row for each step of the state model, naming the rows of Appendix C.3 it does,
    or none, with a note on why."""
    errors: list[str] = []
    steps = TRANSITION_RE.findall(bus)
    named: dict[str, int] = {}
    for row in doc.tables(STEP_SECTION)[0]:
        names = CODE_NAME_RE.findall(row[0])
        where = f"Appendix {STEP_SECTION}: row {row[0]}"
        if len(names) != 1 or names[0] not in steps:
            errors.append(f"{where}: does not name one transition of the state model")
            continue
        named[names[0]] = named.get(names[0], 0) + 1
        if row[1] == NO_ROW:
            if not row[2].strip():
                errors.append(f"{where}: names no row of Appendix {TRANSITION_SECTION} and has no note")
            continue
        for entry in row[1].split(";"):
            row_states, _colon, row_inputs = entry.partition(":")
            pairs = list(itertools.product(split_names(row_states), CODE_NAME_RE.findall(row_inputs)))
            if not pairs:
                errors.append(f"{where}: the entry {entry.strip()!r} names no state and input")
            for s, i in pairs:
                if (s, i) not in rows:
                    errors.append(f"{where}: Appendix {TRANSITION_SECTION} has no row for {s} and {i}")
    for step in steps:
        count = named.get(step, 0)
        if count != 1:
            errors.append(f"Appendix {STEP_SECTION}: the state model step {step} has {count} rows, not one")
    return errors


def device_state_errors(doc: Document, kinds: list[str], packets: list[str], bus: str) -> list[str]:
    """Appendix C: the states (C.1), the inputs (C.2) and one row for each pair of state and input
    (C.3); Appendix B.2: the steps of the state model and the rows of C.3 they do."""
    errors: list[str] = []
    states = [row[0].strip("*") for row in doc.tables(STATE_SECTION)[0]]
    for name in sorted({s for s in states if states.count(s) > 1}):
        errors.append(f"Appendix {STATE_SECTION}: state {name} is listed twice")
    inputs = device_inputs(doc, kinds, packets, errors)
    rows = transition_rows(doc, states, inputs, errors)
    errors.extend(model_step_errors(doc, rows, bus))
    return errors


def check_device_states(model: Model, errors: list[str], bus: Path = BUS_MODEL) -> None:
    kinds = [n for n, _v in model.decl("MessageKind").values]
    packets = [n for n, _v in model.decl("PacketKind").values]
    errors.extend(device_state_errors(model.doc, kinds, packets, bus.read_text(encoding="utf-8")))


# --------------------------------------------------------------------------- schema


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


def specification_version(model: Model) -> str:
    m = re.search(r"This document is part of specification version (\d+\.\d+\.\d+)", " ".join(model.doc.text.split()))
    if not m:
        raise FormatError("the Status of This Document does not name the specification version")
    return m.group(1)


def build_schema(model: Model) -> str:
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
    schema = {
        "description": (
            "The structures of the message format of Ciphered Private Bus, built from "
            "docs/spec/format.md by .github/scripts/check_format.py. Where this file and "
            "format.md differ, format.md is right."
        ),
        "specification_version": specification_version(model),
        "named_numbers": model.named,
        "cipher_suites": {s: {k: v for k, v in model.lengths[s].items() if k not in model.named} for s in SUITES},
        "types": types,
    }
    return json.dumps(schema, indent=2, ensure_ascii=True) + "\n"


# --------------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="write docs/spec/format-schema.json")
    parser.add_argument("--unchecked", action="store_true", help="list sizes in the text that no check covers")
    parser.add_argument("--doc", type=Path, default=DOC)
    parser.add_argument("--schema", type=Path, default=SCHEMA)
    parser.add_argument("--bus", type=Path, default=BUS_MODEL, help="the state model whose steps Appendix B.2 names")
    args = parser.parse_args(argv)

    model, errors = check(args.doc.read_text(encoding="utf-8"), bus=args.bus)
    if model is not None and args.unchecked:
        for line in unchecked_sizes(model):
            print(f"unchecked: ...{line}")
    if model is not None and not errors:
        try:
            schema = build_schema(model)
        except FormatError as exc:
            errors.append(str(exc))
        else:
            if args.write:
                args.schema.write_text(schema, encoding="utf-8")
            elif not args.schema.exists():
                errors.append(f"{args.schema.name} is missing; run check_format.py --write")
            elif args.schema.read_text(encoding="utf-8") != schema:
                errors.append(
                    f"{args.schema.name} differs from the one built from format.md; run check_format.py --write"
                )
    if errors:
        print("Format check failed:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print("Format check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
