#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the C interface of the bus and builds its header from its description.

docs/spec/api.toml is the only source of the interface. The program checks that:

  * every name is unique, begins with "cpb_" or "CPB_" and is at most MAX_NAME_LENGTH
    characters long (the readable-code rule of CONTRIBUTING.md);
  * every type a field or a parameter names is a type of C11 or of the interface, defined
    before it is used, and every array length is a named constant;
  * every constant that names a value of the message format has that value in
    docs/spec/format-schema.json, and every enumeration that names an enumeration of the
    format lists the same names with the same values;
  * every ceiling of the interface (suite_length_ceiling) is at least the length it bounds in
    every registered cipher suite, so that a new cipher suite changes no structure;
  * every status names its class;
  * the traceability table docs/spec/api-trace.toml is complete in both directions: every
    step of models/bus/bus.pyv, every rule of models/keys/keys.spthy, every message kind and
    packet kind of the format, every row of the table of format 1.3, every sender and receiver
    of a packet and every sentence of docs/spec/goals.md that names the application or a report
    has a row, every row names elements that exist, and every function, event, record and
    destination is named by a row;
  * the phrase of every row about a goal or a rule of the format is in its document, and every
    section a row names exists.

It then builds include/cpb.h, its compilation test .github/api/cpb_header_test.c and the
reference appendix of docs/spec/api.md, and compares each with the file byte for byte.

The C interface of the application protocols, include/cpb_application_protocols.toml, is described
in the same form over the types of docs/spec/api.toml. The program makes the same checks of it but
those of the traceability table, checks its named numbers and its registries against
docs/spec/application-protocols.md, and builds its header and its compilation test.

  check_api.py           check the description and the files built from it
  check_api.py --write   check the description and write the files built from it
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import textwrap
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
API = ROOT / "docs" / "spec" / "api.toml"
TRACE = ROOT / "docs" / "spec" / "api-trace.toml"
GUIDE = ROOT / "docs" / "spec" / "api.md"
SCHEMA = ROOT / "docs" / "spec" / "format-schema.json"
FORMAT = ROOT / "docs" / "spec" / "format.md"
FORMAT_DATA = ROOT / "docs" / "spec" / "format.toml"
FORMAT_RULES = ROOT / "docs" / "spec" / "format-rules.toml"
GOALS = ROOT / "docs" / "spec" / "goals.md"
BUS_MODEL = ROOT / "models" / "bus" / "bus.pyv"
KEYS_MODEL = ROOT / "models" / "keys" / "keys.spthy"
HEADER = ROOT / "include" / "cpb.h"
HEADER_TEST = ROOT / ".github" / "api" / "cpb_header_test.c"
PROTOCOLS_API = ROOT / "include" / "cpb_application_protocols.toml"
PROTOCOLS_GUIDE = ROOT / "docs" / "spec" / "application-protocols.md"
PROTOCOLS_HEADER = ROOT / "include" / "cpb_application_protocols.h"
PROTOCOLS_HEADER_TEST = ROOT / ".github" / "api" / "cpb_application_protocols_header_test.c"

# The longest name the interface may have (CONTRIBUTING.md, Code style).
MAX_NAME_LENGTH = 64
# The widest line of the files this program writes, the same as the other sources.
LINE_WIDTH = 100
# The base of the numbers a registry of the specifications assigns.
HEXADECIMAL = 16
LOWER_PREFIX = "cpb_"
UPPER_PREFIX = "CPB_"
# What the names of the parts of the interface version begin with.
VERSION_PREFIX = "CPB_API_VERSION"
C_TYPES = frozenset(
    {"void", "bool", "char", "size_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int32_t"},
)
# The enumerations of the format whose values a [[message_kind]] and a [[packet_kind]] list.
MESSAGE_KIND_ENUM = "MessageKind"
PACKET_KIND_ENUM = "PacketKind"
# The kinds of entries that name a type.
TYPE_ENTRIES = ("enum", "opaque", "callback", "struct", "union")
# A sentence of the goals that is about the interface: it names the application (not the
# application protocol) or a report.
INTERFACE_SENTENCE = re.compile(
    r"\b(?:the|an|its) application\b(?! protocol)|\breport(?:s|ed)?\b",
    re.IGNORECASE,
)
REFERENCE_BEGIN = "<!-- BEGIN REFERENCE: built from api.toml by .github/scripts/check_api.py -->"
REFERENCE_END = "<!-- END REFERENCE -->"
# The rows of a registry that assign no name.
UNASSIGNED = ("reserved", "unassigned")
LICENSE_LINES = ("SPDX-License-Identifier: MPL-2.0", "Copyright (C) 2026 HunterEwok")


# ------------------------------------------------------------------------------ reading


def read_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def normalize_space(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def base_type(type_text: str) -> str:
    """The type a declaration names, without const and pointers."""
    words = type_text.replace("*", " ").split()
    return " ".join(word for word in words if word != "const")


@dataclass
class Interface:
    """The entries of a description, by name."""

    raw: dict[str, Any]
    source_text: str = ""
    # The file of the description, and the interface whose types and constants it uses.
    source: Path = API
    base: Interface | None = None
    kinds: dict[str, str] = field(default_factory=dict)
    entries: dict[str, dict[str, Any]] = field(default_factory=dict)
    enum_of_value: dict[str, str] = field(default_factory=dict)

    @property
    def file(self) -> str:
        """The name of the file, for a message."""
        return self.source.name

    def entries_of(self, kind: str) -> list[dict[str, Any]]:
        return list(self.raw.get(kind, []))

    def kind_of(self, name: str) -> str | None:
        """What the name is, here or in the interface below."""
        return self.kinds.get(name) or (self.base.kind_of(name) if self.base else None)


def load_interface(
    raw: dict[str, Any],
    errors: list[str],
    source_text: str = "",
    source: Path = API,
    base: Interface | None = None,
) -> Interface:
    """The entries of a description; source_text is the file, whose order of entries TOML does not keep."""
    interface = Interface(raw, source_text, source, base)
    for kind in ("constant", "function", *TYPE_ENTRIES):
        for entry in raw.get(kind, []):
            register(interface, entry["name"], kind, entry, errors)
    for enum in raw.get("enum", []):
        for value in enum["values"]:
            register(interface, value["name"], "enum value", value, errors)
            interface.enum_of_value[value["name"]] = enum["name"]
    for kind in ("struct", "union"):
        for entry in raw.get(kind, []):
            for member in entry["fields"]:
                interface.kinds[f"{entry['name']}.{member['name']}"] = "field"
    return interface


def register(interface: Interface, name: str, kind: str, entry: dict[str, Any], errors: list[str]) -> None:
    if interface.kind_of(name) is not None:
        errors.append(f"{interface.file}: {name} is defined twice")
        return
    interface.kinds[name] = kind
    interface.entries[name] = entry


# ------------------------------------------------------------------------- the description


def check_names(interface: Interface, errors: list[str]) -> None:
    group_names = {group["name"] for group in interface.raw.get("group", [])}
    for name, kind in interface.kinds.items():
        if kind == "field":
            continue
        upper = kind in {"constant", "enum value"}
        prefix = UPPER_PREFIX if upper else LOWER_PREFIX
        if not name.startswith(prefix):
            errors.append(f"{interface.file}: {name} does not begin with {prefix}")
        if len(name) > MAX_NAME_LENGTH:
            errors.append(f"{interface.file}: {name} is longer than {MAX_NAME_LENGTH} characters")
        pattern = r"[A-Z][A-Z0-9_]*" if upper else r"[a-z][a-z0-9_]*"
        if not re.fullmatch(pattern, name):
            errors.append(f"{interface.file}: {name} is not written in the case of a {kind}")
        entry = interface.entries[name]
        if not entry.get("description"):
            errors.append(f"{interface.file}: {name} has no description")
        if kind == "function" and not isinstance(entry.get("thread_safe", False), bool):
            errors.append(f"{interface.file}: {name} has a thread_safe that is not true or false")
        if kind != "enum value" and entry.get("group") not in group_names:
            errors.append(f"{interface.file}: {name} names no group of the interface")


def check_types(interface: Interface, errors: list[str]) -> None:
    defined = set(C_TYPES)
    if interface.base:
        defined |= {name for name, kind in interface.base.kinds.items() if kind in TYPE_ENTRIES}
    order = [entry for kind in ("enum", "opaque") for entry in interface.entries_of(kind)]
    for callback in interface.entries_of("callback"):
        defined |= {entry["name"] for entry in order}
        check_signature(callback, defined, interface, errors)
        order.append(callback)
    order += sorted(
        interface.entries_of("struct") + interface.entries_of("union"),
        key=lambda entry: declaration_position(interface, entry["name"]),
    )
    for entry in order:
        for member in entry.get("fields", []):
            check_declared_type(entry["name"], member, defined, interface, errors)
        defined.add(entry["name"])
    for function in interface.entries_of("function"):
        check_signature(function, defined, interface, errors)


def check_signature(function: dict[str, Any], defined: set[str], interface: Interface, errors: list[str]) -> None:
    if base_type(function["returns"]) not in defined:
        errors.append(f"{interface.file}: {function['name']} returns an unknown type {function['returns']}")
    for parameter in function["parameters"]:
        check_declared_type(function["name"], parameter, defined, interface, errors)


def declaration_position(interface: Interface, name: str) -> int:
    """The position of an entry in api.toml, which orders the structures and unions."""
    text = interface.source_text
    match = re.search(rf'^name = "{re.escape(name)}"$', text, re.MULTILINE)
    return match.start() if match else len(text)


def check_declared_type(
    owner: str,
    member: dict[str, Any],
    defined: set[str],
    interface: Interface,
    errors: list[str],
) -> None:
    label = f"{owner}.{member['name']}"
    if base_type(member["type"]) not in defined:
        errors.append(f"{interface.file}: {label} has a type not defined before it: {member['type']}")
    length = member.get("length")
    if length is not None and interface.kind_of(length) != "constant":
        errors.append(f"{interface.file}: {label} has a length that is not a named constant: {length}")
    if not member.get("description"):
        errors.append(f"{interface.file}: {label} has no description")


def check_constants(interface: Interface, schema: dict[str, Any], errors: list[str]) -> None:
    numbers = schema["named_numbers"]
    suites = schema["cipher_suites"]
    major, minor, _patch = schema["specification_version"].split(".")
    versions = {"major": int(major), "minor": int(minor)}
    for constant in interface.entries_of("constant"):
        name, value = constant["name"], constant["value"]
        expected = None
        if "suite_length_ceiling" in constant:
            check_ceiling(constant, suites, errors)
            continue
        if "format_number" in constant:
            expected = numbers.get(constant["format_number"])
        elif "format_version" in constant:
            expected = versions.get(constant["format_version"])
        else:
            continue
        if expected is None:
            errors.append(f"{interface.file}: {name} names a value the format does not have")
        elif expected != value:
            errors.append(f"{interface.file}: {name} is {value}, the format says {expected}")


def check_ceiling(constant: dict[str, Any], suites: dict[str, Any], errors: list[str]) -> None:
    """A ceiling of the interface: every registered suite's length is at most it, so no suite changes the ABI."""
    length_name = constant["suite_length_ceiling"]
    for suite, lengths in suites.items():
        length = lengths.get(length_name)
        if length is None:
            errors.append(f"api.toml: {constant['name']} names {length_name}, which suite {suite} does not have")
        elif length > constant["value"]:
            errors.append(
                f"api.toml: {length_name} of suite {suite} is {length}, above the ceiling {constant['name']} = "
                f"{constant['value']}; a ceiling of the interface changes only in a new major version",
            )


def check_classes(interface: Interface, errors: list[str]) -> None:
    """Every value of an enumeration with class_enum names a value of that enumeration as its class."""
    for enum in interface.entries_of("enum"):
        class_enum = enum.get("class_enum")
        if class_enum is None:
            continue
        if interface.kinds.get(class_enum) != "enum":
            errors.append(f"{interface.file}: {enum['name']} names {class_enum}, which is no enumeration of classes")
            continue
        for value in enum["values"]:
            if interface.enum_of_value.get(value.get("class", "")) != class_enum:
                errors.append(f"{interface.file}: {value['name']} has no class of {class_enum}")


def check_enums(interface: Interface, schema: dict[str, Any], errors: list[str]) -> None:
    format_enums = {entry["name"]: entry for entry in schema["types"] if entry["kind"] == "enum"}
    for enum in interface.entries_of("enum"):
        values = [value["value"] for value in enum["values"]]
        if len(set(values)) != len(values):
            errors.append(f"{interface.file}: {enum['name']} gives one value to two names")
        format_name = enum.get("format_enum")
        if format_name is None:
            continue
        format_enum = format_enums.get(format_name)
        if format_enum is None:
            errors.append(f"{interface.file}: {enum['name']} names {format_name}, which the format does not have")
            continue
        expected = {value["name"]: value["value"] for value in format_enum["values"]}
        listed = {value.get("format_value"): value["value"] for value in enum["values"]}
        if listed != expected:
            fault = f"{enum['name']} does not list the values of {format_name}: {listed} != {expected}"
            errors.append(f"{interface.file}: {fault}")


# ------------------------------------------------------------------------------- the header


def comment_lines(text: str, indent: str = "") -> list[str]:
    width = LINE_WIDTH - len(indent) - len(" * ")
    lines = [f"{indent}/**"]
    lines += [f"{indent} * {line}" for line in textwrap.wrap(normalize_space(text), width)]
    lines.append(f"{indent} */")
    return lines


def declaration(type_text: str, name: str) -> str:
    return f"{type_text}{name}" if type_text.endswith("*") else f"{type_text} {name}"


def constant_lines(constant: dict[str, Any]) -> list[str]:
    return [*comment_lines(constant["description"]), f"#define {constant['name']} {constant['value']}u", ""]


def enum_lines(enum: dict[str, Any]) -> list[str]:
    lines = [*comment_lines(enum["description"]), f"typedef enum {enum['name']} {{"]
    for value in enum["values"]:
        lines += comment_lines(value["description"], "    ")
        lines.append(f"    {value['name']} = {value['value']},")
    lines.append("    /** Makes the enumeration 32 bits wide; never a value. */")
    lines.append(f"    {enum['name'].upper()}_MAX_ENUM = CPB_ENUM_MAX_VALUE")
    lines += [f"}} {enum['name']};", ""]
    return lines


def record_lines(kind: str, entry: dict[str, Any]) -> list[str]:
    lines = [*comment_lines(entry["description"]), f"typedef {kind} {entry['name']} {{"]
    for member in entry["fields"]:
        lines += comment_lines(member["description"], "    ")
        text = declaration(member["type"], member["name"])
        if "length" in member:
            text += f"[{member['length']}]"
        lines.append(f"    {text};")
    lines += [f"}} {entry['name']};", ""]
    return lines


def prototype(function: dict[str, Any], *, terminator: str = ";") -> list[str]:
    parameters = [declaration(parameter["type"], parameter["name"]) for parameter in function["parameters"]]
    head = declaration(function["returns"], function["name"])
    one_line = f"{head}({', '.join(parameters) or 'void'}){terminator}"
    if len(one_line) <= LINE_WIDTH:
        return [one_line]
    lines = [f"{head}("]
    lines += [f"    {parameter}," for parameter in parameters[:-1]]
    lines.append(f"    {parameters[-1]}){terminator}")
    return lines


THREAD_SAFE_TEXT = "Thread-safe: may be called from any thread at any time."
ONE_THREAD_TEXT = "Not thread-safe: call it for one object from one thread at a time."


def thread_text(function: dict[str, Any]) -> str:
    return THREAD_SAFE_TEXT if function.get("thread_safe") else ONE_THREAD_TEXT


def function_lines(function: dict[str, Any]) -> list[str]:
    description = f"{function['description']} {thread_text(function)}"
    return [*signature_comment(function, description), *prototype(function), ""]


def callback_lines(callback: dict[str, Any]) -> list[str]:
    declared = {**callback, "name": f"(*{callback['name']})", "returns": f"typedef {callback['returns']}"}
    return [*signature_comment(callback, callback["description"]), *prototype(declared), ""]


def signature_comment(function: dict[str, Any], text: str) -> list[str]:
    lines = comment_lines(text)[:-1]
    if function["parameters"]:
        lines.append(" *")
    for parameter in function["parameters"]:
        width = LINE_WIDTH - len(" * ")
        text = f"@param {parameter['name']} {normalize_space(parameter['description'])}"
        lines += [f" * {line}" for line in textwrap.wrap(text, width, subsequent_indent="    ")]
    lines.append(" */")
    return lines


def file_head(comment_open: str, comment_close: str, about: list[str]) -> list[str]:
    lines = [f"{comment_open}{line}{comment_close}" for line in LICENSE_LINES]
    lines += ["", "/*"]
    lines += [f" * {line}" if line else " *" for line in about]
    lines += [" */", ""]
    return lines


def repository_path(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def header_name(interface: Interface) -> str:
    return Path(interface.raw.get("api", {}).get("header", HEADER)).name


def guide_of(interface: Interface) -> Path:
    """The document that describes what the header is for."""
    return PROTOCOLS_GUIDE if interface.base else GUIDE


def build_header(interface: Interface) -> str:
    raw = interface.raw
    built = f"Built from {repository_path(interface.source)} by .github/scripts/check_api.py; do not edit by hand."
    lines = file_head(
        "/* ",
        " */",
        [
            f"{raw['api']['name']}, for specification version {raw['api']['specification_version']}.",
            "",
            *textwrap.wrap(built, LINE_WIDTH - len(" * ")),
            f"{repository_path(guide_of(interface))} describes the {'protocols' if interface.base else 'interface'}.",
        ],
    )
    guard = re.sub(r"[^A-Z]", "_", header_name(interface).upper())
    lines += [f"#ifndef {guard}", f"#define {guard}", ""]
    lines += ["#include <stdbool.h>", "#include <stddef.h>", "#include <stdint.h>", ""]
    if interface.base:
        lines += [f'#include "{header_name(interface.base)}"', ""]
    lines += ["#ifdef __cplusplus", 'extern "C" {', "#endif", ""]
    lines.append("/* ----------------------------------------------------------------- constants */")
    lines.append("")
    for constant in raw.get("constant", []):
        lines += constant_lines(constant)
    version = raw["api"].get("version_prefix", VERSION_PREFIX)
    lines += comment_lines(f"The interface version as {version.lower()} returns it.")
    lines.append(f"#define {version} \\")
    lines.append(f"    (({version}_MAJOR << {VERSION_PREFIX}_MAJOR_SHIFT) | \\")
    last = f"     ({version}_MINOR << {VERSION_PREFIX}_MINOR_SHIFT) | {version}_PATCH)"
    lines += [last] if len(last) <= LINE_WIDTH else [last.replace("| ", "| \\\n     ")]
    lines.append("")
    lines.append("/* -------------------------------------------------------------- enumerations */")
    lines.append("")
    for enum in raw.get("enum", []):
        lines += enum_lines(enum)
    lines.append("/* ------------------------------------------------------------ opaque objects */")
    lines.append("")
    for opaque in raw.get("opaque", []):
        lines += [*comment_lines(opaque["description"]), f"typedef struct {opaque['name']} {opaque['name']};", ""]
    for callback in raw.get("callback", []):
        lines += callback_lines(callback)
    lines.append("/* ---------------------------------------------------------------- structures */")
    lines.append("")
    records = [("struct", entry) for entry in raw.get("struct", [])] + [
        ("union", entry) for entry in raw.get("union", [])
    ]
    records.sort(key=lambda pair: declaration_position(interface, pair[1]["name"]))
    for kind, entry in records:
        lines += record_lines(kind, entry)
    for group in raw.get("group", []):
        lines.append(f"/* {' ' + group['title'] + ' ':-^{LINE_WIDTH - len('/*  */')}} */")
        lines += ["", *comment_lines(group["description"]), ""]
        for function in raw.get("function", []):
            if function["group"] == group["name"]:
                lines += function_lines(function)
    lines += ["#ifdef __cplusplus", "}", "#endif", "", f"#endif /* {guard} */", ""]
    return "\n".join(lines)


def build_header_test(
    interface: Interface,
    schema: dict[str, Any],
    specification: dict[str, int] | None = None,
) -> str:
    specification = specification or {}
    raw = interface.raw
    header = header_name(interface)
    values = repository_path(PROTOCOLS_GUIDE if interface.base else SCHEMA)
    about = (
        f"Compilation test of include/{header}, built from {repository_path(interface.source)} by"
        " .github/scripts/check_api.py; do not edit by hand. CI compiles it with every C compiler it has"
        f" (.github/scripts/compile_header.sh). The values it expects of the constants are those of {values}."
    )
    lines = file_head("/* ", " */", textwrap.wrap(about, LINE_WIDTH - len(" * ")))
    lines += [f'#include "{header}"', f'#include "{header}" /* the include guard holds */', ""]
    numbers = schema["named_numbers"]
    suites = schema["cipher_suites"]
    for constant in raw.get("constant", []):
        name = constant["name"]
        if "format_number" in constant:
            expected = numbers[constant["format_number"]]
            lines.append(f'_Static_assert({name} == {expected}u, "{name} of the format");')
        elif "specification_number" in constant:
            expected = specification[constant["specification_number"]]
            lines.append(f'_Static_assert({name} == {expected}u, "{name} of the specification");')
        elif "suite_length_ceiling" in constant:
            longest = max(lengths[constant["suite_length_ceiling"]] for lengths in suites.values())
            lines.append(f'_Static_assert({name} >= {longest}u, "{name} holds every cipher suite");')
    lines.append("")
    for enum in raw.get("enum", []):
        lines.append(f'_Static_assert(sizeof({enum["name"]}) == sizeof(uint32_t), "{enum["name"]} is 32 bits");')
    lines.append("")
    test = f"{Path(header).stem}_header_test"
    lines.append(f"/* Every function is declared with the parameters of {interface.file}. */")
    lines.append(f"int {test}(void);")
    lines.append(f"int {test}(void)")
    lines.append("{")
    for function in raw.get("function", []):
        types = [parameter["type"] for parameter in function["parameters"]] or ["void"]
        pointer = f"{function['name']}_pointer"
        text = f"    {declaration(function['returns'], '(*' + pointer + ')')}({', '.join(types)}) = {function['name']};"
        if len(text) > LINE_WIDTH:
            text = (
                f"    {declaration(function['returns'], '(*' + pointer + ')')}(\n        {', '.join(types)})"
                f" =\n        {function['name']};"
            )
        lines += [text, f"    (void){pointer};"]
    lines += ["    return 0;", "}", ""]
    return "\n".join(lines)


# ----------------------------------------------------------------------- the reference appendix


def table(header: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    lines += ["| " + " | ".join(cell.replace("|", "\\|") for cell in row) + " |" for row in rows]
    return [*lines, ""]


def build_reference(interface: Interface, trace: dict[str, Any]) -> str:
    raw = interface.raw
    lines = [REFERENCE_BEGIN, ""]
    lines += ["### A.1. Functions", ""]
    group_titles = {group["name"]: group["title"] for group in raw.get("group", [])}
    rows = [
        [
            f"`{function['name']}`",
            group_titles[function["group"]],
            "any" if function.get("thread_safe") else "one",
            normalize_space(function["description"]),
        ]
        for function in raw.get("function", [])
    ]
    lines += table(["Function", "Part", "Threads", "What it does"], rows)
    sections = (
        ("A.2. Events of the Core", "cpb_event_kind"),
        ("A.3. Records", "cpb_record_kind"),
        ("A.4. Status Codes", "cpb_status"),
        ("A.5. Checks", "cpb_check"),
    )
    for title, enum_name in sections:
        enum = interface.entries[enum_name]
        lines += [f"### {title}", ""]
        if enum.get("class_enum"):
            rows = [
                [
                    f"`{value['name']}`",
                    str(value["value"]),
                    f"`{value['class']}`",
                    normalize_space(value["description"]),
                ]
                for value in enum["values"]
            ]
            lines += table(["Name", "Value", "Class", "Meaning"], rows)
            continue
        rows = [
            [f"`{value['name']}`", str(value["value"]), normalize_space(value["description"])]
            for value in enum["values"]
        ]
        lines += table(["Name", "Value", "Meaning"], rows)
    lines += ["### A.6. Constants", ""]
    rows = []
    for constant in raw.get("constant", []):
        source = constant.get("format_number") or constant.get("format_version")
        if "suite_length_ceiling" in constant:
            source = f"{constant['suite_length_ceiling']} <="
        rows.append(
            [
                f"`{constant['name']}`",
                str(constant["value"]),
                f"`{source}`" if source else "interface",
                normalize_space(constant["description"]),
            ]
        )
    lines += table(["Name", "Value", "Format", "Meaning"], rows)
    lines += ["### A.7. Traceability", ""]
    rows = [[f"`[[{kind}]]`", str(len(trace.get(kind, []))), meaning] for kind, meaning in TRACE_SOURCES]
    lines += table(["Rows", "Count", "Source"], rows)
    lines.append(REFERENCE_END)
    return "\n".join(lines)


def with_reference(guide: str, reference: str) -> str:
    begin, end = guide.find(REFERENCE_BEGIN), guide.find(REFERENCE_END)
    if begin < 0 or end < begin:
        raise ValueError("api.md has no reference block")
    return guide[:begin] + reference + guide[end + len(REFERENCE_END) :]


# --------------------------------------------------------------------------- the trace table

TRACE_SOURCES = (
    ("bus_step", "steps of the honest parties of models/bus/bus.pyv"),
    ("bus_step_outside", "steps of the attacker of models/bus/bus.pyv"),
    ("keys_rule", "rules of the honest parties of models/keys/keys.spthy"),
    ("keys_rule_outside", "rules of the attacker of models/keys/keys.spthy"),
    ("message_kind", "message kinds, format 16.1"),
    ("packet_kind", "packet kinds, format 16.2"),
    ("message_route", "rows of the table of format 1.3"),
    ("packet_route", "senders and receivers of the packets, format.toml"),
    ("goal", "sentences of goals.md"),
    ("format_rule", "rules of format-rules.toml"),
    ("interface_rule", "rules of the C interface, api.md"),
)


@dataclass
class Sources:
    """The documents and models the trace table refers to."""

    bus_steps: list[str]
    keys_rules: list[str]
    message_kinds: list[str]
    packet_kinds: list[str]
    message_routes: list[tuple[str, str]]
    packet_routes: list[tuple[str, str, str]]
    goals: str
    format_rules: dict[str, str]
    guide: str


def model_bus_steps(text: str) -> list[str]:
    return re.findall(r"^transition (\w+)\(", text, re.MULTILINE)


def model_keys_rules(text: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"^rule (\w+):", text, re.MULTILINE)))


def enum_names(schema: dict[str, Any], name: str) -> list[str]:
    for entry in schema["types"]:
        if entry["name"] == name:
            return [value["name"] for value in entry["values"]]
    raise ValueError(f"format-schema.json has no {name}")


def section_text(document: str, heading: str) -> str:
    start = document.index(heading)
    level = heading.split(" ")[0]
    following = re.compile(rf"^#{{2,{len(level)}}} ", re.MULTILINE)
    match = following.search(document, start + len(heading))
    return document[start : match.start() if match else len(document)]


def packet_routes(data: dict[str, Any]) -> list[tuple[str, str, str]]:
    """The kind of each packet, who sends it and to whom."""
    contents = [entry for entry in data["types"].values() if "packet_kind" in entry]
    return [(entry["packet_kind"], entry["from"], entry["to"]) for entry in contents]


def format_rules(rules: dict[str, Any]) -> dict[str, str]:
    """What the rules of each section of the format say."""
    said: dict[str, str] = {}
    for topic in rules["topics"].values():
        statements = [topic["before_checks"]] if "before_checks" in topic else []
        statements += [entry for group in ("faults", "checks", "steps", "rules") for entry in topic.get(group, [])]
        text = " ".join(part for entry in statements for part in (entry["says"], *entry.get("any", [])))
        said[topic["section"]] = f"{said.get(topic['section'], '')} {text}"
    return said


def table_cells(text: str) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        if line.startswith("| ") and not line.startswith("| ---"):
            rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows[1:]


def load_sources(schema: dict[str, Any]) -> Sources:
    format_text = FORMAT.read_text(encoding="utf-8")
    overview = table_cells(section_text(format_text, "### 1.3. Overview"))
    return Sources(
        bus_steps=model_bus_steps(BUS_MODEL.read_text(encoding="utf-8")),
        keys_rules=model_keys_rules(KEYS_MODEL.read_text(encoding="utf-8")),
        message_kinds=enum_names(schema, MESSAGE_KIND_ENUM),
        packet_kinds=enum_names(schema, PACKET_KIND_ENUM),
        message_routes=[(row[0], row[1]) for row in overview],
        packet_routes=packet_routes(tomllib.loads(FORMAT_DATA.read_text(encoding="utf-8"))),
        goals=GOALS.read_text(encoding="utf-8"),
        format_rules=format_rules(tomllib.loads(FORMAT_RULES.read_text(encoding="utf-8"))),
        guide=GUIDE.read_text(encoding="utf-8") if GUIDE.exists() else "",
    )


def goal_sentences(goals: str) -> list[str]:
    """The sentences of the goals, without headings and the italic lines of sources."""
    paragraphs = []
    for raw_block in goals.split("\n\n"):
        block = raw_block.strip()
        if not block or (block.startswith(("#", "<!--", "*")) and not block.startswith("**")):
            continue
        paragraphs.append(normalize_space(re.sub(r"^\s*(?:- |\d+\. )", "", block, flags=re.MULTILINE)))
    sentences = []
    for paragraph in paragraphs:
        sentences += re.split(r"(?<=[.])\s+(?=[A-Z*])", paragraph)
    return sentences


def headings(document: str) -> set[str]:
    return {normalize_space(match) for match in re.findall(r"^#+ (.+)$", document, re.MULTILINE)}


def compare_lists(label: str, model: list[str], rows: list[str], errors: list[str]) -> None:
    for name in model:
        if name not in rows:
            errors.append(f"api-trace.toml: {label} {name} has no row")
    for name in rows:
        if name not in model:
            errors.append(f"api-trace.toml: {label} {name} is not in its source")
    duplicated = {name for name in rows if rows.count(name) > 1}
    errors.extend(f"api-trace.toml: {label} {name} has two rows" for name in sorted(duplicated))


def check_trace(interface: Interface, trace: dict[str, Any], sources: Sources, errors: list[str]) -> None:
    unknown = set(trace) - {kind for kind, _meaning in TRACE_SOURCES}
    errors.extend(f"api-trace.toml: unknown kind of row [[{kind}]]" for kind in sorted(unknown))
    steps = [row["step"] for row in trace.get("bus_step", []) + trace.get("bus_step_outside", [])]
    compare_lists("step of bus.pyv", sources.bus_steps, steps, errors)
    rules = [row["rule"] for row in trace.get("keys_rule", []) + trace.get("keys_rule_outside", [])]
    compare_lists("rule of keys.spthy", sources.keys_rules, rules, errors)
    kinds = [row["kind"] for row in trace.get("message_kind", [])]
    compare_lists("message kind", sources.message_kinds, kinds, errors)
    kinds = [row["kind"] for row in trace.get("packet_kind", [])]
    compare_lists("packet kind", sources.packet_kinds, kinds, errors)
    routes = [f"{row['from']} -> {row['to']}" for row in trace.get("message_route", [])]
    compare_lists("row of format 1.3", [f"{a} -> {b}" for a, b in sources.message_routes], routes, errors)
    routes = [
        f"{kind}: {row['from']} -> {row['to']}"
        for row in trace.get("packet_route", [])
        for kind in row["kind"].split(", ")
    ]
    compare_lists("packet of the format", [f"{k}: {a} -> {b}" for k, a, b in sources.packet_routes], routes, errors)
    check_goal_rows(trace, sources, errors)
    check_format_rows(trace, sources, errors)
    guide_headings = headings(sources.guide)
    for row in trace.get("interface_rule", []):
        if row["section"] not in guide_headings:
            errors.append(f"api-trace.toml: api.md has no section {row['section']}")
    check_elements(interface, trace, errors)


def check_goal_rows(trace: dict[str, Any], sources: Sources, errors: list[str]) -> None:
    goals = normalize_space(sources.goals)
    goal_headings = headings(sources.goals)
    phrases = []
    for row in trace.get("goal", []):
        phrase = normalize_space(row["phrase"])
        phrases.append(phrase)
        if phrase not in goals:
            errors.append(f"api-trace.toml: goals.md does not say: {phrase}")
        if row["section"] not in goal_headings:
            errors.append(f"api-trace.toml: goals.md has no section {row['section']}")
    for sentence in goal_sentences(sources.goals):
        if INTERFACE_SENTENCE.search(sentence) and not any(phrase in sentence for phrase in phrases):
            errors.append(f"api-trace.toml: no [[goal]] row covers the sentence: {sentence}")


def check_format_rows(trace: dict[str, Any], sources: Sources, errors: list[str]) -> None:
    for row in trace.get("format_rule", []):
        said = sources.format_rules.get(row["section"])
        if said is None:
            errors.append(f"api-trace.toml: format-rules.toml has no rules of section {row['section']}")
        elif normalize_space(row["phrase"]) not in normalize_space(said):
            errors.append(f"api-trace.toml: format-rules.toml, {row['section']}, does not say: {row['phrase']}")


def check_elements(interface: Interface, trace: dict[str, Any], errors: list[str]) -> None:
    named: set[str] = set()
    for kind, _meaning in TRACE_SOURCES:
        for row in trace.get(kind, []):
            elements = row.get("elements", [])
            if not elements and not row.get("outside") and not row.get("reason"):
                errors.append(f"api-trace.toml: a [[{kind}]] row names no element and says no reason: {row}")
            for element in elements:
                if element not in interface.kinds:
                    errors.append(f"api-trace.toml: [[{kind}]] names {element}, which api.toml does not define")
                named.add(element)
    traced = [function["name"] for function in interface.entries_of("function")]
    for enum in interface.entries_of("enum"):
        if enum.get("traced"):
            traced += [value["name"] for value in enum["values"]]
    errors.extend(f"api-trace.toml: no row names {name}" for name in traced if name not in named)


# --------------------------------------------------------------------------------- the files


def compare_or_write(path: Path, text: str, *, write: bool, errors: list[str], source: Path = API) -> None:
    current = path.read_text(encoding="utf-8") if path.exists() else None
    if current == text:
        return
    if write:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"check_api: wrote {path.relative_to(ROOT)}")
    else:
        errors.append(
            f"{path.relative_to(ROOT)} is not the file built from {source.name}; run check_api.py --write",
        )


# ------------------------------------------------------------------ the application protocols


def specification_numbers(text: str) -> dict[str, int]:
    """The named numbers of application-protocols.md 2.2."""
    numbers = {}
    for row in table_cells(section_text(text, "### 2.2. Named Numbers")):
        power = re.fullmatch(r"2\^(\d+) - 1", row[1])
        numbers[row[0].strip("`")] = 2 ** int(power[1]) - 1 if power else int(row[1])
    return numbers


def registry_values(text: str, section: str) -> dict[str, int]:
    """The names a registry of application-protocols.md assigns, with the first value of each."""
    heading = next(line for line in text.splitlines() if line.startswith(f"### {section}. "))
    values = {}
    for value, name, *_rest in table_cells(section_text(text, heading)):
        if name not in UNASSIGNED:
            values[name.strip("`")] = int(value.split("-")[0], HEXADECIMAL)
    return values


def check_specification(interface: Interface, text: str, errors: list[str]) -> None:
    """The named numbers and the registries of the document have the values the description gives them."""
    numbers = specification_numbers(text)
    for constant in interface.entries_of("constant"):
        number = constant.get("specification_number")
        if number is not None and numbers.get(number) != constant["value"]:
            errors.append(
                f"{interface.file}: {constant['name']} is {constant['value']}, "
                f"{PROTOCOLS_GUIDE.name} says {numbers.get(number)}",
            )
    for enum in interface.entries_of("enum"):
        if "registry" not in enum:
            continue
        registered = registry_values(text, enum["registry"])
        listed = {value.get("registered"): value["value"] for value in enum["values"]}
        if listed != registered:
            errors.append(f"{interface.file}: {enum['name']} does not list the registry: {listed} != {registered}")


def run_protocols(base: Interface, schema: dict[str, Any], *, write: bool) -> list[str]:
    errors: list[str] = []
    source_text = PROTOCOLS_API.read_text(encoding="utf-8")
    specification = PROTOCOLS_GUIDE.read_text(encoding="utf-8")
    interface = load_interface(tomllib.loads(source_text), errors, source_text, PROTOCOLS_API, base)
    check_names(interface, errors)
    check_types(interface, errors)
    check_constants(interface, schema, errors)
    check_enums(interface, schema, errors)
    check_specification(interface, specification, errors)
    if errors:
        return errors
    header_test = build_header_test(interface, schema, specification_numbers(specification))
    compare_or_write(PROTOCOLS_HEADER, build_header(interface), write=write, errors=errors, source=PROTOCOLS_API)
    compare_or_write(PROTOCOLS_HEADER_TEST, header_test, write=write, errors=errors, source=PROTOCOLS_API)
    return errors


def run(*, write: bool) -> list[str]:
    errors: list[str] = []
    source_text = API.read_text(encoding="utf-8")
    raw = tomllib.loads(source_text)
    trace = read_toml(TRACE)
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    interface = load_interface(raw, errors, source_text)
    check_names(interface, errors)
    check_types(interface, errors)
    check_constants(interface, schema, errors)
    check_enums(interface, schema, errors)
    check_classes(interface, errors)
    check_trace(interface, trace, load_sources(schema), errors)
    if errors:
        return errors
    compare_or_write(HEADER, build_header(interface), write=write, errors=errors)
    compare_or_write(HEADER_TEST, build_header_test(interface, schema), write=write, errors=errors)
    guide = GUIDE.read_text(encoding="utf-8")
    try:
        built = with_reference(guide, build_reference(interface, trace))
    except ValueError as error:
        return [*errors, f"api.md: {error}"]
    compare_or_write(GUIDE, built, write=write, errors=errors)
    return [*errors, *run_protocols(interface, schema, write=write)]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="write the files built from the descriptions")
    arguments = parser.parse_args(argv)
    errors = run(write=arguments.write)
    for error in errors:
        print(f"check_api: {error}", file=sys.stderr)
    if errors:
        return 1
    print("API check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
