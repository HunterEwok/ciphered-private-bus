#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes what the conformance suite needs to call the headers of include/: cpb.h, from
docs/spec/api.toml, and cpb_application_protocols.h, from include/cpb_application_protocols.toml.

For each header, in tests/cpb-sys and tests/cpb-application-protocols-sys:

- src/bindings.rs: the Rust declarations of every constant, enumeration, structure, union and
  function of the header;
- src/functions.rs, for cpb.h: its functions, each of which calls the one of the library that made the
  core it is given, so that the devices of one test can have different libraries;
- layout.c: a C program that prints the size and the field offsets of every structure as the C
  compiler lays them out, as Rust assertions, which build.rs beside it runs;
- exports.map: the version script that keeps only the functions of the header, and of the header
  it is built on, visible when tools/wrap_library.sh makes a shared library of a static one;

and in tests/stub a library of the header that does nothing on the bus, on which the simulator is
tested while no implementation is given.

    python3 tools/make_ffi.py           writes the files
    python3 tools/make_ffi.py --check   fails if a file differs from what it would write
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import textwrap
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RUSTFMT_CONFIG = ROOT / "rustfmt.toml"
RUST_EDITION = "2024"

RUST_LICENSE = "// SPDX-License-Identifier: MPL-2.0\n// Copyright (C) 2026 HunterEwok\n\n"
C_LICENSE = "/* SPDX-License-Identifier: MPL-2.0 */\n/* Copyright (C) 2026 HunterEwok */\n\n"
VERSION_SHIFTS = "CPB_API_VERSION"

SCALARS = {
    "uint8_t": "u8",
    "uint16_t": "u16",
    "uint32_t": "u32",
    "uint64_t": "u64",
    "int32_t": "i32",
    "size_t": "usize",
    "bool": "bool",
    "char": "core::ffi::c_char",
    "void": "core::ffi::c_void",
}
# The Rust type of every enumeration: the header makes each one 32 bits wide (api.md 2.3), and a
# value the library returns that this suite does not know must not be undefined behaviour, so an
# enumeration is a number with named values, not a Rust enum.
ENUM_REPRESENTATION = "u32"
POINTER = "*"
CONST = "const "
# The widest line of a comment of the stub, without its margin.
COMMENT_WIDTH = 96


@dataclass(frozen=True)
class Header:
    """A header of include/, the description it is built from, and the files written for it."""

    name: str
    description: Path
    crate: Path
    stub: Path
    # The status every function returns, and the beginning of the names of its values.
    status: str
    statuses: str
    # What the stub returns from a function that would do something on the bus.
    refusal: str
    # Functions whose result the stub gives as an object that works, so that the simulator can make,
    # poll and wipe objects without an implementation, or as a value that is right for any library.
    bodies: dict[str, str]
    # The crate whose types and constants the declarations use, and the header they are from.
    base: Header | None = None
    # Whether the devices of a test can have different libraries of the header: a function is then called in the library
    # that made the object it is given.
    is_chosen_by_object: bool = False
    # The functions that make such an object, which src/libraries.rs writes out: it notes the library of the object.
    makers: frozenset[str] = frozenset()
    api: dict[str, Any] = field(default_factory=dict)

    @property
    def generated(self) -> str:
        source = self.description.relative_to(ROOT).as_posix()
        return f"Written by tools/make_ffi.py from {source}; do not edit by hand."

    @property
    def enums(self) -> set[str]:
        return {enum["name"] for enum in self.api["enum"]}

    @property
    def objects(self) -> set[str]:
        """The types of a pointer to an object of the header."""
        return {f"{opaque['name']} {POINTER}" for opaque in self.api["opaque"]}

    @property
    def functions(self) -> list[str]:
        """The functions a library of the header has: its own and those of the header below."""
        below = self.base.functions if self.base else []
        return below + [function["name"] for function in self.api["function"]]


def load(description: Path) -> dict[str, Any]:
    with description.open("rb") as file:
        return tomllib.load(file)


BUS_DESCRIPTION = ROOT / "docs" / "spec" / "api.toml"
PROTOCOLS_DESCRIPTION = ROOT / "include" / "cpb_application_protocols.toml"
BUS = Header(
    name="cpb.h",
    description=BUS_DESCRIPTION,
    crate=ROOT / "tests" / "cpb-sys",
    stub=ROOT / "tests" / "stub" / "cpb_stub.c",
    status="cpb_status",
    statuses="CPB_STATUS",
    refusal="CPB_STATUS_NOT_BUILT",
    bodies={
        "cpb_api_version": "return CPB_API_VERSION;",
        "cpb_build_features": "return 0u;",
        "cpb_status_class": "return stub_status_class(status);",
        "cpb_status_text": "return stub_status_text(status);",
        "cpb_core_memory_size": "return stub_memory_size(config, size);",
        "cpb_core_init": "return stub_init((void **)core, memory, memory_size, config);",
        "cpb_core_wipe": "return stub_wipe(core);",
    },
    is_chosen_by_object=True,
    makers=frozenset({"cpb_core_init"}),
    api=load(BUS_DESCRIPTION),
)
PROTOCOLS = Header(
    name="cpb_application_protocols.h",
    description=PROTOCOLS_DESCRIPTION,
    crate=ROOT / "tests" / "cpb-application-protocols-sys",
    stub=ROOT / "tests" / "stub" / "cpb_application_protocols_stub.c",
    status="cpb_protocols_status",
    statuses="CPB_PROTOCOLS_STATUS",
    refusal="CPB_PROTOCOLS_STATUS_CORE_REFUSED",
    bodies={
        "cpb_protocols_api_version": "return CPB_PROTOCOLS_API_VERSION;",
        "cpb_protocols_status_text": "return stub_status_text(status);",
        "cpb_protocols_status_may_pass": "(void)status; return false;",
        "cpb_exchange_error_name": '(void)error_code; return "";',
        "cpb_protocols_memory_size": "return stub_memory_size(config, size);",
        "cpb_protocols_init": (
            "return core == NULL ? CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT\n"
            "                        : stub_init((void **)protocols, memory, memory_size, config);"
        ),
        "cpb_protocols_wipe": "return stub_wipe(protocols);",
        "cpb_object_hasher_size": "return sizeof(stub_object);",
        "cpb_object_reading_size": "return sizeof(stub_object);",
        "cpb_object_range_length": "(void)data_packets; return 0u;",
        "cpb_membership_host_size": "(void)max_members; return sizeof(stub_object);",
    },
    base=BUS,
    api=load(PROTOCOLS_DESCRIPTION),
)
HEADERS = (BUS, PROTOCOLS)


def rust_type(c_type: str, enums: set[str]) -> str:
    """The Rust type of a C type of the header."""
    text = c_type.strip()
    if text.endswith(POINTER):
        inner = text[: -len(POINTER)].strip()
        mutability = "*const" if inner.startswith(CONST) and inner.count(POINTER) == 0 else "*mut"
        inner = inner.removeprefix(CONST)
        return f"{mutability} {rust_type(inner, enums)}"
    if text in SCALARS:
        return SCALARS[text]
    return text


def rust_constants(api: dict[str, Any]) -> list[str]:
    version = api["api"].get("version_prefix", VERSION_SHIFTS)
    lines = ["// ---------------------------------------------------------------- constants", ""]
    for constant in api["constant"]:
        lines.append(f"pub const {constant['name']}: u32 = {constant['value']};")
    lines.append(
        f"pub const {version}: u32 = ({version}_MAJOR << {VERSION_SHIFTS}_MAJOR_SHIFT)"
        f" | ({version}_MINOR << {VERSION_SHIFTS}_MINOR_SHIFT) | {version}_PATCH;"
    )
    return [*lines, ""]


def rust_enum(enum: dict[str, Any]) -> list[str]:
    name = enum["name"]
    lines = [
        f"/// `{name}` of the header: a 32-bit number with named values.",
        "#[repr(transparent)]",
        "#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]",
        f"pub struct {name}(pub {ENUM_REPRESENTATION});",
        "",
        f"impl {name} {{",
    ]
    for value in enum["values"]:
        lines.append(f"    pub const {value['name']}: Self = Self({value['value']});")
    lines += ["", "    /// Every value of the header, in its order."]
    lines.append(f"    pub const ALL: [Self; {len(enum['values'])}] = [")
    lines += [f"        Self::{value['name']}," for value in enum["values"]]
    lines += [
        "    ];",
        "",
        "    /// The name of the value in the header, or None for a value the header does not have.",
        "    #[must_use]",
        "    pub const fn name(self) -> Option<&'static str> {",
        "        match self.0 {",
    ]
    seen: set[int] = set()
    for value in enum["values"]:
        if value["value"] in seen:
            continue
        seen.add(value["value"])
        lines.append(f'            {value["value"]} => Some("{value["name"]}"),')
    lines += [
        "            _ => None,",
        "        }",
        "    }",
        "}",
        "",
        f"impl core::fmt::Debug for {name} {{",
        "    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {",
        "        match self.name() {",
        "            Some(name) => formatter.write_str(name),",
        f'            None => write!(formatter, "{name}({{}})", self.0),',
        "        }",
        "    }",
        "}",
        "",
    ]
    return lines


def base_type(c_type: str) -> str:
    """The named type of a C field type, without `const` and pointer marks."""
    words = c_type.replace("*", " ").split()
    return next(word for word in words if word != "const")


def holding_unions(api: dict[str, Any]) -> set[str]:
    """Names of the unions and of the structures that hold one, directly or deeper: Rust cannot
    print a union field, so these get no `Debug`."""
    holding = {entry["name"] for entry in api["union"]}
    grew = True
    while grew:
        grew = False
        for entry in api["struct"]:
            if entry["name"] in holding:
                continue
            if any(base_type(field["type"]) in holding for field in entry["fields"]):
                holding.add(entry["name"])
                grew = True
    return holding


def rust_aggregate(entry: dict[str, Any], keyword: str, enums: set[str], printable: bool) -> list[str]:
    name = entry["name"]
    derives = "Clone, Copy, Debug" if printable else "Clone, Copy"
    lines = [f"/// `{name}` of the header.", "#[repr(C)]", f"#[derive({derives})]", f"pub {keyword} {name} {{"]
    for member in entry["fields"]:
        field_type = rust_type(member["type"], enums)
        if member.get("length"):
            field_type = f"[{field_type}; {member['length']} as usize]"
        lines.append(f"    pub {member['name']}: {field_type},")
    lines += [
        "}",
        "",
        f"impl Default for {name} {{",
        "    fn default() -> Self {",
        "        // SAFETY: every field is a number, a bool, a pointer or a structure of them, for which",
        "        // all-zero bytes are a valid value: 0, false and NULL.",
        "        unsafe { core::mem::zeroed() }",
        "    }",
        "}",
        "",
    ]
    return lines


def rust_parameters(function: dict[str, Any], enums: set[str]) -> str:
    return ", ".join(f"{p['name']}: {rust_type(p['type'], enums)}" for p in function["parameters"])


def rust_functions(api: dict[str, Any], enums: set[str]) -> list[str]:
    lines = ['unsafe extern "C" {']
    for function in api["function"]:
        returns = rust_type(function["returns"], enums)
        lines.append(f"    pub fn {function['name']}({rust_parameters(function, enums)}) -> {returns};")
    return [*lines, "}", ""]


def rust_callback(callback: dict[str, Any], enums: set[str]) -> list[str]:
    returns = rust_type(callback["returns"], enums)
    return [
        f"/// `{callback['name']}` of the header: a function of the application, or None for NULL.",
        f"pub type {callback['name']} =",
        f'    Option<unsafe extern "C" fn({rust_parameters(callback, enums)}) -> {returns}>;',
        "",
    ]


def bindings(header: Header) -> str:
    api, enums = header.api, header.enums
    lines = [
        f"{RUST_LICENSE}// {header.generated}\n",
        "#![allow(",
        "    non_camel_case_types,",
        "    non_upper_case_globals,",
        "    missing_docs,",
        "    missing_debug_implementations,",
        "    clippy::all,",
        "    clippy::pedantic",
        ")]",
        "",
    ]
    if header.base:
        lines += [f"use {header.base.crate.name.replace('-', '_')}::*;", ""]
    lines += [
        *rust_constants(api),
        "// ------------------------------------------------------------- enumerations",
        "",
    ]
    for enum in api["enum"]:
        lines += rust_enum(enum)
    lines += ["// ------------------------------------------------------------------ objects", ""]
    for opaque in api["opaque"]:
        lines += [
            f"/// `{opaque['name']}` of the header: an object the application never looks into.",
            "#[repr(C)]",
            "#[derive(Debug)]",
            f"pub struct {opaque['name']} {{",
            "    _private: [u8; 0],",
            "}",
            "",
        ]
    for callback in api.get("callback", []):
        lines += rust_callback(callback, enums)
    lines += ["// --------------------------------------------------------------- structures", ""]
    holding = holding_unions(api)
    for entry in api["struct"]:
        lines += rust_aggregate(entry, "struct", enums, entry["name"] not in holding)
    for entry in api["union"]:
        lines += rust_aggregate(entry, "union", enums, printable=False)
    if not header.is_chosen_by_object:
        lines += ["// ---------------------------------------------------------------- functions", ""]
        lines += rust_functions(api, enums)
    return "\n".join(lines).rstrip() + "\n"


def functions(header: Header) -> str:
    """The functions of the header: those of the library that the suite links, the addresses of those of any other
    library, and for each function one that calls it in the library its object belongs to."""
    api, enums = header.api, header.enums
    lines = [
        f"{RUST_LICENSE}// {header.generated}\n",
        "#![allow(non_camel_case_types, missing_docs, unreachable_pub, clippy::all, clippy::pedantic)]",
        "",
        "use crate::bindings::*;",
        "use crate::libraries::{chosen, of_object};",
        "",
        "/// The functions of the library that this crate links.",
        "mod linked {",
        "    use super::*;",
        "",
        *rust_functions(api, enums),
        "}",
        "",
        "/// The address of every function of a library.",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct Functions {",
    ]
    signatures = {
        function["name"]: f"({rust_parameters(function, enums)}) -> {rust_type(function['returns'], enums)}"
        for function in api["function"]
    }
    lines += [f'    pub(crate) {name}: unsafe extern "C" fn{signature},' for name, signature in signatures.items()]
    lines += [
        "}",
        "",
        "impl Functions {",
        "    /// Those of the library that this crate links.",
        "    pub(crate) const LINKED: Self = Self {",
        *(f"        {name}: linked::{name}," for name in signatures),
        "    };",
        "",
        "    /// Those whose addresses `find` gives by their names; the name of the first that it does not give.",
        "    ///",
        "    /// # Safety",
        "    ///",
        "    /// Each address is that of the function of its name, declared as in the header.",
        "    pub(crate) unsafe fn found(",
        "        mut find: impl FnMut(&'static core::ffi::CStr) -> Option<core::ptr::NonNull<core::ffi::c_void>>,",
        "    ) -> Result<Self, &'static core::ffi::CStr> {",
        "        // SAFETY: as the caller promises, each address is that of a function of the type of its field.",
        "        unsafe {",
        "            Ok(Self {",
        *(
            f'                {name}: core::mem::transmute(find(c"{name}").ok_or(c"{name}")?.as_ptr()),'
            for name in signatures
        ),
        "            })",
        "        }",
        "    }",
        "}",
        "",
    ]
    for function in api["function"]:
        name, given = function["name"], [parameter["name"] for parameter in function["parameters"]]
        if name in header.makers:
            continue
        types = [parameter["type"].removeprefix(CONST) for parameter in function["parameters"]]
        library = f"of_object({given[0]})" if header.objects.intersection(types[:1]) else "chosen()"
        lines += [
            f'pub unsafe extern "C" fn {name}{signatures[name]} {{',
            "    // SAFETY: the caller keeps to the header, as with the function called here.",
            f"    unsafe {{ ({library}.{name})({', '.join(given)}) }}",
            "}",
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"


def layout(header: Header) -> str:
    """A C program that prints, for every structure, Rust assertions of its size and field offsets."""
    api = header.api
    lines = [
        f"{C_LICENSE}/* {header.generated} */\n",
        "#include <stddef.h>",
        "#include <stdio.h>",
        "",
        f'#include "{header.name}"',
        "",
        "#define SIZE(type) \\",
        '    printf("const _: () = assert!(size_of::<" #type ">() == %zu);\\n", sizeof(type))',
        "#define ALIGN(type) \\",
        '    printf("const _: () = assert!(align_of::<" #type ">() == %zu);\\n", _Alignof(type))',
        "#define OFFSET(type, field) \\",
        '    printf("const _: () = assert!(offset_of!(" #type ", " #field ") == %zu);\\n", \\',
        "           offsetof(type, field))",
        "",
        "int main(void) {",
    ]
    for entry in api["struct"] + api["union"]:
        lines += [f"    SIZE({entry['name']});", f"    ALIGN({entry['name']});"]
        lines += [f"    OFFSET({entry['name']}, {field['name']});" for field in entry["fields"]]
    for entry in api["enum"] + api.get("callback", []):
        lines.append(f"    SIZE({entry['name']});")
    lines += ["    return 0;", "}"]
    return "\n".join(lines) + "\n"


def exports(header: Header) -> str:
    names = "\n".join(f"    {name};" for name in header.functions)
    return f"/* {header.generated} */\n{{\n  global:\n{names}\n  local:\n    *;\n}};\n"


def c_parameters(function: dict[str, Any]) -> str:
    parameters = function["parameters"]
    if not parameters:
        return "void"
    return ", ".join(f"{p['type']} {p['name']}" for p in parameters)


def stub_body(function: dict[str, Any], header: Header) -> str:
    name = function["name"]
    if name in header.bodies:
        return header.bodies[name]
    if function["returns"] != header.status:
        raise ValueError(f"the stub has no body for {name}")
    unused = "".join(f"(void){p['name']}; " for p in function["parameters"])
    result = f"{header.statuses}_EMPTY" if "_poll_" in name else header.refusal
    return f"{unused}return {result};"


def stub_class(header: Header, status: dict[str, Any]) -> list[str]:
    """The function that gives the class of a status, for a header whose statuses have one."""
    if "class_enum" not in status:
        return []
    classes = "\n".join(f"    case {value['name']}: return {value['class']};" for value in status["values"])
    return [
        f"static cpb_error_class stub_status_class({header.status} status) {{",
        "    switch (status) {",
        classes,
        "    default: return CPB_ERROR_CLASS_UNRECOVERABLE;",
        "    }",
        "}",
        "",
    ]


def stub(header: Header) -> str:
    api, statuses = header.api, header.statuses
    status = next(enum for enum in api["enum"] if enum["name"] == header.status)
    texts = "\n".join(f'    case {value["name"]}: return "{value["name"]}";' for value in status["values"])
    about = textwrap.wrap(
        f"A library of include/{header.name} that does nothing on the bus: it makes objects, gives nothing from "
        f"its poll functions and answers every other call with {header.refusal}. The conformance suite runs its "
        "simulator on it while no implementation is given; a test of the bus fails on it.",
        COMMENT_WIDTH,
    )
    lines = [
        f"{C_LICENSE}/* {header.generated} */\n",
        "/*",
        *(f" * {line}" for line in about),
        " */",
        "",
        "#include <stdint.h>",
        "#include <string.h>",
        "",
        f'#include "{header.name}"',
        "",
        "/* The mark the stub writes at the start of the memory of an object it made. */",
        "#define STUB_MARK 0x53545542u",
        "#define STUB_WIPED 0u",
        "",
        "typedef struct stub_object {",
        "    uint32_t mark;",
        "} stub_object;",
        "",
        f"static {header.status} stub_memory_size(const void *config, size_t *size) {{",
        "    if (config == NULL || size == NULL) {",
        f"        return {statuses}_INVALID_ARGUMENT;",
        "    }",
        "    *size = sizeof(stub_object);",
        f"    return {statuses}_OK;",
        "}",
        "",
        f"static {header.status} stub_init(void **object, void *memory, size_t memory_size, const void *config) {{",
        "    if (object == NULL || memory == NULL || config == NULL) {",
        f"        return {statuses}_INVALID_ARGUMENT;",
        "    }",
        "    if ((uintptr_t)memory % CPB_MEMORY_ALIGNMENT != 0u) {",
        f"        return {statuses}_MISALIGNED_MEMORY;",
        "    }",
        "    if (memory_size < sizeof(stub_object)) {",
        f"        return {statuses}_MEMORY_TOO_SMALL;",
        "    }",
        "    ((stub_object *)memory)->mark = STUB_MARK;",
        "    *object = memory;",
        f"    return {statuses}_OK;",
        "}",
        "",
        f"static {header.status} stub_wipe(void *object) {{",
        "    if (object == NULL) {",
        f"        return {statuses}_INVALID_ARGUMENT;",
        "    }",
        "    if (((stub_object *)object)->mark != STUB_MARK) {",
        f"        return {statuses}_WRONG_STATE;",
        "    }",
        "    ((stub_object *)object)->mark = STUB_WIPED;",
        f"    return {statuses}_OK;",
        "}",
        "",
        *stub_class(header, status),
        f"static const char *stub_status_text({header.status} status) {{",
        "    switch (status) {",
        texts,
        '    default: return "unknown status";',
        "    }",
        "}",
        "",
    ]
    for function in api["function"]:
        returns = function["returns"]
        declared = f"{returns}{'' if returns.endswith(POINTER) else ' '}{function['name']}"
        lines += [
            f"{declared}({c_parameters(function)}) {{",
            f"    {stub_body(function, header)}",
            "}",
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"


def rust_formatted(text: str) -> str:
    """The Rust text as `cargo fmt` would leave it, so that the format check passes on it too."""
    command = ["rustfmt", "--edition", RUST_EDITION, "--config-path", str(RUSTFMT_CONFIG), "--emit", "stdout"]
    result = subprocess.run(command, input=text, capture_output=True, text=True, check=False)  # noqa: S603
    if result.returncode != 0:
        raise SystemExit(f"rustfmt could not format the bindings: {result.stderr.strip()}")
    return result.stdout


def build() -> dict[Path, str]:
    files = {}
    for header in HEADERS:
        files[header.crate / "src" / "bindings.rs"] = rust_formatted(bindings(header))
        if header.is_chosen_by_object:
            files[header.crate / "src" / "functions.rs"] = rust_formatted(functions(header))
        files[header.crate / "layout.c"] = layout(header)
        files[header.crate / "exports.map"] = exports(header)
        files[header.stub] = stub(header)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Writes the declarations of the headers for the conformance suite.")
    parser.add_argument("--check", action="store_true", help="fail if a file differs from what would be written")
    arguments = parser.parse_args(argv)
    files = build()
    stale = [path for path, text in files.items() if not path.exists() or path.read_text(encoding="utf-8") != text]
    if arguments.check:
        for path in stale:
            print(f"{path.relative_to(ROOT)} differs from what tools/make_ffi.py writes", file=sys.stderr)
        return 1 if stale else 0
    for path in stale:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(files[path], encoding="utf-8")
        print(f"wrote {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
