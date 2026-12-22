#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes, from docs/spec/api.toml, what the conformance suite needs to call include/cpb.h.

- tests/cpb-sys/src/bindings.rs: the Rust declarations of every constant, enumeration, structure,
  union and function of the header;
- tests/cpb-sys/layout.c: a C program that prints the size and the field offsets of every
  structure as the C compiler lays them out, as Rust assertions, which tests/cpb-sys/build.rs runs;
- tests/cpb-sys/exports.map: the version script that keeps only the functions of the header
  visible when tools/wrap_library.sh makes a shared library of a static one;
- tests/stub/cpb_stub.c: a library of the header that does nothing on the bus, on which the
  simulator is tested while no implementation is given.

    python3 tools/make_ffi.py           writes the files
    python3 tools/make_ffi.py --check   fails if a file differs from what it would write
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / "docs" / "spec" / "api.toml"
BINDINGS = ROOT / "tests" / "cpb-sys" / "src" / "bindings.rs"
LAYOUT = ROOT / "tests" / "cpb-sys" / "layout.c"
EXPORTS = ROOT / "tests" / "cpb-sys" / "exports.map"
STUB = ROOT / "tests" / "stub" / "cpb_stub.c"
RUSTFMT_CONFIG = ROOT / "rustfmt.toml"
RUST_EDITION = "2024"

GENERATED = "Written by tools/make_ffi.py from docs/spec/api.toml; do not edit by hand."
RUST_HEADER = f"// SPDX-License-Identifier: MPL-2.0\n// Copyright (C) 2026 HunterEwok\n\n// {GENERATED}\n"
C_HEADER = f"/* SPDX-License-Identifier: MPL-2.0 */\n/* Copyright (C) 2026 HunterEwok */\n\n/* {GENERATED} */\n"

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

# What the stub returns: it holds no group, sends nothing and takes nothing.
STATUS_OK = "CPB_STATUS_OK"
STATUS_EMPTY = "CPB_STATUS_EMPTY"
STATUS_NOT_BUILT = "CPB_STATUS_NOT_BUILT"
STATUS_INVALID_ARGUMENT = "CPB_STATUS_INVALID_ARGUMENT"
STATUS_MEMORY_TOO_SMALL = "CPB_STATUS_MEMORY_TOO_SMALL"
STATUS_MISALIGNED_MEMORY = "CPB_STATUS_MISALIGNED_MEMORY"
STATUS_WRONG_STATE = "CPB_STATUS_WRONG_STATE"
# Functions whose result the stub gives as an object that works: so the simulator can make, poll
# and wipe cores and tools without an implementation.
STUB_BODIES = {
    "cpb_api_version": "return CPB_API_VERSION;",
    "cpb_build_features": "return 0u;",
    "cpb_core_memory_size": "return stub_memory_size(config, size);",
    "cpb_tool_memory_size": "return stub_memory_size(config, size);",
    "cpb_core_init": "return stub_init((void **)core, memory, memory_size, config);",
    "cpb_tool_init": "return stub_init((void **)tool, memory, memory_size, config);",
    "cpb_core_wipe": "return stub_wipe(core);",
    "cpb_tool_wipe": "return stub_wipe(tool);",
}


def load() -> dict[str, Any]:
    with API.open("rb") as file:
        return tomllib.load(file)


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
    lines = ["// ---------------------------------------------------------------- constants", ""]
    for constant in api["constant"]:
        lines.append(f"pub const {constant['name']}: u32 = {constant['value']};")
    lines.append(
        "pub const CPB_API_VERSION: u32 = (CPB_API_VERSION_MAJOR << CPB_API_VERSION_MAJOR_SHIFT)"
        " | (CPB_API_VERSION_MINOR << CPB_API_VERSION_MINOR_SHIFT) | CPB_API_VERSION_PATCH;"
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
    for field in entry["fields"]:
        field_type = rust_type(field["type"], enums)
        if field.get("length"):
            field_type = f"[{field_type}; {field['length']} as usize]"
        lines.append(f"    pub {field['name']}: {field_type},")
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


def rust_functions(api: dict[str, Any], enums: set[str]) -> list[str]:
    lines = ['unsafe extern "C" {']
    for function in api["function"]:
        parameters = ", ".join(f"{p['name']}: {rust_type(p['type'], enums)}" for p in function["parameters"])
        returns = rust_type(function["returns"], enums)
        lines.append(f"    pub fn {function['name']}({parameters}) -> {returns};")
    return [*lines, "}", ""]


def bindings(api: dict[str, Any]) -> str:
    enums = {enum["name"] for enum in api["enum"]}
    lines = [
        RUST_HEADER,
        "#![allow(",
        "    non_camel_case_types,",
        "    non_upper_case_globals,",
        "    missing_docs,",
        "    missing_debug_implementations,",
        "    clippy::all,",
        "    clippy::pedantic",
        ")]",
        "",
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
    lines += ["// --------------------------------------------------------------- structures", ""]
    holding = holding_unions(api)
    for entry in api["struct"]:
        lines += rust_aggregate(entry, "struct", enums, entry["name"] not in holding)
    for entry in api["union"]:
        lines += rust_aggregate(entry, "union", enums, printable=False)
    lines += ["// ---------------------------------------------------------------- functions", ""]
    lines += rust_functions(api, enums)
    return "\n".join(lines).rstrip() + "\n"


def layout(api: dict[str, Any]) -> str:
    """A C program that prints, for every structure, Rust assertions of its size and field offsets."""
    lines = [
        C_HEADER,
        "#include <stddef.h>",
        "#include <stdio.h>",
        "",
        '#include "cpb.h"',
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
    for enum in api["enum"]:
        lines.append(f"    SIZE({enum['name']});")
    lines += ["    return 0;", "}"]
    return "\n".join(lines) + "\n"


def exports(api: dict[str, Any]) -> str:
    names = "\n".join(f"    {function['name']};" for function in api["function"])
    return f"/* {GENERATED} */\n{{\n  global:\n{names}\n  local:\n    *;\n}};\n"


def c_parameters(function: dict[str, Any]) -> str:
    parameters = function["parameters"]
    if not parameters:
        return "void"
    return ", ".join(f"{p['type']} {p['name']}" for p in parameters)


def stub_body(function: dict[str, Any], api: dict[str, Any]) -> str:
    name = function["name"]
    if name in STUB_BODIES:
        return STUB_BODIES[name]
    unused = "".join(f"(void){p['name']}; " for p in function["parameters"])
    returns = function["returns"]
    if name == "cpb_status_class":
        return "return stub_status_class(status);"
    if name == "cpb_status_text":
        return "return stub_status_text(status);"
    if returns == "cpb_status":
        result = STATUS_EMPTY if "_poll_" in name else STATUS_NOT_BUILT
        return f"{unused}return {result};"
    raise ValueError(f"the stub has no body for {name}")


def stub(api: dict[str, Any]) -> str:
    status = next(enum for enum in api["enum"] if enum["name"] == "cpb_status")
    classes = "\n".join(f"    case {value['name']}: return {value['class']};" for value in status["values"])
    texts = "\n".join(f'    case {value["name"]}: return "{value["name"]}";' for value in status["values"])
    lines = [
        C_HEADER,
        "/*",
        " * A library of include/cpb.h that does nothing on the bus: it makes objects, gives nothing",
        " * from its poll functions and answers every other call with CPB_STATUS_NOT_BUILT. The",
        " * conformance suite runs its simulator on it while no implementation is given; a test of the",
        " * bus fails on it.",
        " */",
        "",
        "#include <stdint.h>",
        "#include <string.h>",
        "",
        '#include "cpb.h"',
        "",
        "/* The mark the stub writes at the start of the memory of an object it made. */",
        "#define STUB_MARK 0x53545542u",
        "#define STUB_WIPED 0u",
        "",
        "typedef struct stub_object {",
        "    uint32_t mark;",
        "} stub_object;",
        "",
        "static cpb_status stub_memory_size(const void *config, size_t *size) {",
        "    if (config == NULL || size == NULL) {",
        f"        return {STATUS_INVALID_ARGUMENT};",
        "    }",
        "    *size = sizeof(stub_object);",
        f"    return {STATUS_OK};",
        "}",
        "",
        "static cpb_status stub_init(void **object, void *memory, size_t memory_size, const void *config) {",
        "    if (object == NULL || memory == NULL || config == NULL) {",
        f"        return {STATUS_INVALID_ARGUMENT};",
        "    }",
        "    if ((uintptr_t)memory % CPB_MEMORY_ALIGNMENT != 0u) {",
        f"        return {STATUS_MISALIGNED_MEMORY};",
        "    }",
        "    if (memory_size < sizeof(stub_object)) {",
        f"        return {STATUS_MEMORY_TOO_SMALL};",
        "    }",
        "    ((stub_object *)memory)->mark = STUB_MARK;",
        "    *object = memory;",
        f"    return {STATUS_OK};",
        "}",
        "",
        "static cpb_status stub_wipe(void *object) {",
        "    if (object == NULL) {",
        f"        return {STATUS_INVALID_ARGUMENT};",
        "    }",
        "    if (((stub_object *)object)->mark != STUB_MARK) {",
        f"        return {STATUS_WRONG_STATE};",
        "    }",
        "    ((stub_object *)object)->mark = STUB_WIPED;",
        f"    return {STATUS_OK};",
        "}",
        "",
        "static cpb_error_class stub_status_class(cpb_status status) {",
        "    switch (status) {",
        classes,
        "    default: return CPB_ERROR_CLASS_UNRECOVERABLE;",
        "    }",
        "}",
        "",
        "static const char *stub_status_text(cpb_status status) {",
        "    switch (status) {",
        texts,
        '    default: return "unknown status";',
        "    }",
        "}",
        "",
    ]
    for function in api["function"]:
        lines += [
            f"{function['returns']} {function['name']}({c_parameters(function)}) {{",
            f"    {stub_body(function, api)}",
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
    api = load()
    return {BINDINGS: rust_formatted(bindings(api)), LAYOUT: layout(api), EXPORTS: exports(api), STUB: stub(api)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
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
