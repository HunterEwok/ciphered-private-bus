# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Reads who calls whom from the LLVM intermediate representation (IR) that rustc writes with
--emit=llvm-ir, the text after all optimizations (LLVM Language Reference Manual).

A direct call names its function. A call through a pointer names only the types of its result and
arguments; when the pointer was read from a table of methods (vtable), also the place in the table.
The functions such a call may reach are those whose address the program takes, with the same types
and, where it is known, at the same place of a table. That set holds every function the call can
really reach, and may hold others. Where the table itself is known, a constant with a name, the call
reaches the one function at that place. Where the pointer is an argument of the function that calls
through it, the call reaches what the callers of that function pass there. So this module notes which
function or constant holds which address, and what every call passes on: an address that only unused
code holds never gets into a pointer.

A call of a function that never returns is left out, with the addresses it is given: in this library
that is the way into the panic handler, which stops the process or the device.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

OPENING = "([{<"
CLOSING = ")]}>"
BITS_PER_BYTE = 8
HEX_BASE = 16

NAME = r'(?:"[^"]*"|[-\w$.]+)'
GLOBAL_NAME_RE = re.compile(rf"@{NAME}")
CALLEE_RE = re.compile(rf"[@%]{NAME}(?=\()")
ASSEMBLY_RE = re.compile(r"asm\s")
ASSIGNMENT_RE = re.compile(rf"^(?P<name>%{NAME}) = (?P<operation>.*)$")
CALL_RE = re.compile(r"^(?:(?:tail|musttail|notail) )?(?:call|invoke) (?P<rest>.*)$")
LOAD_RE = re.compile(rf"^load ptr, ptr (?P<address>[@%]{NAME})(?P<rest>.*)$")
FIELD_RE = re.compile(rf"^getelementptr (?:\w+ )*i8, ptr (?P<base>[@%]{NAME}), i\d+ (?P<offset>\d+)$")
# The same two steps in one, from a table that the compiler knows by its name.
LOAD_FROM_TABLE_RE = re.compile(
    rf"^load ptr, ptr getelementptr (?:\w+ )*\(i8, ptr (?P<table>@{NAME}), i\d+ (?P<offset>\d+)\)(?P<rest>.*)$"
)
ATTRIBUTES_RE = re.compile(r"^attributes (?P<group>#\d+) = \{(?P<attributes>.*)\}$")
GLOBAL_RE = re.compile(rf"^(?P<name>@{NAME}) = (?P<rest>.*)$")
ARRAY_OF_BYTES_RE = re.compile(r"^\[(?P<length>\d+) x i8\]$")
INTEGER_RE = re.compile(r"^i(?P<bits>\d+)$")
ESCAPE_RE = re.compile(r"\\([0-9A-Fa-f]{2})")

NEVER_RETURNS = "noreturn"
# A copy of a function of another module, for inlining only; the module holds no code of it.
COPY_FOR_INLINING = "available_externally"
# A constant or variable that only another module holds the value of.
DEFINED_ELSEWHERE = {"external", "extern_weak"}
# A table of methods is constant, so a pointer to a method is read with this mark.
READ_FROM_CONSTANT = "!invariant.load"
# A name that begins so is kept as written, without a prefix of the platform.
KEPT_AS_WRITTEN = "\x01"


class IrError(Exception):
    """A line that this program cannot read; nothing is guessed about it."""


@dataclass(frozen=True)
class Signature:
    """The types of the result and of the arguments of a function, as the IR writes them."""

    result: str
    arguments: tuple[str, ...]


@dataclass(frozen=True)
class Pointer:
    """Where a function has a value from; each part is None where it is not known."""

    # The function, constant or variable whose address the value is.
    name: str | None = None
    # The number of the argument of the function that the value is.
    parameter: int | None = None
    # The offset the value was read at from a pointer. Only `is_from_table` says that this pointer led
    # to a table of methods.
    offset: int | None = None
    is_from_table: bool = False
    # The name of the constant or variable the value was read from and the offset in it.
    source: tuple[str, int] | None = None


UNKNOWN = Pointer()


@dataclass(frozen=True)
class Call:
    """One call; `callee` is None where the function is reached through `pointer`."""

    signature: Signature
    callee: str | None
    attributes: frozenset[str]
    pointer: Pointer = UNKNOWN
    # The functions and constants whose addresses the call passes on.
    given: frozenset[str] = frozenset()
    # Where the caller has each argument from.
    passed: tuple[Pointer, ...] = ()


@dataclass
class Function:
    """A function the module holds the code of, or only declares."""

    name: str
    signature: Signature
    attributes: frozenset[str]
    calls: list[Call] = field(default_factory=list)
    has_assembly: bool = False


@dataclass
class Module:
    """One file of the IR."""

    pointer_bytes: int
    functions: dict[str, Function] = field(default_factory=dict)
    declarations: dict[str, Function] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)
    attribute_groups: dict[str, frozenset[str]] = field(default_factory=dict)
    # The constants the module holds the value of: what they hold never changes.
    constants: set[str] = field(default_factory=set)
    # The addresses that every constant of the module holds, and those that every function takes
    # outside of its calls: each a name and the offset it stands at in the constant. None stands for
    # a place that is not known, and for an address the code itself takes.
    taken: dict[str, set[tuple[str, int | None]]] = field(default_factory=dict)

    def meaning(self, name: str) -> str:
        """The name that `name` stands for in this module: that behind its aliases, or itself."""
        while name in self.aliases:
            name = self.aliases[name]
        return name

    def never_returns(self, attributes: frozenset[str]) -> bool:
        """Whether the attributes, or the groups they name, say that a call does not return."""
        groups = (self.attribute_groups.get(name, frozenset()) for name in attributes)
        return NEVER_RETURNS in attributes or any(NEVER_RETURNS in group for group in groups)

    def take_address(self, holder: str, name: str, place: int | None) -> None:
        """Records that `holder`, a function or a constant, has the address of `name` at `place`."""
        self.taken.setdefault(holder, set()).add((name, place))


def plain_name(token: str) -> str:
    """The name of a function or value without its sign, quotes and escapes."""
    name = token[1:]
    if name.startswith('"'):
        name = ESCAPE_RE.sub(lambda match: chr(int(match[1], HEX_BASE)), name[1:-1])
    return name.removeprefix(KEPT_AS_WRITTEN)


def outside_brackets(text: str) -> Iterator[int]:
    """The positions of `text` that lie in no brackets and no quotes, opening brackets included."""
    depth = 0
    quoted = False
    for position, char in enumerate(text):
        if quoted or char == '"':
            if depth == 0 and not quoted:
                yield position
            quoted = quoted != (char == '"')
        elif char in OPENING:
            if depth == 0:
                yield position
            depth += 1
        elif char in CLOSING:
            depth -= 1
        elif depth == 0:
            yield position


def split_outside(text: str, separator: str) -> list[str]:
    """The parts of `text` between the separators that lie in no brackets, without empty ones."""
    cuts = [position for position in outside_brackets(text) if text[position] == separator]
    starts = [0, *(cut + 1 for cut in cuts)]
    parts = (text[start:end].strip() for start, end in zip(starts, [*cuts, len(text)], strict=True))
    return [part for part in parts if part]


def bracketed(text: str, start: int) -> int:
    """The position after the bracket that closes the one at `start`."""
    depth = 0
    quoted = False
    for position in range(start, len(text)):
        char = text[position]
        if char == '"':
            quoted = not quoted
        elif not quoted:
            depth += (char in OPENING) - (char in CLOSING)
            if depth == 0:
                return position + 1
    raise IrError(f"a bracket is not closed: {text}")


@dataclass(frozen=True)
class CallText:
    """The parts of a call or of the first line of a function: `callee` is None for assembly."""

    callee: str | None
    signature: Signature
    attributes: frozenset[str]
    # The last word of every argument: its name or value, or a part of a longer expression.
    values: tuple[str, ...] = ()


def read_call_text(text: str) -> CallText:
    """Reads `[words] TYPE @name(TYPE [words], ...) [words]`."""
    for position in outside_brackets(text):
        starts_a_word = position == 0 or text[position - 1] == " "
        if not starts_a_word:
            continue
        if ASSEMBLY_RE.match(text, position):
            return CallText(None, Signature("", ()), frozenset())
        match = CALLEE_RE.match(text, position)
        if match:
            end = bracketed(text, match.end())
            words = split_outside(text[:position], " ")
            if not words:
                raise IrError(f"a function has no type: {text}")
            arguments = split_outside(text[match.end() + 1 : end - 1], ",")
            words_of_arguments = [split_outside(argument, " ") for argument in arguments]
            types = tuple(argument[0] for argument in words_of_arguments)
            values = tuple(argument[-1] for argument in words_of_arguments)
            attributes = frozenset(word.rstrip(",") for word in [*words, *split_outside(text[end:], " ")])
            return CallText(match[0], Signature(words[-1], types), attributes, values)
    raise IrError(f"no function found: {text}")


class ModuleReader:
    """Reads the text of one module line by line."""

    def __init__(self, text: str, pointer_bytes: int) -> None:
        self.module = Module(pointer_bytes)
        self.function: Function | None = None
        # Of the function being read: the numbers of its arguments, the values read from memory, and
        # the places in it, by name.
        self.parameters: dict[str, int] = {}
        self.loads: dict[str, tuple[str, int, bool]] = {}
        self.fields: dict[str, tuple[str, int]] = {}
        for line in text.splitlines():
            self.read_line(line)
        if self.function is not None:
            raise IrError(f"the function {self.function.name} has no end")

    def read_line(self, line: str) -> None:
        """Reads one line, inside a function or outside of all."""
        if self.function is not None:
            if line == "}":
                self.function = None
            else:
                self.read_instruction(self.function, line.strip())
        elif line.startswith("define "):
            self.read_definition(line)
        elif line.startswith("declare "):
            text = read_call_text(line)
            name = plain_name(text.callee or "")
            self.module.declarations[name] = Function(name, text.signature, text.attributes)
        elif match := ATTRIBUTES_RE.match(line):
            self.module.attribute_groups[match["group"]] = frozenset(match["attributes"].split())
        elif match := GLOBAL_RE.match(line):
            self.read_global(plain_name(match["name"]), match["rest"])

    def read_definition(self, line: str) -> None:
        """Reads the first line of a function with its code."""
        text = read_call_text(line.removesuffix("{"))
        name = plain_name(text.callee or "")
        self.function = Function(name, text.signature, text.attributes)
        self.parameters = {value: number for number, value in enumerate(text.values) if value.startswith("%")}
        self.loads = {}
        self.fields = {}
        copy = COPY_FOR_INLINING in text.attributes
        kept = self.module.declarations if copy else self.module.functions
        kept[name] = self.function

    def read_instruction(self, function: Function, line: str) -> None:
        """Reads one instruction: a call, a step to a function pointer, or a taken address."""
        assignment = ASSIGNMENT_RE.match(line)
        operation = assignment["operation"] if assignment else line
        if operation.startswith("callbr "):
            raise IrError(f"a call this program does not read: {line}")
        if match := CALL_RE.match(operation):
            self.read_call(function, match["rest"])
            return
        if assignment and (match := LOAD_FROM_TABLE_RE.match(operation)):
            is_constant = READ_FROM_CONSTANT in match["rest"]
            self.loads[assignment["name"]] = (match["table"], int(match["offset"]), is_constant)
        elif assignment and (match := LOAD_RE.match(operation)):
            self.loads[assignment["name"]] = (match["address"], 0, READ_FROM_CONSTANT in match["rest"])
        elif assignment and (match := FIELD_RE.match(operation.split(", !")[0])):
            self.fields[assignment["name"]] = (match["base"], int(match["offset"]))
        for name in GLOBAL_NAME_RE.findall(operation):
            self.module.take_address(function.name, plain_name(name), None)

    def read_call(self, function: Function, rest: str) -> None:
        """Adds the call to `function`, or notes that it is assembly."""
        text = read_call_text(rest)
        used = GLOBAL_NAME_RE.findall(rest)
        if text.callee is None:
            function.has_assembly = True
            for name in used:
                self.module.take_address(function.name, plain_name(name), None)
            return
        if text.callee in used:
            used.remove(text.callee)
        is_direct = text.callee.startswith("@")
        callee = plain_name(text.callee) if is_direct else None
        pointer = UNKNOWN if is_direct else self.origin(text.callee)
        given = frozenset(plain_name(name) for name in used)
        passed = tuple(self.origin(value) for value in text.values)
        function.calls.append(Call(text.signature, callee, text.attributes, pointer, given, passed))

    def origin(self, value: str) -> Pointer:
        """Where the function being read has `value` from."""
        if GLOBAL_NAME_RE.fullmatch(value):
            return Pointer(name=plain_name(value))
        if value in self.parameters:
            return Pointer(parameter=self.parameters[value])
        if value not in self.loads:
            return UNKNOWN
        address, offset, is_constant = self.loads[value]
        if address not in self.fields and not address.startswith("@"):
            # The address may be that of a place inside of a table.
            return UNKNOWN
        while address in self.fields:
            address, further = self.fields[address]
            offset += further
        source = (plain_name(address), offset) if address.startswith("@") else None
        return Pointer(offset=offset, is_from_table=is_constant, source=source)

    def read_global(self, name: str, rest: str) -> None:
        """Reads a constant or a variable: an alias, or the addresses its value holds."""
        words = split_outside(rest, " ")
        if "alias" in words:
            target = GLOBAL_NAME_RE.search(rest)
            if target is None:
                raise IrError(f"the alias {name} names no function")
            self.module.aliases[name] = plain_name(target[0])
            return
        if DEFINED_ELSEWHERE & set(words):
            return
        for index, word in enumerate(words):
            if word in {"constant", "global"} and index + 2 < len(words):
                if word == "constant":
                    self.module.constants.add(name)
                self.module.taken.setdefault(name, set())
                self.read_value(name, words[index + 2].removesuffix(","))
                return

    def read_value(self, holder: str, value: str) -> None:
        """Records the names in the value of the constant `holder`, with their offsets where known."""
        if not value.startswith("<{"):
            for name in GLOBAL_NAME_RE.findall(value):
                self.module.take_address(holder, plain_name(name), None)
            return
        offset: int | None = 0
        for element in split_outside(value.removeprefix("<{").removesuffix("}>"), ","):
            element_type, *element_value = split_outside(element, " ")
            for name in GLOBAL_NAME_RE.findall(" ".join(element_value)):
                self.module.take_address(holder, plain_name(name), offset)
            size = self.size_of(element_type)
            offset = None if offset is None or size is None else offset + size

    def size_of(self, element_type: str) -> int | None:
        """The size in bytes of a type that a table of methods is made of, None for another."""
        if element_type == "ptr":
            return self.module.pointer_bytes
        if match := ARRAY_OF_BYTES_RE.match(element_type):
            return int(match["length"])
        if match := INTEGER_RE.match(element_type):
            return int(match["bits"]) // BITS_PER_BYTE
        return None


def read_module(text: str, pointer_bytes: int) -> Module:
    """Reads the text of one module."""
    return ModuleReader(text, pointer_bytes).module
