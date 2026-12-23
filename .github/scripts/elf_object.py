# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Reads what the measurements of the library need from an ELF file: its sections, its functions,
and the size of the stack frame of each function.

The compiler writes the frames to sections named .stack_sizes when it is run with
-Z emit-stack-sizes: an array of pairs of the address of a function, as wide as a pointer, and the
size of its frame, as an unsigned LEB128 number. In an object file the address is a relocation. A
function whose frame has no fixed size has no entry.

Only little-endian files are read; every target the library is measured for is one.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"\x7fELF"
IDENT_CLASS = 4
IDENT_DATA = 5
CLASS_32 = 1
CLASS_64 = 2
LITTLE_ENDIAN = 1
MACHINE_ARM = 40

SECTION_SYMBOL_TABLE = 2
SECTION_RELOCATIONS_WITH_ADDENDS = 4
SECTION_WITHOUT_BYTES = 8
SECTION_RELOCATIONS = 9
FLAG_WRITABLE = 1
FLAG_LOADED = 2
FLAG_EXECUTABLE = 4

SYMBOL_TYPE_MASK = 0xF
SYMBOL_FUNCTION = 2
# On Arm the lowest bit of the address of a function names the instruction set.
INSTRUCTION_SET_BIT = 1

STACK_SIZES = ".stack_sizes"
# The assembler puts this before a name that no other module may use; the intermediate representation
# has the name without it.
PRIVATE_NAME_PREFIX = ".L"
LEB128_VALUE_BITS = 7
LEB128_VALUE_MASK = 0x7F
LEB128_MORE = 0x80


class ElfError(Exception):
    """The file is not one this program can read."""


@dataclass(frozen=True)
class Layout:
    """The formats of the structures of one ELF class (System V ABI, "Object Files")."""

    header: str
    section: str
    symbol: str
    # Where st_name, st_info, st_shndx and st_value stand in a symbol.
    symbol_fields: tuple[int, int, int, int]
    relocation: str
    relocation_with_addend: str
    relocation_symbol_shift: int
    pointer: str


# How far the index of the symbol is shifted in r_info of a relocation.
SYMBOL_SHIFT_32 = 8
SYMBOL_SHIFT_64 = 32

LAYOUT_32 = Layout("<16sHHIIIIIHHHHHH", "<10I", "<IIIBBH", (0, 3, 5, 1), "<II", "<IIi", SYMBOL_SHIFT_32, "<I")
LAYOUT_64 = Layout("<16sHHIQQQIHHHHHH", "<IIQQQQIIQQ", "<IBBHQQ", (0, 1, 3, 4), "<QQ", "<QQq", SYMBOL_SHIFT_64, "<Q")

HEADER_MACHINE = 2
HEADER_SECTIONS_OFFSET = 6
HEADER_SECTION_COUNT = 12
HEADER_NAMES_INDEX = 13


@dataclass(frozen=True)
class Section:
    """One section header, with the name in place of its offset."""

    name: str
    kind: int
    flags: int
    offset: int
    size: int
    link: int
    info: int

    def is_loaded(self) -> bool:
        """Whether the section is part of the program and not only of the file."""
        return bool(self.flags & FLAG_LOADED)


@dataclass(frozen=True)
class Symbol:
    """One symbol: `section` is the index of the section it lies in."""

    name: str
    is_function: bool
    section: int
    value: int


@dataclass(frozen=True)
class Relocation:
    """One relocation; `addend` is None where the file keeps it in the place that is relocated."""

    offset: int
    symbol: int
    addend: int | None


class ElfObject:
    """The sections and symbols of one ELF file."""

    def __init__(self, data: bytes, label: str) -> None:
        self.data = data
        self.label = label
        if len(data) <= IDENT_DATA or not data.startswith(MAGIC):
            raise ElfError(f"{label}: not an ELF file")
        layouts = {CLASS_32: LAYOUT_32, CLASS_64: LAYOUT_64}
        if data[IDENT_CLASS] not in layouts or data[IDENT_DATA] != LITTLE_ENDIAN:
            raise ElfError(f"{label}: neither a 32-bit nor a 64-bit little-endian ELF file")
        self.layout = layouts[data[IDENT_CLASS]]
        header = self.unpack(self.layout.header, 0)
        self.machine = header[HEADER_MACHINE]
        self.sections = self.read_sections(header)
        # The sections of relocations, by the index of the section they apply to.
        self.relocation_sections: dict[int, list[Section]] = {}
        for section in self.sections:
            if section.kind in {SECTION_RELOCATIONS, SECTION_RELOCATIONS_WITH_ADDENDS}:
                self.relocation_sections.setdefault(section.info, []).append(section)

    @classmethod
    def read(cls, path: Path) -> ElfObject:
        """Reads the file at `path`."""
        return cls(path.read_bytes(), path.name)

    def unpack(self, layout: str, offset: int) -> tuple:
        """The structure `layout` at `offset`."""
        try:
            return struct.unpack_from(layout, self.data, offset)
        except struct.error as error:
            raise ElfError(f"{self.label}: cut short at offset {offset}") from error

    def text_at(self, offset: int) -> str:
        """The zero-terminated name at `offset`."""
        end = self.data.find(b"\0", offset)
        if end < 0:
            raise ElfError(f"{self.label}: a name at offset {offset} has no end")
        return self.data[offset:end].decode("utf-8")

    def read_sections(self, header: tuple) -> list[Section]:
        """All section headers."""
        count = header[HEADER_SECTION_COUNT]
        if count == 0:
            raise ElfError(f"{self.label}: no sections, or more than the header can count")
        width = struct.calcsize(self.layout.section)
        start = header[HEADER_SECTIONS_OFFSET]
        raw = [self.unpack(self.layout.section, start + index * width) for index in range(count)]
        if header[HEADER_NAMES_INDEX] >= count:
            raise ElfError(f"{self.label}: the section of the section names does not exist")
        _name, _kind, _flags, _address, names, *_rest = raw[header[HEADER_NAMES_INDEX]]
        return [
            Section(self.text_at(names + name), kind, flags, offset, size, link, info)
            for name, kind, flags, _address, offset, size, link, info, _align, _entry in raw
        ]

    def symbols(self) -> list[Symbol]:
        """The symbols of the symbol table, in its order; an empty list if there is no table."""
        for section in self.sections:
            if section.kind == SECTION_SYMBOL_TABLE:
                names = self.sections[section.link].offset
                return [self.symbol(entry, names) for entry in self.entries(section, self.layout.symbol)]
        return []

    def symbol(self, entry: tuple, names: int) -> Symbol:
        """The symbol of one entry of the table."""
        name, info, section, value = (entry[place] for place in self.layout.symbol_fields)
        is_function = info & SYMBOL_TYPE_MASK == SYMBOL_FUNCTION
        return Symbol(self.text_at(names + name), is_function, section, value)

    def entries(self, section: Section, layout: str) -> Iterator[tuple]:
        """The entries of a section that is an array of the structure `layout`."""
        width = struct.calcsize(layout)
        for offset in range(section.offset, section.offset + section.size - width + 1, width):
            yield self.unpack(layout, offset)

    def relocations_of(self, index: int) -> dict[int, Relocation]:
        """The relocations of the section `index`, by the offset they apply to."""
        found = {}
        shift = self.layout.relocation_symbol_shift
        for section in self.relocation_sections.get(index, []):
            if section.kind == SECTION_RELOCATIONS:
                for offset, info in self.entries(section, self.layout.relocation):
                    found[offset] = Relocation(offset, info >> shift, None)
            else:
                for offset, info, addend in self.entries(section, self.layout.relocation_with_addend):
                    found[offset] = Relocation(offset, info >> shift, addend)
        return found

    def function_address(self, value: int) -> int:
        """The address of a function without the bit that names the instruction set."""
        return value & ~INSTRUCTION_SET_BIT if self.machine == MACHINE_ARM else value

    def stack_frames(self) -> dict[str, int]:
        """The size of the stack frame of each function of an object file, in bytes, by the name that
        the intermediate representation gives it."""
        symbols = self.symbols()
        names: dict[tuple[int, int], list[str]] = {}
        for symbol in symbols:
            if symbol.is_function:
                place = (symbol.section, self.function_address(symbol.value))
                names.setdefault(place, []).append(symbol.name.removeprefix(PRIVATE_NAME_PREFIX))
        frames: dict[str, int] = {}
        for index, section in enumerate(self.sections):
            if section.name != STACK_SIZES:
                continue
            for place, size in self.section_frames(index, symbols):
                if place not in names:
                    raise ElfError(f"{self.label}: a frame of {size} bytes belongs to no function")
                frames.update(dict.fromkeys(names[place], size))
        return frames

    def section_frames(self, index: int, symbols: list[Symbol]) -> Iterator[tuple[tuple[int, int], int]]:
        """The entries of one .stack_sizes section: the place of the function, and its frame."""
        section = self.sections[index]
        relocations = self.relocations_of(index)
        width = struct.calcsize(self.layout.pointer)
        position = 0
        while position < section.size:
            relocation = relocations.get(position)
            if relocation is None or relocation.symbol >= len(symbols):
                raise ElfError(f"{self.label}: a frame names no function at offset {position} of {STACK_SIZES}")
            symbol = symbols[relocation.symbol]
            addend = relocation.addend
            if addend is None:
                (addend,) = self.unpack(self.layout.pointer, section.offset + position)
            size, position = self.leb128(section, position + width)
            yield (symbol.section, self.function_address(symbol.value + addend)), size

    def leb128(self, section: Section, position: int) -> tuple[int, int]:
        """The unsigned LEB128 number at `position` of `section`, and the position after it."""
        value = 0
        shift = 0
        while position < section.size:
            byte = self.data[section.offset + position]
            position += 1
            value |= (byte & LEB128_VALUE_MASK) << shift
            shift += LEB128_VALUE_BITS
            if not byte & LEB128_MORE:
                return value, position
        raise ElfError(f"{self.label}: a number of {section.name} is cut short")
