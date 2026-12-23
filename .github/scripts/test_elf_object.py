# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for elf_object.py: object files of both ELF classes built here byte by byte, and files
it refuses.

Run: python3 -m unittest discover -s .github/scripts -p 'test_elf_object.py'
"""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import elf_object as elf

X86_64 = 62
TEXT = 1
STACK_SIZES = 2
RELOCATIONS = 3
SYMBOLS = 4
NAMES = 5
SECTION_NAMES = 6
SECTION_COUNT = 7
PROGBITS = 1
STRINGS = 3


def names_table(names):
    """A table of zero-terminated names, and the offset of each."""
    data = b"\0"
    offsets = {}
    for name in names:
        offsets[name] = len(data)
        data += name.encode() + b"\0"
    return data, offsets


def object_file(is_64, functions, frames, machine):
    """An object with one text section: `functions` are pairs of a name and a value, `frames`
    are triples of the index of a symbol, an addend, and the bytes of the size."""
    layout = elf.LAYOUT_64 if is_64 else elf.LAYOUT_32
    pointer = struct.calcsize(layout.pointer)
    stack_sizes = b""
    relocations = b""
    for symbol, addend, size in frames:
        offset = len(stack_sizes)
        if is_64:
            relocations += struct.pack(layout.relocation_with_addend, offset, symbol << 32 | 1, addend)
            stack_sizes += bytes(pointer) + size
        else:
            relocations += struct.pack(layout.relocation, offset, symbol << 8 | 2)
            stack_sizes += struct.pack(layout.pointer, addend) + size
    symbol_names, symbol_offsets = names_table([name for name, _value in functions])
    symbols = bytes(struct.calcsize(layout.symbol))
    for name, value in functions:
        info = elf.SYMBOL_FUNCTION if name else 3
        place = symbol_offsets.get(name, 0) if name else 0
        fields = (place, info, 0, TEXT, value, 0) if is_64 else (place, value, 0, info, 0, TEXT)
        symbols += struct.pack(layout.symbol, *fields)
    section_names = ["", ".text", ".stack_sizes", ".relocations", ".symtab", ".strtab", ".shstrtab"]
    section_data, section_offsets = names_table(section_names[1:])
    kinds = [
        (0, 0, b"", 0, 0),
        (PROGBITS, elf.FLAG_LOADED | elf.FLAG_EXECUTABLE, bytes(64), 0, 0),
        (PROGBITS, 0, stack_sizes, 0, 0),
        (
            elf.SECTION_RELOCATIONS_WITH_ADDENDS if is_64 else elf.SECTION_RELOCATIONS,
            0,
            relocations,
            SYMBOLS,
            STACK_SIZES,
        ),
        (elf.SECTION_SYMBOL_TABLE, 0, symbols, NAMES, 1),
        (STRINGS, 0, symbol_names, 0, 0),
        (STRINGS, 0, section_data, 0, 0),
    ]
    header_size = struct.calcsize(layout.header)
    body = b""
    table = b""
    for name, (kind, flags, data, link, info) in zip(section_names, kinds, strict=True):
        offset = header_size + len(body)
        table += struct.pack(
            layout.section, section_offsets.get(name, 0), kind, flags, 0, offset, len(data), link, info, 1, 0
        )
        body += data
    ident = elf.MAGIC + bytes([elf.CLASS_64 if is_64 else elf.CLASS_32, elf.LITTLE_ENDIAN]) + bytes(10)
    header = struct.pack(
        layout.header,
        *(ident, 1, machine, 1, 0, 0, header_size + len(body), 0, header_size, 0, 0),
        *(struct.calcsize(layout.section), SECTION_COUNT, SECTION_NAMES),
    )
    return header + body + table


class StackFrames(unittest.TestCase):
    def test_64_bit_with_addends(self):
        # The second frame names the text section and an offset in it, as the compiler does for a
        # function of no other module. 0x90 0x02 is 272 in LEB128.
        data = object_file(
            True, [("first", 0), ("second", 16), ("", 0)], [(1, 0, b"\x08"), (3, 16, b"\x90\x02")], X86_64
        )
        self.assertEqual(elf.ElfObject(data, "x").stack_frames(), {"first": 8, "second": 272})

    def test_32_bit_arm_ignores_the_instruction_set_bit(self):
        data = object_file(False, [("first", 1), ("second", 17)], [(1, 0, b"\x18"), (2, 0, b"\x00")], elf.MACHINE_ARM)
        self.assertEqual(elf.ElfObject(data, "x").stack_frames(), {"first": 24, "second": 0})

    def test_two_names_of_one_function(self):
        data = object_file(True, [("name", 0), ("alias", 0)], [(1, 0, b"\x08")], X86_64)
        self.assertEqual(elf.ElfObject(data, "x").stack_frames(), {"name": 8, "alias": 8})

    def test_a_private_function_has_the_name_the_code_gives_it(self):
        data = object_file(True, [(".Lanon.0123.24", 0)], [(1, 0, b"\x08")], X86_64)
        self.assertEqual(elf.ElfObject(data, "x").stack_frames(), {"anon.0123.24": 8})

    def test_a_frame_of_no_function_is_refused(self):
        data = object_file(True, [("first", 0)], [(1, 4, b"\x08")], X86_64)
        with self.assertRaisesRegex(elf.ElfError, "belongs to no function"):
            elf.ElfObject(data, "x").stack_frames()

    def test_a_number_cut_short_is_refused(self):
        data = object_file(True, [("first", 0)], [(1, 0, b"\x80")], X86_64)
        with self.assertRaisesRegex(elf.ElfError, "cut short"):
            elf.ElfObject(data, "x").stack_frames()


class Files(unittest.TestCase):
    def test_other_files_are_refused(self):
        big_endian = elf.MAGIC + bytes([elf.CLASS_64, 2]) + bytes(64)
        for data in (b"", b"!<arch>\n", big_endian, elf.MAGIC + bytes([elf.CLASS_64, elf.LITTLE_ENDIAN])):
            with self.subTest(data=data[:8]), self.assertRaises(elf.ElfError):
                elf.ElfObject(data, "x")

    def test_sections_have_their_names_and_flags(self):
        sections = elf.ElfObject(object_file(True, [("first", 0)], [], X86_64), "x").sections
        self.assertEqual([section.name for section in sections if section.is_loaded()], [".text"])
        self.assertEqual(sections[TEXT].size, 64)


if __name__ == "__main__":
    unittest.main()
