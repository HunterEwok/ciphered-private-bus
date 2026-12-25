# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of check_exports.py."""

from __future__ import annotations

import unittest

import check_exports

SYMBOLS = """libcpb.a[one.o]:
cpb_core_init T 0 1c
cpb_table D 0 8
memcpy T 0 10
_ZN3cpb6device17h0123E T 0 10

libcpb.a[two.o]:
cpb_core_wipe T 0 1c
"""


class ExportsTest(unittest.TestCase):
    """The functions of a library against those of its headers."""

    def test_exported(self) -> None:
        """Only the functions of the bus count, whatever object they lie in."""
        self.assertEqual(check_exports.exported(SYMBOLS), {"cpb_core_init", "cpb_core_wipe"})

    def test_declared(self) -> None:
        """The names come from the tables of the functions."""
        interface = '[[function]]\nname = "cpb_core_init"\n[[constant]]\nname = "CPB_LIMIT"\n'
        self.assertEqual(check_exports.declared(interface), {"cpb_core_init"})

    def test_interfaces_have_functions(self) -> None:
        """Both files of the repository are read, and share no name."""
        core, protocols = (
            check_exports.declared(path.read_text(encoding="utf-8"))
            for path in (check_exports.CORE, check_exports.PROTOCOLS)
        )
        self.assertTrue(core and protocols)
        self.assertEqual(core & protocols, set())

    def test_compare(self) -> None:
        """A function is missed on either side."""
        both = {"cpb_core_init"}
        self.assertEqual(check_exports.compare(both, both), [])
        self.assertEqual(
            check_exports.compare(both, {"cpb_other"}),
            [
                "cpb_core_init: a header declares it, and the library does not define it",
                "cpb_other: the library defines it, and no header declares it",
            ],
        )

    def test_usage(self) -> None:
        """An unknown interface is not checked."""
        self.assertNotEqual(check_exports.main(["other", "libcpb.a"]), 0)


if __name__ == "__main__":
    unittest.main()
