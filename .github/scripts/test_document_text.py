# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of document_text.py on a small format."""

from __future__ import annotations

import unittest

import document_text as d

FORMAT = """# Format

### 1.1. Requirements Language

The key words "MUST" and "MAY" are those of BCP 14.

### 3.5. Reading a Message

A device MUST discard a message that:

- has a `kind` it does not know;
- has a signature that does not verify.

The bus has no error messages: a device that discards a message sends nothing.

```
struct { uint8 kind; } Header;  /* a device discards an unknown kind */
```

### 7.4. Host Line

The receiver checks it in this order, and discards it at the first check that fails:

1. The signature verifies.
2. The line leads to the root.

### 15. Security Considerations

A device discards nothing here, since the section states no rule of a message.
"""


class Units(unittest.TestCase):
    def test_sentence_with_a_key_word_outside_its_definition(self) -> None:
        self.assertEqual([unit.section for unit in d.keyword_units(FORMAT)], ["3.5"])

    def test_what_a_receiver_checks(self) -> None:
        found = [(unit.section, unit.text) for unit in d.receiver_check_units(FORMAT)]
        self.assertEqual(
            found,
            [
                ("3.5", "has a `kind` it does not know;"),
                ("3.5", "has a signature that does not verify."),
                ("3.5", "The bus has no error messages: a device that discards a message sends nothing."),
                ("7.4", "The receiver checks it in this order, and discards it at the first check that fails:"),
                ("7.4", "The signature verifies."),
                ("7.4", "The line leads to the root."),
            ],
        )

    def test_section_numbers(self) -> None:
        self.assertEqual(d.section_number("3.5. Reading a Message"), "3.5")
        self.assertEqual(d.section_number("C.3. Transitions"), "C.3")
        self.assertEqual(d.section_number("15. Security Considerations"), "15")


if __name__ == "__main__":
    unittest.main()
