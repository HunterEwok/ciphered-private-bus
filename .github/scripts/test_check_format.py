# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for check_format.py: for every check, a document it accepts and one it rejects.

Run: python3 -m unittest discover -s .github/scripts
"""

import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_format as c

MINI = """\
## 2. Notation

```
opaque Small<1..max_small>;

enum : uint8 { one(1), two(2) } Count;

struct {
    uint8 a;
    Count count;
    opaque key[Nk];
    Small name;
    uint16 items<0..2^16-1>;
    opaque rest[...];
} ThingContent;
```

### 2.4. Named Numbers

| Name | Value | Meaning |
| --- | --- | --- |
| `max_small` | 255 | the longest small string |

### 4.2. Lengths

{SUITE_TABLE}

### 13.1. Widths

| Field | Width | Range | Reason |
| --- | --- | --- | --- |
| `a` | uint8 | | one byte |
| `count` | uint8 | | one byte |
| `key` | Nk bytes | | a key |

Lists:

| List | Maximum elements | Length width | Reason |
| --- | --- | --- | --- |
| `items` | 10 | uint16 | ten at most |
| small | 255 bytes | uint8 | as above |
""".replace(
    "{SUITE_TABLE}",
    "\n".join(
        (
            "| Length | Meaning | " + " | ".join(c.SUITES) + " |",
            "| --- | --- | " + " | ".join("---" for _ in c.SUITES) + " |",
            "| Nk | a key | 32 | " + " | ".join("64" for _ in c.SUITES[1:]) + " |",
            "| Nfail | a count | " + " | ".join("2^36" for _ in c.SUITES) + " |",
        )
    ),
)


def mini_errors(text: str, *steps) -> list[str]:
    model = c.build_model(text)
    errors: list[str] = []
    for step in steps or (c.check_types, c.check_width_tables):
        step(model, errors)
    return errors


class Units(unittest.TestCase):
    def test_parse_number(self):
        self.assertEqual(c.parse_number("2^16-1"), 65535)
        self.assertEqual(c.parse_number("2^32 - 1"), 2**32 - 1)
        self.assertEqual(c.parse_number("16 359"), 16359)
        self.assertEqual(c.parse_number("0x10"), 16)

    def test_parse_field(self):
        self.assertEqual(c.parse_field("uint8 a;", "", "x").form, "single")
        f = c.parse_field("opaque key[Nk];", "", "x")
        self.assertEqual((f.form, f.length), ("fixed", "Nk"))
        self.assertEqual(c.parse_field("opaque rest[...];", "", "x").form, "rest")
        f = c.parse_field("uint16 items<0..2^16-1>;", "", "x")
        self.assertEqual((f.form, f.floor, f.ceiling), ("list", 0, 65535))
        with self.assertRaises(c.FormatError):
            c.parse_field("uint16 items<0..2^16-1>", "", "x")

    def test_length_width(self):
        self.assertEqual([c.length_width(n) for n in (255, 256, 2**16 - 1, 2**24 - 1, 2**32 - 1)], [1, 2, 2, 3, 4])

    def test_lineset_bytes(self):
        self.assertEqual(c.lineset_bytes(0, 0, 100), (0, 0, 0))
        self.assertEqual(c.lineset_bytes(6, 6, 100), (12, 0, 0))
        self.assertEqual(c.lineset_bytes(7, 7, 100), (0, 0, 13))
        self.assertEqual(c.lineset_bytes(7, 1, 100), (0, 4, 0))
        self.assertEqual(c.lineset_bytes(2, 1, 100), (4, 0, 0))  # a tie goes to the list
        self.assertEqual(c.lineset_bytes(65534, 1, 65535), (0, 4, 0))
        self.assertEqual(c.lineset_bytes(65534, 2, 65535), (0, 8, 0))
        self.assertEqual(c.lineset_bytes(32768, 32768, 65535), (0, 0, 8192))
        self.assertEqual(c.lineset_bytes(4096, 2048, 65535), (8192, 0, 0))  # a tie of all three goes to the list
        self.assertEqual(c.lineset_bytes(4097, 2048, 65535), (0, 0, 8192))  # runs not shorter than the bitmap
        self.assertEqual(c.lineset_bytes(4096, 2047, 65535), (0, 8188, 0))

    def test_formula(self):
        expr = c.formula_to_python("4 + 32 · ceil(log2 N)")
        self.assertEqual([c.evaluate(expr, {"N": n}) for n in (1, 2, 3, 65535)], [4, 36, 68, 516])
        expr = c.formula_to_python("16 326 + 32 666 per owner key update")
        self.assertEqual(c.evaluate(expr, {"u": 2}), 16326 + 2 * 32666)
        self.assertEqual(c.evaluate(c.formula_to_python("69 + min(2p, ceil(N/8))"), {"p": 5, "N": 64}), 77)
        expr = c.formula_to_python("103 + min(2p, 4r, ceil(N/8))")
        self.assertEqual(c.evaluate(expr, {"p": 9, "r": 2, "N": 64}), 111)
        with self.assertRaises(c.FormatError):
            c.formula_to_python("69 + __import__('os')")

    def test_approx(self):
        self.assertTrue(c.approx_agrees("136", 136.1))
        self.assertTrue(c.approx_agrees("584", 584.54))  # cut to the digits written
        self.assertTrue(c.approx_agrees("11.9", 11.93))
        self.assertTrue(c.approx_agrees("1.2 × 10^-10", 1.164e-10))
        self.assertFalse(c.approx_agrees("13", 11.93))
        self.assertFalse(c.approx_agrees("1.3 × 10^-10", 1.164e-10))

    def test_section_references(self):
        found = [
            m.group(2) for m in c.REF_RE.finditer("see Section 4.3 and Section 4.4, Sections 9.6-9.8, Appendix A.1")
        ]
        self.assertEqual(found, ["4.3", "4.4", "9.6-9.8", "A.1"])


class Mini(unittest.TestCase):
    """The checks of types, widths and sizes on a small document."""

    def test_accepts(self):
        self.assertEqual(mini_errors(MINI), [])

    def test_sizes(self):
        m = c.build_model(MINI)
        self.assertEqual(m.bounds("ThingContent", "0x0001"), (1 + 1 + 32 + 2 + 2, None))
        fill = {"ThingContent.name": 3, "ThingContent.items": 4, "ThingContent.rest": 5}
        self.assertEqual(m.size("ThingContent", "0x0001", fill), 1 + 1 + 32 + 1 + 3 + 2 + 4 + 5)
        self.assertEqual(m.size("ThingContent", "0x0002", fill), 1 + 1 + 64 + 1 + 3 + 2 + 4 + 5)
        self.assertEqual(m.lengths["0x0002"], {"Nk": 64})
        with self.assertRaises(c.FormatError):
            m.size("ThingContent", "0x0001", {"ThingContent.name": 0})  # below the floor of Small

    def test_undefined_type(self):
        self.assertTrue(any("Unknown" in e for e in mini_errors(MINI.replace("Count count;", "Unknown count;"))))

    def test_duplicate_field(self):
        self.assertTrue(
            any("two fields named a" in e for e in mini_errors(MINI.replace("uint8 a;", "uint8 a;\n    uint8 a;")))
        )

    def test_defined_twice(self):
        with self.assertRaises(c.FormatError):
            c.build_model(MINI.replace("} ThingContent;", "} Count;"))

    def test_rest_not_last(self):
        text = MINI.replace("    opaque rest[...];\n", "").replace(
            "    uint8 a;\n", "    opaque rest[...];\n    uint8 a;\n"
        )
        self.assertTrue(mini_errors(text))

    def test_rest_not_opaque(self):
        self.assertTrue(mini_errors(MINI.replace("opaque rest[...];", "uint8 rest[...];")))

    def test_list_without_maximum(self):
        self.assertTrue(
            any("named maximum" in e for e in mini_errors(MINI.replace("| `items` | 10 |", "| `other` | 10 |")))
        )

    def test_unknown_length(self):
        errors: list[str] = []
        try:
            errors = mini_errors(MINI.replace("key[Nk]", "key[Nq]"))
        except c.FormatError as exc:
            errors = [str(exc)]
        self.assertTrue(any("Nq" in e for e in errors))

    def test_length_none_in_a_suite(self):
        text = MINI.replace(
            "| Nfail | a count |",
            "| Np | a point | " + " | ".join(["65", *("none" for _ in c.SUITES[1:])]) + " |\n| Nfail | a count |",
        ).replace("opaque key[Nk];", "opaque key[Np];")
        model = c.build_model(text)
        self.assertTrue(model.defined("ThingContent", c.SUITES[0]))
        self.assertFalse(model.defined("ThingContent", c.SUITES[1]))
        self.assertEqual(model.lengths[c.SUITES[0]]["Np"], 65)
        self.assertIn("Np", model.absent[c.SUITES[1]])
        row = c.Row("ThingContent")
        errors: list[str] = []
        c.check_size_cell(model, "Thing", row, c.SUITES[1], "none", errors)
        self.assertEqual(errors, [])
        c.check_size_cell(model, "Thing", row, c.SUITES[1], "70", errors)
        self.assertTrue(any("none in this suite" in e for e in errors))
        errors = []
        c.check_size_cell(model, "Thing", row, c.SUITES[0], "none", errors)
        self.assertTrue(any("is defined in this suite" in e for e in errors))

    def test_named_numbers(self):
        def error(text: str) -> str:
            try:
                return " ".join(mini_errors(text))
            except c.FormatError as exc:
                return str(exc)

        self.assertEqual(c.build_model(MINI).decl("Small").fields[0].ceiling, 255)
        self.assertIn(
            "bare number",
            error(
                MINI.replace("enum : uint8 { one(1), two(2) } Count;", "enum : uint8 { one(1), two(2), (255) } Count;")
            ),
        )
        self.assertIn(
            "without its width",
            error(MINI.replace("enum : uint8 { one(1), two(2) } Count;", "enum { one(1), two(2) } Count;")),
        )
        self.assertIn("does not fit", error(MINI.replace("two(2)", "two(256)")))
        self.assertIn("has no name", error(MINI.replace("key[Nk]", "key[32]")))
        self.assertIn("neither 2^k-1", error(MINI.replace("<1..max_small>", "<1..255>")))
        self.assertIn("longer than 64", error(MINI.replace("`max_small`", "`" + "m" * 65 + "`")))
        self.assertIn(
            "has no",
            error(
                MINI.replace(
                    "enum : uint8 { one(1), two(2) } Count;", "enum : uint8 { one(1), private_use_first(0xF0) } Count;"
                )
            ),
        )

    def test_width_table(self):
        self.assertTrue(
            any("`a` is uint16" in e for e in mini_errors(MINI.replace("| `a` | uint8 |", "| `a` | uint16 |")))
        )
        self.assertTrue(
            any("`key`" in e for e in mini_errors(MINI.replace("| `key` | Nk bytes |", "| `key` | 32 bytes |")))
        )
        self.assertTrue(
            any("not a field" in e for e in mini_errors(MINI.replace("| `a` | uint8 |", "| `b` | uint8 |")))
        )

    def test_width_table_owner(self):
        self.assertEqual(mini_errors(MINI.replace("| `a` | uint8 |", "| `a` of ThingContent | uint8 |")), [])
        self.assertTrue(mini_errors(MINI.replace("| `a` | uint8 |", "| `a` of Other | uint8 |")))

    def test_list_table(self):
        self.assertTrue(
            any("uint8 length" in e for e in mini_errors(MINI.replace("| 10 | uint16 |", "| 10 | uint8 |")))
        )
        # 40 000 elements of 2 bytes do not fit a 2-byte length.
        self.assertTrue(
            any("above the ceiling" in e for e in mini_errors(MINI.replace("| 10 | uint16 |", "| 40 000 | uint16 |")))
        )

    def test_enum_width(self):
        with self.assertRaises(c.FormatError):
            c.build_model(MINI.replace("enum : uint8 {", "enum : uint12 {"))


@unittest.skipUnless(c.DOC.exists(), "docs/spec/format.md is not present")
class Document(unittest.TestCase):
    """The checks on the document itself: it passes, and each check catches a change."""

    @classmethod
    def setUpClass(cls):
        cls.text = c.DOC.read_text(encoding="utf-8")
        cls.model, cls.errors = c.check(cls.text)

    def new_errors(self, text: str) -> list[str]:
        return [e for e in c.check(text)[1] if e not in self.errors]

    def test_document_passes(self):
        self.assertEqual(self.errors, [])

    def test_schema(self):
        schema = c.build_schema(self.model)
        self.assertEqual(schema, c.build_schema(c.build_model(self.text)))
        self.assertTrue(schema.isascii())
        data = json.loads(schema)
        self.assertIn("specification_version", data)
        self.assertEqual([t["name"] for t in data["types"]], [d.name for d in self.model.order])
        if c.SCHEMA.exists() and c.DATA.exists():
            from_data = c.build_schema(c.format_data.read(c.DATA))
            self.assertEqual(c.SCHEMA.read_text(encoding="utf-8"), from_data, "run check_format.py --write")

    def test_size_table_rows(self):
        lines = self.text.splitlines()
        for label in c.SIZE_ROWS:
            with self.subTest(row=label):
                i = next(k for k, line in enumerate(lines) if line.startswith(f"| {label} |"))
                changed = re.sub(r"(?<=\| )(\d+)", lambda m: str(int(m.group(1)) + 1), lines[i], count=1)
                self.assertNotEqual(changed, lines[i])
                self.assertTrue(self.new_errors("\n".join([*lines[:i], changed, *lines[i + 1 :]])))

    def test_text_claims(self):
        original = c.text_claims, c.extra_claims
        try:
            for index, claim in enumerate(original[0]() + original[1]()):
                with self.subTest(section=claim[0], pattern=claim[1]):
                    section, pattern, compute = claim
                    wrong = (section, pattern, lambda m, f=compute: tuple(v + 1 for v in f(m)))
                    claims = original[0]() + original[1]()
                    claims[index] = wrong
                    c.text_claims, c.extra_claims = (lambda cl=claims: cl), (list)
                    errors: list[str] = []
                    c.check_text_sizes(self.model, errors)
                    self.assertEqual(len(errors), 1)
                    self.assertNotIn("no longer in the text", errors[0])
        finally:
            c.text_claims, c.extra_claims = original

    def test_approximate_numbers(self):
        original = c.approx_claims
        try:
            for index, claim in enumerate(original()):
                with self.subTest(section=claim[0], pattern=claim[1]):
                    claims = original()
                    claims[index] = (claim[0], claim[1], lambda m, f=claim[2]: f(m) * 1.5)
                    c.approx_claims = lambda cl=claims: cl
                    errors: list[str] = []
                    c.check_approx(self.model, errors)
                    self.assertEqual(len(errors), 1)
                    self.assertNotIn("no longer in the text", errors[0])
        finally:
            c.approx_claims = original

    def test_appendix_a(self):
        lines = self.text.splitlines()
        for section in ("A.1", "A.2"):
            with self.subTest(section=section):
                row = self.model.doc.tables(section)[0][1]  # the first assigned value
                start = next(h.line for h in self.model.doc.headings if h.number == section)
                i = next(
                    k for k, line in enumerate(lines) if k >= start and line.startswith(f"| {row[0]} | {row[1]} |")
                )
                changed = lines[i].replace(f"| {row[1]} |", f"| {row[1]}_x |", 1)
                self.assertTrue(self.new_errors("\n".join([*lines[:i], changed, *lines[i + 1 :]])))

    def test_registry_values(self):
        lines = self.text.splitlines()
        cases = {
            "A.3": ("| 0x0001 | cpb_p256_chacha20poly1305_sha256 |", "| 0x0001 | cpb_p256_x |"),
            "A.4": ("| 0x0006-0xEFFF | unassigned | |", "| 0x0006-0xEFFE | unassigned | |"),
            "A.6": ("| 0x01 | pair |", "| 0x01 | pairs |"),
            "A.7": ("| 1 | 0 | 1.0.0 |", "| 1 | 1 | 1.0.0 |"),
            "16.6": (
                "| 0x01-0xFF | assigned only by this specification, with a new major version (Section 14) |",
                "| 0x02-0xFF | assigned only by this specification, with a new major version (Section 14) |",
            ),
        }
        for section, (old, new) in cases.items():
            with self.subTest(section=section):
                start = next(h.line for h in self.model.doc.headings if h.number == section)
                i = next(k for k, line in enumerate(lines) if k >= start and line.startswith(old))
                changed = lines[i].replace(old, new, 1)
                self.assertTrue(self.new_errors("\n".join([*lines[:i], changed, *lines[i + 1 :]])))

    def test_contents(self):
        self.assertTrue(self.new_errors(self.text.replace("  - 9.11. State Request Packet\n", "", 1)))
        self.assertTrue(self.new_errors(self.text.replace("### 9.12. Packets Without", "### 9.12. Packets Lacking", 1)))
        self.assertTrue(
            self.new_errors(
                self.text.replace(
                    "## Appendix B. Correspondence with the Models (informative)",
                    "## Appendix B. Correspondence with the Models",
                    1,
                )
            )
        )

    def test_kind_comments(self):
        self.assertTrue(self.new_errors(self.text.replace("/* kind = group_state */", "/* kind = no_such_kind */", 1)))

    def test_section_references(self):
        self.assertTrue(self.new_errors(self.text.replace("\n## 2.", "\nSee Section 99.9.\n\n## 2.", 1)))

    def test_facts(self):
        for fact in c.FACTS:
            with self.subTest(anchor=fact.anchor):
                anchor = r"\s+".join(re.escape(w) for w in fact.anchor.split())
                changed = re.sub(anchor, "", self.text, count=1)
                self.assertNotEqual(changed, self.text)
                self.assertTrue(self.new_errors(changed))

    def test_suite_lengths(self):
        nk = self.model.lengths["0x0002"]["Nkd"]
        changed = self.text.replace(f"| {nk} |", f"| {nk + 1} |", 1)
        self.assertNotEqual(changed, self.text)
        self.assertTrue(self.new_errors(changed))


STATES_DOC = """\
## Appendix B. Correspondence

### B.2. Steps of the State Model

| Model step | Rows of Appendix C | Note |
| --- | --- | --- |
| `take_hello` | Member: `hello` | |
| `recv` | Member: `data` | |
| `restart` | Idle, Member: `start` | |
| `adv_send` | none | the adversary's |

## Appendix C. Device States

### C.1. States

| State | What the device holds |
| --- | --- |
| **Idle** | its key |
| **Member** | its line |

### C.2. Inputs

| Input | Kind | Section |
| --- | --- | --- |
| `hello` | message | 7.1 |
| `inner` | carried | 6.1 |
| `data` | packet | 9.5 |
| `start` | event | 7.1 |

### C.3. Transitions

| State | Input | Outcome | Next state | Section |
| --- | --- | --- | --- | --- |
| Idle | `hello`, `data` | discards it | the same | 7.5 |
| Member | `hello` | takes it | the same | 7.5 |
| Member | `data` | takes it | the same | 9.5 |
| Idle, Member | `start` | begins a session | Member | 7.1 |
"""
STATES_BUS = "".join(f"transition {step}(d: dev)\n" for step in ("take_hello", "recv", "restart", "adv_send"))


class DeviceStates(unittest.TestCase):
    def errors(self, text: str, bus: str = STATES_BUS, kinds=("hello", "inner"), packets=("data",)) -> list[str]:
        return c.device_state_errors(c.parse_document(text), list(kinds), list(packets), bus)

    def test_accepts(self):
        self.assertEqual(self.errors(STATES_DOC), [])

    def test_pair_twice(self):
        changed = STATES_DOC.replace("| Idle, Member | `start` | begins", "| Idle, Member, Idle | `start` | begins")
        self.assertTrue(any("2 rows" in e for e in self.errors(changed)))

    def test_pair_missing(self):
        changed = STATES_DOC.replace("| Idle, Member | `start` | begins", "| Member | `start` | begins")
        self.assertTrue(any("0 rows" in e for e in self.errors(changed)))

    def test_kind_not_an_input(self):
        self.assertTrue(self.errors(STATES_DOC, kinds=("hello", "inner", "other")))
        self.assertTrue(self.errors(STATES_DOC, packets=("data", "setup")))

    def test_input_not_a_kind(self):
        self.assertTrue(self.errors(STATES_DOC, kinds=("hello",)))

    def test_carried_takes_no_rows(self):
        changed = STATES_DOC.replace("| Member | `data` | takes", "| Member | `data`, `inner` | takes")
        self.assertTrue(self.errors(changed))

    def test_unknown_next_state(self):
        changed = STATES_DOC.replace("| begins a session | Member |", "| begins a session | Busy |")
        self.assertTrue(self.errors(changed))

    def test_step_named_by_no_row(self):
        errors = self.errors(STATES_DOC, bus=STATES_BUS + "transition forget(d: dev)\n")
        self.assertIn("Appendix B.2: the state model step forget has 0 rows, not one", errors)

    def test_step_not_in_model(self):
        changed = STATES_DOC.replace("| `recv` |", "| `receive` |")
        self.assertTrue(any("does not name one transition" in e for e in self.errors(changed)))

    def test_step_twice(self):
        changed = STATES_DOC.replace("| `adv_send` | none |", "| `recv` | none |")
        self.assertTrue(any("step recv has 2 rows" in e for e in self.errors(changed)))

    def test_step_names_a_pair_without_row(self):
        changed = STATES_DOC.replace("| `take_hello` | Member: `hello` |", "| `take_hello` | Member: `inner` |")
        want = "Appendix B.2: row `take_hello`: Appendix C.3 has no row for Member and inner"
        self.assertIn(want, self.errors(changed))

    def test_step_without_rows_needs_a_note(self):
        changed = STATES_DOC.replace("| none | the adversary's |", "| none | |")
        self.assertTrue(any("has no note" in e for e in self.errors(changed)))


if __name__ == "__main__":
    unittest.main()
