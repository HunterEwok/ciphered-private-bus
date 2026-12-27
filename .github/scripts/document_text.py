# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The sentences, list items and table rows of a document of docs/spec/, and which of them are requirements."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

KEY_WORDS = re.compile(
    r"\b(MUST NOT|MUST|REQUIRED|SHALL NOT|SHALL|SHOULD NOT|SHOULD|NOT RECOMMENDED|RECOMMENDED|MAY|OPTIONAL)\b"
)
# The section that defines the key words holds them without stating a requirement.
KEY_WORD_DEFINITION = "1.1"
RECEIVER = re.compile(
    r"\b(?:discard\w*|malformed|reject\w*|only if|not take|does not accept|takes? nothing)\b", re.IGNORECASE
)
CHECK_LIST_INTRO = re.compile(r"\b(?:check\w*|only if|discard\w*)\b[^.]*:$", re.IGNORECASE)
# The sections of the format that state the rules of messages: from Message Framing to Limits.
FIRST_RULE_SECTION = 3
LAST_RULE_SECTION = 13
SENTENCE_END = re.compile(r"(?<=[.])\s+(?=[A-Z`*\[])")
LIST_ITEM = re.compile(r"^(?:- |(\d+)\. )")
HEADING = re.compile(r"^#+ (.+)$")
SECTION_NUMBER = re.compile(r"^(?:Appendix )?([A-Z]|\d+)((?:\.\d+)*)\.? ")


@dataclass(frozen=True)
class Unit:
    """One sentence, list item or table row of a document, in its section."""

    section: str
    text: str
    list_item: bool = False
    intro: str = ""
    table_row: bool = False


def normalize_space(text: str) -> str:
    return " ".join(text.split())


def section_number(heading: str) -> str:
    """The number of a heading: "3.5" for "3.5. Reading a Message", "C.3" for "C.3. Transitions"."""
    match = SECTION_NUMBER.match(heading)
    if not match:
        return heading
    return match.group(1) + match.group(2)


def paragraph_units(section: str, lines: list[str], intro: str) -> Iterator[Unit]:
    text = normalize_space(" ".join(lines))
    item = LIST_ITEM.match(text)
    if item:
        text = text[item.end() :]
    for sentence in SENTENCE_END.split(text):
        yield Unit(section, sentence, list_item=bool(item), intro=intro if item else "")


def units(document: str) -> list[Unit]:
    """The sentences, list items and table rows of a document, each under its section number."""
    found: list[Unit] = []
    section, lines, in_code, intro = "", [], False, ""

    def flush() -> None:
        nonlocal intro
        if lines:
            produced = list(paragraph_units(section, lines, intro))
            found.extend(produced)
            if not produced[-1].list_item:
                intro = produced[-1].text
            lines.clear()

    for line in document.splitlines():
        if line.startswith("```"):
            flush()
            in_code = not in_code
            continue
        if in_code:
            continue
        heading = HEADING.match(line)
        if heading:
            flush()
            section, intro = section_number(heading.group(1)), ""
        elif not line.strip():
            flush()
        elif line.startswith("|"):
            flush()
            if not line.startswith("| ---"):
                found.append(Unit(section, normalize_space(line), table_row=True))
        else:
            if LIST_ITEM.match(line):
                flush()
            lines.append(line)
    flush()
    return found


def table_cells(row: str) -> list[str]:
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def keyword_units(document: str) -> list[Unit]:
    return [
        unit
        for unit in units(document)
        if KEY_WORDS.search(unit.text) and unit.section != KEY_WORD_DEFINITION and not unit.table_row
    ]


def in_rule_sections(section: str) -> bool:
    top = section.split(".")[0]
    return top.isdigit() and FIRST_RULE_SECTION <= int(top) <= LAST_RULE_SECTION


def receiver_check_units(document: str) -> list[Unit]:
    found = []
    for unit in units(document):
        if unit.table_row or not in_rule_sections(unit.section) or KEY_WORDS.search(unit.text):
            continue
        in_check_list = unit.list_item and CHECK_LIST_INTRO.search(unit.intro)
        if RECEIVER.search(unit.text) or in_check_list:
            found.append(unit)
    return found


def sections_of(document: str) -> set[str]:
    headings = (HEADING.match(line) for line in document.splitlines())
    return {section_number(heading.group(1)) for heading in headings if heading}
