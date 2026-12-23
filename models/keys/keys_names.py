# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""What each lemma of keys.spthy states, where the goals ask for it, and what each variant changes.

The last lines of the comment above the first form of a lemma say what it is, in one of four forms:

    // property (goal 7): an accepted packet is one that its sender made, unchanged.
    //   "A group member accepts a packet only if it has not been modified"
    // run (goal 2): the new device takes the group and the host keeps its admission request.
    //   "A new device goes through bootstrapping for the group with a bootstrapping code."
    // exception (Residual risk): with the owner key stolen, a device is removed without the group owner.
    //   "A stolen owner key of the current epoch gives the attacker control of the group states"
    // helper of accepted_packet_is_made_by_its_sender: both devices of a pipe hold one secret.

A property and a helper hold in all runs; a run and an exception are a run to be built (`exists-trace`). The
address names a place of ../../docs/spec/goals.md: `goal N`, `axiom N`, `assumption N`, `Group Life Cycle, N`, or a
section or a paragraph by its name; the words in quotation marks stand there and nowhere else in the goals. A helper
names the properties whose proofs rest on it.

The header of keys.spthy lists each variant in two lines, `WITHOUT_X breaks lemma` (or `keeps`) and `when ...`,
which says what the variant changes.

This is the one place these are read: check_keys.sh prints them with every result, and the checks of the tables that
tie the model to the goals and to the tests use them too. The script fails if a lemma has no address, if the words are
not in the goals at the address, if a helper names no property, if a lemma that holds in all runs has no variant that
breaks it, if a variant names no lemma, if two checks would print the same line, or if a name is not made of whole
words in at most 64 characters.

usage: python3 keys_names.py           check keys.spthy
       python3 keys_names.py FOLDER    check it and write FOLDER/names.lemmas (lemma, kind, address, statement) and
                                       FOLDER/names.variants (lemma, variant, breaks or keeps, what it changes),
                                       the fields apart by tabs
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEYS = HERE / "keys.spthy"
GOALS = HERE.parents[1] / "docs" / "spec" / "goals.md"

PROPERTY, HELPER, RUN, EXCEPTION = "property", "helper", "run", "exception"
# the kinds whose lemma is a run to be built
BUILT = (RUN, EXCEPTION)
BREAKS, KEEPS = "breaks", "keeps"
LONGEST_NAME = 64
VARIANT_PREFIX = "WITHOUT_"
# flags of a search and not variants: they leave rules out, and break no lemma
SEARCH_FLAGS = ("NO_PIPE_END", "NO_GROUP_COPY")

TAG = re.compile(r"^// (property|run|exception) \(([^)]+)\): (.+)\.$")
HELPER_TAG = re.compile(r"^// helper of ([a-z_0-9]+(?:, [a-z_0-9]+)*): (.+)\.$")
TAG_START = re.compile(r"^// (?:(?:property|run|exception) \(|helper of )")
LEMMA = re.compile(r"^lemma (\w+)[ :]")
VARIANT_LINE = re.compile(rf"^ \*   ([A-Z][A-Z_0-9]+) ({BREAKS}|{KEEPS}) (\w+)$")
WHEN_LINE = re.compile(r"^ \*     when (.+)$")
LEMMA_NAME = re.compile(r"^[a-z]+(?:_[a-z]+)+$")
VARIANT_NAME = re.compile(rf"^{VARIANT_PREFIX}[A-Z]+(?:_[A-Z]+)*$")
NUMBERED_PLACE = re.compile(r"^(goal|axiom|assumption|Group Life Cycle,) (\d+)$")
ITEM = re.compile(r"^(\d+)\. ")
PARAGRAPH = re.compile(r"^\*\*([^*]+)\.\*\* ")


@dataclass(frozen=True)
class Lemma:
    """What the comment of a lemma says of it. The address of a helper is the properties it helps."""

    name: str
    kind: str
    address: str
    statement: str
    quote: str
    built: bool

    def helped(self) -> list[str]:
        return self.address.split(", ") if self.kind == HELPER else []


@dataclass(frozen=True)
class Variant:
    """One line of the list in the header: the variant, the lemma, whether it breaks it, and what it changes."""

    name: str
    lemma: str
    effect: str
    when: str


def plain(text: str) -> str:
    return " ".join(text.split())


def read_lemmas(keys: str, errors: list[str]) -> list[Lemma]:
    """Each lemma of the model, once, with what the comment above its first form says."""
    lines = keys.split("\n")
    found: dict[str, Lemma] = {}
    first: dict[str, bool] = {}
    pending: tuple[str, str] | None = None
    index = 0
    while index < len(lines):
        line = lines[index]
        lemma = LEMMA.match(line)
        if lemma:
            name, built = lemma.group(1), line.endswith(": exists-trace")
            if name not in first:
                first[name] = built
                if pending is None:
                    errors.append(f"the lemma {name} has no address in the comment above it")
                else:
                    entry = tagged(name, built, *pending)
                    if entry is None:
                        errors.append(f"the address of the lemma {name} is in no known form: {pending[0]}")
                    else:
                        found[name] = entry
            elif pending is not None:
                errors.append(f"the lemma {name} has a second address")
            elif first[name] and not built:
                errors.append(f"the lemma {name} is a run to be built in one form and holds in all runs in another")
            pending = None
        elif TAG_START.match(line):
            if pending is not None:
                errors.append(f"an address stands above no lemma: {pending[0]}")
            text, quote = [line], []
            while index + 1 < len(lines) and re.match(r'^//   (?!")', lines[index + 1]) and not text[-1].endswith("."):
                index += 1
                text.append(lines[index][2:].strip())
            while index + 1 < len(lines) and re.match(r"^//   ", lines[index + 1]):
                index += 1
                quote.append(lines[index][2:].strip())
            pending = (plain(" ".join(text)), plain(" ".join(quote)))
        index += 1
    if pending is not None:
        errors.append(f"an address stands above no lemma: {pending[0]}")
    return list(found.values())


def tagged(name: str, built: bool, text: str, quote: str) -> Lemma | None:
    """The lemma as its address says, or None if the address has no known form."""
    helper = HELPER_TAG.match(text)
    if helper:
        return None if quote else Lemma(name, HELPER, helper.group(1), helper.group(2), "", built)
    tag = TAG.match(text)
    if not tag or not re.match(r'^".+"$', quote):
        return None
    return Lemma(name, tag.group(1), tag.group(2), tag.group(3), quote[1:-1], built)


def read_variants(keys: str, errors: list[str]) -> list[Variant]:
    """The list of variants in the header of the model."""
    header = keys.split("*/", 1)[0].split("\n")
    variants: list[Variant] = []
    for number, line in enumerate(header):
        named = VARIANT_LINE.match(line)
        if named:
            when = WHEN_LINE.match(header[number + 1]) if number + 1 < len(header) else None
            if when:
                variants.append(Variant(named.group(1), named.group(3), named.group(2), when.group(1)))
            else:
                errors.append(f"the variant {named.group(1)} does not say below its line what it changes (`when`)")
        elif re.match(r"^ \*   [A-Z][A-Z_0-9]+(?: |$)", line):
            errors.append(f"the header names a variant in another form: {line[2:].strip()}")
        elif WHEN_LINE.match(line) and not VARIANT_LINE.match(header[number - 1]):
            errors.append(f"a line of the header says when, and no variant is above it: {line[2:].strip()}")
    return variants


def places(goals: str) -> dict[str, str]:
    """The text of every place of the goals that an address can name."""
    found: dict[str, list[str]] = {}
    section = item = ""
    for line in goals.split("\n"):
        heading = re.match(r"^#+ (.+)$", line)
        if heading:
            section, item = plain(heading.group(1)), ""
            goal = ITEM.match(section)
            if goal:
                section = f"goal {goal.group(1)}"
            continue
        paragraph = PARAGRAPH.match(line)
        numbered = ITEM.match(line)
        if paragraph:
            item = paragraph.group(1)
        elif numbered:
            prefix = {"Axioms": "axiom ", "Group Life Cycle": "Group Life Cycle, "}.get(section)
            if item == "Assumptions" or item.startswith("assumption "):
                prefix = "assumption "
            if prefix:
                item = prefix + numbered.group(1)
        for name in dict.fromkeys((section, item)):
            if name:
                found.setdefault(name, []).append(line)
    return {name: plain(" ".join(text)) for name, text in found.items()}


def lemma_errors(lemmas: list[Lemma], goals: str) -> list[str]:
    errors: list[str] = []
    known, whole = places(goals), plain(goals)
    properties = {lemma.name for lemma in lemmas if lemma.kind == PROPERTY}
    for lemma in lemmas:
        where = f"the lemma {lemma.name}"
        if not LEMMA_NAME.match(lemma.name) or len(lemma.name) > LONGEST_NAME:
            errors.append(f"{where} is not named in whole words of at most {LONGEST_NAME} characters")
        if lemma.built != (lemma.kind in BUILT):
            errors.append(f"{where} is called a {lemma.kind} and is {'' if lemma.built else 'not '}a run to be built")
        if lemma.kind == HELPER:
            errors.extend(f"{where} helps {name}, which is no property" for name in lemma.helped() if name not in properties)
        elif lemma.address not in known:
            errors.append(f"{where} names {lemma.address}, which is no place of the goals")
        elif lemma.quote not in known[lemma.address]:
            errors.append(f"{where}: {lemma.address} of the goals does not say: {lemma.quote}")
        elif whole.count(lemma.quote) != 1:
            errors.append(f"{where}: the goals say this in more than one place: {lemma.quote}")
    return errors


def variant_errors(variants: list[Variant], lemmas: list[Lemma], names: set[str]) -> list[str]:
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    if not any(variant.effect == BREAKS for variant in variants) or not any(v.effect == KEEPS for v in variants):
        errors.append("the header lists no variant that breaks a lemma, or none that keeps one")
    for variant in variants:
        if not VARIANT_NAME.match(variant.name) or len(variant.name) > LONGEST_NAME:
            errors.append(f"the variant {variant.name} is not {VARIANT_PREFIX}... in at most {LONGEST_NAME} characters")
        if variant.lemma not in names:
            errors.append(f"the variant {variant.name} {variant.effect} {variant.lemma}, which is no lemma")
        line = (variant.lemma, variant.when)
        if line in seen:
            errors.append(f"two checks of {variant.lemma} say the same: when {variant.when}")
        seen.add(line)
    broken = {variant.lemma for variant in variants if variant.effect == BREAKS}
    errors.extend(f"no variant breaks the lemma {lemma.name}" for lemma in lemmas if not lemma.built and lemma.name not in broken)
    return errors


def read_model(keys: str, goals: str) -> tuple[list[Lemma], list[Variant], list[str]]:
    """The lemmas and the variants of the model, and every error of their names and addresses."""
    errors: list[str] = []
    lemmas = read_lemmas(keys, errors)
    variants = read_variants(keys, errors)
    names = set(re.findall(r"^lemma (\w+)", keys, re.MULTILINE))
    errors += lemma_errors(lemmas, goals) + variant_errors(variants, lemmas, names)
    return lemmas, variants, errors


def main(arguments: list[str]) -> int:
    lemmas, variants, errors = read_model(KEYS.read_text(encoding="utf-8"), GOALS.read_text(encoding="utf-8"))
    for error in errors:
        print(f"keys_names: {error}")
    if arguments:
        folder = Path(arguments[0])
        rows = ["\t".join((lemma.name, lemma.kind, lemma.address, lemma.statement)) for lemma in lemmas]
        (folder / "names.lemmas").write_text("".join(row + "\n" for row in rows), encoding="utf-8")
        rows = ["\t".join((variant.lemma, variant.name, variant.effect, variant.when)) for variant in variants]
        (folder / "names.variants").write_text("".join(row + "\n" for row in rows), encoding="utf-8")
    if errors:
        return 1
    print(f"keys_names: {len(lemmas)} lemmas and {len(variants)} variants say what they are, with the words of the goals")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
