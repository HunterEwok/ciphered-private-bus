#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""The names of the properties, the runs and the breakages of the bus model, and the place in the goals each one is for.

A property is named by what it states and a run by what happens in it, in the words of docs/spec/goals.md. The address
stands once, in the comment above the property or in the comment of the run: the place in the goals and the sentence there
word for word, as in

    goal 2: "The group owner approves a group state, which is given a unique number."

An `invariant` is an auxiliary fact of the proof; its comment names the property it helps, and its address is the address
of that property. A breakage (bus_mutants.py) is named by what is changed in the model.

Fails, and prints what is wrong, if a name is not such a name, is used twice, or has no address, or if a sentence does not
stand in the place its address names.

usage: python3 bus_names.py   (prints one line for each property and run: name, address, sentence, with tabs between)"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
GOALS = HERE.parent.parent / "docs" / "spec" / "goals.md"
LONGEST_NAME = 64
NAME = re.compile(r"[a-z]+(_[a-z]+)+")
# words of the proof and not of the bus
NOT_IN_A_NAME = {"aux", "inv", "lemma", "invariant"}
SENTENCE = re.compile(r'^(?P<address>[A-Za-z][A-Za-z, 0-9]*): "(?P<sentence>[^"]+)"')
HELPS = re.compile(r"helps `(?P<name>\w+)`$")
PROPERTY = re.compile(r"(?P<comment>(?:^#.*\n)*)^(?P<kind>safety|invariant) \[(?P<name>\w+)\]", re.M)
RUN = re.compile(r"^# (?P<name>\S+)\n(?P<comment>(?:#   .*\n)+)(?:un)?sat trace \{", re.M)
RUN_START = re.compile(r"^(?:un)?sat trace\b", re.M)
RUN_FILES = ("bus_traces.pyv.part", "bus_impossible.pyv.part")
# the parts of the goals that are not a numbered goal, an axiom or a step of the life cycle: the address, and the
# heading of the part or the words its paragraph begins with
SECTIONS = {
    "System Components, host": "System Components",
    "System Components, group member": "System Components",
    "Attacker and Assumptions": "Attacker and Assumptions",
    "Outside the Bus": "Outside the Bus",
}
RESIDUAL_RISK = "Residual risk"
ITEMS = {"axiom": "Axioms", "life cycle, step": "Group Life Cycle"}


def sections(goals):
    found, heading = {}, None
    for line in goals.splitlines():
        title = re.match(r"#+ (.*)", line)
        if title:
            heading = title[1]
            found[heading] = ""
        elif heading:
            found[heading] += line + "\n"
    return found


def place(address, goals, parts):
    """The text of the goals the address names, or None."""
    if address in SECTIONS:
        return parts.get(SECTIONS[address])
    if address == RESIDUAL_RISK:
        found = re.search(r"^\*\*Residual risk.*", goals, re.M)
        return found and found[0]
    kind, _, number = address.rpartition(" ")
    if not number.isdigit():
        return None
    if kind == "goal":
        named = [heading for heading in parts if heading.startswith(number + ". ")]
        return parts[named[0]] if len(named) == 1 else None
    if kind in ITEMS:
        found = re.search(r"^%s\. .*" % number, parts.get(ITEMS[kind], ""), re.M)
        return found and found[0]
    return None


def joined(comment):
    """The comment as its paragraphs: a line that begins with three blanks goes on with the line before."""
    lines = []
    for line in comment.splitlines():
        text = line[1:]
        if text.startswith("   ") and lines:
            lines[-1] += " " + text.strip()
        else:
            lines.append(text.strip())
    return lines


def main():
    goals = GOALS.read_text(encoding="utf-8")
    parts = sections(goals)
    errors, table, helped = [], {}, {}

    def add(name, address, sentence):
        if not NAME.fullmatch(name) or len(name) > LONGEST_NAME or NOT_IN_A_NAME & set(name.split("_")):
            errors.append(f"{name}: not a name of words, {LONGEST_NAME} letters at most")
        if name in table or name in helped:
            errors.append(f"{name}: two things have this name")
        text = place(address, goals, parts)
        if text is None:
            errors.append(f"{name}: no such place in the goals: {address}")
        elif sentence not in text:
            errors.append(f"{name}: {address} does not say: {sentence}")
        table[name] = (address, sentence)

    model = (HERE / "bus.pyv").read_text(encoding="utf-8")
    for found in PROPERTY.finditer(model):
        name, last = found["name"], (joined(found["comment"]) or [""])[-1]
        if found["kind"] == "invariant":
            line = HELPS.fullmatch(last)
            if not line:
                errors.append(f"{name}: the comment does not name the property it helps")
            else:
                helped[name] = line["name"]
                if not NAME.fullmatch(name) or len(name) > LONGEST_NAME or NOT_IN_A_NAME & set(name.split("_")):
                    errors.append(f"{name}: not a name of words, {LONGEST_NAME} letters at most")
            continue
        line = SENTENCE.fullmatch(last)
        if not line:
            errors.append(f"{name}: no address in the comment above it")
        else:
            add(name, line["address"], line["sentence"])
    for file in RUN_FILES:
        text = (HERE / file).read_text(encoding="utf-8")
        runs = list(RUN.finditer(text))
        if len(runs) != len(RUN_START.findall(text)):
            errors.append(f"{file}: a run without a name and a comment")
        for found in runs:
            line = SENTENCE.match(" ".join(part.strip("# ") for part in found["comment"].splitlines()))
            if not line:
                errors.append(f"{found['name']}: no address in its comment")
            else:
                add(found["name"], line["address"], line["sentence"])
    for name, aim in helped.items():
        if name in table:
            errors.append(f"{name}: two things have this name")
        if aim not in table:
            errors.append(f"{name}: helps {aim}, which is no property")
    sys.path.insert(0, str(HERE))
    from bus_mutants import MUTS

    for name in MUTS:
        if not NAME.fullmatch(name) or len(name) > LONGEST_NAME:
            errors.append(f"breakage {name}: not a name of words, {LONGEST_NAME} letters at most")
        if name in table or name in helped:
            errors.append(f"breakage {name}: two things have this name")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    for name, (address, sentence) in table.items():
        print(name, address, sentence, sep="\t")
    for name, aim in helped.items():
        print(name, f"helps {aim}, {table[aim][0]}", table[aim][1], sep="\t")
    return 0


if __name__ == "__main__":
    sys.exit(main())
