# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Reads docs/spec/format-rules.toml, the source of the rules of the message format, and checks it.

`errors` checks that:

  * every entry has the keys that its section needs and no other;
  * every topic, action, reaction and state that an entry names is defined, and every action and
    reaction is used;
  * every message and packet it names is one of docs/spec/format.toml, every message and packet kind
    is an input, and every command, check, status and event is one of docs/spec/api.toml;
  * a list of checks or statuses gives the condition of each, and holds no bare name;
  * every identifier of a requirement stands once, and every statement with a key word of BCP 14 has
    an identifier and names that word;
  * a statement is a sentence, and names no section of docs/spec/format.md by its number;
  * every pair of a state and an input that is not carried inside another one is in exactly one
    outcome, and only the last case of an outcome has no condition.

`compare` checks that docs/spec/format.md has a sentence with a key word of BCP 14 only where the
rules state it for the same section, in the same words.
"""

from __future__ import annotations

import re
import tomllib
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import document_text as texts
from format_model import MAX_NAME_LENGTH, FormatError

Table = dict[str, Any]
Pair = tuple[str, str]

SECTIONS = ("topics", "states", "inputs", "actions", "reactions", "outcomes")
GROUPS = ("faults", "checks", "steps", "rules")
STATEMENT_KEYS = {"id", "level", "quotation", "check", "any", "why", "see"}
CASE_KEYS = {"when", "first", "does", "then", "events", "sends", "check", "status", "next", "why"}
# The keys an entry of a section needs, and the others it may have.
KEYS: dict[str, tuple[set[str], set[str]]] = {
    "topics": ({"section", "says"}, {"before_checks", *GROUPS}),
    "states": ({"name", "holds", "entered_by", "see"}, set()),
    "inputs": ({"kind", "see"}, {"says"}),
    "actions": ({"does", "see"}, {"sends", "events"}),
    "reactions": ({"when", "does", "see"}, CASE_KEYS),
}
OUTCOME_KEYS = {"id", "states", "inputs", "see", "cases"}
MESSAGE, PACKET, CARRIED, EVENT, COMMAND = "message", "packet", "carried", "event", "command"
INPUT_KINDS = (MESSAGE, PACKET, CARRIED, EVENT, COMMAND)
THE_SAME = "the same"
STATEMENT_ID = re.compile(r"[FR]-\d{3}")
# The first letter of the identifier of a statement with a key word of BCP 14, and of one without.
KEY_WORD_PREFIX, RECEIVER_CHECK_PREFIX = "F", "R"
OUTCOME_ID = re.compile(r"T-\d{3}")
# A section of this format, not one of a reference: "Section 7.4", but not "[RFC9180], Section 4.1".
OWN_SECTION = re.compile(r"(?<!\], )(?<!and )\bSections? \d")
NAMED_TOPIC = re.compile(r"\bas (?:the outcome of )?`(\w+)` (?:says?|allows|excludes)\b|\b(?:checks?|check) of `(\w+)`")
# The outcome of a transition that another row describes is named by its input, not by a topic.
SECTIONS_IN_WORDS = re.compile(r"\b(?:Sections?|Appendix) (?:[A-C]|\d+)(?:\.\d+)*(?:(?:, | and | to )\d+(?:\.\d+)*)*")
QUOTED = re.compile(r'"[^"]*"')
THIS_SECTION = re.compile(r"\bthis (?:section|topic)\b")
PLACE = "§"


@dataclass
class Rules:
    """The rules, and the names they may use."""

    raw: Table
    messages: set[str]
    packets: set[str]
    commands: set[str]
    checks: set[str]
    statuses: set[str]
    events: set[str]


def read(path: Path, format_data: Table, api: Table) -> Rules:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    missing = [name for name in SECTIONS if name not in raw]
    if missing:
        raise FormatError(f"section {missing[0]} is missing")
    types = format_data["types"].values()
    enums = {enum["name"]: {value["name"] for value in enum["values"]} for enum in api["enum"]}
    return Rules(
        raw=raw,
        messages={entry["message_kind"] for entry in types if "message_kind" in entry},
        packets={entry["packet_kind"] for entry in types if "packet_kind" in entry},
        commands={function["name"] for function in api["function"]},
        checks=enums["cpb_check"],
        statuses=enums["cpb_status"],
        events=enums["cpb_event_kind"],
    )


# --------------------------------------------------------------------------- statements


@dataclass(frozen=True)
class Statement:
    """One statement of a topic."""

    where: str
    topic: str
    group: str
    entry: Table

    @property
    def text(self) -> str:
        return " ".join([self.entry["says"], *self.entry.get("any", []), self.entry.get("why", "")])


def statements(raw: Table) -> Iterator[Statement]:
    for name, topic in raw["topics"].items():
        if "before_checks" in topic:
            yield Statement(f"topics.{name}.before_checks", name, "before_checks", topic["before_checks"])
        for group in GROUPS:
            for number, entry in enumerate(topic.get(group, []), 1):
                yield Statement(f"topics.{name}.{group} {number}", name, group, entry)


def plain(text: str, topics: set[str]) -> str:
    """The words of a statement without what sets the document and the data apart: how each names
    another section, the bold lead of a paragraph and the punctuation of a list."""
    text = re.sub(r"^\*\*[^*]+\.\*\* ", "", " ".join(text.split())).replace("**", "")
    text = re.sub(r"`([\w]+)`", lambda name: PLACE if name[1] in topics else name[0], text)
    text = THIS_SECTION.sub(PLACE, SECTIONS_IN_WORDS.sub(PLACE, text))
    text = re.sub(rf"{PLACE}(?:(?:, | and ){PLACE})+", PLACE, text)

    def without_places(group: re.Match[str]) -> str:
        parts = [part for part in group[1].split("; ") if part != PLACE]
        return f" ({'; '.join(parts)})" if parts else ""

    text = re.sub(r" \(([^()]*)\)", without_places, text)
    return re.sub(r"(?:; and|; or|[.;:])$", "", text).casefold()


# --------------------------------------------------------------------------- checks of the data


def check_keys(raw: Table, problems: list[str]) -> None:
    def entry_keys(where: str, entry: Table, needed: set[str], allowed: set[str]) -> None:
        problems.extend(f"{where}: no `{key}`" for key in sorted(needed - set(entry)))
        problems.extend(
            f"{where}: `{key}` is not a key of this section" for key in sorted(set(entry) - needed - allowed)
        )

    problems.extend(f"section {name} is not known" for name in sorted(set(raw) - set(SECTIONS)))
    for section, (needed, allowed) in KEYS.items():
        for name, entry in raw[section].items():
            entry_keys(f"{section}.{name}", entry, needed, allowed)
            if len(name) > MAX_NAME_LENGTH:
                problems.append(f"{section}.{name}: the name is longer than {MAX_NAME_LENGTH} characters")
    for number, outcome in enumerate(raw["outcomes"], 1):
        where = f"outcome {outcome.get('id', number)}"
        entry_keys(where, outcome, OUTCOME_KEYS, set())
        for case_number, case in enumerate(outcome.get("cases", []), 1):
            needed = {"reaction"} if "reaction" in case else {"does"}
            entry_keys(f"{where} case {case_number}", case, needed, CASE_KEYS)
    if not problems:
        for statement in statements(raw):
            entry_keys(statement.where, statement.entry, {"says"}, STATEMENT_KEYS)
            check_conditions(statement.where, statement.entry, problems)
        for where, case in cases(raw):
            check_conditions(where, case, problems)


def cases(raw: Table) -> Iterator[tuple[str, Table]]:
    """The cases of every outcome, each with what its reaction gives it, and the reactions themselves."""
    for name, reaction in raw["reactions"].items():
        yield f"reactions.{name}", reaction
    for outcome in raw["outcomes"]:
        for number, case in enumerate(outcome["cases"], 1):
            yield f"outcome {outcome['id']} case {number}", whole_case(raw, case)


def whole_case(raw: Table, case: Table) -> Table:
    return {**raw["reactions"].get(case.get("reaction"), {}), **case}


def given(entry: Table, key: str) -> list[Table]:
    """The names under `check` or `status` of an entry, each with its condition if it has one."""
    value = entry.get(key, [])
    return [{"name": value}] if isinstance(value, str) else value


def check_conditions(where: str, entry: Table, problems: list[str]) -> None:
    for key in ("check", "status"):
        value = entry.get(key, "")
        if not isinstance(value, str) and (not value or any(set(part) != {"name", "when"} for part in value)):
            problems.append(f"{where}: `{key}` is a name, or a list in which each name has its `when`")


def check_names(rules: Rules, problems: list[str]) -> None:
    raw = rules.raw
    kinds = rules.messages | rules.packets

    def known(where: str, what: str, names: list[str], allowed: set[str]) -> None:
        problems.extend(f"{where}: the {what} {name} is not defined" for name in names if name not in allowed)

    topics = set(raw["topics"])
    for section in ("states", "inputs", "actions", "reactions"):
        for name, entry in raw[section].items():
            known(f"{section}.{name}", "topic", entry["see"], topics)
    for name, entry in raw["inputs"].items():
        if entry["kind"] not in INPUT_KINDS:
            problems.append(f"inputs.{name}: kind {entry['kind']} is not one of {', '.join(INPUT_KINDS)}")
    for statement in statements(raw):
        known(statement.where, "topic", statement.entry.get("see", []), topics)
        known(statement.where, "check", [part["name"] for part in given(statement.entry, "check")], rules.checks)
    for name, action in raw["actions"].items():
        known(f"actions.{name}", "message", action.get("sends", []), kinds)
        known(f"actions.{name}", "event", action.get("events", []), rules.events)
    used: set[str] = set()
    for outcome in raw["outcomes"]:
        where = f"outcome {outcome['id']}"
        known(where, "topic", outcome["see"], topics)
        known(where, "state", outcome["states"], set(raw["states"]))
        known(where, "input", outcome["inputs"], set(raw["inputs"]))
        reactions = [case["reaction"] for case in outcome["cases"] if "reaction" in case]
        known(where, "reaction", reactions, set(raw["reactions"]))
        used.update(reactions)
    for where, case in cases(raw):
        actions = [*case.get("first", []), *case.get("then", [])]
        known(where, "action", actions, set(raw["actions"]))
        known(where, "message", case.get("sends", []), kinds)
        known(where, "event", case.get("events", []), rules.events)
        known(where, "check", [part["name"] for part in given(case, "check")], rules.checks)
        known(where, "status", [part["name"] for part in given(case, "status")], rules.statuses)
        known(where, "state", case.get("next", []), {*raw["states"], THE_SAME})
        used.update(actions)
    unused = (set(raw["reactions"]) | set(raw["actions"])) - used
    problems.extend(f"{name} is a shared action or reaction that no outcome uses" for name in sorted(unused))


def check_inputs(rules: Rules, problems: list[str]) -> None:
    given = {kind: {n for n, entry in rules.raw["inputs"].items() if entry["kind"] == kind} for kind in INPUT_KINDS}
    for kind, names in ((MESSAGE, rules.messages), (PACKET, rules.packets)):
        problems.extend(f"inputs.{name}: format.toml has no such {kind}" for name in sorted(given[kind] - names))
        missing = names - given[kind] - given[CARRIED]
        problems.extend(f"the {kind} {name} of format.toml is no input" for name in sorted(missing))
    unknown = given[COMMAND] - rules.commands
    problems.extend(f"inputs.{name}: api.toml has no such function" for name in sorted(unknown))


def check_statements(rules: Rules, problems: list[str]) -> None:
    raw = rules.raw
    found = [(s.where, s.entry["id"]) for s in statements(raw) if "id" in s.entry]
    found += [(f"outcome {number}", outcome["id"]) for number, outcome in enumerate(raw["outcomes"], 1)]
    counts = Counter(identifier for _, identifier in found)
    problems.extend(f"the identifier {name} stands {count} times" for name, count in counts.items() if count > 1)
    for where, identifier in found:
        pattern = OUTCOME_ID if where.startswith("outcome") else STATEMENT_ID
        if not pattern.fullmatch(identifier):
            problems.append(f"{where}: {identifier} is not the form of an identifier here")
    for statement in statements(raw):
        entry, where = statement.entry, statement.where
        said = " ".join([entry["says"], *entry.get("any", [])])
        if texts.KEY_WORDS.search(said) and "id" not in entry:
            problems.append(f"{where}: holds a key word and has no `id`")
        prefix = KEY_WORD_PREFIX if texts.KEY_WORDS.search(said) else RECEIVER_CHECK_PREFIX
        if "id" in entry and not entry["id"].startswith(prefix):
            problems.append(f"{where}: {entry['id']} is a statement with the prefix {prefix}")
        words = [] if entry.get("quotation") else texts.KEY_WORDS.findall(QUOTED.sub("", said))
        if words and entry.get("level") not in words:
            problems.append(f"{where}: `level` is not a key word that the statement holds")
        if not words and "level" in entry:
            problems.append(f"{where}: `level` is {entry['level']}, which the statement does not hold")
        if entry["says"].endswith(":") != ("any" in entry or statement.group == "before_checks"):
            problems.append(f"{where}: a colon at the end goes with the list that follows, and only with one")


def every_text(raw: Table) -> Iterator[tuple[str, str]]:
    for statement in statements(raw):
        for text in (statement.entry["says"], *statement.entry.get("any", []), statement.entry.get("why", "")):
            yield statement.where, text
        for part in given(statement.entry, "check"):
            yield statement.where, part.get("when", "")
    for section in ("topics", "inputs"):
        for name, entry in raw[section].items():
            yield f"{section}.{name}", entry.get("says", "")
    for name, state in raw["states"].items():
        for text in (*state["holds"], *state["entered_by"]):
            yield f"states.{name}", text
    for name, action in raw["actions"].items():
        for text in action["does"]:
            yield f"actions.{name}", text
    for where, case in cases(raw):
        for text in (case.get("when", ""), *case["does"], case.get("why", "")):
            yield where, text
        for part in (*given(case, "check"), *given(case, "status")):
            yield where, part.get("when", "")


def check_texts(raw: Table, problems: list[str]) -> None:
    topics = set(raw["topics"])
    for where, text in dict.fromkeys(every_text(raw)):
        if not text:
            continue
        if text[-1] not in ".:" or not (text[0].isupper() or text[0] in "`([" or text[0].isdigit()):
            problems.append(f"{where}: not a sentence: {text}")
        if OWN_SECTION.search(text):
            problems.append(f"{where}: names a section by its number: {text}")
        for names in NAMED_TOPIC.finditer(text):
            name = names[1] or names[2]
            if name not in topics and name not in raw["inputs"]:
                problems.append(f"{where}: names `{name}`, which is no topic")


def check_outcomes(raw: Table, problems: list[str]) -> None:
    places: dict[Pair, list[str]] = {}
    for outcome in raw["outcomes"]:
        where = f"outcome {outcome['id']}"
        for state in outcome["states"]:
            for given in outcome["inputs"]:
                places.setdefault((state, given), []).append(outcome["id"])
        conditions = ["when" in whole_case(raw, case) for case in outcome["cases"]]
        if not conditions:
            problems.append(f"{where}: no case")
        if not all(conditions[:-1]):
            problems.append(f"{where}: a case without `when` stands before another one")
        for case in outcome["cases"]:
            if len(case.get("next", [])) > 1 and "why" not in case:
                problems.append(f"{where}: a case with two next states says in no `why` when each follows")
    for state in raw["states"]:
        for given, entry in raw["inputs"].items():
            found = places.pop((state, given), [])
            if entry["kind"] == CARRIED and found:
                problems.append(f"{', '.join(found)}: {given} is carried and has no outcome of its own")
            elif entry["kind"] != CARRIED and len(found) != 1:
                problems.append(f"the state {state} and the input {given} are in {len(found)} outcomes: {found}")


def errors(rules: Rules) -> list[str]:
    problems: list[str] = []
    check_keys(rules.raw, problems)
    if not problems:
        check_names(rules, problems)
    if not problems:
        check_inputs(rules, problems)
        check_statements(rules, problems)
        check_texts(rules.raw, problems)
        check_outcomes(rules.raw, problems)
    return problems


# --------------------------------------------------------------------------- the document


def compare(raw: Table, document: str) -> list[str]:
    """Every sentence of docs/spec/format.md with a key word of BCP 14 is one statement of its section,
    and every such statement of a section that has these sentences is in it."""
    topics = set(raw["topics"])
    said = texts.keyword_units(document)
    sections = {unit.section for unit in said}
    spoken = [
        (raw["topics"][s.topic]["section"], plain(s.entry["says"], topics), s)
        for s in statements(raw)
        if texts.KEY_WORDS.search(s.entry["says"])
    ]
    unmatched = {s.entry["id"]: section for section, _says, s in spoken if section in sections}
    problems: list[str] = []
    for unit in said:
        words = plain(unit.text, topics)
        hits = [s for section, says, s in spoken if section == unit.section and says in words]
        if len(hits) != 1:
            problems.append(f"format.md {unit.section}: {len(hits)} requirements of the data say: {unit.text}")
        for hit in hits:
            unmatched.pop(hit.entry["id"], None)
    problems.extend(f"{name}: format.md, Section {section}, does not say it" for name, section in unmatched.items())
    return problems
