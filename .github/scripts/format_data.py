# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Reads docs/spec/format.toml, the source of the bytes of the message format, and checks it.

`read` gives the declarations as a Model, from which check_format.py builds the schema file. `errors`
checks that:

  * every entry has the keys that its section needs and no other;
  * every name an entry uses (a type, a number, a length, a label, a function) is defined, and every
    quantity, label and encoding is used;
  * every field has one of the four kinds of field, and one that runs to the end is the last;
  * every list of a message has a named maximum;
  * every field of a number has the type of the quantity it holds;
  * every message kind and packet kind is the kind of exactly one structure, and every message says
    who signs it, or what stands in place of a signature, and how it travels;
  * every list fits the length before it, in every cipher suite;
  * the ranges of every registry cover all values of its enumeration once;
  * the numbers that follow from other numbers have the values they must have.
"""

from __future__ import annotations

import math
import re
import tomllib
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from format_model import (
    BASE_TYPES,
    MAX_NAME_LENGTH,
    NUMBERS,
    SUITES,
    Decl,
    Field,
    FormatError,
    ListMax,
    Model,
    length_width,
    named_values,
    range_bounds,
)

Table = dict[str, Any]

BITS_PER_BYTE = 8
TO_THE_END = "to the end"
WHOLE_MESSAGE = "a whole message"
ON_ITS_OWN = "on its own"
INSIDE = "inside other messages"
BOTH_WAYS = "on its own and inside other messages"
OUTSIDE_THE_BUS = "outside the bus"
WAYS = (ON_ITS_OWN, INSIDE, BOTH_WAYS, OUTSIDE_THE_BUS)
SIGNED_CONTENT = "SignatureContent"
RESERVED = "reserved"
# The field with the first fields of a message or packet; what it holds is not another message.
HEADER = "header"
LABEL_PREFIX = "CPB "
# A limit is a string, because 2^63 is more than an integer of TOML is sure to hold.
LIMIT_RE = re.compile(r"2\^\d+( - 1)?")

# The keys of an entry of each section: those it must have, and those it may have.
KEYS: dict[str, tuple[set[str], set[str]]] = {
    "numbers": ({"value", "unit", "says", "origin"}, {"schema"}),
    "lengths": ({"says", "in_suite"}, set()),
    "limits": ({"says", "in_suite", "counted_in", "origin", "origin_in_suite"}, set()),
    "suites": (
        {
            "device_signature",
            "owner_signature",
            "key_encapsulation",
            "authenticated_encryption",
            "hash",
            "key_derivation",
        },
        {"short_code", "protects_against_a_quantum_attacker", "why"},
    ),
    "encodings": ({"says", "origin"}, set()),
    "quantities": (
        {"type", "says"},
        {"unit", "first", "last", "last_below", "values", "only_in_suite", "why"},
    ),
    "functions": ({"parameters", "says"}, {"is", "input", "source"}),
    "labels": ({"text", "used_by"}, set()),
    "references": ({"label", "of"}, set()),
    "trees": ({"leaf", "node", "order", "source"}, set()),
    "registries": ({"of", "registration", "ranges"}, {"condition"}),
}
TYPE_KEYS = {
    "struct": (
        {"fields"},
        {
            "message_kind",
            "packet_kind",
            "signature",
            "authenticated_by",
            "sent",
            "from",
            "to",
            "exchanges",
            "at_most_one_not_empty",
            "forms",
            "shapes",
        },
    ),
    "enum": ({"type", "values"}, {"open"}),
    "alias": ({"type"}, {"length", "list", "reference"}),
}
FIELD_KEYS = {
    "name",
    "type",
    "length",
    "list",
    "extent",
    "holds",
    "most",
    "quantity",
    "reference",
    "tree",
    "derivation",
    "label",
    "always",
    "one_of",
    "length_of_suite",
    "says",
}
LIST_KEYS = {"size", "floor", "most", "counted_in"}
# The numbers that the bytes themselves carry: a field of one of these types holds a quantity.
SECTIONS = {
    "format",
    "types",
    "derivations",
    "short_code",
    "policies",
    "specification_versions",
    *KEYS,
}


@dataclass
class DataModel(Model):
    """The declarations as docs/spec/format.toml gives them."""

    raw: Table

    def specification_version(self) -> str:
        return str(self.raw["format"]["specification_version"])


def number(raw: Table, name: str) -> int:
    if name not in raw["numbers"]:
        raise FormatError(f"number {name} is not defined")
    return int(raw["numbers"][name]["value"])


def largest(width: int) -> int:
    """The largest number of `width` bytes."""
    return int(2 ** (BITS_PER_BYTE * width)) - 1


def read_field(raw: Table, entry: Table, name: str) -> Field:
    kind = str(entry["type"])
    if "length" in entry:
        return Field(kind, name, "fixed", length=entry["length"])
    if "extent" in entry:
        return Field(kind, name, "rest")
    if "list" not in entry:
        return Field(kind, name, "single")
    lst = entry["list"]
    if lst.get("size") not in NUMBERS:
        raise FormatError(f"{name}: the size of a list is a number of a fixed width, not {lst.get('size')}")
    out = Field(kind, name, "list", ceiling=largest(NUMBERS[lst["size"]]))
    out.floor = number(raw, lst["floor"]) if "floor" in lst else 0
    if "most" in lst:
        most = number(raw, lst["most"])
        out.maximum = ListMax(elements=most) if lst.get("counted_in") == "elements" else ListMax(bytes=most)
    return out


def read_type(raw: Table, name: str, entry: Table) -> Decl:
    decl = Decl(name, entry["kind"], entry["section"])
    if entry["kind"] == "enum":
        decl.enum_bytes = NUMBERS[entry["type"]]
        decl.enum_max = largest(decl.enum_bytes)
        decl.values = [(n, int(v)) for n, v in entry["values"].items()]
    elif entry["kind"] == "alias":
        decl.fields = [read_field(raw, entry, name)]
    else:
        decl.fields = [read_field(raw, f, f["name"]) for f in entry["fields"]]
    return decl


def build(raw: Table) -> DataModel:
    order = [read_type(raw, name, entry) for name, entry in raw["types"].items()]
    named = {n: int(e["value"]) for n, e in raw["numbers"].items() if e.get("schema", True)}
    lengths: dict[str, dict[str, int]] = {}
    absent: dict[str, set[str]] = {}
    for suite in SUITES:
        lengths[suite] = {n: e["in_suite"][suite] for n, e in raw["lengths"].items() if suite in e["in_suite"]}
        absent[suite] = {n for n, e in raw["lengths"].items() if suite not in e["in_suite"]}
        lengths[suite].update({n: v for n, v in named.items() if n.startswith("N")})
    structs = {n: e for n, e in raw["types"].items() if e["kind"] == "struct"}
    fields = [(n, f) for n, e in structs.items() for f in e["fields"]]
    return DataModel(
        decls={d.name: d for d in order},
        order=order,
        lengths=lengths,
        named=named,
        absent=absent,
        exclusive={n: tuple(e["at_most_one_not_empty"]) for n, e in structs.items() if "at_most_one_not_empty" in e},
        holds={(n, f["name"]): tuple(f["holds"]) for n, f in fields if "holds" in f},
        rest_max={(n, f["name"]): f["most"] for n, f in fields if "extent" in f and "most" in f},
        raw=raw,
    )


def read(path: Path) -> DataModel:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    problems: list[str] = []
    check_keys(raw, problems)
    if problems:
        raise FormatError("; ".join(problems))
    return build(raw)


# --------------------------------------------------------------------------- keys


def check_entry(where: str, entry: Table, needed: set[str], allowed: set[str], problems: list[str]) -> None:
    problems.extend(f"{where}: has no `{k}`" for k in sorted(needed - set(entry)))
    problems.extend(f"{where}: `{k}` is not a key of this section" for k in sorted(set(entry) - needed - allowed))


def check_keys(raw: Table, problems: list[str]) -> None:
    problems.extend(f"section {s} is not known" for s in sorted(set(raw) - SECTIONS))
    problems.extend(f"section {s} is missing" for s in sorted(SECTIONS - set(raw)))
    if problems:
        return
    for section, (needed, allowed) in KEYS.items():
        for name, entry in raw[section].items():
            check_entry(f"{section}.{name}", entry, needed, allowed, problems)
    for name, entry in raw["types"].items():
        kind = entry.get("kind")
        if kind not in TYPE_KEYS:
            problems.append(f"types.{name}: kind {kind} is not one of {', '.join(TYPE_KEYS)}")
            continue
        needed, allowed = TYPE_KEYS[kind]
        check_entry(f"types.{name}", entry, needed | {"kind", "section", "says"}, allowed | {"why"}, problems)
        for f in entry.get("fields", []):
            check_entry(f"types.{name}.{f.get('name')}", f, {"name", "type"}, FIELD_KEYS, problems)
        for f in [entry, *entry.get("fields", [])]:
            if "list" in f:
                check_entry(f"types.{name}: the list {f.get('name', '')}", f["list"], {"size"}, LIST_KEYS, problems)


# --------------------------------------------------------------------------- names


def every_field(raw: Table) -> list[tuple[str, Table]]:
    """The fields of every structure, and every alias as one field of its own name."""
    out: list[tuple[str, Table]] = []
    for name, entry in raw["types"].items():
        if entry["kind"] == "struct":
            out.extend((f"{name}.{f['name']}", f) for f in entry["fields"])
        elif entry["kind"] == "alias":
            out.append((name, {"name": name, **entry}))
    return out


def check_field_names(raw: Table, problems: list[str]) -> None:
    lengths = set(raw["lengths"]) | set(raw["numbers"])
    for where, f in every_field(raw):
        forms = [k for k in ("length", "list", "extent") if k in f]
        if len(forms) > 1:
            problems.append(f"{where}: has more than one of {', '.join(forms)}")
        if f["type"] not in BASE_TYPES and f["type"] not in raw["types"]:
            problems.append(f"{where}: type {f['type']} is not defined")
        if "length" in f and f["length"] not in lengths:
            problems.append(f"{where}: length {f['length']} is not defined")
        if "extent" in f and (f["extent"] == WHOLE_MESSAGE) != ("holds" in f):
            problems.append(f"{where}: a field that holds a whole message, and no other, names those it holds")
        if f.get("extent", TO_THE_END) not in (TO_THE_END, WHOLE_MESSAGE):
            problems.append(f"{where}: extent {f['extent']} is not known")
        for held in f.get("holds", []):
            if "message_kind" not in raw["types"].get(held, {}):
                problems.append(f"{where}: {held} is not a message")
        for key, section in (
            ("reference", "references"),
            ("tree", "trees"),
            ("derivation", "derivations"),
            ("label", "labels"),
        ):
            if key in f and f[key] not in raw[section]:
                problems.append(f"{where}: {key} {f[key]} is not in [{section}]")
        if "one_of" in f:
            values = raw["types"][f["type"]]["values"]
            problems.extend(f"{where}: {v} is not a value of {f['type']}" for v in f["one_of"] if v not in values)


def check_numbers(raw: Table, problems: list[str]) -> None:
    """Every bound of a quantity or a list is a named number."""
    for name, q in raw["quantities"].items():
        bounds = [q[k] for k in ("first", "last", "last_below") if k in q] + list(q.get("only_in_suite", {}).values())
        for b in bounds:
            if b not in raw["numbers"] and b not in raw["quantities"]:
                problems.append(f"quantities.{name}: {b} is neither a number nor a quantity")
    for where, f in every_field(raw):
        names = [f[k] for k in ("most",) if k in f] + [
            f.get("list", {})[k] for k in ("most", "floor") if k in f.get("list", {})
        ]
        problems.extend(f"{where}: number {n} is not defined" for n in names if n not in raw["numbers"])
    for name in raw["numbers"]:
        if len(name) > MAX_NAME_LENGTH:
            problems.append(f"numbers.{name}: the name is longer than {MAX_NAME_LENGTH} characters")


def quantity_of(raw: Table, f: Table) -> str | None:
    """The quantity a field holds: the one it names, or the one of its own name."""
    if "quantity" in f:
        return str(f["quantity"])
    return f["name"] if f["name"] in raw["quantities"] else None


def check_quantities(raw: Table, problems: list[str]) -> None:
    held: set[str] = set()
    for where, f in every_field(raw):
        if raw["types"].get(where, {}).get("kind") == "alias" or "list" in f:
            continue
        name = quantity_of(raw, f)
        if name is None:
            if f["type"] in NUMBERS:
                problems.append(f"{where}: no quantity says what this number means")
            continue
        if name not in raw["quantities"]:
            problems.append(f"{where}: quantity {name} is not defined")
            continue
        held.add(name)
        if raw["quantities"][name]["type"] != f["type"]:
            problems.append(f"{where}: is {f['type']}, but {name} is {raw['quantities'][name]['type']}")
    problems.extend(f"quantities.{q}: no field holds it" for q in raw["quantities"] if q not in held)


# --------------------------------------------------------------------------- messages


def path_type(raw: Table, start: str, path: str) -> str | None:
    """The type at the end of a path such as `group.confirming_key`, from the structure `start`."""
    current = start
    for part in path.split("."):
        fields = {f["name"]: f["type"] for f in raw["types"].get(current, {}).get("fields", [])}
        if part not in fields:
            return None
        current = fields[part]
    return current


def check_signature(raw: Table, name: str, entry: Table, problems: list[str]) -> None:
    signature = entry["signature"]
    last = entry["fields"][-1]
    if signature["field"] != last["name"]:
        problems.append(f"types.{name}: the signature {signature['field']} is not the last field")
    length = "Nso" if signature["signer"] == "group owner" else "Nsd"
    if last.get("length") != length:
        problems.append(f"types.{name}: a signature of the {signature['signer']} is {length} bytes")
    if "public_key" in signature and path_type(raw, name, signature["public_key"]) is None:
        problems.append(f"types.{name}: {signature['public_key']} is not a field")
    for content in signature.get("over", [SIGNED_CONTENT]):
        if content not in raw["types"]:
            problems.append(f"types.{name}: signs {content}, which is not defined")


def on_the_wire(model: DataModel) -> set[str]:
    """The types that a message, a packet or a signed or sealed content holds."""
    firsts = ("MessageHeader", "PacketHeader", "PacketKind")
    waiting = [d.name for d in model.order if d.kind == "struct" and d.fields]
    waiting = [n for n in waiting if model.decls[n].fields[0].type in firsts or n.endswith("Content")]
    seen: set[str] = set()
    while waiting:
        name = waiting.pop()
        if name in seen or name not in model.decls:
            continue
        seen.add(name)
        waiting += [f.type for f in model.decls[name].fields]
        waiting += [held for (struct, _field), names in model.holds.items() if struct == name for held in names]
    return seen


def check_fields(model: DataModel, problems: list[str]) -> None:
    wire = on_the_wire(model)
    for d in model.order:
        names = Counter(f.name for f in d.fields)
        problems.extend(f"types.{d.name}: has {n} fields named {name}" for name, n in names.items() if n > 1)
        if d.kind == "enum":
            too_large = [name for name, value in d.values if not 0 <= value <= d.enum_max]
            problems.extend(f"types.{d.name}: the value of {name} does not fit its type" for name in too_large)
        for place, f in enumerate(d.fields):
            where = f"types.{d.name}.{f.name}"
            last = place == len(d.fields) - 1
            if f.form in ("fixed", "rest") and f.type != "opaque":
                problems.append(f"{where}: only opaque has a length or an extent")
            if f.form == "single" and f.type == "opaque":
                problems.append(f"{where}: opaque needs a length, a list or an extent")
            if f.form == "rest" and not last:
                problems.append(f"{where}: runs to the end, so it must be the last field")
            if f.form == "list" and d.name in wire and model.list_max(d.name, f) is None:
                problems.append(f"{where}: the list has no named maximum")
            inner = model.decls.get(f.type)
            if inner is None or last or inner.kind != "struct" or not inner.fields:
                continue
            end = inner.fields[-1]
            if end.form == "rest" and (inner.name, end.name) not in model.holds:
                problems.append(f"{where}: {inner.name} runs to the end, so it must be the last field")


def check_messages(raw: Table, problems: list[str]) -> None:
    fields = [f for _where, f in every_field(raw) if f["name"] != HEADER]
    inside = {f["type"] for f in fields} | {h for f in fields for h in f.get("holds", [])}
    for enum, key in (("MessageKind", "message_kind"), ("PacketKind", "packet_kind")):
        users = Counter(e[key] for e in raw["types"].values() if key in e)
        values = raw["types"][enum]["values"]
        problems.extend(f"{enum}.{v}: is the kind of {users[v]} structures, not one" for v in values if users[v] != 1)
        problems.extend(f"{enum}: {v} is not one of its values" for v in users if v not in values)
    for name, entry in raw["types"].items():
        if "message_kind" not in entry:
            continue
        if ("signature" in entry) == ("authenticated_by" in entry):
            problems.append(f"types.{name}: needs either `signature` or `authenticated_by`")
        if "signature" in entry:
            check_signature(raw, name, entry, problems)
        if entry.get("sent") not in WAYS:
            problems.append(f"types.{name}: `sent` is not one of {', '.join(WAYS)}")
        elif (entry["sent"] in (INSIDE, BOTH_WAYS)) != (name in inside):
            problems.append(f"types.{name}: is sent {entry['sent']}, but the structures say otherwise")


# --------------------------------------------------------------------------- the rest


def check_suites(raw: Table, problems: list[str]) -> None:
    defined = tuple(f"{v:#06x}" for v in dict(named_values(build(raw).decl("CipherSuite"))).values())
    if defined != SUITES or tuple(raw["suites"]) != SUITES:
        problems.append(f"[suites] does not have the suites of CipherSuite, {', '.join(defined)}")
    encodings: set[str] = set()
    for suite, entry in raw["suites"].items():
        for algorithm in ("device_signature", "owner_signature", "key_encapsulation"):
            encodings |= {entry[algorithm][k] for k in ("public_key", "signature") if k in entry[algorithm]}
        if ("short_code" in entry) != (suite in raw["lengths"]["Ncs"]["in_suite"]):
            problems.append(f"suites.{suite}: `short_code` and the lengths of the short code do not agree")
        if "short_code" in entry and entry["short_code"]["exchange"] not in raw["short_code"]:
            problems.append(f"suites.{suite}: {entry['short_code']['exchange']} is not in [short_code]")
    if encodings != set(raw["encodings"]):
        problems.append(f"[encodings] are not those the suites use: {', '.join(encodings ^ set(raw['encodings']))}")
    for section in ("lengths", "limits"):
        for name, entry in raw[section].items():
            if not set(entry["in_suite"]) <= set(SUITES):
                problems.append(f"{section}.{name}: names a suite that is not defined")
    for name, entry in raw["limits"].items():
        for value in entry["in_suite"].values():
            if not LIMIT_RE.fullmatch(value):
                problems.append(f"limits.{name}: {value} is not a power of 2, or that less 1")
        for key in ("counted_in", "origin_in_suite"):
            if set(entry[key]) != set(entry["in_suite"]):
                problems.append(f"limits.{name}: `{key}` does not name the suites of `in_suite`")


def check_labels(raw: Table, problems: list[str]) -> None:
    texts = Counter(e["text"] for e in raw["labels"].values())
    problems.extend(f"label {t!r} stands for two purposes" for t, n in texts.items() if n > 1)
    problems.extend(
        f"label {t!r} does not begin with {LABEL_PREFIX!r}" for t in texts if not t.startswith(LABEL_PREFIX)
    )
    users: dict[str, str] = {}
    for name, entry in raw["types"].items():
        users.update({f["label"]: name for f in entry.get("fields", []) if "label" in f})
    users.update({e["label"]: "RefHash" for e in raw["references"].values()})
    users.update({e["label"]: e["function"] for e in raw["derivations"].values() if "label" in e})
    for name, entry in raw["labels"].items():
        if users.get(name) != entry["used_by"]:
            problems.append(f"labels.{name}: says {entry['used_by']}, but {users.get(name)} uses it")
    problems.extend(f"label {name} is not in [labels]" for name in users if name not in raw["labels"])


def check_registries(model: DataModel, problems: list[str]) -> None:
    for name, entry in model.raw["registries"].items():
        decl = model.decl(entry["of"])
        policies = {}
        for r in entry["ranges"]:
            if r["policy"] not in model.raw["policies"]:
                problems.append(f"registries.{name}: policy {r['policy']} is not in [policies]")
            for v in range(r["first"], r["last"] + 1):
                if v in policies:
                    problems.append(f"registries.{name}: {v:#x} stands in two ranges")
                policies[v] = r["policy"]
        if set(policies) != set(range(decl.enum_max + 1)):
            problems.append(f"registries.{name}: the ranges do not cover 0 to {decl.enum_max:#x}")
        for value_name, v in named_values(decl):
            if policies.get(v) == RESERVED:
                problems.append(f"registries.{name}: {value_name} has the reserved value {v:#x}")
        for stem, span in range_bounds(decl).items():
            if (span[0], span[1]) not in {(r["first"], r["last"]) for r in entry["ranges"]}:
                problems.append(f"registries.{name}: the range {stem} of {decl.name} is not one of its ranges")


def check_list_room(model: DataModel, problems: list[str]) -> None:
    """Every list at its greatest fits the length before it."""
    for d in model.order:
        for f in d.fields:
            if f.form != "list" or f.maximum is None or f.ceiling is None:
                continue
            for suite in SUITES:
                if not model.defined(d.name, suite):
                    continue
                size = model.element_size(d.name, f, suite, "max") or 0
                most = f.maximum.bytes if f.maximum.bytes is not None else (f.maximum.elements or 0) * size
                if most > f.ceiling:
                    problems.append(
                        f"{d.name}.{f.name}: {most} bytes in suite {suite} do not fit "
                        f"{length_width(f.ceiling)} bytes of length"
                    )


def check_derived_numbers(raw: Table, problems: list[str]) -> None:
    members = number(raw, "max_members")
    expected = {
        "max_path_hashes": math.ceil(math.log2(members)),
        "max_bitmap_length": math.ceil(members / BITS_PER_BYTE),
        "max_members": largest(NUMBERS[raw["quantities"]["line_count"]["type"]]),
        "max_epoch": largest(NUMBERS[raw["quantities"]["epoch"]["type"]]),
        "closure_state_number": largest(NUMBERS[raw["quantities"]["group_state_number"]["type"]]),
    }
    for name, value in expected.items():
        if number(raw, name) != value:
            problems.append(f"numbers.{name}: is {number(raw, name)}, but follows as {value}")


def check_version(raw: Table, problems: list[str]) -> None:
    fmt = raw["format"]
    listed = [
        (v["major_version"], v["minor_version"], v["specification_version"]) for v in raw["specification_versions"]
    ]
    this = (fmt["major_version"], fmt["minor_version"], fmt["specification_version"])
    if this not in listed or not re.match(rf"{this[0]}\.{this[1]}\.\d+$", this[2]):
        problems.append(f"[format]: version {this} is not in [[specification_versions]]")


def errors(model: DataModel) -> list[str]:
    problems: list[str] = []
    raw = model.raw
    check_field_names(raw, problems)
    if not problems:
        check_fields(model, problems)
    if problems:
        return problems
    checks: Iterable[Any] = (
        check_numbers,
        check_quantities,
        check_messages,
        check_suites,
        check_labels,
        check_derived_numbers,
        check_version,
    )
    for step in checks:
        step(raw, problems)
    check_registries(model, problems)
    check_list_room(model, problems)
    return problems
