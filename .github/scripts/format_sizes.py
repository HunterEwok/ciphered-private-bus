# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Computes the sizes, counts and durations that the texts of the message format state.

docs/spec/format.md, docs/spec/format.toml and docs/spec/format-rules.toml state in words some numbers
that follow from the types and the named numbers, such as the size of the largest group state. Each
is listed here with the phrase that states it and the way it is computed. `errors` reports a phrase
that is no longer in its file and a number that is not the computed one. It also checks that the
limits of a cipher suite keep the chances that their origin gives, and that the largest data packet
fits one datagram.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from format_data import DataModel
from format_model import SUITES, FormatError, Model

DOCUMENT, DATA, RULES = "format.md", "format.toml", "format-rules.toml"

P256, SLHDSA, CNSA, GOST = "0x0001", "0x0002", "0x0004", "0x0005"
BITS_PER_BYTE = 8
DECIMAL_BASE = 10
AEAD_BLOCK = 16
LINE_INDEX_BYTES = 2
LINE_RUN_BYTES = 4
# Datagram sizes: the minimum IPv6 MTU ([RFC8200], Section 5), the IPv6 and UDP headers, and the
# smallest datagram that QUIC requires of a path ([RFC9000], Section 14).
IPV6_MINIMUM_MTU = 1280
IPV6_HEADER_LENGTH = 40
UDP_HEADER_LENGTH = 8
QUIC_MINIMUM_DATAGRAM = 1200
UDP_PAYLOAD_ROOM = IPV6_MINIMUM_MTU - IPV6_HEADER_LENGTH - UDP_HEADER_LENGTH
THREE_BYTE_MAXIMUM = 2**24 - 1
# Units of time and data, and the rates and widths that the texts take as examples.
SECONDS_PER_HOUR = 3_600
SECONDS_PER_DAY = 86_400
DAYS_PER_YEAR = 365.25
YEAR = DAYS_PER_YEAR * SECONDS_PER_DAY
BYTES_PER_TIB = 1_099_511_627_776  # 2^40
GROUP_STATES_PER_DAY = 10
TRANSFERS_PER_SECOND = 1000
FAST_PACKETS_PER_SECOND = 10**9
SLOW_PACKETS_PER_SECOND = 100_000
SHORT_KEY_POINTER_BYTES = 4
UINT16_VALUES = 65_536
UINT32_VALUES = 4_294_967_296
UINT64_VALUES = 18_446_744_073_709_551_616
# A short bootstrapping code is guessed against both the new device and the host.
SIDES_OF_AN_EXCHANGE = 2
# The chance that the limits of a cipher suite keep ([RFC9001], Appendix B).
TARGET_DENOMINATOR = 144_115_188_075_855_872  # 2^57
# The bounds of [AEAD-LIMITS], Sections 6.2 and 6.3, and of [RFC9058], Section 6.
CHACHA20_POLY1305_TAG_SPACE = 10_141_204_801_825_835_211_973_625_643_008  # 2^103
AEAD_BLOCK_VALUES = UINT64_VALUES**2  # 2^128
MGM_FORGERY_CONSTANT = 35
PACKETS_OF_A_TLSTREE_KEY = 8
FAILED_DATA_PACKETS = 549_755_813_888  # 2^39
MGM_FORGERY_EXPONENT = -78.37

# The bytes of numbers and kinds in a KeyContext and an OwnerKeyUpdate, beside keys, hashes and signatures.
KEY_CONTEXT_NUMBERS = 13
OWNER_KEY_UPDATE_NUMBERS = 13

Fill = dict[str, int]


# --------------------------------------------------------------------------- the largest instances


def lineset_bytes(members: int, runs: int, line_count: int) -> tuple[int, int, int]:
    """Bytes of `list`, `runs` and `bitmap` of a set of `members` lines in `runs` runs (LineSet.forms)."""
    bitmap = math.ceil(line_count / BITS_PER_BYTE)
    if members == 0:
        return 0, 0, 0
    if LINE_INDEX_BYTES * members <= min(LINE_RUN_BYTES * runs, bitmap):
        return LINE_INDEX_BYTES * members, 0, 0
    if LINE_RUN_BYTES * runs < bitmap:
        return 0, LINE_RUN_BYTES * runs, 0
    return 0, 0, bitmap


def largest_line_set(m: Model) -> Fill:
    """Every second line: the most runs, so the bitmap is the shortest form."""
    half = m.named["max_members"] // 2
    lst, runs, bitmap = lineset_bytes(half, half, m.named["max_members"])
    return {"LineSet.list": lst, "LineSet.runs": runs, "LineSet.bitmap": bitmap}


def longest_path(m: Model, suite: str) -> Fill:
    return {"InclusionProof.path": m.named["max_path_hashes"] * m.lengths[suite]["Nh"]}


def largest_host_line(m: Model, suite: str, updates: int = 0) -> int:
    """A HostLine with the receiver's line at its largest. The host's line has no permissions."""
    path = longest_path(m, suite)
    own = m.size("ProvenLine", suite, {**largest_line_set(m), **path})
    links = updates * m.size("OwnerKeyUpdate", suite, {})
    return m.size("HostLine", suite, {**path, "HostLine.owner_key_updates": links, "HostLine.own_line": own})


def largest_full_group_state(m: Model, suite: str) -> int:
    """`max_members` lines with the longest names, the permissions of each but the host a bitmap."""
    members = m.named["max_members"]
    line = m.size("GroupStateLine", suite, largest_line_set(m))
    return m.size(
        "FullGroupState",
        suite,
        {
            "FullGroupState.lines": (members - 1) * line + m.size("GroupStateLine", suite, {}),
            "SaltedName.name": m.named["max_display_name_length"],
            "DisplayNames.member_names": members * (m.bounds("SaltedName", suite)[1] or 0),
        },
    )


def largest_data_packet(m: Model, suite: str) -> int:
    content = m.size("DataPacketContent", suite, {}) + m.named["max_payload_length"]
    return m.size("PacketHeader", suite, {}) + content + m.lengths[suite]["Nt"]


def longest_content(m: Model, name: str, suite: str) -> int:
    """The longest content of a packet kind. A group state update packet never has both `own_line` and
    `own_absence`, and its `host_line` has no permissions; its other fields reach their bounds."""
    longest = m.bounds(name, suite)[1] or 0
    if name == "GroupStateUpdatePacketContent":
        for struct in ("LineSet", "KeyAbsenceProof"):
            low, high = m.bounds(struct, suite)
            longest -= (high or 0) - low
    return longest


def blocks(m: Model, content_length: int, suite: str) -> int:
    """The blocks of associated data and plaintext of a packet."""
    header = m.size("PacketHeader", suite, {})
    return math.ceil(header / AEAD_BLOCK) + math.ceil(content_length / AEAD_BLOCK)


def longest_packet_blocks(m: Model, suite: str) -> int:
    contents = [d.name for d in m.order if d.name.endswith("PacketContent") and m.defined(d.name, suite)]
    return blocks(m, max(longest_content(m, name, suite) for name in contents), suite)


def short_codes(m: DataModel, exchange: str) -> int:
    """The number of short bootstrapping codes that a new device may choose."""
    entry = m.raw["short_code"][exchange]
    digits = int(m.raw["numbers"][entry["digits"]]["value"])
    return int(DECIMAL_BASE**digits) - len(entry["excluded"])


def guessing_chance(m: DataModel, exchange: str) -> float:
    return SIDES_OF_AN_EXCHANGE * m.named["max_short_code_failures"] / short_codes(m, exchange)


# --------------------------------------------------------------------------- limits of a cipher suite


def limit(m: DataModel, name: str, suite: str) -> int:
    """The value of a limit, written as a power of 2 or that less 1."""
    power, _minus, less = str(m.raw["limits"][name]["in_suite"][suite]).partition(" - ")
    return int(2 ** int(power.removeprefix("2^"))) - int(less or 0)


def mgm_forgery_chance(m: DataModel) -> Fraction:
    """The chance of one failed packet of the longest length in suite 0x0005."""
    longest = longest_packet_blocks(m, GOST)
    return Fraction(3 * (9 * longest + MGM_FORGERY_CONSTANT) ** 2 + 2, AEAD_BLOCK_VALUES)


def forgery_chance(m: DataModel, suite: str) -> Fraction:
    failed = limit(m, "Nfail", suite)
    if suite == GOST:
        return failed * mgm_forgery_chance(m)
    if suite in m.raw["limits"]["Nseal"]["in_suite"]:
        return Fraction(2 * failed, AEAD_BLOCK_VALUES)
    return Fraction(failed, CHACHA20_POLY1305_TAG_SPACE)


def distinguishing_chance(m: DataModel, suite: str) -> Fraction:
    sealed = limit(m, "Nseal", suite)
    if suite == GOST:
        packet = PACKETS_OF_A_TLSTREE_KEY * longest_packet_blocks(m, suite) + 4 * PACKETS_OF_A_TLSTREE_KEY
        return Fraction(3 * packet * 2 * sealed, AEAD_BLOCK_VALUES)
    return Fraction((sealed + 1) ** 2, 2 * AEAD_BLOCK_VALUES)


def check_limits(m: DataModel, problems: list[str]) -> None:
    for suite in SUITES:
        if forgery_chance(m, suite) > Fraction(1, TARGET_DENOMINATOR):
            problems.append(f"limits.Nfail: the chance of one forgery in suite {suite} is above 2^-57")
    for suite in m.raw["limits"]["Nseal"]["in_suite"]:
        if distinguishing_chance(m, suite) > Fraction(1, TARGET_DENOMINATOR):
            problems.append(f"limits.Nseal: the chance in suite {suite} is above 2^-57")
        if suite != GOST and limit(m, "Nseal", suite) + limit(m, "Nfail", suite) >= UINT64_VALUES:
            problems.append(f"limits: the blocks under one key in suite {suite} reach 2^64")


def check_datagram(m: DataModel, problems: list[str]) -> None:
    """The largest data packet fits one datagram on any IPv6 path and any QUIC path."""
    for suite in SUITES:
        size = largest_data_packet(m, suite)
        if size > min(UDP_PAYLOAD_ROOM, QUIC_MINIMUM_DATAGRAM):
            problems.append(
                f"numbers.max_payload_length: the packet has {size} bytes in suite {suite}, over a datagram"
            )


# --------------------------------------------------------------------------- the phrases


@dataclass(frozen=True)
class Exact:
    """A phrase with numbers that are exactly the computed ones."""

    file: str
    pattern: str
    compute: Callable[[DataModel], tuple[int, ...]]


@dataclass(frozen=True)
class About:
    """A phrase with one number that is the computed one, rounded or cut to the digits it is written with."""

    file: str
    pattern: str
    compute: Callable[[DataModel], float]


@dataclass(frozen=True)
class Holds:
    """A phrase that is true of the computed values."""

    file: str
    pattern: str
    compute: Callable[[DataModel], bool]


Claim = Exact | About | Holds


def in_every_suite(m: DataModel, struct: str, fixed: int, **lengths: int) -> bool:
    """The size of a structure is `fixed` and so many times each length, in every suite."""
    return all(
        m.size(struct, suite, {}) == fixed + sum(times * m.lengths[suite][name] for name, times in lengths.items())
        for suite in SUITES
    )


CLAIMS: tuple[Claim, ...] = (
    Exact(
        DOCUMENT,
        r"A full group state can be ([\d ]+) bytes, and the owner key updates of a HostLine or a group state "
        r"update packet up to ([\d ]+) bytes",
        lambda m: (
            largest_full_group_state(m, CNSA),
            m.named["max_epoch"] * m.size("OwnerKeyUpdate", SLHDSA, {}),
        ),
    ),
    Exact(
        DOCUMENT,
        r"at most ([\d ]+) bytes in suite 0x0001 and ([\d ]+) bytes in suite 0x0002 for an announcement of the "
        r"current epoch, whose SessionAnnouncement is ([\d ]+) and ([\d ]+) bytes, and up to ([\d ]+) and ([\d ]+) "
        r"bytes with `default_kept_owner_key_updates` owner key updates",
        lambda m: (
            largest_host_line(m, P256),
            largest_host_line(m, SLHDSA),
            m.size("SessionAnnouncement", P256, {}),
            m.size("SessionAnnouncement", SLHDSA, {}),
            largest_host_line(m, P256, m.named["default_kept_owner_key_updates"]),
            largest_host_line(m, SLHDSA, m.named["default_kept_owner_key_updates"]),
        ),
    ),
    Exact(DOCUMENT, r"A code chosen at random from ([\d ]+) is", lambda m: (short_codes(m, "spake2plus"),)),
    Exact(DOCUMENT, r"a code chosen at random from ([\d ]+) is", lambda m: (short_codes(m, "sespake"),)),
    About(
        DOCUMENT,
        r"`max_short_code_failures` / 99 999 988, about ([\d.]+ x 10\^-\d+)",
        lambda m: guessing_chance(m, "spake2plus"),
    ),
    About(DOCUMENT, r"with probability at most about ([\d.]+ x 10\^-\d+)", lambda m: guessing_chance(m, "sespake")),
    Holds(
        DOCUMENT,
        r"other suites allow more than 2\^39 failed data packets",
        lambda m: all(
            limit(m, "Nfail", suite)
            > FAILED_DATA_PACKETS
            * blocks(m, m.size("DataPacketContent", suite, {}) + m.named["max_payload_length"], suite)
            for suite in SUITES
            if suite != GOST
        ),
    ),
    Exact(RULES, r"with P = ([\d ]+) blocks in the longest packet", lambda m: (longest_packet_blocks(m, GOST),)),
    Holds(
        RULES,
        r"a KeyContext, of 13 \+ Nko \+ 7 × Nh bytes",
        lambda m: in_every_suite(m, "KeyContext", KEY_CONTEXT_NUMBERS, Nko=1, Nh=7),
    ),
    Holds(
        RULES,
        r"owner key updates, each of 13 \+ 2 × Nko \+ 2 × Nh \+ Nso bytes",
        lambda m: in_every_suite(m, "OwnerKeyUpdate", OWNER_KEY_UPDATE_NUMBERS, Nko=2, Nh=2, Nso=1),
    ),
    Holds(
        DATA,
        r"Three bytes are fewer than the device keys of a full group state of `max_members` lines in suite 0x0002",
        lambda m: m.named["max_members"] * m.lengths[SLHDSA]["Nkd"] > THREE_BYTE_MAXIMUM,
    ),
    Holds(
        DATA,
        r"below 2\^-78\.37 \(",
        lambda m: math.log2(mgm_forgery_chance(m)) < MGM_FORGERY_EXPONENT,
    ),
    About(
        DATA,
        r"two pointers coincide with a chance of about ([\d.]+ × 10\^-\d+)",
        lambda m: m.named["max_members"] ** 2 / 2 / 2 ** (BITS_PER_BYTE * m.named["Nkp"]),
    ),
    About(
        DATA,
        r"with 4 bytes it would be about ([\d.]+\d)",
        lambda m: m.named["max_members"] ** 2 / 2 / 2 ** (BITS_PER_BYTE * SHORT_KEY_POINTER_BYTES),
    ),
    About(DATA, r"One group state a second lasts about (\d+) years", lambda m: UINT32_VALUES / YEAR),
    About(
        DATA,
        r"with 2 bytes ten a day would last about (\d+) years",
        lambda m: UINT16_VALUES / GROUP_STATES_PER_DAY / DAYS_PER_YEAR,
    ),
    About(DATA, r"A certificate a second lasts about (\d+) years", lambda m: UINT32_VALUES / YEAR),
    About(DATA, r"A new session every second lasts about (\d+) years", lambda m: UINT32_VALUES / YEAR),
    About(
        DATA,
        r"At 1000 transfers a second it lasts about ([\d.]+) days",
        lambda m: UINT32_VALUES / TRANSFERS_PER_SECOND / SECONDS_PER_DAY,
    ),
    About(
        DATA,
        r"Packets of `max_payload_length` bytes carry up to (\d+) TiB",
        lambda m: (UINT32_VALUES - 1) * m.named["max_payload_length"] / BYTES_PER_TIB,
    ),
    About(
        DATA,
        r"At 10\^9 packets a second it lasts about (\d+) years",
        lambda m: UINT64_VALUES / FAST_PACKETS_PER_SECOND / YEAR,
    ),
    About(
        DATA,
        r"a uint32 at 100 000 a second would end in about ([\d.]+) hours",
        lambda m: UINT32_VALUES / SLOW_PACKETS_PER_SECOND / SECONDS_PER_HOUR,
    ),
)


def about(stated: str, value: float) -> bool:
    """Whether `value`, rounded or cut to the digits of `stated`, is the number stated."""
    match = re.fullmatch(r"([\d.]+) [×x] 10\^(-?\d+)", stated)
    if match:
        stated = match.group(1)
        value /= float(DECIMAL_BASE) ** int(match.group(2))
    decimals = len(stated.partition(".")[2])
    scale = DECIMAL_BASE**decimals
    return float(stated) in (round(value * scale) / scale, math.floor(value * scale) / scale)


def fault(claim: Claim, m: DataModel, text: str) -> str | None:
    found = re.search(claim.pattern, text)
    if not found:
        return f"the statement /{claim.pattern}/ is no longer in the text"
    if isinstance(claim, Holds):
        return None if claim.compute(m) else f"is not true: {found.group(0)}"
    if isinstance(claim, About):
        value = claim.compute(m)
        return None if about(found.group(1), value) else f"says about {found.group(1)}, computed {value:.4g}"
    stated = tuple(int(number.replace(" ", "")) for number in found.groups())
    computed = claim.compute(m)
    return None if stated == computed else f"says {stated}, computed {computed}: {found.group(0)}"


def strings(value: Any) -> list[str]:
    """Every string in a table of the data."""
    if isinstance(value, str):
        return [value]
    children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return [text for child in children for text in strings(child)]


def errors(m: DataModel, texts: dict[str, str], claims: tuple[Claim, ...] = CLAIMS) -> list[str]:
    """`texts` gives the text of each file, by its name."""
    flat = {name: " ".join(text.split()) for name, text in texts.items()}
    problems: list[str] = []
    try:
        for claim in claims:
            found = fault(claim, m, flat[claim.file])
            if found:
                problems.append(f"{claim.file}: {found}")
        check_limits(m, problems)
        check_datagram(m, problems)
        stated, computed = int(m.raw["numbers"]["gost_longest_packet_blocks"]["value"]), longest_packet_blocks(m, GOST)
        if stated != computed:
            problems.append(f"numbers.gost_longest_packet_blocks: is {stated}, computed {computed}")
    except FormatError as exc:
        problems.append(str(exc))
    return problems
