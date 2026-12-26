#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes vectors/sources/: the test vectors that the documents defining the primitives of the cipher
suites print in their text, and a few from the published tests of OpenSSL and of the NIST ACVP server
where a document prints none, copied from that text by a program, never by hand.

Each document is fetched from its address and must have the SHA-256 written here, so that the
vectors come from the edition the message format names. Each file says where every case stands in
its document.

    python3 tools/extract_source_vectors.py           fetches the documents and writes the files
    python3 tools/extract_source_vectors.py --check   fails if a file differs from what it would
                                                      write; says so and passes when a document
                                                      cannot be fetched
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fetch_vector_sources import FILES_BY_NAME

ROOT = Path(__file__).resolve().parents[1]
SOURCE_DIRECTORY = ROOT / "vectors" / "sources"
JSON_INDENT = 1
FETCH_SECONDS = 60
BITS_PER_HEX_DIGIT = 4
HEX_DIGITS_PER_BYTE = 2
VALUE_INDENT = 4
HEXADECIMAL = 16
RFC4231_CASES = range(1, 8)
RFC4231_LAST_CASE = 7
RFC6234_WHOLE_BYTE_TESTS = (1, 2, 3, 4)
# The values of a base mode case of HPKE that the vectors keep ([RFC9180], Appendix A).
HPKE_SETUP_VALUES = ("info", "pkRm", "skRm", "enc", "shared_secret", "key", "base_nonce", "exporter_secret")
HPKE_ENCRYPTION_VALUES = ("sequence number", "pt", "aad", "nonce", "ct")
HPKE_EXPORT_VALUES = ("exporter_context", "L", "exported_value")
# The section of Appendix A that ends the exported values of a case, for any case.
NEXT_TOP_SECTION = "A."
STREEBOG256_BITS = 256
STREEBOG512_BITS = 512
# The order of the INTEGER values of a parameter set ([RFC7836], Sections 5.1 and 5.2.1).
CANONICAL_PARAMETERS = ("p", "a", "b", "m", "q", "x", "y")
TWISTED_EDWARDS_PARAMETERS = ("p", "a", "b", "e", "d", "m", "q", "x", "y", "u", "v")
# The examples of [RFC7836], Appendix B, taken here: number, number of the next, kind, labels.
RFC7836_EXAMPLES = (
    (1, 2, "hmac 256", {"key": "Key K:", "data": "T:", "mac": "HMAC_GOSTR3411_2012_256 (K, T) value:"}),
    (2, 3, "hmac 512", {"key": "Key K:", "data": "T:", "mac": "HMAC_GOSTR3411_2012_512 (K, T) value:"}),
    (
        7,
        8,
        "vko 256",
        {
            "ukm": "UKM value:",
            "private_key_a": "Private key x of A:",
            "public_key_a": "Public key x*P of A (curve point (X, Y)):",
            "private_key_b": "Private key y of part B:",
            "public_key_b": "Public key y*P of B (curve point (X, Y)):",
            "kek": "KEK_VKO value:",
        },
    ),
    (
        8,
        9,
        "vko 512",
        {
            "ukm": "UKM value:",
            "private_key_a": "Private key x of A:",
            "public_key_a": "Public key x*P of A (curve point (X, Y)):",
            "private_key_b": "Private key y of B:",
            "public_key_b": "Public key y*P of B (curve point (X, Y)):",
            "kek": "KEK_VKO value:",
        },
    ),
    (
        9,
        10,
        "kdf",
        {"key": "K_in key:", "label": "Label:", "seed": "Seed:", "value": "KDF(K_in, label, seed) value:"},
    ),
)
# The steps of the key schedule of [RFC9367], Appendix A.1.2, on the server side, by their labels.
RFC9367_KEY_SCHEDULE = {
    "early_secret": "EarlySecret = HKDF-Extract(Salt: 0^256, IKM: 0^256):",
    "derived": 'HKDF-Expand-Label(EarlySecret, "derived", "", 32):',
    "shared": "ECDHE:",
    "handshake_secret": "HandshakeSecret = HKDF-Extract(Salt: Derived #0, IKM: ECDHE):",
    "transcript_hash": "TH1 = Transcript-Hash(HM1):",
    "traffic_secret": 'HKDF-Expand-Label(HandshakeSecret, "s hs traffic", TH1, 32):',
    "key": 'server_write_key_hs = HKDF-Expand-Label(SHTS, "key", "", 32):',
    "iv": 'server_write_iv_hs = HKDF-Expand-Label(SHTS, "iv", "", 16):',
    "finished_key": 'server_finished_key = HKDF-Expand-Label(SHTS, "finished", "", 32):',
    "finished_transcript_hash": "Transcript-Hash(HMFinished):",
    "finished": "HMAC(server_finished_key,Transcript-Hash(HMFinished)):",
}
# The dumps that follow the key of a record in [RFC9367], Appendix A.1.2, and their names here.
RECORD_LABELS = {
    "seqnum:": "sequence_number",
    "nonce:": "nonce",
    "additional_data:": "associated_data",
    "TLSInnerPlaintext:": "plaintext",
    "TLSCiphertext:": "ciphertext",
}
# In the DER of the certificate: the OBJECT IDENTIFIER of id-tc26-gost-3410-2012-256-paramSetB
# (1.2.643.7.1.2.1.1.2), then the BIT STRING of the key holding an OCTET STRING of 64 bytes, x || y
# little-endian ([RFC9215], Section 4.3).
PARAMSET_B_PUBLIC_KEY = r"06092a8503070102010102.*?0343000440([0-9a-f]{128})"

# Lines of a page break of an RFC in plain text: the footer, the form feed and the header.
# A PrivateKeyInfo of a key on curveSM2 in DER: the ECPrivateKey in it has the private key and, as an
# uncompressed point, the public key ([RFC5915], Section 3; [RFC5958], Section 2).
SM2_PRIVATE_KEY_INFO = r"30.*06082a811ccf5501822d.*0201010420([0-9a-f]{64})a144034200(04[0-9a-f]{128})"
# How many cases of a key generation file of the ACVP server are kept.
ACVP_CASES = 3
PAGE_BREAK = re.compile(r"\n[^\n]*\[Page \d+\]\n\x0c?\n?(?:RFC \d+|Internet-Draft)[^\n]*\n", re.MULTILINE)


class SourceError(Exception):
    """A document is not the text its vectors are taken from."""


def without_page_breaks(text: str) -> str:
    return PAGE_BREAK.sub("\n", text)


def section(text: str, heading: str, next_heading: str) -> str:
    """The text from a heading at the start of a line to the next heading named."""
    start = re.search(rf"^{re.escape(heading)}", text, re.MULTILINE)
    if start is None:
        raise SourceError(f"no heading {heading!r}")
    end = re.search(rf"^{re.escape(next_heading)}", text[start.end() :], re.MULTILINE)
    if end is None:
        raise SourceError(f"no heading {next_heading!r} after {heading!r}")
    return text[start.start() : start.end() + end.start()]


def hex_digits(text: str) -> str:
    return "".join(re.findall(r"[0-9a-fA-F]+", text)).lower()


def octets(raw: str, where: str) -> str:
    """The bytes of a value of RFC 5869, `0x...` over lines and `(N octets)` at its end."""
    length = re.search(r"\((\d+) octets\)", raw)
    if length is None:
        raise SourceError(f"{where}: no length")
    digits = hex_digits(raw[: length.start()].replace("0x", " "))
    if len(digits) != HEX_DIGITS_PER_BYTE * int(length.group(1)):
        raise SourceError(f"{where}: {len(digits)} digits for {length.group(1)} octets")
    return digits


def hexdump(text: str, label: str) -> str:
    """The bytes of a labelled dump of RFC 8439: lines of an offset and up to 16 bytes."""
    start = re.search(rf"^\s*{re.escape(label)}:\s*$", text, re.MULTILINE)
    if start is None:
        raise SourceError(f"no dump {label!r}")
    digits = []
    for line in text[start.end() :].lstrip("\n").splitlines():
        row = re.match(r"^\s*\d{3}\s+((?:[0-9a-f]{2} ){0,15}[0-9a-f]{2})", line)
        if row is None:
            break
        digits.append(row.group(1).replace(" ", ""))
    if not digits:
        raise SourceError(f"an empty dump {label!r}")
    return "".join(digits)


def named_values(text: str, names: tuple[str, ...]) -> dict[str, str]:
    """Values of RFC 9180, Appendix A: `name: hex` with the hex running on over lines."""
    pattern = "|".join(re.escape(name) for name in names)
    values = {}
    for match in re.finditer(rf"^\s*({pattern}):((?:\s*[0-9a-f]+\s*?\n)+)", text, re.MULTILINE):
        values.setdefault(match.group(1), hex_digits(match.group(2)))
    missing = [name for name in names if name not in values]
    if missing:
        raise SourceError(f"no value of {', '.join(missing)}")
    return values


def rfc5869(text: str) -> list[dict[str, Any]]:
    cases = []
    for number in (1, 2, 3):
        body = section(text, f"A.{number}.  Test Case {number}", f"A.{number + 1}.")
        fields = {}
        names = "IKM|salt|info|L|PRK|OKM|Hash"
        for match in re.finditer(
            rf"^\s+({names})\s*=\s*(.*?)(?=^\s+(?:{names})\s*=|\Z)", body, re.MULTILINE | re.DOTALL
        ):
            fields[match.group(1)] = match.group(2)
        cases.append(
            {
                "section": f"A.{number}",
                "hash": fields["Hash"].strip(),
                "ikm": octets(fields["IKM"], f"A.{number} IKM"),
                "salt": octets(fields["salt"], f"A.{number} salt"),
                "info": octets(fields["info"], f"A.{number} info"),
                "length": int(fields["L"].split()[0]),
                "prk": octets(fields["PRK"], f"A.{number} PRK"),
                "okm": octets(fields["OKM"], f"A.{number} OKM"),
            }
        )
    return cases


def rfc8439(text: str) -> list[dict[str, Any]]:
    body = section(text, "2.8.2.  Example and Test Vector for AEAD_CHACHA20_POLY1305", "3.  Implementation Advice")
    tag = re.search(r"Tag:\s*\n((?:\s*[0-9a-f]{2}(?::[0-9a-f]{2})*:?\s*\n)+)", body)
    if tag is None:
        raise SourceError("2.8.2: no tag")
    return [
        {
            "section": "2.8.2",
            "key": hexdump(body, "Key"),
            "nonce": hexdump(body, "32-bit fixed-common part") + hexdump(body, "IV"),
            "aad": hexdump(body, "AAD"),
            "plaintext": hexdump(body, "Plaintext"),
            "ciphertext": hexdump(body, "Ciphertext"),
            "tag": hex_digits(tag.group(1)),
        }
    ]


def colon_values(text: str) -> list[tuple[str, str]]:
    """The `name: hex` lines of [RFC9180] and its successors, Appendix A, in order: a value runs on
    over the indented lines of hex after it, across the blank lines of a page break."""
    values: list[tuple[str, str]] = []
    for line in text.splitlines():
        named = re.fullmatch(r"\s*([A-Za-z_][A-Za-z_ ]*): ?([0-9a-f]*)\s*", line)
        if named is not None:
            values.append((named.group(1), named.group(2)))
        elif values and re.fullmatch(r"\s+[0-9a-f]+\s*", line):
            name, value = values[-1]
            values[-1] = (name, value + line.strip())
    return values


def hpke_base_mode(text: str, heading: str, section_number: str) -> dict[str, Any]:
    """A base mode case of [RFC9180], Appendix A, or of [HPKE-PQ], Appendix A: what the recipient
    needs (identifiers, info, its key pair, enc), the shared secret, the context, and the
    encryptions and exported values under it."""
    setup = section(text, heading, f"{section_number}.1.")
    values = dict(reversed(colon_values(setup)))
    if values.get("mode") != "0":
        raise SourceError(f"{section_number}: not base mode")
    case: dict[str, Any] = {"section": section_number}
    for name in ("kem_id", "kdf_id", "aead_id"):
        case[name] = int(values[name])
    for name in HPKE_SETUP_VALUES:
        if name not in values:
            raise SourceError(f"{section_number}: no {name}")
        case[name] = values[name]
    encryptions = section(text, f"{section_number}.1.  Encryptions", f"{section_number}.2.")
    case["encryptions"] = grouped(colon_values(encryptions), "sequence number", HPKE_ENCRYPTION_VALUES)
    exports = section(text, f"{section_number}.2.  Exported Values", NEXT_TOP_SECTION)
    case["exports"] = grouped(colon_values(exports), "exporter_context", HPKE_EXPORT_VALUES)
    return case


def grouped(values: list[tuple[str, str]], first: str, names: tuple[str, ...]) -> list[dict[str, str]]:
    """Consecutive `name: value` lines as groups, each opened by the name `first`."""
    groups: list[dict[str, str]] = []
    for name, value in values:
        if name == first:
            groups.append({})
        if groups and name in names:
            groups[-1][name.replace(" ", "_")] = value
    for group in groups:
        if len(group) != len(names):
            raise SourceError(f"a group of {first} without all of {', '.join(names)}")
    return groups


def rfc9180(text: str) -> list[dict[str, Any]]:
    body = section(text, "A.3.1.  Base Setup Information", "A.3.1.1.")
    names = ("ikmE", "pkEm", "skEm", "ikmR", "pkRm", "skRm", "enc", "shared_secret")
    values = named_values(body, names)
    return [
        {"section": "A.3.1", "kind": "dhkem", "kem": "DHKEM(P-256, HKDF-SHA256)", "kem_id": 16} | values,
        {"kind": "hpke"} | hpke_base_mode(text, "A.5.1.  Base Setup Information", "A.5.1"),
    ]


def hpke_pq(text: str) -> list[dict[str, Any]]:
    return [
        {"kind": "hpke", "kem": "ML-KEM-1024"} | hpke_base_mode(text, "A.3.1.  Base Setup Information", "A.3.1"),
        {"kind": "hpke", "kem": "X-Wing"} | hpke_base_mode(text, "A.5.1.  Base Setup Information", "A.5.1"),
    ]


def rfc6979(text: str) -> list[dict[str, Any]]:
    body = section(text, "A.2.5.  ECDSA, 256 Bits (Prime Field)", "A.2.6.")
    key = {
        name: hex_digits(re.search(rf"^\s*{name} = ([0-9A-F]+)", body, re.MULTILINE).group(1))
        for name in ("x", "Ux", "Uy")
    }
    cases = []
    for message in ("sample", "test"):
        found = re.search(
            rf'With SHA-256, message = "{message}":\s*k = ([0-9A-F]+)\s*r = ([0-9A-F]+)\s*s = ([0-9A-F]+)', body
        )
        if found is None:
            raise SourceError(f"A.2.5: no SHA-256 signature of {message!r}")
        cases.append(
            {
                "section": "A.2.5",
                "curve": "P-256",
                "hash": "SHA-256",
                "private_key": key["x"],
                "public_key": "04" + key["Ux"] + key["Uy"],
                "message": message.encode().hex(),
                "k": hex_digits(found.group(1)),
                "signature": hex_digits(found.group(2)) + hex_digits(found.group(3)),
            }
        )
    return cases


def hex_lines_after(text: str, start: int) -> str:
    """Hex digits from a position to the end of a value: lines of hex digits, each up to its first
    character that is not a hex digit or a space (RFC 4231 writes the text of the bytes after them)."""
    digits = []
    for number, line in enumerate(text[start:].splitlines()):
        if number > 0 and not line.startswith(" " * VALUE_INDENT):
            break
        value = re.match(r"^[\s=]*([0-9a-f ]+?)\s*(?:\(|$)", line)
        if value is None or not value.group(1).strip():
            break
        digits.append(value.group(1).replace(" ", ""))
    return "".join(digits)


def rfc4231(text: str) -> list[dict[str, Any]]:
    cases = []
    for number in RFC4231_CASES:
        heading = f"4.{number + 1}.  Test Case {number}"
        body = section(text, heading, f"4.{number + 2}.  " if number < RFC4231_LAST_CASE else "5.  ")
        if "truncation" in body:
            continue
        fields = {}
        for name in ("Key", "Data", "HMAC-SHA-256", "HMAC-SHA-384"):
            found = re.search(rf"^\s+{re.escape(name)}\s*=?\s", body, re.MULTILINE)
            if found is None:
                raise SourceError(f"{heading}: no {name}")
            fields[name] = hex_lines_after(body, found.end())
        cases.append(
            {
                "section": f"4.{number + 1}",
                "key": fields["Key"],
                "data": fields["Data"],
                "hmac_sha256": fields["HMAC-SHA-256"],
                "hmac_sha384": fields["HMAC-SHA-384"],
            }
        )
    return cases


def c_string_bytes(literal: str) -> bytes:
    """The bytes of C string literals written one after another, with \\xHH escapes."""
    joined = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', literal))
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda match: chr(int(match.group(1), HEXADECIMAL)), joined).encode("latin-1")


def rfc6234(text: str) -> list[dict[str, Any]]:
    defines = {}
    for match in re.finditer(r"^#define (TEST[0-9_a-z]+)\s+((?:.*\\\n)*.*)$", text, re.MULTILINE):
        defines[match.group(1)] = match.group(2)

    def message_of(name: str) -> bytes:
        body = defines[name].replace("\\\n", " ")
        parts = re.findall(r'"(?:[^"\\]|\\.)*"|TEST[0-9_a-z]+', body)
        return b"".join(message_of(part) if part.startswith("TEST") else c_string_bytes(part) for part in parts)

    cases = []
    for hash_name, label in (("SHA256", "SHA-256"), ("SHA384", "SHA-384")):
        start = re.search(rf'\{{ "{hash_name}", {hash_name}, {hash_name}HashSize,', text)
        if start is None:
            raise SourceError(f"8.4: no table of {hash_name}")
        table = text[start.end() :]
        for number in RFC6234_WHOLE_BYTE_TESTS:
            entry = re.search(
                rf"/\* {number} \*/ \{{ (TEST[0-9_a-z]+), length\(\1\), (\d+), 0, 0,((?:\s*\"[0-9A-F]+\")+)", table
            )
            if entry is None:
                raise SourceError(f"8.4: no test {number} of {hash_name}")
            cases.append(
                {
                    "section": "8.4",
                    "hash": label,
                    "test": number,
                    "message": message_of(entry.group(1)).hex(),
                    "repeat": int(entry.group(2)),
                    "digest": hex_digits(" ".join(re.findall(r'"([0-9A-F]+)"', entry.group(3)))),
                }
            )
    return cases


def labelled_hex(text: str, labels: tuple[str, ...]) -> list[dict[str, str]]:
    """Values of the X-Wing draft, Appendix C: a label at the start of a line, its hex on that line
    and on the indented lines after it, across blank lines; a new case starts at the first label."""
    cases: list[dict[str, str]] = []
    current: dict[str, str] = {}
    label = None
    for line in text.splitlines():
        start = re.match(rf"^({'|'.join(labels)})\b\s*([0-9a-f]*)\s*$", line)
        if start is not None:
            label = start.group(1)
            if label == labels[0] and current:
                cases.append(current)
                current = {}
            current[label] = start.group(2)
        elif label is not None and re.match(r"^\s+[0-9a-f]+\s*$", line):
            current[label] += line.strip()
        elif not line.strip():
            continue
        else:
            label = None
    if current:
        cases.append(current)
    for case in cases:
        missing = [name for name in labels if not case.get(name)]
        if missing:
            raise SourceError(f"a case without {', '.join(missing)}")
    return cases


def xwing(text: str) -> list[dict[str, Any]]:
    body = section(text, "Appendix C.  Test vectors", "Appendix D.")
    cases = labelled_hex(body, ("seed", "sk", "pk", "eseed", "ct", "ss"))
    return [{"section": "Appendix C"} | case for case in cases]


def value_after(text: str, label: str) -> str:
    """Hex digits on the lines that follow a line that is the label, up to the first line that is
    not groups of hex digits (blank lines just after the label are skipped)."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        if line.strip() != label:
            continue
        digits = []
        for following in lines[number + 1 :]:
            if not following.strip() and not digits:
                continue
            if re.fullmatch(r"\s*(?:[0-9A-Fa-f]{2,8}\s*)+", following) is None:
                break
            digits.append(hex_digits(following))
        if digits:
            return "".join(digits)
    raise SourceError(f"no value after {label!r}")


def sm3_draft(text: str) -> list[dict[str, Any]]:
    cases = []
    for heading, next_heading, message_label in (
        ("Appendix A.  Appendix A. Example 1", "Appendix B.", 'The input is "abc", which has ASCII expression:'),
        ("Appendix B.  Appendix A. Example 2", "Appendix C.", "A message of 512 bits:"),
    ):
        body = section(text, heading, next_heading)
        cases.append(
            {
                "section": heading.split("  ")[0].removesuffix("."),
                "message": value_after(body, message_label),
                "digest": value_after(body, "The hash value is:"),
            }
        )
    return cases


def sm2_draft(text: str) -> list[dict[str, Any]]:
    introduction = section(text, "A.1.  General Introduction", "A.2.")
    identity = re.search(r"identity be: (\S+)\.\s", introduction)
    if identity is None:
        raise SourceError("A.1: no identity")
    body = section(text, "A.2.  Digital Signature of over E(Fp)", "A.3.")
    message = re.search(r"The message M to be signed:(.+)$", body, re.MULTILINE)
    if message is None:
        raise SourceError("A.2: no message")
    labels = {
        "p": "A Prime p:",
        "a": "The coefficient a:",
        "b": "The coefficient b:",
        "generator_x": "x-coordinate xG:",
        "generator_y": "y-coordinate yG:",
        "order": "degree n:",
        "private_key": "The private key dA:",
        "public_x": "x-coordinate xA:",
        "public_y": "y-coordinate yA:",
        "z": "ZA:",
        "digest": "hash value e=H256(M):",
        "nonce": "random number k:",
        "r": "r:",
        "s": "s:",
    }
    return [
        {
            "section": "A.2",
            "identifier": identity.group(1).encode().hex(),
            "message": message.group(1).strip().encode().hex(),
        }
        | {name: value_after(body, label) for name, label in labels.items()}
    ]


def rfc8998(text: str) -> list[dict[str, Any]]:
    body = section(text, "A.1.  SM4-GCM Test Vectors", "A.2.")
    fields = {}
    names = {
        "nonce": "Initialization Vector",
        "key": "Key",
        "plaintext": "Plaintext",
        "aad": "Associated Data",
        "ciphertext": "CipherText",
        "tag": "Authentication Tag",
    }
    for name, label in names.items():
        found = re.search(
            rf"^\s+{re.escape(label)}:\s+((?:[0-9A-F]+\s*\n)(?:\s{{20,}}[0-9A-F]+\s*\n)*)", body, re.MULTILINE
        )
        if found is None:
            raise SourceError(f"A.1: no {label}")
        fields[name] = hex_digits(found.group(1))
    return [{"section": "A.1"} | fields]


def value_after_blank_lines(text: str, label: str) -> str:
    """As value_after, for [RFC7836], Appendix B, whose values run on after the blank lines left by
    a page break: blank lines are skipped, and the value ends at the first other line."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        if line.strip() != label:
            continue
        digits = []
        for following in lines[number + 1 :]:
            if not following.strip():
                continue
            if re.fullmatch(r"\s*(?:[0-9A-Fa-f]{2}\s*)+", following) is None:
                break
            digits.append(hex_digits(following))
        if digits:
            return "".join(digits)
    raise SourceError(f"no value after {label!r}")


def equation_value(text: str, name: str) -> str:
    """`name = hex` of [RFC6986] and [RFC7801], the hex running on over indented lines and ending
    with an optional full stop or comma; for `b = X[K_10]...(a) = hex`, the hex after the last `=`."""
    found = re.search(
        rf"^\s*{re.escape(name)} =(?: [^\n=]*=)? ([0-9a-f]+)[.,]?\n((?:\s+[0-9a-f]+[.,]?\n)*)", text, re.MULTILINE
    )
    if found is None:
        raise SourceError(f"no value of {name}")
    return hex_digits(found.group(1) + found.group(2))


@dataclass(frozen=True)
class OffsetDump:
    """A labelled dump of [RFC9058] or [RFC9367]: lines of a hex offset and up to 16 bytes."""

    label: str
    value: str
    side: str | None


OFFSET_LINE = re.compile(r"^\s*([0-9A-F]{4,5}):((?:\s+[0-9A-F]{2})*)\s*$")
SIDE_MARKER = re.compile(r"-{3,}(Server|Client)-{3,}")


def offset_dumps(text: str) -> list[OffsetDump]:
    """Every dump in order, with its label (the last line before it that ends with a colon) and the
    side named by the last marker line `---Server---` or `---Client---` before it. Each offset must
    count the bytes before its line, so that no line of a value is lost."""
    dumps = []
    label = None
    side = None
    digits: list[str] | None = None
    for line in text.splitlines():
        marker = SIDE_MARKER.search(line)
        row = OFFSET_LINE.match(line)
        if row is not None and label is not None:
            if digits is None:
                digits = []
            if int(row.group(1), HEXADECIMAL) * HEX_DIGITS_PER_BYTE != len("".join(digits)):
                raise SourceError(f"dump {label!r}: offset {row.group(1)} after a gap")
            digits.append(row.group(2).replace(" ", "").lower())
            continue
        if not line.strip():
            continue
        if digits is not None:
            dumps.append(OffsetDump(label or "", "".join(digits), side))
            digits = None
            label = None
        if marker is not None:
            side = marker.group(1).lower()
        label = line.strip() if line.strip().endswith(":") else None
    if digits is not None:
        dumps.append(OffsetDump(label or "", "".join(digits), side))
    return dumps


def first_dump(dumps: list[OffsetDump], label: str) -> str:
    for dump in dumps:
        if dump.label == label:
            return dump.value
    raise SourceError(f"no dump {label!r}")


def rfc6986(text: str) -> list[dict[str, Any]]:
    """The messages and hash codes as [RFC6986] prints them: numbers, written from the most
    significant byte. The byte string that is hashed is the message read backwards, and the hash
    code as a byte string is the printed value read backwards ([RFC6986], Section 10)."""
    cases = []
    for example in (1, 2):
        message = equation_value(section(text, f"10.{example}.  Example {example}", f"10.{example}.1."), f"M{example}")
        for subsection, bits in ((1, STREEBOG512_BITS), (2, STREEBOG256_BITS)):
            heading = f"10.{example}.{subsection}.  For Hash Function with {bits}-Bit Hash Code"
            following = f"10.{example}.{subsection + 1}." if subsection == 1 else ("10.2." if example == 1 else "11.")
            body = section(text, heading, following)
            cases.append(
                {
                    "section": f"10.{example}.{subsection}",
                    "bits": bits,
                    "message": message,
                    "digest": equation_value(body, f"H(M{example})"),
                }
            )
    return cases


def rfc7801(text: str) -> list[dict[str, Any]]:
    schedule = section(text, "5.4.  Key Schedule", "5.5.")
    encryption = section(text, "5.5.  Test Encryption", "5.6.")
    return [
        {
            "section": "5.4, 5.5",
            "key": equation_value(schedule, "K"),
            "plaintext": equation_value(encryption, "a"),
            "ciphertext": equation_value(encryption, "b"),
        }
    ]


def rfc9058(text: str) -> list[dict[str, Any]]:
    cases = []
    for number in (1, 2):
        dumps = offset_dumps(
            section(text, f"A.1.{number}.  Example {number}", f"A.1.{number + 1}." if number == 1 else "A.2.")
        )
        cases.append(
            {
                "section": f"A.1.{number}",
                "key": first_dump(dumps, "Encryption key K:"),
                "nonce": first_dump(dumps, "ICN:"),
                "associated_data": first_dump(dumps, "Associated authenticated data A:"),
                "plaintext": first_dump(dumps, "Plaintext P:"),
                "ciphertext": first_dump(dumps, "C:"),
                "tag": first_dump(dumps, "Tag T:"),
            }
        )
    return cases


def parameter_integers(body: str) -> list[str]:
    """The INTEGER values of a parameter set of [RFC7836], Appendix A, in order."""
    values: list[str] = []
    current: list[str] | None = None
    for line in body.splitlines():
        if line.strip() == "INTEGER":
            if current:
                values.append("".join(current))
            current = []
        elif current is not None and re.fullmatch(r"\s*(?:[0-9A-F]{2}\s*)+", line):
            current.append(hex_digits(line))
        elif current is not None and line.strip():
            values.append("".join(current))
            current = None
    if current:
        values.append("".join(current))
    return values


def rfc7836(text: str) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for subsection, next_heading, names in (
        ("A.1.  Canonical Form Parameters", "A.2.", CANONICAL_PARAMETERS),
        ("A.2.  Twisted Edwards Form Parameters", "Appendix B.", TWISTED_EDWARDS_PARAMETERS),
    ):
        body = section(text, subsection, next_heading)
        for found in re.finditer(r"Parameter set: (\S+)(.*?)(?=Parameter set:|\Z)", body, re.DOTALL):
            values = parameter_integers(found.group(2))
            if len(values) != len(names):
                raise SourceError(f"{found.group(1)}: {len(values)} integers, not {len(names)}")
            cases.append(
                {
                    "section": subsection.split("  ")[0].removesuffix("."),
                    "kind": "parameter set",
                    "name": found.group(1),
                }
                | dict(zip(names, values, strict=True))
            )
    examples = section(text, "Appendix B.  Test Examples", "Appendix C.")
    for number, next_number, kind, labels in RFC7836_EXAMPLES:
        body = section(examples, f"   {number})", f"   {next_number})")
        cases.append(
            {"section": f"B, example {number}", "kind": kind}
            | {name: value_after_blank_lines(body, label) for name, label in labels.items()}
        )
    return cases


def rfc7091(text: str) -> list[dict[str, Any]]:
    """The example of [RFC7091], Section 7: each number in its hexadecimal form."""
    values = {}
    for name in ("p", "a", "b", "m", "q", "x_p", "y_p", "d", "x_q", "y_q", "e", "k", "r", "s"):
        found = re.search(rf"^\s*{re.escape(name)} = 0x([0-9A-F]+)((?:\\\\\n\s*[0-9A-F]+)*)\s*$", text, re.MULTILINE)
        if found is None:
            raise SourceError(f"7: no hexadecimal value of {name}")
        values[name] = hex_digits(found.group(1) + found.group(2).replace("\\", ""))
    return [{"section": "7"} | values]


def rfc9367(text: str) -> list[dict[str, Any]]:
    """Example 1 of [RFC9367], Appendix A.1 (TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S, ECDHE on
    GC512C, server signature gostr34102012_256b). The key of TLSTREE for a record is that of the
    side named by the marker line before the record: two labels of the example name the other
    side's key, and its values are those of the marker's side."""
    body = section(text, "A.1.2.  Test Examples", "A.2.  Example 2")
    dumps = offset_dumps(body)
    cases: list[dict[str, Any]] = []
    for private, peer, own in (("d_C^res:", "Q_S^res:", "Q_C^res:"), ("d_S^res:", "Q_C^res:", "Q_S^res:")):
        cases.append(
            {
                "section": "A.1.2",
                "kind": "ecdhe",
                "curve": "id-tc26-gost-3410-2012-512-paramSetC",
                "private_key": first_dump(dumps, private),
                "public_key": first_dump(dumps, own),
                "peer_public_key": first_dump(dumps, peer),
                "shared": first_dump(dumps, "ECDHE:"),
            }
        )
    cases.append(
        {"section": "A.1.2", "kind": "key schedule"}
        | {name: first_dump(dumps, label) for name, label in RFC9367_KEY_SCHEDULE.items()}
    )
    keys = {}
    for dump in dumps:
        named = re.match(r"(\w+_write_key_(?:hs|ap)) = HKDF-Expand-Label", dump.label)
        if named is not None:
            keys[named.group(1)] = dump.value
    for position, dump in enumerate(dumps):
        tree = re.fullmatch(r"\w+_record_write_key = TLSTREE\(\w+_write_key_(hs|ap), (\d+)\):", dump.label)
        if tree is None:
            continue
        root = f"{dump.side}_write_key_{tree.group(1)}"
        cases.append(
            {
                "section": "A.1.2",
                "kind": "tlstree",
                "root": root,
                "root_key": keys[root],
                "index": int(tree.group(2)),
                "key": dump.value,
            }
        )
        record = {
            following.label: following.value for following in dumps[position + 1 : position + len(RECORD_LABELS) + 1]
        }
        if set(record) == set(RECORD_LABELS):
            cases.append(
                {"section": "A.1.2", "kind": "record", "key": dump.value}
                | {name: record[label] for label, name in RECORD_LABELS.items()}
            )
    certificate = re.search(r"ASN\.1Cert:\s*\n\s*length:\s*\w+\s*\n\s*vector:((?:[ \t]+[0-9A-F]+\n)+)", body)
    if certificate is None:
        raise SourceError("A.1.2: no certificate")
    public_key = re.search(PARAMSET_B_PUBLIC_KEY, hex_digits(certificate.group(1)))
    if public_key is None:
        raise SourceError("A.1.2: no public key of paramSetB in the certificate")
    cases.append(
        {
            "section": "A.1.2",
            "kind": "certificate verify",
            "curve": "id-tc26-gost-3410-2012-256-paramSetB",
            "public_key": public_key.group(1),
            "transcript_hash": first_dump(dumps, "Transcript-Hash(HMCertificateVerify):"),
            "signature": first_dump(dumps, "sgn:"),
        }
    )
    return cases


# [RFC9383], Appendix C: the two ciphersuites that format.md, Section 8.6, uses.
SPAKE2PLUS_CONTEXTS = (
    "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors",
    "SPAKE2+-P384-SHA512-HKDF-SHA512-HMAC-SHA512 Test Vectors",
)
SPAKE2PLUS_VALUES = {
    "w0": "w0",
    "w1": "w1",
    "L": "L",
    "x": "x",
    "shareP": "share_p",
    "y": "y",
    "shareV": "share_v",
    "Z": "Z",
    "V": "V",
    "TT": "TT",
    "K_main": "K_main",
    "K_confirmP": "K_confirmP",
    "K_confirmV": "K_confirmV",
    "HMAC(K_confirmP, shareV)": "confirm_p",
    "HMAC(K_confirmV, shareP)": "confirm_v",
    "K_shared": "K_shared",
}


def rfc9383(text: str) -> list[dict[str, Any]]:
    """[RFC9383], Appendix C: `name = 0x...`, the hex running on over lines, after the identities."""
    body = section(text, "Appendix C.  Test Vectors", "Acknowledgements")
    blocks = re.split(r"^\s*\[Context=b'", body, flags=re.MULTILINE)[1:]
    cases = []
    for block in blocks:
        context = re.match(r"(.*?)\s*'\]", block, re.DOTALL)
        if context is None or " ".join(context.group(1).split()) not in SPAKE2PLUS_CONTEXTS:
            continue
        identities = dict(re.findall(r"^\s*\[(idProver|idVerifier)=b'([^']*)'\]", block, re.MULTILINE))
        values = {}
        names = "|".join(re.escape(name) for name in SPAKE2PLUS_VALUES)
        for match in re.finditer(rf"^\s*({names}) = 0x([0-9a-f]+\n(?:\s*[0-9a-f]+\n)*)", block, re.MULTILINE):
            values[SPAKE2PLUS_VALUES[match.group(1)]] = hex_digits(match.group(2))
        missing = [name for name in SPAKE2PLUS_VALUES.values() if name not in values]
        if missing:
            raise SourceError(f"Appendix C: no value of {', '.join(missing)}")
        cases.append(
            {
                "section": "C",
                "ciphersuite": " ".join(context.group(1).split()).removesuffix(" Test Vectors"),
                "context": " ".join(context.group(1).split()).encode().hex(),
                "id_prover": identities["idProver"].encode().hex(),
                "id_verifier": identities["idVerifier"].encode().hex(),
            }
            | values
        )
    if len(cases) != len(SPAKE2PLUS_CONTEXTS):
        raise SourceError(f"Appendix C: {len(cases)} of the ciphersuites")
    return cases


# [RFC8133], Appendix A.2.6: the curve of suite 0x0005. Byte strings are printed as bytes, points
# as the integers of their coordinates.
SESPAKE_BYTE_VALUES = {
    "ID_A:": "id_a",
    "ID_B:": "id_b",
    "PW:": "password",
    "salt:": "salt",
    "F(PW, salt, 2000):": "f",
    "src:": "src",
    "K_B:": "k_b",
    "K_A:": "k_a",
    "MAC_A:": "mac_a",
    "MAC_B:": "mac_b",
}
SESPAKE_POINTS = {
    "Q_ind:": "q_ind",
    "The coordinates of the point Q_PW are:": "q_pw",
    "alpha*P:": "alpha_p",
    "u_1:": "u_1",
    "beta*P:": "beta_p",
    "u_2:": "u_2",
}
SESPAKE_SCALARS = ("alpha", "beta")


def byte_dump_after(lines: list[str], label: str) -> str:
    """The bytes on the lines after a label, `31 32 33 ('123456')` or rows of two-digit hex."""
    for number, line in enumerate(lines):
        if line.strip() != label:
            continue
        digits = []
        for following in lines[number + 1 :]:
            row = re.fullmatch(r"\s*((?:[0-9A-F]{2} ?)+)(?:\s*\(.*\))?\s*", following)
            if row is None:
                break
            digits.append(hex_digits(row.group(1)))
        if digits:
            return "".join(digits)
    raise SourceError(f"A.2.6: no bytes after {label!r}")


def point_after(lines: list[str], label: str) -> dict[str, str]:
    """`X = 0x...` and `Y = 0x...` on the lines after a label, as big-endian hex of the integers."""
    for number, line in enumerate(lines):
        if line.strip() != label:
            continue
        coordinates = {}
        for following in lines[number + 1 : number + 4]:
            found = re.fullmatch(r"\s*([XY]) = 0x([0-9A-F]+)\s*", following)
            if found:
                coordinates[found.group(1).lower()] = found.group(2).lower()
        if set(coordinates) == {"x", "y"}:
            return coordinates
    raise SourceError(f"A.2.6: no point after {label!r}")


def rfc8133(text: str) -> list[dict[str, Any]]:
    body = section(text, "A.2.6.  Curve id-tc26-gost-3410-2012-256-paramSetA", "A.2.7.")
    lines = body.splitlines()
    case: dict[str, Any] = {"section": "A.2.6", "curve": "id-tc26-gost-3410-2012-256-paramSetA"}
    case |= {name: byte_dump_after(lines, label) for label, name in SESPAKE_BYTE_VALUES.items()}
    case |= {name: point_after(lines, label) for label, name in SESPAKE_POINTS.items()}
    for name in SESPAKE_SCALARS:
        found = re.search(rf"^{name}=0x([0-9A-F]+)$", body, re.MULTILINE)
        if found is None:
            raise SourceError(f"A.2.6: no {name}")
        case[name] = found.group(1).lower()
    for name in ("N", "ind"):
        found = re.search(rf"^{name} = (\d+)$", body, re.MULTILINE)
        if found is None:
            raise SourceError(f"A.2.6: no {name}")
        case[name.lower()] = int(found.group(1))
    return [case]


def openssl_sm2_example(text: str) -> list[dict[str, Any]]:
    """The signature example on curveSM2 of GM/T 0003.5-2012, Annex A, from the test of OpenSSL that
    checks it: the standard itself is published only as a picture of its pages."""
    call = re.search(r"/\* the default ID specified in GM/T 0009-2012 \(Sec\. 10\)\.\*/(.*?), 0\)\)\)", text, re.DOTALL)
    if call is None:
        raise SourceError("no signature example on curveSM2")
    values = re.findall(r'"([^"]*)"', call.group(1))
    names = ("private_key", "message", "nonce", "r", "s")
    if len(values) != len(names):
        raise SourceError(f"the signature example has {len(values)} values, not {len(names)}")
    example = dict(zip(names, values, strict=True))
    message = example.pop("message").encode().hex()
    return [{"section": "GM/T 0003.5-2012, Annex A", "message": message} | {k: v.lower() for k, v in example.items()}]


def openssl_sm2_key(text: str) -> list[dict[str, Any]]:
    """The private key on curveSM2, with its public key, that OpenSSL verifies its examples with."""
    # A block in the textual encoding of [RFC7468], whatever its label.
    armour = r"^PrivateKey=(\S+)\n-----[^\n]+-----\n([A-Za-z0-9+/=\n]+)-----"
    block = re.search(armour, text, re.MULTILINE)
    if block is None:
        raise SourceError("no private key")
    key = base64.b64decode(block.group(2)).hex()
    fields = re.fullmatch(SM2_PRIVATE_KEY_INFO, key)
    if fields is None:
        raise SourceError(f"{block.group(1)} is no private key with its public key on curveSM2")
    return [{"section": block.group(1), "private_key": fields.group(1), "public_key": fields.group(2)}]


def acvp_key_generation(parameter_set: str, seed_fields: tuple[str, ...]) -> Callable[[str], list[dict[str, Any]]]:
    """The first cases of a key generation file of the ACVP server for one parameter set; the seed is
    the named fields one after the other."""

    def extract(text: str) -> list[dict[str, Any]]:
        groups = [group for group in json.loads(text)["testGroups"] if group["parameterSet"] == parameter_set]
        cases = [case for group in groups for case in group["tests"]][:ACVP_CASES]
        if len(cases) != ACVP_CASES:
            raise SourceError(f"{parameter_set}: {len(cases)} cases, not {ACVP_CASES}")
        return [
            {
                "section": f"tcId {case['tcId']}",
                "parameter_set": parameter_set,
                "seed": "".join(case[field] for field in seed_fields).lower(),
                "public_key": case["pk"].lower(),
            }
            for case in cases
        ]

    return extract


@dataclass(frozen=True)
class Source:
    name: str
    title: str
    url: str
    sha256: str
    extract: Callable[[str], list[dict[str, Any]]]


OPENSSL_ADDRESS = "https://raw.githubusercontent.com/openssl/openssl/openssl-3.4.0"
SOURCES = (
    Source(
        "rfc5869",
        "RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF)",
        "https://www.rfc-editor.org/rfc/rfc5869.txt",
        "7a40eb3835b35fc947eb12a2ed614db079d43b26e50dbc537c31fba16397089c",
        rfc5869,
    ),
    Source(
        "rfc8439",
        "RFC 8439, ChaCha20 and Poly1305 for IETF Protocols",
        "https://www.rfc-editor.org/rfc/rfc8439.txt",
        "25bef70fbf7a07ff45c2fe4cb7c6ce954eac687413d8610603268b4e4415324c",
        rfc8439,
    ),
    Source(
        "rfc9180",
        "RFC 9180, Hybrid Public Key Encryption",
        "https://www.rfc-editor.org/rfc/rfc9180.txt",
        "f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6",
        rfc9180,
    ),
    Source(
        "hpke_pq",
        "Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE, draft-ietf-hpke-pq-05",
        "https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt",
        "c3afa3981c7e2aacac4912a8b58eca14a92a10c66c4fd4e9ff078195a1ac9c5d",
        hpke_pq,
    ),
    Source(
        "rfc6979",
        "RFC 6979, Deterministic Usage of DSA and ECDSA",
        "https://www.rfc-editor.org/rfc/rfc6979.txt",
        "456e8f17558fdbd206f968b96fc6f1b4a71ea331ab30ad17f711ab3adaa7d701",
        rfc6979,
    ),
    Source(
        "rfc4231",
        "RFC 4231, Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512",
        "https://www.rfc-editor.org/rfc/rfc4231.txt",
        "72178527ce93500e730bc8eb182b857e583096d652b64ece0879c52ba1df973b",
        rfc4231,
    ),
    Source(
        "rfc6234",
        "RFC 6234, US Secure Hash Algorithms (SHA and SHA-based HMAC and HKDF)",
        "https://www.rfc-editor.org/rfc/rfc6234.txt",
        "8f39f02a57bfd1da15634706724a585766e6223f77ecdaf243cad16cd3a1aa1b",
        rfc6234,
    ),
    Source(
        "xwing",
        "X-Wing: general-purpose hybrid post-quantum KEM, draft-connolly-cfrg-xwing-kem-11",
        "https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt",
        "1353f61f0d706199d86b6802eab83cabbb5195b2d99fb35bca20f5e4f83db786",
        xwing,
    ),
    Source(
        "rfc8998",
        "RFC 8998, ShangMi (SM) Cipher Suites for TLS 1.3",
        "https://www.rfc-editor.org/rfc/rfc8998.txt",
        "de2b7d694de1981464dacb6c3e5aaf45583a26e702fe523f25be4fd28eb85d78",
        rfc8998,
    ),
    Source(
        "sm3",
        "SM3 Hash Function, draft-shen-sm3-hash-01 (the examples of GB/T 32905-2016)",
        "https://www.ietf.org/archive/id/draft-shen-sm3-hash-01.txt",
        "5533f7be468c6ecbd3bb6077d78491dbbe1411bb42dededef5ec417e54c6ee5c",
        sm3_draft,
    ),
    Source(
        "sm2",
        "SM2 Digital Signature Algorithm, draft-shen-sm2-ecdsa-02 (the examples of GB/T 32918.2-2016)",
        "https://www.ietf.org/archive/id/draft-shen-sm2-ecdsa-02.txt",
        "f46cbfd74c572e33d3aa73a23777c05ccc2c32f93cc47e8a5875c8e67b2854a7",
        sm2_draft,
    ),
    Source(
        "rfc6986",
        "RFC 6986, GOST R 34.11-2012: Hash Function",
        "https://www.rfc-editor.org/rfc/rfc6986.txt",
        "fd5ea9e36d74743bbc49df7652e82d00aa97195aa40b6594d39ef4f0028e2226",
        rfc6986,
    ),
    Source(
        "rfc7801",
        'RFC 7801, GOST R 34.12-2015: Block Cipher "Kuznyechik"',
        "https://www.rfc-editor.org/rfc/rfc7801.txt",
        "4e78cccae8ba582fa2e316aa8cbbb404ae0355d0a06b76d685482c0a0a842c69",
        rfc7801,
    ),
    Source(
        "rfc9058",
        "RFC 9058, Multilinear Galois Mode (MGM)",
        "https://www.rfc-editor.org/rfc/rfc9058.txt",
        "2bc87e4c0078a6807a31307292e9b940092e0ef38e9c3c6c35f5f1ea5f1b312f",
        rfc9058,
    ),
    Source(
        "rfc7836",
        "RFC 7836, Guidelines on the Cryptographic Algorithms to Accompany the Usage of Standards"
        " GOST R 34.10-2012 and GOST R 34.11-2012",
        "https://www.rfc-editor.org/rfc/rfc7836.txt",
        "f92f3197751c5defd87e54b383d399d27f316761c379403af24efc8471577731",
        rfc7836,
    ),
    Source(
        "rfc7091",
        "RFC 7091, GOST R 34.10-2012: Digital Signature Algorithm",
        "https://www.rfc-editor.org/rfc/rfc7091.txt",
        "559d87823305916db8996dad7bd954c6c8db58cd34df11748f4f0947b01c5758",
        rfc7091,
    ),
    Source(
        "rfc9367",
        "RFC 9367, GOST Cipher Suites for Transport Layer Security (TLS) Protocol Version 1.3",
        "https://www.rfc-editor.org/rfc/rfc9367.txt",
        "fa0540bfed3f47c9bdac1cfc94237d0827d0babe19e1db55d196bb78d260a75b",
        rfc9367,
    ),
    Source(
        "rfc9383",
        "RFC 9383, SPAKE2+, an Augmented Password-Authenticated Key Exchange (PAKE) Protocol",
        "https://www.rfc-editor.org/rfc/rfc9383.txt",
        "f653f50d4ade6f29e3dd2910f5db7ccaf537c217d5815b535a3b551008902638",
        rfc9383,
    ),
    Source(
        "rfc8133",
        "RFC 8133, The Security Evaluated Standardized Password-Authenticated Key Exchange (SESPAKE) Protocol",
        "https://www.rfc-editor.org/rfc/rfc8133.txt",
        "a402ca3afe1c311a8a89a8318c021a458a506308970863a7365f9c47fc09bfde",
        rfc8133,
    ),
    Source(
        "sm2_curve_example",
        "OpenSSL 3.4.0, test/sm2_internal_test.c (the signature example of GM/T 0003.5-2012, Annex A)",
        f"{OPENSSL_ADDRESS}/test/sm2_internal_test.c",
        "0ae5dca5b3784e904fd2f5b138ea1e6b1092d654cb0c9817699e85191663adaa",
        openssl_sm2_example,
    ),
    Source(
        "sm2_curve_key",
        "OpenSSL 3.4.0, test/recipes/30-test_evp_data/evppkey_sm2.txt",
        f"{OPENSSL_ADDRESS}/test/recipes/30-test_evp_data/evppkey_sm2.txt",
        "0f89faa0b5d087c28b65ae937dfc2517d6dad59263b003876b1ac016c54a5457",
        openssl_sm2_key,
    ),
    Source(
        "acvp_mldsa87_key_generation",
        "NIST ACVP server, ML-DSA-keyGen-FIPS204",
        FILES_BY_NAME["ML-DSA-keyGen-FIPS204"].url,
        FILES_BY_NAME["ML-DSA-keyGen-FIPS204"].sha256,
        acvp_key_generation("ML-DSA-87", ("seed",)),
    ),
    Source(
        "acvp_slhdsa_key_generation",
        "NIST ACVP server, SLH-DSA-keyGen-FIPS205",
        FILES_BY_NAME["SLH-DSA-keyGen-FIPS205"].url,
        FILES_BY_NAME["SLH-DSA-keyGen-FIPS205"].sha256,
        acvp_key_generation("SLH-DSA-SHA2-192s", ("skSeed", "skPrf", "pkSeed")),
    ),
)


def fetch(source: Source) -> str:
    with urllib.request.urlopen(source.url, timeout=FETCH_SECONDS) as response:  # noqa: S310
        data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != source.sha256:
        raise SourceError(f"{source.url} has SHA-256 {digest}, not {source.sha256}")
    return without_page_breaks(data.decode("utf-8"))


def file_text(source: Source, text: str) -> str:
    document = {
        "source": source.title,
        "url": source.url,
        "sha256": source.sha256,
        "cases": source.extract(text),
    }
    return json.dumps(document, indent=JSON_INDENT) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if a file differs from what would be written")
    arguments = parser.parse_args(argv)
    failed = False
    for source in SOURCES:
        path = SOURCE_DIRECTORY / f"{source.name}.json"
        try:
            text = file_text(source, fetch(source))
        except (urllib.error.URLError, TimeoutError) as error:
            print(f"source unavailable: {source.url}: {error}; {path.name} not checked")
            continue
        except SourceError as error:
            print(f"error: {error}", file=sys.stderr)
            failed = True
            continue
        if arguments.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                print(f"error: {path.relative_to(ROOT)} differs from {source.url}", file=sys.stderr)
                failed = True
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path.relative_to(ROOT)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
