#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes vectors/sources/: the test vectors that the documents defining the primitives of the cipher
suites print in their text, copied from that text by a program, never by hand.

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

# Lines of a page break of an RFC in plain text: the footer, the form feed and the header.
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


def rfc9180(text: str) -> list[dict[str, Any]]:
    body = section(text, "A.3.1.  Base Setup Information", "A.3.1.1.")
    names = ("ikmE", "pkEm", "skEm", "ikmR", "pkRm", "skRm", "enc", "shared_secret")
    values = named_values(body, names)
    return [{"section": "A.3.1", "kem": "DHKEM(P-256, HKDF-SHA256)", "kem_id": 16} | values]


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


@dataclass(frozen=True)
class Source:
    name: str
    title: str
    url: str
    sha256: str
    extract: Callable[[str], list[dict[str, Any]]]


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
