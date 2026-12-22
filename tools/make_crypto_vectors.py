#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes vectors/crypto/: the cryptographic vectors of the bus, one file for each cipher suite.

Each file holds, with the section of the message format that defines it: ExpandWithLabel (10.1),
the packet keys of each key exchange (10.2), the binder (10.3), RefHash (10.4), signatures over
SignatureContent (3.4), key encapsulation (4.9), sealed packets (9.1, 9.2), and an owner request
with its host response (11.3, 11.4). Every structure is written by tools/cpb_format from the schema
and every algorithm comes from tools/cpb_crypto, checked first by tools/crypto_tests. All inputs are
derived from fixed labels, so the files are written again byte for byte.

A case that a receiver must accept has the result "valid", and one it must refuse "invalid".
Signatures are vectors to verify:
the bytes of a signature made by another implementation are not compared with them.

    python3 tools/make_crypto_vectors.py           writes the files
    python3 tools/make_crypto_vectors.py --check   fails if a file differs from what it would write
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import sys
from collections.abc import Callable, Iterator
from typing import Any

from cpb_crypto import curves, gost, kem, pake, signatures, suites
from cpb_crypto.curves import P256_ORDER, Point, PrimeCurve
from cpb_crypto.suites import CipherSuite
from cpb_device.short_code import CONTEXT_LABEL, SESPAKE_INDEX, SPAKE2PLUS_OF_SUITE
from cpb_format import codec
from cpb_format.schema import ROOT, Schema, load, suite_name

OUTPUT_DIRECTORY = ROOT / "vectors" / "crypto"
VECTOR_SCHEMA = "../crypto-schema.json"
JSON_INDENT = 1
VALID = "valid"
INVALID = "invalid"
MATERIAL_PREFIX = b"CPB crypto vectors: "
# Fixed values of the vectors: the epoch of the group, boot counts and the lengths of inputs.
GROUP_EPOCH = 3
SENDER_BOOT_COUNT = 7
RECEIVER_BOOT_COUNT = 0x01020304
# The boot count of each device of the vectors, as KeyContext names it (format.md, Section 10.2).
BOOT_COUNTS = {"A": SENDER_BOOT_COUNT, "B": RECEIVER_BOOT_COUNT}
CODE_SECRET_LENGTH = 32
LONG_CONTEXT_LENGTH = 300
SAMPLE_VALUE_LENGTH = 40
CONTENT_LENGTHS = (1, 64, 1000)
BITS_PER_BYTE = 8
COORDINATES = 2
X_NOT_BELOW_P = "is p more than x of a point on the curve"
HEXADECIMAL = 16
# The lowest bit of the sequence number that each mask of TLSTREE in suite 0x0005 keeps: C_3, C_2
# and C_1 of TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S ([RFC9367], Section 4.1.2); the key changes
# where a bit at or above one of them changes.
TLSTREE_MASK_LOWEST_BITS = (3, 16, 29)
# The bits of a sequence number the receiver of suite 0x0005 takes, 2^42 - 1 being the last (9.2).
TLSTREE_SUITE_SEQUENCE_BITS = 42
WORD_BITS = 32
# Sequence numbers of the packet vectors: the first two; the last under one key of TLSTREE and the
# first under the next, at each mask; one past 32 bits; and the last of the field (format.md,
# Section 9.2). Suite 0x0005 adds its last allowed, 2^42 - 1.
SEQUENCE_NUMBERS = (
    0,
    1,
    *(number for bit in TLSTREE_MASK_LOWEST_BITS for number in ((1 << bit) - 1, 1 << bit)),
    1 << WORD_BITS,
    (1 << (suites.SEQUENCE_NUMBER_LENGTH * BITS_PER_BYTE)) - 1,
)
LAST_SEQUENCE_NUMBER_OF_TLSTREE_SUITE = (1 << TLSTREE_SUITE_SEQUENCE_BITS) - 1
SHORT_CODE_SUITES = frozenset(
    {suites.SUITE_0X0001, suites.SUITE_0X0002, suites.SUITE_0X0003, suites.SUITE_0X0004, suites.SUITE_0X0005}
)
FIRST_BIT = 0x80
LOW_BIT = 0x01
# The order of a public key that is on no curve of a suite but on one with the same a.
ORDER_OFF_THE_CURVE = 3
# format.md, Section 10.4: each label of RefHash and the length of the value it takes here.
REF_HASH_LABELS = (
    "CPB key reference",
    "CPB session reference",
    "CPB code number",
    "CPB display name",
    "CPB group name",
    "CPB group state",
    "CPB group state certificate",
    "CPB next owner key",
    "CPB request reference",
    "CPB encapsulation reference",
)
EXPAND_LABELS = ("packet key", "packet iv", "key pointer", "response key", "response nonce")
OWNER_REQUEST_LABEL = b"CPB owner request"
HOST_RESPONSE_LABEL = b"CPB host response"
BINDER_LABEL = b"CPB binder"
ENCAPSULATION_REFERENCE_LABEL = b"CPB encapsulation reference"
EMPTY_LIST = b"\x00\x00\x00\x00"
ADMISSION_REQUEST = "AdmissionRequest"
ADMISSION_DISPLAY_NAME = b"Hall sensor"


def material(label: str, length: int) -> bytes:
    """Bytes for an input of the vectors, fixed by its label."""
    return hashlib.shake_256(MATERIAL_PREFIX + label.encode()).digest(length)


def flip(data: bytes, position: int) -> bytes:
    """The bytes with the lowest bit of one byte changed; a negative position counts from the end."""
    index = position % len(data)
    return data[:index] + bytes([data[index] ^ LOW_BIT]) + data[index + 1 :]


def key_curve(scheme: Any) -> tuple[PrimeCurve, Callable[[Point], bytes]] | None:
    """The curve of a signature scheme whose public key is a point, and how the point is written
    (format.md, Sections 4.3, 4.7 and 4.8); None for a scheme of another kind."""
    if scheme is signatures.ECDSA_P256:
        return curves.P256_CURVE, curves.P256_CURVE.encode_uncompressed
    if isinstance(scheme, signatures.Sm2):
        return scheme.curve, scheme.curve.encode_uncompressed
    if isinstance(scheme, gost.GostSignature):
        curve = scheme.parameters.curve
        return curve, curve.encode_little_endian
    return None


def square_root(curve: PrimeCurve, value: int) -> int | None:
    """A square root modulo p, where p is 3 modulo 4, as every curve here has; None if there is none."""
    if curve.p % curves.SQUARE_ROOT_MODULUS != curves.SQUARE_ROOT_REMAINDER:
        raise ValueError(f"{curve.name}: p is not 3 modulo 4")
    root = pow(value, (curve.p + 1) // curves.SQUARE_ROOT_MODULUS, curve.p)
    return root if root * root % curve.p == value % curve.p else None


def points_by_x(curve: PrimeCurve, below: int) -> Iterator[tuple[int, int]]:
    """The points of the curve with x = 0, 1, 2, ... below `below`, one for each x that has one."""
    for x in range(below):
        y = square_root(curve, x * x * x + curve.a * x + curve.b)
        if y is not None:
            yield x, y


def point_with_x_not_below_p(curve: PrimeCurve, encode: Callable[[Point], bytes]) -> bytes:
    """A point of the curve in the subgroup of order q or outside it, but of no small order, written
    with x + p in the place of x: the bytes hold that number, and read modulo p they are the point."""
    room = (1 << (curve.element_length * BITS_PER_BYTE)) - curve.p
    for x, y in points_by_x(curve, room):
        if curve.multiply(curve.cofactor, (x, y)) is not None:
            return encode((x + curve.p, y))
    raise AssertionError(f"{curve.name}: no point has an x below 2^n - p")


def read_modulo_p(curve: PrimeCurve, encoding: bytes, *, little_endian: bool) -> Point:
    """The point a reader takes from the encoding if it reduces x modulo p and checks no range."""
    byte_order = "little" if little_endian else "big"
    body = encoding[-COORDINATES * curve.element_length :]
    x, y = (int.from_bytes(half, byte_order) for half in (body[: len(body) // 2], body[len(body) // 2 :]))
    point = (x % curve.p, y)
    if x < curve.p or not curve.contains(point):
        raise AssertionError(f"{curve.name}: the encoding is not a point whose x is written as x + p")
    return point


def point_of_order_three(curve: PrimeCurve) -> tuple[int, int]:
    """A point (x, y) with 2 * (x, y) = -(x, y) on y^2 = x^3 + a x + b' for some b' other than the b
    of the curve: the slope (3 x^2 + a) / 2y of its doubling squares to 3x, so
    y^2 = ((3 x^2 + a) / 2)^2 / 3x."""
    for x in range(1, curve.p):
        half = (3 * x * x + curve.a) * pow(2, -1, curve.p) % curve.p
        y = square_root(curve, half * half * pow(3 * x, -1, curve.p) % curve.p)
        if y is None or half == 0:
            continue
        if curve.multiply(ORDER_OFF_THE_CURVE, (x, y)) is None and not curve.contains((x, y)):
            return x, y
    raise AssertionError(f"{curve.name}: no point of order 3 with another b")


def digest_of_signed(scheme: Any, point: tuple[int, int], content: bytes) -> int:
    """The number that ECDSA, SM2 or GOST R 34.10-2012 signs for this content under this key."""
    if scheme is signatures.ECDSA_P256:
        return int.from_bytes(hashlib.sha256(content).digest(), "big")
    if isinstance(scheme, signatures.Sm2):
        return scheme.digest_of(point, content)
    return scheme.digest_number(content)


def signature_for_order_three(scheme: Any, curve: PrimeCurve, point: tuple[int, int], content: bytes) -> bytes:
    """A signature (r, s) in which the verification adds a multiple of 3 of the public key to k G:
    where the public key has order 3, the sum is k G, whose x gives r. Found by trying k = 1, 2, ..."""
    order = curve.order
    digest = digest_of_signed(scheme, point, content)
    gost_scheme = isinstance(scheme, gost.GostSignature)
    for nonce in range(1, order):
        made = curve.multiply(nonce, curve.generator)
        if isinstance(scheme, signatures.Sm2):
            # The verification adds s G and (r + s) times the key.
            r, s = (digest + made[0]) % order, nonce
            multiple = (r + s) % order
        elif gost_scheme:
            # The verification adds (s / e) G and (-r / e) times the key.
            r, s = made[0] % order, nonce * digest % order
            multiple = -r * pow(digest, -1, order) % order
        else:
            # The verification adds (e / s) G and (r / s) times the key.
            r, s = made[0] % order, digest * pow(nonce, -1, order) % order
            multiple = r * pow(s, -1, order) % order if s else 0
        if r and s and multiple and multiple % ORDER_OFF_THE_CURVE == 0:
            byte_order = "little" if gost_scheme else "big"
            half = scheme.signature_length // 2
            return r.to_bytes(half, byte_order) + s.to_bytes(half, byte_order)
    raise AssertionError("no signature for a key of order 3")


def verifies_without_key_checks(
    scheme: Any, curve: PrimeCurve, point: tuple[int, int], content: bytes, signature: bytes
) -> bool:
    """The verification of the scheme by the arithmetic of the curve alone: the public key is not
    checked against the curve equation."""
    gost_scheme = isinstance(scheme, gost.GostSignature)
    byte_order = "little" if gost_scheme else "big"
    half = len(signature) // 2
    r, s = int.from_bytes(signature[:half], byte_order), int.from_bytes(signature[half:], byte_order)
    order = curve.order
    digest = digest_of_signed(scheme, point, content)
    if isinstance(scheme, signatures.Sm2):
        first, second = s, (r + s) % order
    elif gost_scheme:
        inverse = pow(digest, -1, order)
        first, second = s * inverse % order, -r * inverse % order
    else:
        inverse = pow(s, -1, order)
        first, second = digest * inverse % order, r * inverse % order
    total = curve.add(curve.multiply(first, curve.generator), curve.multiply(second, point))
    if total is None:
        return False
    found = (digest + total[0]) % order if isinstance(scheme, signatures.Sm2) else total[0] % order
    return found == r


class SuiteVectors:
    """The vectors of one cipher suite."""

    def __init__(self, suite: CipherSuite, schema: Schema) -> None:
        self.suite = suite
        self.schema = schema
        self.context = codec.Context(suite.number)
        self.lengths = suite.lengths
        self.owner_private, self.owner_public = self.signature_key_pair(suite.owner_signature, "owner key, epoch 3")
        _, next_owner_public = self.signature_key_pair(suite.owner_signature, "owner key, epoch 4")
        next_owner_key = self.write("NextOwnerKey", {"cipher_suite": suite.number, "owner_key": next_owner_public})
        self.group = {
            "owner_key": self.owner_public,
            "epoch": GROUP_EPOCH,
            "next_owner_key_hash": suite.ref_hash(b"CPB next owner key", next_owner_key),
        }
        self.devices = {name: self.device(name) for name in ("A", "B")}

    def write(self, type_name: str, value: dict[str, Any]) -> bytes:
        return codec.write(type_name, value, self.context, self.schema)

    def signature_key_pair(self, scheme: Any, label: str) -> tuple[bytes, bytes]:
        return scheme.key_pair(material(f"{suite_name(self.suite.number)} {label}", scheme.seed_length))

    def device(self, name: str) -> dict[str, bytes]:
        private, public = self.signature_key_pair(self.suite.device_signature, f"device {name}")
        seed = material(f"{suite_name(self.suite.number)} session of device {name}", self.suite.kem.seed_length)
        session_private, session_public = self.suite.kem.key_pair(seed)
        return {
            "private_key": private,
            "public_key": public,
            "session_private_key": session_private,
            "session_public_key": session_public,
            "key_ref": self.suite.ref_hash(b"CPB key reference", public),
            "session_ref": self.suite.ref_hash(b"CPB session reference", session_public),
        }

    def label(self, text: str) -> str:
        return f"{suite_name(self.suite.number)} {text}"

    def all(self) -> dict[str, Any]:
        return {
            "cipher_suite": suite_name(self.suite.number),
            "lengths": self.lengths,
            "keys": self.key_forms(),
            "expand_with_label": self.expand_with_label(),
            "ref_hash": self.ref_hashes(),
            "packet_keys": self.packet_keys(),
            "binders": self.binders(),
            "signatures": self.signatures(),
            "key_encapsulation": self.key_encapsulation(),
            "packets": self.packets(),
            "owner_requests": self.owner_requests(),
        } | ({"short_code": self.short_code()} if self.suite.number in SHORT_CODE_SUITES else {})

    def key_forms(self) -> dict[str, Any]:
        """The keys of the vectors: public keys as the format writes them, private keys in the form
        that KEY_FORMS names for the suite (format.md does not define one)."""
        return {
            "private_key_form": KEY_FORMS[self.suite.number],
            "owner_public_key": self.owner_public.hex(),
            "group": {name: value.hex() if isinstance(value, bytes) else value for name, value in self.group.items()},
            "devices": {
                name: {field: value.hex() for field, value in device.items() if field != "private_key"}
                | {"boot_count": BOOT_COUNTS[name]}
                for name, device in self.devices.items()
            },
        }

    def expand_with_label(self) -> list[dict[str, Any]]:
        cases = []
        for number, label in enumerate(EXPAND_LABELS):
            secret = material(self.label(f"secret {number}"), self.lengths["Nh"])
            for context in (b"", material(self.label(f"context {number}"), LONG_CONTEXT_LENGTH)):
                length = self.output_length(label)
                full_label = suites.LABEL_PREFIX + label.encode()
                kdf_label = self.write("KDFLabel", {"length": length, "label": full_label, "context": context})
                cases.append(
                    {
                        "section": "10.1",
                        "secret": secret.hex(),
                        "label": label,
                        "context": context.hex(),
                        "length": length,
                        "kdf_label": kdf_label.hex(),
                        "output": self.suite.expand_with_label(secret, label.encode(), context, length).hex(),
                    }
                )
        return cases

    def output_length(self, label: str) -> int:
        if label in {"packet key", "response key"}:
            return self.lengths["Nk"]
        if label in {"packet iv", "response nonce"}:
            return self.lengths["Nn"]
        return suites.KEY_POINTER_LENGTH

    def ref_hashes(self) -> list[dict[str, Any]]:
        cases = []
        for label in REF_HASH_LABELS:
            value = material(self.label(label), SAMPLE_VALUE_LENGTH)
            ref_input = self.write("RefHashInput", {"label": label.encode(), "value": value})
            cases.append(
                {
                    "section": "10.4",
                    "label": label,
                    "value": value.hex(),
                    "ref_hash_input": ref_input.hex(),
                    "hash": self.suite.ref_hash(label.encode(), value).hex(),
                }
            )
        return cases

    def exchanges(self) -> list[tuple[str, bytes]]:
        """The key exchanges of format.md, Section 10.2, with the third part of ikm of each."""
        exchanges = [
            ("pair", b""),
            ("bootstrapping", material(self.label("code secret"), CODE_SECRET_LENGTH)),
        ]
        if self.suite.number in SHORT_CODE_SUITES:
            exchanges.append(("short_code", bytes.fromhex(self.short_code_run()["K_shared"])))
        return exchanges

    def exchange_encapsulations(self, exchange: str) -> dict[str, tuple[bytes, bytes]]:
        """The secret each session sends in one exchange and the encapsulation that carries it to the
        session of the other device (format.md, Section 10.2)."""
        scheme = self.suite.kem
        other = {"A": "B", "B": "A"}
        encapsulations = {}
        for name in "AB":
            randomness = material(self.label(f"{exchange} encapsulation by {name}"), scheme.randomness_length)
            receiver = self.devices[other[name]]
            secret, encapsulation = scheme.encap(receiver["session_public_key"], randomness)
            if scheme.decap(encapsulation, receiver["session_private_key"]) != secret:
                raise AssertionError(f"{self.label('Decap')} does not undo Encap")
            encapsulations[name] = (secret, encapsulation)
        return encapsulations

    def direction_keys(
        self, exchange: str, third: bytes, encapsulations: dict[str, tuple[bytes, bytes]], sender: str, receiver: str
    ) -> dict[str, Any]:
        references = {
            name: self.suite.ref_hash(ENCAPSULATION_REFERENCE_LABEL, encapsulation)
            for name, (_, encapsulation) in encapsulations.items()
        }
        key_context_fields = {
            "exchange": exchange,
            "cipher_suite": self.suite.number,
            "group": self.group,
            "sender": self.devices[sender]["key_ref"],
            "sender_session": self.devices[sender]["session_ref"],
            "sender_boot_count": BOOT_COUNTS[sender],
            "sender_encapsulation": references[sender],
            "receiver": self.devices[receiver]["key_ref"],
            "receiver_session": self.devices[receiver]["session_ref"],
            "receiver_boot_count": BOOT_COUNTS[receiver],
            "receiver_encapsulation": references[receiver],
        }
        key_context = self.write("KeyContext", key_context_fields)
        secret_of_sender, encapsulation_of_sender = encapsulations[sender]
        secret_of_receiver, encapsulation_of_receiver = encapsulations[receiver]
        input_keying_material = secret_of_sender + secret_of_receiver + third
        keys = self.suite.packet_keys(input_keying_material, key_context)
        return {
            "section": "10.2",
            "exchange": exchange,
            "direction": f"{sender} to {receiver}",
            "encapsulation_of_sender": encapsulation_of_sender.hex(),
            "encapsulation_of_receiver": encapsulation_of_receiver.hex(),
            "secret_of_sender": secret_of_sender.hex(),
            "secret_of_receiver": secret_of_receiver.hex(),
            "third_part": third.hex(),
            "key_context": key_context.hex(),
            "ikm": input_keying_material.hex(),
        } | {name: value.hex() for name, value in keys.items()}

    def packet_keys(self) -> list[dict[str, Any]]:
        cases = []
        for exchange, third in self.exchanges():
            encapsulations = self.exchange_encapsulations(exchange)
            cases.append(self.direction_keys(exchange, third, encapsulations, "A", "B"))
            cases.append(self.direction_keys(exchange, third, encapsulations, "B", "A"))
        return cases

    def short_code_context(self) -> bytes:
        """The encoded ShortCodeContext of format.md, Section 8.6."""
        value = {"label": CONTEXT_LABEL, "cipher_suite": self.suite.number, "group": self.group}
        return self.write("ShortCodeContext", value)

    def scalar(self, label: str, order: int) -> int:
        return int.from_bytes(material(self.label(label), self.lengths["Nh"] * 2), "big") % (order - 1) + 1

    def short_code(self) -> dict[str, Any]:
        """The exchange of the short bootstrapping code (Section 8.6), with the host as device A and
        the new device as device B, and the cases each side refuses."""
        run = self.short_code_run()
        if self.suite.number == SESPAKE_SUITE:
            return {"section": "8.6", "run": run, "refused": self.sespake_refusals(run)}
        return {"section": "8.6", "run": run, "refused": self.spake2plus_refusals(run)}

    @functools.cache  # noqa: B019 - one object for each suite lives as long as the run
    def short_code_run(self) -> dict[str, Any]:
        if self.suite.number == SESPAKE_SUITE:
            return self.sespake_run(SESPAKE_CODE)
        return self.spake2plus_run(SHORT_CODE, SHORT_CODE)

    def short_code_common(self, code: bytes) -> dict[str, Any]:
        salt_length = self.schema.suite_length(self.suite.number, "Ncs") or 0
        return {
            "code": code.decode(),
            "pbkdf_salt": material(self.label("short code salt"), salt_length).hex(),
            "context": self.short_code_context().hex(),
            "host_key_ref": self.devices[HOST]["key_ref"].hex(),
            "new_device_key_ref": self.devices[NEW_DEVICE]["key_ref"].hex(),
        }

    def spake2plus_run(self, code_of_device: bytes, code_of_host: bytes) -> dict[str, Any]:
        """SPAKE2+ ([RFC9383]) as Section 8.6 uses it: the new device registers its code, the host
        is the Prover with the code a person typed, the new device the Verifier with its record."""
        exchange = SPAKE2PLUS_OF_SUITE[self.suite.number]
        common = self.short_code_common(code_of_device)
        salt = bytes.fromhex(common["pbkdf_salt"])
        iterations = self.schema.numbers["min_pbkdf_iterations"]
        w0, w1 = exchange.registration(code_of_device, salt, iterations)
        record = exchange.verifier_record(w1)
        host_w0, host_w1 = exchange.registration(code_of_host, salt, iterations)
        x = self.scalar("SPAKE2+ x", exchange.curve.order)
        y = self.scalar("SPAKE2+ y", exchange.curve.order)
        share_p = exchange.share_p(host_w0, x)
        share_v = exchange.share_v(w0, y)
        verifier = exchange.verifier_values(w0, record, y, share_p)
        prover = exchange.prover_values(host_w0, host_w1, x, share_v)
        identities = (self.short_code_context(), self.devices[HOST]["key_ref"], self.devices[NEW_DEVICE]["key_ref"])
        verifier_keys = exchange.key_schedule(exchange.transcript(*identities, (share_p, share_v), verifier, w0))
        prover_transcript = exchange.transcript(*identities, (share_p, share_v), prover, host_w0)
        prover_keys = exchange.key_schedule(prover_transcript)
        return common | {
            "exchange": exchange.name,
            "code_typed_on_host": code_of_host.decode(),
            "pbkdf_iterations": iterations,
            "w0": exchange.scalar_bytes(w0).hex(),
            "w1": exchange.scalar_bytes(w1).hex(),
            "L": record.hex(),
            "x": exchange.scalar_bytes(x).hex(),
            "y": exchange.scalar_bytes(y).hex(),
            "share_p": share_p.hex(),
            "share_v": share_v.hex(),
            "Z": prover[0].hex(),
            "V": prover[1].hex(),
            "TT": prover_transcript.hex(),
            "K_main": prover_keys.main.hex(),
            "K_confirmP": prover_keys.confirm_p.hex(),
            "K_confirmV": prover_keys.confirm_v.hex(),
            "confirm_v": exchange.confirmation(verifier_keys.confirm_v, share_p).hex(),
            "confirm_p": exchange.confirmation(prover_keys.confirm_p, share_v).hex(),
            "K_shared": prover_keys.shared.hex(),
            "result": VALID if verifier_keys == prover_keys else INVALID,
        }

    def spake2plus_refusals(self, run: dict[str, Any]) -> list[dict[str, Any]]:
        wrong = self.spake2plus_run(SHORT_CODE, OTHER_SHORT_CODE)
        if wrong["result"] != INVALID:
            raise AssertionError("SPAKE2+: another code gave the same keys")
        exchange = SPAKE2PLUS_OF_SUITE[self.suite.number]
        beyond = point_with_x_not_below_p(exchange.curve, exchange.encode)
        self.check_shares_read_modulo_p(exchange, run, beyond)
        w0 = int(run["w0"], HEXADECIMAL)
        return [
            {
                "description": "the host was given another code: the confirmV of the new device does not verify",
                "refused_by": "host",
                "case": {key: wrong[key] for key in ("code", "code_typed_on_host", "share_p", "share_v", "confirm_v")},
                "result": INVALID,
            },
            {
                "description": "shareP is not a point of the curve: the new device refuses it",
                "refused_by": "new device",
                "case": {"share_p": flip(bytes.fromhex(run["share_p"]), -1).hex()},
                "result": INVALID,
            },
            {
                "description": f"x of shareP {X_NOT_BELOW_P}: the new device refuses it",
                "refused_by": "new device",
                "case": {"share_p": beyond.hex()},
                "result": INVALID,
            },
            {
                "description": f"x of shareV {X_NOT_BELOW_P}: the host refuses it",
                "refused_by": "host",
                "case": {"share_v": beyond.hex()},
                "result": INVALID,
            },
            {
                "description": "shareP is w0 * M, so Z is the point at infinity: the new device refuses it",
                "refused_by": "new device",
                "case": {"share_p": exchange.encode(exchange.curve.multiply(w0, exchange.m)).hex()},
                "result": INVALID,
            },
            {
                "description": "shareV is w0 * N, so Z and V are the point at infinity: the host refuses it",
                "refused_by": "host",
                "case": {"share_v": exchange.encode(exchange.curve.multiply(w0, exchange.n)).hex()},
                "result": INVALID,
            },
            {
                "description": "shareV is not a point of the curve: the host refuses it",
                "refused_by": "host",
                "case": {"share_v": flip(bytes.fromhex(run["share_v"]), -1).hex()},
                "result": INVALID,
            },
            {
                "description": "confirmP changed: the new device refuses it and sends nothing under the keys",
                "refused_by": "new device",
                "case": {"confirm_p": flip(bytes.fromhex(run["confirm_p"]), -1).hex()},
                "result": INVALID,
            },
        ]

    @staticmethod
    def check_shares_read_modulo_p(exchange: pake.Spake2Plus, run: dict[str, Any], share: bytes) -> None:
        """Each side goes on with the share if it reads it modulo p, so only the range check refuses it."""
        reduced = exchange.encode(read_modulo_p(exchange.curve, share, little_endian=False))
        w0, w1, x, y = (int(run[name], HEXADECIMAL) for name in ("w0", "w1", "x", "y"))
        exchange.prover_values(w0, w1, x, reduced)
        exchange.verifier_values(w0, bytes.fromhex(run["L"]), y, reduced)

    def sespake_run(self, code_of_host: bytes) -> dict[str, Any]:
        """SESPAKE ([RFC8133]) as Section 8.6 uses it in suite 0x0005: the host is subject A with
        the code a person typed, the new device subject B with Q_PW of its own code."""
        exchange = pake.SESPAKE_GC256A
        common = self.short_code_common(SESPAKE_CODE)
        salt = bytes.fromhex(common["pbkdf_salt"])
        password_point = exchange.password_point(SESPAKE_CODE, salt)
        host_point = exchange.password_point(code_of_host, salt)
        alpha = self.scalar("SESPAKE alpha", exchange.curve.order)
        beta = self.scalar("SESPAKE beta", exchange.curve.order)
        share_a = exchange.share_a(host_point, alpha)
        share_b = exchange.share_b(password_point, beta)
        key_b, _ = exchange.key_of_b(password_point, share_a, beta)
        key_a, _ = exchange.key_of_a(host_point, share_b, alpha)
        host, new_device = self.devices[HOST]["key_ref"], self.devices[NEW_DEVICE]["key_ref"]
        context = self.short_code_context()
        shares = (share_a, share_b)
        return common | {
            "exchange": "SESPAKE id-tc26-gost-3410-2012-256-paramSetA",
            "code_typed_on_host": code_of_host.decode(),
            "pbkdf_iterations": pake.SESPAKE_ITERATIONS,
            "ind": SESPAKE_INDEX.hex(),
            "Q_PW": exchange.encode(password_point).hex(),
            "alpha": alpha.to_bytes(exchange.curve.element_length, "little").hex(),
            "beta": beta.to_bytes(exchange.curve.element_length, "little").hex(),
            "u_1": share_a.hex(),
            "u_2": share_b.hex(),
            "K_A": key_a.hex(),
            "K_B": key_b.hex(),
            "MAC_A": exchange.mac_a(key_a, host, SESPAKE_INDEX, salt, shares, context).hex(),
            "MAC_B": exchange.mac_b(key_b, new_device, SESPAKE_INDEX, salt, shares, context).hex(),
            "K_shared": key_a.hex(),
            "result": VALID if key_a == key_b else INVALID,
        }

    def sespake_refusals(self, run: dict[str, Any]) -> list[dict[str, Any]]:
        exchange = pake.SESPAKE_GC256A
        wrong = self.sespake_run(OTHER_SESPAKE_CODE)
        if wrong["result"] != INVALID:
            raise AssertionError("SESPAKE: another code gave the same key")
        salt = bytes.fromhex(run["pbkdf_salt"])
        password_point = exchange.password_point(SESPAKE_CODE, salt)
        small = self.small_order_point(exchange.curve)
        share_a = exchange.encode(exchange.curve.add(small, exchange.curve.negate(password_point)))
        beta = int.from_bytes(bytes.fromhex(run["beta"]), "little")
        key_b, small_case = exchange.key_of_b(password_point, share_a, beta)
        share_b = exchange.encode(exchange.curve.add(small, password_point))
        alpha = int.from_bytes(bytes.fromhex(run["alpha"]), "little")
        key_a, small_case_of_host = exchange.key_of_a(password_point, share_b, alpha)
        if not (small_case and small_case_of_host):
            raise AssertionError("SESPAKE: the small-order case was not reached")
        beyond = point_with_x_not_below_p(exchange.curve, exchange.encode)
        reduced = exchange.encode(read_modulo_p(exchange.curve, beyond, little_endian=True))
        if exchange.key_of_b(password_point, reduced, beta)[1] or exchange.key_of_a(password_point, reduced, alpha)[1]:
            raise AssertionError("SESPAKE: a side that reads the share modulo p does not go on with it")
        return [
            {
                "description": "the host was given another code: MAC_A does not verify at the new device",
                "refused_by": "new device",
                "case": {key: wrong[key] for key in ("code", "code_typed_on_host", "u_1", "u_2", "MAC_A")},
                "result": INVALID,
            },
            {
                "description": "u_1 is not a point of the curve: the new device refuses it (Step 10)",
                "refused_by": "new device",
                "case": {"u_1": flip(bytes.fromhex(run["u_1"]), 0).hex()},
                "result": INVALID,
            },
            {
                "description": f"x of u_1 {X_NOT_BELOW_P}: the new device refuses it (Step 10)",
                "refused_by": "new device",
                "case": {"u_1": beyond.hex()},
                "result": INVALID,
            },
            {
                "description": "u_1 + Q_PW has small order: the new device takes z_B = 1 and refuses at Step 24",
                "refused_by": "new device",
                "case": {"u_1": share_a.hex(), "K_B": key_b.hex()},
                "result": INVALID,
            },
            {
                "description": "u_2 is not a point of the curve: the host refuses it (Step 15)",
                "refused_by": "host",
                "case": {"u_2": flip(bytes.fromhex(run["u_2"]), 0).hex()},
                "result": INVALID,
            },
            {
                "description": f"x of u_2 {X_NOT_BELOW_P}: the host refuses it (Step 15)",
                "refused_by": "host",
                "case": {"u_2": beyond.hex()},
                "result": INVALID,
            },
            {
                "description": "u_2 - Q_PW has small order: the host takes z_A = 1 and refuses at Step 29",
                "refused_by": "host",
                "case": {"u_2": share_b.hex(), "K_A": key_a.hex()},
                "result": INVALID,
            },
            {
                "description": "MAC_B changed: the host refuses it and sends nothing under the keys",
                "refused_by": "host",
                "case": {"MAC_B": flip(bytes.fromhex(run["MAC_B"]), -1).hex()},
                "result": INVALID,
            },
        ]

    @staticmethod
    def small_order_point(curve: Any) -> Any:
        """A point whose order divides the cofactor: q times a point of the curve."""
        for candidate in range(1, curve.p):
            right = (candidate * candidate * candidate + curve.a * candidate + curve.b) % curve.p
            root = pow(right, (curve.p + 1) // curves.SQUARE_ROOT_MODULUS, curve.p)
            if root * root % curve.p != right:
                continue
            point = curve.multiply(curve.order, (candidate, root))
            if point is not None:
                return point
        raise AssertionError("no point of small order")

    def binders(self) -> list[dict[str, Any]]:
        code_secret = material(self.label("code secret"), CODE_SECRET_LENGTH)
        device = self.devices["B"]
        cases = []
        for boot_count in (0, RECEIVER_BOOT_COUNT):
            binder_input = self.write(
                "BinderInput",
                {
                    "label": BINDER_LABEL,
                    "device_key": device["public_key"],
                    "session_key": device["session_public_key"],
                    "boot_count": boot_count,
                },
            )
            cases.append(
                {
                    "section": "10.3",
                    "code_secret": code_secret.hex(),
                    "device_key": device["public_key"].hex(),
                    "session_key": device["session_public_key"].hex(),
                    "boot_count": boot_count,
                    "binder_input": binder_input.hex(),
                    "binder": self.suite.hmac(code_secret, binder_input).hex(),
                }
            )
        return cases

    def signature_content(self, to_be_signed: bytes, suite_number: int, group: dict[str, Any]) -> bytes:
        return self.write(
            "SignatureContent", {"cipher_suite": suite_number, "group": group, "to_be_signed": to_be_signed}
        )

    def signatures(self) -> list[dict[str, Any]]:
        cases = []
        for signer, scheme, private, public, kind in (
            (
                "device",
                self.suite.device_signature,
                self.devices["A"]["private_key"],
                self.devices["A"]["public_key"],
                "session_announcement",
            ),
            ("owner", self.suite.owner_signature, self.owner_private, self.owner_public, "group_state"),
        ):
            kind_value = self.schema.enum_values(codec.MESSAGE_KIND_TYPE)[kind]
            to_be_signed = bytes([codec.MAJOR_VERSION, codec.MINOR_VERSION, kind_value]) + material(
                self.label(f"{signer} signed bytes"), SAMPLE_VALUE_LENGTH
            )
            content = self.signature_content(to_be_signed, self.suite.number, self.group)
            signature = scheme.sign(private, content)
            other_epoch = dict(self.group, epoch=GROUP_EPOCH + 1)
            other_suite = next(number for number in sorted(suites.SUITES) if number != self.suite.number)
            variants = [
                ("as made", signature, content, VALID),
                ("one bit of the signature changed", flip(signature, -1), content, INVALID),
                (
                    "one bit of to_be_signed changed",
                    signature,
                    self.signature_content(flip(to_be_signed, -1), self.suite.number, self.group),
                    INVALID,
                ),
                (
                    "the label changed (another kind)",
                    signature,
                    self.signature_content(
                        to_be_signed[:2] + bytes([kind_value + 1]) + to_be_signed[3:], self.suite.number, self.group
                    ),
                    INVALID,
                ),
                (
                    "verified over another epoch",
                    signature,
                    self.signature_content(to_be_signed, self.suite.number, other_epoch),
                    INVALID,
                ),
                (
                    "verified over another cipher suite",
                    signature,
                    self.signature_content(to_be_signed, other_suite, self.group),
                    INVALID,
                ),
                ("signature one byte short", signature[:-1], content, INVALID),
                ("signature of zero bytes", bytes(len(signature)), content, INVALID),
            ]
            if self.suite.number == suites.SUITE_0X0001:
                # FIPS 186-5, Section 6.4.2, has no condition on the size of s: (r, n - s) is another
                # valid signature (format.md, Section 3.4).
                variants.append(("s replaced by n - s (format.md, Section 3.4)", high_s(signature), content, VALID))
            keyed = [(description, public, *rest) for description, *rest in variants]
            keyed += self.verification_key_cases(scheme, private, public, content, signature)
            for description, key, candidate, verified_content, result in keyed:
                if scheme.verify(key, verified_content, candidate) != (result == VALID):
                    raise AssertionError(f"{self.label(signer)}: {description} does not verify as {result}")
                cases.append(
                    {
                        "section": "3.4",
                        "signer": signer,
                        "description": description,
                        "public_key": key.hex(),
                        "signature_content": verified_content.hex(),
                        "signature": candidate.hex(),
                        "result": result,
                    }
                )
        return cases

    def verification_key_cases(
        self, scheme: Any, private: bytes, public: bytes, content: bytes, signature: bytes
    ) -> list[tuple[str, bytes, bytes, bytes, str]]:
        """Verification under a public key that is no key of its algorithm, which no check of form
        refuses before Verify: a point off the curve, a coordinate not below p and, on a curve with a
        cofactor, a point outside the subgroup of order q. Verify refuses each."""
        found = key_curve(scheme)
        if found is None:
            return []
        curve, encode = found
        little_endian = isinstance(scheme, gost.GostSignature)
        point = curve.decode_little_endian(public) if little_endian else curve.decode_uncompressed(public)
        cases = [self.off_the_curve_case(scheme, curve, encode, content)]
        room = (1 << (curve.element_length * BITS_PER_BYTE)) - curve.p
        small = next(points_by_x(curve, room), None)
        if small is not None:
            cases.append(
                (
                    "x of the public key is p more than x of a point on the curve",
                    encode((small[0] + curve.p, small[1])),
                    signature,
                    content,
                    INVALID,
                )
            )
        if curve.cofactor != 1:
            cases.append(self.outside_subgroup_case(scheme, curve, private, point, content))
        return cases

    def off_the_curve_case(
        self, scheme: Any, curve: PrimeCurve, encode: Callable[[Point], bytes], content: bytes
    ) -> tuple[str, bytes, bytes, bytes, str]:
        """A public key of order 3 on the curve with the same a and another b, and a signature whose
        multiple of the public key is a multiple of 3: the arithmetic of the curve, which does not
        use b, takes that multiple to the point at infinity, so the signature verifies unless the
        point is checked against the curve equation."""
        point = point_of_order_three(curve)
        signature = signature_for_order_three(scheme, curve, point, content)
        if not verifies_without_key_checks(scheme, curve, point, content, signature):
            raise AssertionError(f"{self.label('off the curve')}: the signature does not verify without the check")
        description = (
            "the public key is a point off the curve, of order 3 on the curve with another b: the signature "
            "verifies unless the curve equation is checked"
        )
        return (
            description,
            encode(point),
            signature,
            content,
            INVALID,
        )

    def outside_subgroup_case(
        self, scheme: gost.GostSignature, curve: PrimeCurve, private: bytes, point: tuple[int, int], content: bytes
    ) -> tuple[str, bytes, bytes, bytes, str]:
        """The public key plus a point T of small order, with a signature whose u2 of [RFC7091],
        Section 6.2, is a multiple of the order of T: without the check of the subgroup, u2 * T
        vanishes and the signature verifies under that key."""
        torsion = next(
            torsion
            for torsion in (curve.multiply(curve.order, candidate) for candidate in points_by_x(curve, curve.p))
            if torsion is not None
        )
        torsion_order = next(order for order in range(1, curve.cofactor + 1) if curve.multiply(order, torsion) is None)
        outside = curve.add(point, torsion)
        digest = scheme.digest_number(content)
        length = scheme.parameters.length
        for nonce in range(1, curve.order):
            signature = scheme.sign_with_nonce(private, content, nonce)
            r = int.from_bytes(signature[:length], "little")
            s = int.from_bytes(signature[length:], "little")
            if (-r * pow(digest, -1, curve.order)) % curve.order % torsion_order == 0:
                break
        if not scheme.verify_number(outside, digest, r, s):
            raise AssertionError(
                f"{self.label('outside the subgroup')}: the signature does not verify without the check"
            )
        return (
            f"the public key is a point outside the subgroup of order q (plus a point of order {torsion_order})",
            curve.encode_little_endian(outside),
            signature,
            content,
            INVALID,
        )

    def key_encapsulation(self) -> list[dict[str, Any]]:
        scheme = self.suite.kem
        device = self.devices["B"]
        cases = []
        for number in range(2):
            randomness = material(self.label(f"encapsulation randomness {number}"), scheme.randomness_length)
            secret, encapsulation = scheme.encap(device["session_public_key"], randomness)
            if scheme.decap(encapsulation, device["session_private_key"]) != secret:
                raise AssertionError(f"{self.label('Decap')} does not undo Encap")
            cases.append(self.encapsulation_case("as made", encapsulation, secret.hex(), VALID))
        if isinstance(scheme, kem.Dhkem):
            # The last byte is of the y coordinate: the encoding stays one of a point.
            refused = [("a point not on the curve", flip(encapsulation, -1))]
            if encapsulation[:1] == bytes([curves.UNCOMPRESSED_POINT]) and len(encapsulation) % 2 == 1:
                refused.append(("an uncompressed point whose first byte is not 0x04", flip(encapsulation, 0)))
            for description, changed in refused:
                if scheme.decap(changed, device["session_private_key"]) is not None:
                    raise AssertionError(f"{self.label('Decap')} took {description}")
                cases.append(self.encapsulation_case(description, changed, None, INVALID))
        else:
            changed = flip(encapsulation, 0)
            rejected = scheme.decap(changed, device["session_private_key"])
            cases.append(
                self.encapsulation_case(
                    "one bit changed: implicit rejection gives another secret", changed, rejected.hex(), VALID
                )
            )
        cases.append(self.encapsulation_case("one byte short", encapsulation[:-1], None, INVALID))
        small = self.small_order_encoding()
        if small is not None:
            if scheme.decap(small, device["session_private_key"]) is not None:
                raise AssertionError(f"{self.label('Decap')} took a point of small order")
            cases.append(self.encapsulation_case(SMALL_ORDER_DESCRIPTION, small, None, INVALID))
        beyond = self.encoding_with_x_not_below_p()
        if beyond is not None:
            if scheme.decap(beyond, device["session_private_key"]) is not None:
                raise AssertionError(f"{self.label('Decap')} took a point whose x is not below p")
            cases.append(self.encapsulation_case(f"x of the point {X_NOT_BELOW_P}", beyond, None, INVALID))
        if isinstance(scheme, kem.XWing):
            cases.extend(self.x25519_part_cases(encapsulation))
        cases.extend(self.public_key_cases())
        return cases

    def x25519_part_cases(self, encapsulation: bytes) -> list[dict[str, Any]]:
        """X-Wing takes the X25519 part of an encapsulation as RFC 7748 does, with no check: a point
        of small order, u = 0, gives an X25519 result of all zeros, and a u with its top bit set is
        read with that bit masked; each goes into the combiner, and Decap gives a shared secret
        ([XWING], Sections 5.3 and 5.4; [RFC7748], Section 5)."""
        device = self.devices["B"]
        mlkem_part, x25519_part = encapsulation[: -kem.X25519_LENGTH], encapsulation[-kem.X25519_LENGTH :]
        top_bit_set = x25519_part[:-1] + bytes([x25519_part[-1] | FIRST_BIT])
        cases = []
        for description, changed in (
            ("the X25519 part is u = 0, a point of small order: X25519 gives all zeros", bytes(kem.X25519_LENGTH)),
            ("the top bit of u in the X25519 part set: RFC 7748 masks it", top_bit_set),
        ):
            candidate = mlkem_part + changed
            secret = self.suite.kem.decap(candidate, device["session_private_key"])
            if secret is None:
                raise AssertionError(f"{self.label('Decap')} refused {description}")
            cases.append(self.encapsulation_case(description, candidate, secret.hex(), VALID))
        return cases

    def small_order_encoding(self) -> bytes | None:
        """On a curve with a cofactor, a point of small order: on the curve, but (h * d) * Q is the
        point at infinity for every d, so Encap and Decap fail (format.md, Section 4.7)."""
        scheme = self.suite.kem
        if not isinstance(scheme, kem.Dhkem) or not isinstance(scheme.group, kem.WeierstrassGroup):
            return None
        curve = scheme.group.curve
        if curve.cofactor == 1:
            return None
        return scheme.group.encode(self.small_order_point(curve))

    def encoding_with_x_not_below_p(self) -> bytes | None:
        """In a suite whose keys are points, the encoding of a point with x + p in the place of x
        (format.md, Sections 4.3, 4.7 and 4.8). A reader that takes x modulo p gets a point with which
        Encap and Decap give a secret, so only the range check refuses it."""
        if not isinstance(self.suite.kem, kem.Dhkem):
            return None
        group = self.suite.kem.group
        if not isinstance(group, kem.WeierstrassGroup):
            group = kem.P256_OWN_ARITHMETIC
        encoding = point_with_x_not_below_p(group.curve, group.encode)
        reduced = read_modulo_p(group.curve, encoding, little_endian=group.little_endian)
        # Raises KemError if the point read modulo p gives no secret.
        group.shared_value(self.devices["B"]["session_private_key"], group.encode(reduced))
        return encoding

    def encapsulation_case(
        self, description: str, encapsulation: bytes, secret: str | None, result: str
    ) -> dict[str, Any]:
        device = self.devices["B"]
        return {
            "section": "4.9",
            "operation": "Decap",
            "description": description,
            "private_key": device["session_private_key"].hex(),
            "public_key": device["session_public_key"].hex(),
            "encapsulation": encapsulation.hex(),
            "shared_secret": secret,
            "result": result,
        }

    def public_key_cases(self) -> list[dict[str, Any]]:
        """Public keys that Encap must refuse (format.md, Section 4.9)."""
        public = self.devices["B"]["session_public_key"]
        if isinstance(self.suite.kem, kem.Dhkem):
            refused = [("a point not on the curve", flip(public, -1))]
            small = self.small_order_encoding()
            if small is not None:
                refused.append((SMALL_ORDER_DESCRIPTION, small))
            beyond = self.encoding_with_x_not_below_p()
            if beyond is not None:
                refused.append((f"x of the point {X_NOT_BELOW_P}", beyond))
        else:
            # The first coefficient of the ML-KEM key set to 4095, above q = 3329 ([FIPS203], Section 7.2).
            refused = [
                (
                    "an ML-KEM coefficient not below q",
                    MLKEM_COEFFICIENT_ABOVE_Q + public[len(MLKEM_COEFFICIENT_ABOVE_Q) :],
                )
            ]
        cases = []
        for description, candidate in refused:
            randomness = material(self.label("encapsulation randomness 0"), self.suite.kem.randomness_length)
            try:
                self.suite.kem.encap(candidate, randomness)
            except kem.KemError:
                pass
            else:
                raise AssertionError(f"{self.label('Encap')} took {description}")
            cases.append(
                {
                    "section": "4.9",
                    "operation": "Encap",
                    "description": description,
                    "public_key": candidate.hex(),
                    "result": INVALID,
                }
            )
        return cases

    def packets(self) -> list[dict[str, Any]]:
        keys = self.direction_keys("pair", b"", self.exchange_encapsulations("pair"), "A", "B")
        key, iv, key_pointer = bytes.fromhex(keys["key"]), bytes.fromhex(keys["iv"]), bytes.fromhex(keys["key_pointer"])
        aead = self.suite.packet_aead
        cases = []
        numbers = SEQUENCE_NUMBERS
        if self.suite.number == suites.SUITE_0X0005:
            numbers = tuple(sorted((*SEQUENCE_NUMBERS, LAST_SEQUENCE_NUMBER_OF_TLSTREE_SUITE)))
        for position, sequence_number in enumerate(numbers):
            content = material(
                self.label(f"packet content {position}"), CONTENT_LENGTHS[position % len(CONTENT_LENGTHS)]
            )
            header = self.write(
                "PacketHeader",
                {
                    "major_version": codec.MAJOR_VERSION,
                    "minor_version": codec.MINOR_VERSION,
                    "kind": "packet",
                    "key_pointer": key_pointer,
                    "sequence_number": sequence_number,
                },
            )
            sealed = aead.seal(key, iv, sequence_number, header, content)
            base = {
                "section": "9.2",
                "key": key.hex(),
                "iv": iv.hex(),
                "sequence_number": sequence_number,
                "nonce": aead.nonce(iv, sequence_number).hex(),
                "record_key": aead.key(key, sequence_number).hex(),
            }
            cases.append(
                base
                | {
                    "description": "as sealed",
                    "packet": (header + sealed).hex(),
                    "content": content.hex(),
                    "result": VALID,
                }
            )
            if position == 0:
                for description, packet in (
                    ("one bit of the tag changed", header + flip(sealed, -1)),
                    ("one bit of the ciphertext changed", header + flip(sealed, 0)),
                    (
                        "one bit of the header changed",
                        flip(header, len(header) - 1 - suites.SEQUENCE_NUMBER_LENGTH) + sealed,
                    ),
                    ("the tag cut short", header + sealed[:-1]),
                ):
                    cases.append(
                        base | {"description": description, "packet": packet.hex(), "content": None, "result": INVALID}
                    )
        for case in cases:
            packet = bytes.fromhex(case["packet"])
            opened = aead.open(key, iv, case["sequence_number"], packet[: len(header)], packet[len(header) :])
            if (opened is not None) != (case["result"] == VALID):
                raise AssertionError(f"{self.label('packet')}: {case['description']}")
        return cases

    def owner_requests(self) -> list[dict[str, Any]]:
        recipient = self.devices["B"]
        info = self.write(
            "OwnerRequestInfo",
            {
                "label": OWNER_REQUEST_LABEL,
                "cipher_suite": self.suite.number,
                "group": self.group,
                "recipient": recipient["key_ref"],
                "recipient_session": recipient["session_ref"],
            },
        )
        hpke = self.suite.hpke
        cases = []
        for number, with_authorization in enumerate((False, True)):
            randomness = material(self.label(f"owner request randomness {number}"), self.suite.kem.randomness_length)
            enc, sender = hpke.setup_base_sender(recipient["session_public_key"], info, randomness)
            messages = self.authorization(enc) if with_authorization else b""
            content = self.write("OwnerRequestContent", {"messages": messages})
            placeholder = bytes(len(content) + self.lengths["Nt"])
            fields = {
                "recipient": recipient["key_ref"],
                "recipient_session": recipient["session_ref"],
                "enc": enc,
                "ciphertext": placeholder,
            }
            unsealed = self.write("OwnerRequest", fields)
            aad = unsealed[: len(unsealed) - len(placeholder)]
            ciphertext = sender.seal(aad, content)
            request = aad + ciphertext
            response = self.host_response(enc, info, aad, ciphertext, number)
            cases.append(
                {
                    "section": "11.3",
                    "description": "with an owner request authorization" if with_authorization else "with no message",
                    "recipient_private_key": recipient["session_private_key"].hex(),
                    "recipient_public_key": recipient["session_public_key"].hex(),
                    "owner_request_info": info.hex(),
                    "owner_request": request.hex(),
                    "aad": aad.hex(),
                    "enc": enc.hex(),
                    "content": content.hex(),
                    "host_response": response,
                    "result": VALID,
                }
            )
        first = bytes.fromhex(cases[0]["owner_request"])
        aad_length = len(bytes.fromhex(cases[0]["aad"]))
        for description, changed in (
            ("one bit of the ciphertext changed", flip(first, -1)),
            ("one bit of recipient changed (associated data)", flip(first, codec.HEADER_LENGTH)),
        ):
            cases.append(
                {
                    "section": "11.3",
                    "description": description,
                    "recipient_private_key": recipient["session_private_key"].hex(),
                    "recipient_public_key": recipient["session_public_key"].hex(),
                    "owner_request_info": info.hex(),
                    "owner_request": changed.hex(),
                    "aad": changed[:aad_length].hex(),
                    "enc": cases[0]["enc"],
                    "content": None,
                    "host_response": None,
                    "result": INVALID,
                }
            )
        return cases

    def authorization(self, enc: bytes) -> bytes:
        recipient = self.devices["B"]
        fields = {
            "recipient": recipient["key_ref"],
            "recipient_session": recipient["session_ref"],
            "request_ref": self.suite.ref_hash(b"CPB request reference", enc),
            "owner_signature": bytes(self.lengths["Nso"]),
        }
        unsigned = self.write("OwnerRequestAuthorization", fields)
        to_be_signed = unsigned[: len(unsigned) - self.lengths["Nso"]]
        signature = self.suite.owner_signature.sign(
            self.owner_private, self.signature_content(to_be_signed, self.suite.number, self.group)
        )
        return to_be_signed + signature

    def host_response(self, enc: bytes, info: bytes, aad: bytes, ciphertext: bytes, number: int) -> dict[str, Any]:
        """format.md, Section 11.4, from the recipient's side."""
        recipient = self.devices["B"]
        receiver = self.suite.hpke.setup_base_receiver(enc, recipient["session_private_key"], info)
        receiver.open(aad, ciphertext)
        nonce_length = self.lengths["Nr"]
        secret = receiver.export(HOST_RESPONSE_LABEL, nonce_length)
        response_nonce = material(self.label(f"response nonce {number}"), nonce_length)
        prk = self.suite.hkdf_extract(enc + response_nonce, secret)
        key = self.suite.expand_with_label(prk, b"response key", b"", self.lengths["Nk"])
        nonce = self.suite.expand_with_label(prk, b"response nonce", b"", self.lengths["Nn"])
        request_ref = self.suite.ref_hash(b"CPB request reference", enc)
        admissions = self.admission_requests() if number else []
        values = [codec.decode(ADMISSION_REQUEST, data, self.context, self.schema) for data, _, _ in admissions]
        content = self.write("HostResponseContent", {"admission_requests": values})
        placeholder = bytes(len(content) + self.lengths["Nt"])
        unsealed = self.write(
            "HostResponse", {"request_ref": request_ref, "response_nonce": response_nonce, "ciphertext": placeholder}
        )
        response_aad = unsealed[: len(unsealed) - len(placeholder)]
        sealed = self.suite.aead.seal(key, nonce, response_aad, content)
        return {
            "section": "11.4",
            "secret": secret.hex(),
            "response_nonce": response_nonce.hex(),
            "prk": prk.hex(),
            "key": key.hex(),
            "nonce": nonce.hex(),
            "aad": response_aad.hex(),
            "content": content.hex(),
            "admission_requests": [
                {"description": description, "admission_request": data.hex(), "taken": taken}
                for data, taken, description in admissions
            ],
            "host_response": (response_aad + sealed).hex(),
        }

    def admission_requests(self) -> list[tuple[bytes, bool, str]]:
        """The admission requests of a host response, each with whether the tool takes it: only one
        whose `cipher_suite` and `group` are those of OwnerRequestInfo of its request, whose `host` is
        the `recipient` of the request, and whose `host_signature` verifies with the recipient's key
        (format.md, Section 11.4). The recipient, device B, is the host."""
        host = self.devices["B"]
        signature_length = self.lengths["Nsd"]
        other_group = dict(self.group, epoch=GROUP_EPOCH + 1)
        other_host = self.devices["A"]["key_ref"]
        own = self.suite.number
        variants = [
            ("of the Group and the host of the request, signed by the host", own, self.group, host["key_ref"], False),
            ("of another Group, of the next epoch, signed by the host", own, other_group, host["key_ref"], False),
            (
                "of the Group and the host of the request, host_signature changed",
                own,
                self.group,
                host["key_ref"],
                True,
            ),
            ("naming another device as the host, signed by the host", own, self.group, other_host, False),
        ]
        same_lengths = SUITE_OF_THE_SAME_LENGTHS.get(own)
        if same_lengths is not None:
            # The fields of a message have the lengths of the suite it names: only a suite with the
            # same lengths makes one that differs in the suite alone.
            variants.append(
                ("of another cipher suite, signed by the host", same_lengths, self.group, host["key_ref"], False)
            )
        admissions = []
        for number, (description, cipher_suite, group, named_host, broken) in enumerate(variants):
            taken = (cipher_suite, group, named_host, broken) == (own, self.group, host["key_ref"], False)
            fields = {
                "cipher_suite": cipher_suite,
                "group": group,
                "host": named_host,
                "code_number": material(self.label(f"admission code number {number}"), self.lengths["Nh"]),
                "new_device_key": self.devices["A"]["public_key"],
                "proposed_display_name": ADMISSION_DISPLAY_NAME,
                "host_signature": bytes(signature_length),
            }
            unsigned = self.write(ADMISSION_REQUEST, fields)
            to_be_signed = unsigned[: len(unsigned) - signature_length]
            content = self.signature_content(to_be_signed, cipher_suite, group)
            signature = self.suite.device_signature.sign(host["private_key"], content)
            if broken:
                signature = flip(signature, -1)
            verifies = self.suite.device_signature.verify(
                host["public_key"], self.signature_content(to_be_signed, own, self.group), signature
            )
            named = (cipher_suite, group, named_host) == (own, self.group, host["key_ref"])
            if (named and verifies) != taken:
                raise AssertionError(f"{self.label('admission request')}: {description}")
            admissions.append((to_be_signed + signature, taken, description))
        return admissions


def high_s(signature: bytes) -> bytes:
    """An ECDSA P-256 signature r || s with s replaced by n - s."""
    half = len(signature) // 2
    s = int.from_bytes(signature[half:], "big")
    return signature[:half] + (P256_ORDER - s).to_bytes(half, "big")


# The forms of private keys in these vectors; the message format writes no private key.
KEY_FORMS = {
    suites.SUITE_0X0001: "P-256 scalar, 32 bytes big-endian (SerializePrivateKey of RFC 9180, Section 7.1.2); "
    "ECDSA keys as the same scalar",
    suites.SUITE_0X0002: "X-Wing: the 32-byte seed (draft-connolly-cfrg-xwing-kem-11, Section 5.2)",
    suites.SUITE_0X0003: "X-Wing: the 32-byte seed (draft-connolly-cfrg-xwing-kem-11, Section 5.2)",
    suites.SUITE_0X0004: "ML-KEM-1024: the 64-byte seed d || z (FIPS 203, Algorithm 16; "
    "draft-ietf-hpke-pq-05, Section 3)",
    suites.SUITE_0X0005: "GC256A scalar, 32 bytes little-endian, as RFC 9367, Appendix A, prints private keys",
    suites.SUITE_0X0006: "curveSM2 scalar, 32 bytes big-endian (GB/T 32918.1)",
}
MLKEM_COEFFICIENT_ABOVE_Q = b"\xff\x0f"
# format.md, Section 8.6: the exchange of the short bootstrapping code in each suite that has one.
SESPAKE_SUITE = suites.SUITE_0X0005
# The suites whose lengths are all the same (Section 4.2).
SUITE_OF_THE_SAME_LENGTHS = {suites.SUITE_0X0001: suites.SUITE_0X0006, suites.SUITE_0X0006: suites.SUITE_0X0001}
# A valid code of eight digits, and of eleven in suite 0x0005, and another the host may type.
SHORT_CODE = b"20202021"
OTHER_SHORT_CODE = b"20202022"
SESPAKE_CODE = b"20202021202"
OTHER_SESPAKE_CODE = b"20202021203"
HOST = "A"
NEW_DEVICE = "B"
SMALL_ORDER_DESCRIPTION = "a point of small order: the shared point is the point at infinity"


def file_text(suite: CipherSuite, schema: Schema) -> str:
    document = {"$schema": VECTOR_SCHEMA, "specification_version": schema.version} | SuiteVectors(suite, schema).all()
    return json.dumps(document, indent=JSON_INDENT) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if a file differs from what would be written")
    parser.add_argument("--suite", action="append", type=lambda text: int(text, 0), help="only this cipher suite")
    arguments = parser.parse_args(argv)
    schema = load()
    failed = False
    for number, suite in sorted(suites.SUITES.items()):
        if arguments.suite and number not in arguments.suite:
            continue
        path = OUTPUT_DIRECTORY / f"{suite_name(number)}.json"
        text = file_text(suite, schema)
        if arguments.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                print(
                    f"error: {path.relative_to(ROOT)} differs from what tools/make_crypto_vectors.py writes",
                    file=sys.stderr,
                )
                failed = True
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path.relative_to(ROOT)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
