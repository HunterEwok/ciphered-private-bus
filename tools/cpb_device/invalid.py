# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Keys and encapsulations that the KEM of a suite rejects (format.md, Section 4.9): a session public
key on which `Encap` fails and an encapsulation on which `Decap` fails, each made from a valid one
by changing as little as it takes. ML-KEM fails `Encap` on a public key whose first coefficient is
not below q ([FIPS203], Section 7.2); `Decap` of ML-KEM and of X-Wing rejects no encapsulation of
the right length (implicit rejection), so for those suites there is none."""

from __future__ import annotations

from cpb_crypto.kem import Kem, KemError

# A coefficient of ML-KEM is 12 bits (ByteEncode12): the low byte and the low half of the next.
COEFFICIENT_LOW_BYTE = 0xFF
COEFFICIENT_HIGH_BITS = 0x0F
LAST_BIT_CHANGES = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80)
SEED_BYTE = 0x5A


def first_coefficient_too_large(key: bytes) -> bytes:
    """The key with its first coefficient 4095, which is not below q = 3329."""
    return bytes((COEFFICIENT_LOW_BYTE, key[1] | COEFFICIENT_HIGH_BITS)) + key[2:]


def last_byte_changed(key: bytes, change: int) -> bytes:
    return key[:-1] + bytes((key[-1] ^ change,))


def last_bytes_changed(key: bytes) -> list[bytes]:
    """The key with each bit of its last byte changed: of a point, the encoding stays one of a point."""
    return [last_byte_changed(key, change) for change in LAST_BIT_CHANGES]


def rejected_public_key(kem: Kem, key: bytes, randomness: bytes) -> bytes:
    """A public key on which `Encap` fails, made from `key`."""
    for candidate in [*last_bytes_changed(key), first_coefficient_too_large(key)]:
        try:
            kem.encap(candidate, randomness)
        except KemError:
            return candidate
    raise ValueError("no change of the key makes Encap fail")


def rejected_encapsulation(kem: Kem, encapsulation: bytes) -> bytes | None:
    """An encapsulation on which `Decap` fails under any private key, made from `encapsulation`,
    or None where `Decap` fails on none of the right length."""
    private_key, _ = kem.key_pair(bytes((SEED_BYTE,)) * kem.seed_length)
    for candidate in last_bytes_changed(encapsulation):
        if kem.decap(candidate, private_key) is None:
            return candidate
    return None
