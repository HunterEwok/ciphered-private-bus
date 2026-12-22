# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""A second verification of the signatures whose keys are points, apart from tools/cpb_crypto: the
points by second_arithmetic.py, the hashes by Python's hashlib, gmssl and gostcrypto. Every check of
the public key that format.md, Sections 4.3, 4.7, 4.8 and 4.9, asks for is made here again.
"""

from __future__ import annotations

import hashlib

from gmssl import sm3
from gostcrypto import gosthash
from second_arithmetic import SecondCurve

SM2_IDENTIFIER = b"1234567812345678"
BITS_PER_BYTE = 8
IDENTIFIER_LENGTH_FIELD = 2
# The name of GOST R 34.11-2012 in gostcrypto, by the bytes of its hash code.
STREEBOG_NAMES = {32: "streebog256", 64: "streebog512"}


def second_sm3(data: bytes) -> bytes:
    return bytes.fromhex(sm3.sm3_hash(list(data)))


def halves(signature: bytes, byte_order: str) -> tuple[int, int]:
    middle = len(signature) // 2
    return int.from_bytes(signature[:middle], byte_order), int.from_bytes(signature[middle:], byte_order)


def in_range(curve: SecondCurve, signature: bytes, byte_order: str) -> bool:
    return len(signature) == 2 * curve.element_length and all(
        0 < number < curve.order for number in halves(signature, byte_order)
    )


def ecdsa_accepts(curve: SecondCurve, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """[FIPS186-5], Section 6.4.2, with SHA-256 on a curve whose order has 256 bits."""
    public = curve.from_big_endian(public_key)
    if public is None or not in_range(curve, signature, "big"):
        return False
    r, s = halves(signature, "big")
    inverse = pow(s, -1, curve.order)
    digest = int.from_bytes(hashlib.sha256(message).digest(), "big")
    point = curve.sum(
        curve.multiply(digest * inverse % curve.order, curve.base), curve.multiply(r * inverse % curve.order, public)
    )
    return point is not None and point[0] % curve.order == r


def sm2_accepts(
    curve: SecondCurve, public_key: bytes, message: bytes, signature: bytes, identifier: bytes = SM2_IDENTIFIER
) -> bool:
    """GB/T 32918.2, Section 7.1; the identifier of the bus is the default one ([RFC8998], Section 3.2.1)."""
    public = curve.from_big_endian(public_key)
    if public is None or not in_range(curve, signature, "big"):
        return False
    r, s = halves(signature, "big")
    t = (r + s) % curve.order
    if t == 0:
        return False
    parameters = b"".join(
        value.to_bytes(curve.element_length, "big") for value in (curve.a, curve.b, *curve.base, *public)
    )
    identifier_bits = len(identifier) * BITS_PER_BYTE
    z = second_sm3(identifier_bits.to_bytes(IDENTIFIER_LENGTH_FIELD, "big") + identifier + parameters)
    digest = int.from_bytes(second_sm3(z + message), "big")
    point = curve.sum(curve.multiply(s, curve.base), curve.multiply(t, public))
    return point is not None and (digest + point[0]) % curve.order == r


def gost_accepts(curve: SecondCurve, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """[RFC7091], Section 6.2, with the byte strings of [RFC9367], Section 5.3: the hash code, the
    coordinates of the key, r and s are little-endian numbers, r first."""
    public = curve.from_little_endian(public_key)
    if public is None or curve.multiply(curve.order, public) is not None:
        return False
    if not in_range(curve, signature, "little"):
        return False
    r, s = halves(signature, "little")
    hash_code = gosthash.new(STREEBOG_NAMES[curve.element_length], data=bytearray(message)).digest()
    digest = int.from_bytes(bytes(hash_code), "little") % curve.order or 1
    inverse = pow(digest, -1, curve.order)
    point = curve.sum(
        curve.multiply(s * inverse % curve.order, curve.base), curve.multiply(-r * inverse % curve.order, public)
    )
    return point is not None and point[0] % curve.order == r
