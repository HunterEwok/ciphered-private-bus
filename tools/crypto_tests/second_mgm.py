# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""A second MGM of [RFC9058] with Kuznyechik, apart from tools/cpb_crypto/gost.py, so that the packets
of suite 0x0005 are opened by other code than the one that sealed them: a block is a polynomial over
GF(2) as one integer, products are taken whole and divided by the polynomial of the field once at the
end, and the counters are written out from their two halves. Only the block cipher is shared: both
take it from gostcrypto, which is checked against [RFC7801].
"""

from __future__ import annotations

from collections.abc import Iterator

from gostcrypto import gostcipher

BLOCK_LENGTH = 16
HALF_LENGTH = 8
TAG_LENGTH = 16
BITS_PER_BYTE = 8
FIELD_DEGREE = 128
# [RFC9058], Section 3: the exponents of x^128 + x^7 + x^2 + x + 1.
FIELD_EXPONENTS = (FIELD_DEGREE, 7, 2, 1, 0)
FIELD_POLYNOMIAL = sum(1 << exponent for exponent in FIELD_EXPONENTS)
FIRST_BIT = 1 << (FIELD_DEGREE - 1)
HALF_LIMIT = 1 << (HALF_LENGTH * BITS_PER_BYTE)


def encrypted(key: bytes, block: int) -> int:
    cipher = gostcipher.new("kuznechik", bytearray(key), gostcipher.MODE_ECB, pad_mode=gostcipher.PAD_MODE_1)
    return int.from_bytes(bytes(cipher.encrypt(bytearray(block.to_bytes(BLOCK_LENGTH, "big")))), "big")


def product(first: int, second: int) -> int:
    """The product of two polynomials over GF(2), not reduced."""
    result = 0
    while second:
        lowest = second & -second
        result ^= first * lowest
        second ^= lowest
    return result


def remainder(polynomial: int) -> int:
    """The remainder of the division by the polynomial of the field."""
    while polynomial.bit_length() > FIELD_DEGREE:
        polynomial ^= FIELD_POLYNOMIAL << (polynomial.bit_length() - FIELD_DEGREE - 1)
    return polynomial


def blocks(data: bytes) -> list[int]:
    """The data in blocks, the last one filled with zeros on the right."""
    padded = data + bytes(-len(data) % BLOCK_LENGTH)
    return [
        int.from_bytes(padded[start : start + BLOCK_LENGTH], "big") for start in range(0, len(padded), BLOCK_LENGTH)
    ]


def left_counters(start: int) -> Iterator[int]:
    """`start` with its left half raised by 0, 1, 2, ... modulo 2^64."""
    left, right = divmod(start, HALF_LIMIT)
    for step in range(HALF_LIMIT):
        yield (left + step) % HALF_LIMIT * HALF_LIMIT + right


def right_counters(start: int) -> Iterator[int]:
    """`start` with its right half raised by 0, 1, 2, ... modulo 2^64."""
    left, right = divmod(start, HALF_LIMIT)
    for step in range(HALF_LIMIT):
        yield left * HALF_LIMIT + (right + step) % HALF_LIMIT


def tag_of(key: bytes, nonce: int, associated_data: bytes, ciphertext: bytes) -> bytes:
    """T of [RFC9058], Section 4.1: the counters Z begin at the encryption of 1 || ICN."""
    lengths = len(associated_data) * BITS_PER_BYTE * HALF_LIMIT + len(ciphertext) * BITS_PER_BYTE
    total = 0
    authenticated = [*blocks(associated_data), *blocks(ciphertext), lengths]
    for block, counter in zip(authenticated, left_counters(encrypted(key, nonce | FIRST_BIT)), strict=False):
        total ^= product(encrypted(key, counter), block)
    return encrypted(key, remainder(total)).to_bytes(BLOCK_LENGTH, "big")[:TAG_LENGTH]


def opened(key: bytes, nonce: bytes, associated_data: bytes, sealed: bytes) -> bytes | None:
    """MGM-Decrypt of [RFC9058], Section 4.2, whatever the first bit of the nonce ([RFC9367], Section
    4.1.1, sets it to zero, and MGM does not use it): the plaintext, or None for a wrong tag."""
    if len(nonce) != BLOCK_LENGTH or len(sealed) < TAG_LENGTH:
        return None
    ciphertext, tag = sealed[:-TAG_LENGTH], sealed[-TAG_LENGTH:]
    initial = int.from_bytes(nonce, "big") & ~FIRST_BIT
    if tag_of(key, initial, associated_data, ciphertext) != tag:
        return None
    plaintext = b"".join(
        (block ^ encrypted(key, counter)).to_bytes(BLOCK_LENGTH, "big")
        for block, counter in zip(blocks(ciphertext), right_counters(encrypted(key, initial)), strict=False)
    )
    return plaintext[: len(ciphertext)]
