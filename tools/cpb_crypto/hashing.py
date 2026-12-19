# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Hash functions of the cipher suites, and HMAC [RFC2104] and HKDF [RFC5869] over any of them."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes

HMAC_INNER_PAD = 0x36
HMAC_OUTER_PAD = 0x5C
HKDF_MAXIMUM_BLOCKS = 255
# PBKDF2 numbers its blocks with INT(i), four bytes big-endian ([RFC8018], Section 5.2, step 3).
PBKDF2_BLOCK_INDEX_LENGTH = 4
# Output and block lengths in bytes: [FIPS180-4], Section 1, and [RFC8998], Section 3.5.
SHA256_OUTPUT_LENGTH = 32
SHA256_BLOCK_LENGTH = 64
SHA384_OUTPUT_LENGTH = 48
SHA384_BLOCK_LENGTH = 128
SHA512_OUTPUT_LENGTH = 64
SHA512_BLOCK_LENGTH = 128
SM3_OUTPUT_LENGTH = 32
SM3_BLOCK_LENGTH = 64


@dataclass(frozen=True)
class HashFunction:
    name: str
    output_length: int
    block_length: int
    digest: Callable[[bytes], bytes]


def _sm3(data: bytes) -> bytes:
    context = hashes.Hash(hashes.SM3())
    context.update(data)
    return context.finalize()


SHA256 = HashFunction("SHA-256", SHA256_OUTPUT_LENGTH, SHA256_BLOCK_LENGTH, lambda data: hashlib.sha256(data).digest())
SHA384 = HashFunction("SHA-384", SHA384_OUTPUT_LENGTH, SHA384_BLOCK_LENGTH, lambda data: hashlib.sha384(data).digest())
SHA512 = HashFunction("SHA-512", SHA512_OUTPUT_LENGTH, SHA512_BLOCK_LENGTH, lambda data: hashlib.sha512(data).digest())
SM3 = HashFunction("SM3", SM3_OUTPUT_LENGTH, SM3_BLOCK_LENGTH, _sm3)


def hmac(hash_function: HashFunction, key: bytes, message: bytes) -> bytes:
    """HMAC of [RFC2104], Section 2, written out so that it serves every hash of the suites."""
    if len(key) > hash_function.block_length:
        key = hash_function.digest(key)
    key = key.ljust(hash_function.block_length, b"\0")
    inner = hash_function.digest(bytes(byte ^ HMAC_INNER_PAD for byte in key) + message)
    return hash_function.digest(bytes(byte ^ HMAC_OUTER_PAD for byte in key) + inner)


def hkdf_extract(hash_function: HashFunction, salt: bytes, input_keying_material: bytes) -> bytes:
    """HKDF-Extract of [RFC5869], Section 2.2; an empty salt is HashLen zero bytes."""
    if not salt:
        salt = bytes(hash_function.output_length)
    return hmac(hash_function, salt, input_keying_material)


def hkdf_expand(hash_function: HashFunction, pseudorandom_key: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand of [RFC5869], Section 2.3."""
    if length > HKDF_MAXIMUM_BLOCKS * hash_function.output_length:
        raise ValueError(f"HKDF-Expand cannot give {length} bytes with {hash_function.name}")
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac(hash_function, pseudorandom_key, block + info + bytes([counter]))
        output += block
        counter += 1
    return output[:length]


def hkdf(hash_function: HashFunction, salt: bytes, input_keying_material: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hash_function, hkdf_extract(hash_function, salt, input_keying_material), info, length)


def pbkdf2(hash_function: HashFunction, password: bytes, salt: bytes, iterations: int, length: int) -> bytes:
    """PBKDF2 of [RFC8018], Section 5.2, with the HMAC of the hash function as its PRF."""
    output = b""
    block_number = 1
    while len(output) < length:
        block = hmac(hash_function, password, salt + block_number.to_bytes(PBKDF2_BLOCK_INDEX_LENGTH, "big"))
        result = int.from_bytes(block, "big")
        for _ in range(iterations - 1):
            block = hmac(hash_function, password, block)
            result ^= int.from_bytes(block, "big")
        output += result.to_bytes(hash_function.output_length, "big")
        block_number += 1
    return output[:length]
