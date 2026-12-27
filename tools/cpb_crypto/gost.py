# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The algorithms of suite 0x0005 (format.md, Section 4.7): GOST R 34.11-2012 [RFC6986], Kuznyechik
[RFC7801] in MGM [RFC9058] with the keys of TLSTREE ([RFC9367], Section 4.1.2), GOST R 34.10-2012
[RFC7091] with the encodings of [RFC9367] and [RFC9215], and DHKEM over the ECDHE of [RFC9367],
Section 6.1.1.

The hash, the block cipher and the curve parameters come from gostcrypto; MGM, TLSTREE, the key
derivation of [RFC7836], Section 4.5, and the conversions between the byte strings of the bus and the
big-endian integers of gostcrypto are written here. GOST byte strings are little-endian numbers: a
hash code, a coordinate of a point and the halves of a signature ([RFC9367], Sections 5.3 and
6.1.1.3).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import cache, cached_property

from gostcrypto import gostcipher, gosthash
from gostcrypto.gostsignature import gost_34_10_2012 as gost_signature

from cpb_crypto.curves import PointError, PrimeCurve
from cpb_crypto.hashing import HashFunction, hmac
from cpb_crypto.kem import WeierstrassGroup
from cpb_crypto.signatures import scalar_from_seed, scalar_of_owner_seed

BLOCK_LENGTH = 16
BLOCK_BITS = 128
HALF_BLOCK_BITS = 64
KEY_LENGTH = 32
TAG_LENGTH = 16
STREEBOG_BLOCK_LENGTH = 64
STREEBOG256_OUTPUT_LENGTH = 32
STREEBOG512_OUTPUT_LENGTH = 64
BITS_PER_BYTE = 8
# x^128 + x^7 + x^2 + x + 1 ([RFC9058], Section 3), without its x^128 term.
MGM_REDUCTION = 0x87
TOP_BIT_OF_BYTE = 0x80
LOW_SEVEN_BITS = 0x7F
TLSTREE_INDEX_LENGTH = 8
SEQUENCE_NUMBER_LIMIT = 1 << (TLSTREE_INDEX_LENGTH * BITS_PER_BYTE)
# C_1, C_2, C_3 of TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S ([RFC9367], Section 4.1.2, Table 1).
TLSTREE_MASK_1 = 0xFFFFFFFFE0000000
TLSTREE_MASK_2 = 0xFFFFFFFFFFFF0000
TLSTREE_MASK_3 = 0xFFFFFFFFFFFFFFF8
KDF_PREFIX = b"\x01"
KDF_SEPARATOR = b"\x00"
KDF_LENGTH_FIELD = b"\x01\x00"
SIGNATURE_NONCE_LABEL = b"GOST nonce of the vector tools"
# The values of a parameter set in canonical form ([RFC7836], Section 5.1).
CANONICAL_PARAMETER_NAMES = ("p", "a", "b", "m", "q", "x", "y")


def _streebog(name: str) -> Callable[[bytes], bytes]:
    def digest(data: bytes) -> bytes:
        return bytes(gosthash.new(name, data=bytearray(data)).digest())

    return digest


STREEBOG256 = HashFunction(
    "GOST R 34.11-2012 256", STREEBOG256_OUTPUT_LENGTH, STREEBOG_BLOCK_LENGTH, _streebog("streebog256")
)
STREEBOG512 = HashFunction(
    "GOST R 34.11-2012 512", STREEBOG512_OUTPUT_LENGTH, STREEBOG_BLOCK_LENGTH, _streebog("streebog512")
)


@cache
def _kuznyechik(key: bytes):
    return gostcipher.new("kuznechik", bytearray(key), gostcipher.MODE_ECB, pad_mode=gostcipher.PAD_MODE_1)


def kuznyechik_encrypt(key: bytes, block: bytes) -> bytes:
    """The block cipher Kuznyechik [RFC7801], Section 4.5.1."""
    if len(key) != KEY_LENGTH or len(block) != BLOCK_LENGTH:
        raise ValueError("Kuznyechik takes a 32-byte key and a 16-byte block")
    return bytes(_kuznyechik(key).encrypt(bytearray(block)))


def _multiply(first: int, second: int) -> int:
    """Multiplication in GF(2^128) of [RFC9058], Section 3."""
    product = 0
    for bit in range(BLOCK_BITS):
        if (second >> bit) & 1:
            product ^= first
        carry = first >> (BLOCK_BITS - 1)
        first = (first << 1) & ((1 << BLOCK_BITS) - 1)
        if carry:
            first ^= MGM_REDUCTION
    return product


def _blocks(data: bytes) -> list[bytes]:
    return [data[start : start + BLOCK_LENGTH] for start in range(0, len(data), BLOCK_LENGTH)]


def _increment_right(block: int) -> int:
    high, low = block >> HALF_BLOCK_BITS, block & ((1 << HALF_BLOCK_BITS) - 1)
    return (high << HALF_BLOCK_BITS) | ((low + 1) & ((1 << HALF_BLOCK_BITS) - 1))


def _increment_left(block: int) -> int:
    high, low = block >> HALF_BLOCK_BITS, block & ((1 << HALF_BLOCK_BITS) - 1)
    return (((high + 1) & ((1 << HALF_BLOCK_BITS) - 1)) << HALF_BLOCK_BITS) | low


def _as_integer(block: bytes) -> int:
    return int.from_bytes(block, "big")


def _as_block(value: int) -> bytes:
    return value.to_bytes(BLOCK_LENGTH, "big")


def _mgm_tag(key: bytes, nonce: bytes, associated_data: bytes, ciphertext: bytes) -> bytes:
    """Steps 6 to 9 of MGM-Encrypt ([RFC9058], Section 4.1)."""
    counter = _as_integer(kuznyechik_encrypt(key, bytes([nonce[0] | TOP_BIT_OF_BYTE]) + nonce[1:]))
    total = 0
    padded = [block.ljust(BLOCK_LENGTH, b"\0") for block in _blocks(associated_data) + _blocks(ciphertext)]
    lengths = (len(associated_data) * BITS_PER_BYTE) << HALF_BLOCK_BITS | (len(ciphertext) * BITS_PER_BYTE)
    for block in [*padded, _as_block(lengths)]:
        mask = _as_integer(kuznyechik_encrypt(key, _as_block(counter)))
        total ^= _multiply(mask, _as_integer(block))
        counter = _increment_left(counter)
    return kuznyechik_encrypt(key, _as_block(total))[:TAG_LENGTH]


def _mgm_keystream(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    """Steps 2 to 5 of MGM-Encrypt ([RFC9058], Section 4.1)."""
    counter = _as_integer(kuznyechik_encrypt(key, bytes([nonce[0] & LOW_SEVEN_BITS]) + nonce[1:]))
    output = b""
    for block in _blocks(plaintext):
        gamma = kuznyechik_encrypt(key, _as_block(counter))
        output += bytes(left ^ right for left, right in zip(block, gamma, strict=False))
        counter = _increment_right(counter)
    return output


def mgm_encrypt(key: bytes, nonce: bytes, associated_data: bytes, plaintext: bytes) -> bytes:
    """MGM-Encrypt of [RFC9058], Section 4.1, with Kuznyechik and a 16-byte tag; the first bit of
    the nonce (ICN) is ignored, as MGM uses only the other 127. Returns C || T."""
    if len(nonce) != BLOCK_LENGTH:
        raise ValueError("MGM with Kuznyechik takes a 16-byte nonce")
    ciphertext = _mgm_keystream(key, nonce, plaintext)
    return ciphertext + _mgm_tag(key, nonce, associated_data, ciphertext)


def mgm_decrypt(key: bytes, nonce: bytes, associated_data: bytes, sealed: bytes) -> bytes | None:
    """MGM-Decrypt of [RFC9058], Section 4.2: the plaintext, or None where the tag does not match."""
    if len(nonce) != BLOCK_LENGTH or len(sealed) < TAG_LENGTH:
        return None
    ciphertext, tag = sealed[:-TAG_LENGTH], sealed[-TAG_LENGTH:]
    if _mgm_tag(key, nonce, associated_data, ciphertext) != tag:
        return None
    return _mgm_keystream(key, nonce, ciphertext)


def kdf_gostr3411_2012_256(key: bytes, label: bytes, seed: bytes) -> bytes:
    """KDF_GOSTR3411_2012_256 of [RFC7836], Section 4.5: HMAC_GOSTR3411_2012_256 of
    0x01 | label | 0x00 | seed | 0x01 | 0x00."""
    return hmac(STREEBOG256, key, KDF_PREFIX + label + KDF_SEPARATOR + seed + KDF_LENGTH_FIELD)


def tlstree(root_key: bytes, index: int) -> bytes:
    """TLSTREE(K_root, i) of [RFC9367], Section 4.1.2, with the constants of
    TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S (format.md, Section 4.7)."""
    if not 0 <= index < SEQUENCE_NUMBER_LIMIT:
        raise ValueError("TLSTREE takes an index of 64 bits")
    key = root_key
    for level, mask in enumerate((TLSTREE_MASK_1, TLSTREE_MASK_2, TLSTREE_MASK_3), start=1):
        key = kdf_gostr3411_2012_256(key, b"level%d" % level, (index & mask).to_bytes(TLSTREE_INDEX_LENGTH, "big"))
    return key


def aead_encrypt(key: bytes, nonce: bytes, associated_data: bytes, plaintext: bytes) -> bytes:
    """AEAD-Encrypt of [RFC9367], Section 4.1.1: MGM with the first bit of the nonce set to zero."""
    return mgm_encrypt(key, bytes([nonce[0] & LOW_SEVEN_BITS]) + nonce[1:], associated_data, plaintext)


def aead_decrypt(key: bytes, nonce: bytes, associated_data: bytes, sealed: bytes) -> bytes | None:
    """AEAD-Decrypt of [RFC9367], Section 4.1.1."""
    return mgm_decrypt(key, bytes([nonce[0] & LOW_SEVEN_BITS]) + nonce[1:], associated_data, sealed)


@dataclass(frozen=True)
class KuznyechikMgmAead:
    """Kuznyechik-MGM with the first bit of the nonce set to zero, without TLSTREE: the AEAD of
    suite 0x0005 where a key seals one message (format.md, Sections 11.2 and 11.4)."""

    name: str = "Kuznyechik-MGM"
    key_length: int = KEY_LENGTH
    nonce_length: int = BLOCK_LENGTH
    tag_length: int = TAG_LENGTH

    def seal(self, key: bytes, nonce: bytes, associated_data: bytes, plaintext: bytes) -> bytes:
        if len(key) != self.key_length or len(nonce) != self.nonce_length:
            raise ValueError(f"{self.name}: key of {len(key)} bytes or nonce of {len(nonce)} bytes")
        return aead_encrypt(key, nonce, associated_data, plaintext)

    def open(self, key: bytes, nonce: bytes, associated_data: bytes, ciphertext: bytes) -> bytes | None:
        if len(key) != self.key_length or len(nonce) != self.nonce_length:
            raise ValueError(f"{self.name}: key of {len(key)} bytes or nonce of {len(nonce)} bytes")
        return aead_decrypt(key, nonce, associated_data, ciphertext)


KUZNYECHIK_MGM = KuznyechikMgmAead()


@dataclass(frozen=True)
class GostCurve:
    """A parameter set of GOST R 34.10-2012 in canonical form: the one gostcrypto has under the
    identifier, or the values p, a, b, m, q, x, y given here (the example curve of [RFC7091],
    Section 7.1)."""

    identifier: str
    length: int
    given: tuple[int, ...] = ()

    @property
    def signer(self) -> gost_signature.GOST34102012:
        mode = gost_signature.MODE_256 if self.length == STREEBOG256_OUTPUT_LENGTH else gost_signature.MODE_512
        if self.given:
            return gost_signature.new(mode, dict(zip(CANONICAL_PARAMETER_NAMES, self.given, strict=True)))
        return gost_signature.new(mode, gost_signature.CURVES_R_1323565_1_024_2019[self.identifier])

    @cached_property
    def canonical(self) -> dict[str, int]:
        """p, a, b, m, q, x, y as gostcrypto holds them once a curve of twisted Edwards form is
        converted ([RFC7836], Section 5.2)."""
        signer = self.signer
        return {name: getattr(signer, f"_{name}") for name in CANONICAL_PARAMETER_NAMES}

    @cached_property
    def curve(self) -> PrimeCurve:
        values = self.canonical
        return PrimeCurve(
            self.identifier,
            values["p"],
            values["a"],
            values["b"],
            values["x"],
            values["y"],
            values["q"],
            cofactor=values["m"] // values["q"],
            element_length=self.length,
        )


GC256A = GostCurve("id-tc26-gost-3410-2012-256-paramSetA", STREEBOG256_OUTPUT_LENGTH)
GC512A = GostCurve("id-tc26-gost-3410-12-512-paramSetA", STREEBOG512_OUTPUT_LENGTH)


class SignatureMismatchError(Exception):
    """The two implementations of GOST R 34.10-2012 here disagree on a signature."""


@dataclass(frozen=True)
class GostSignature:
    """GOST R 34.10-2012 ([RFC7091], Section 6) as SIGN of [RFC9367], Section 5.3: the hash with
    the output length l of the curve ([RFC7091], Section 5.2), the hash code read as a little-endian number, the
    public key x || y and the signature r || s, each little-endian. Signing is done by gostcrypto;
    the nonce k is this tool's own deterministic choice, and every signature is checked again on
    the curve arithmetic of curves.py."""

    parameters: GostCurve
    hash_function: HashFunction

    @property
    def name(self) -> str:
        return f"GOST R 34.10-2012 {self.parameters.identifier}"

    @property
    def seed_length(self) -> int:
        return self.parameters.length

    @property
    def public_key_length(self) -> int:
        return 2 * self.parameters.length

    @property
    def signature_length(self) -> int:
        return 2 * self.parameters.length

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """d in [1, q - 1] from a seed, by this tool's own rule; the private key is d little-endian."""
        return self.key_pair_of_scalar(scalar_from_seed(seed, self.parameters.curve.order))

    @property
    def largest_private_key(self) -> int:
        return self.parameters.curve.order - 1

    def owner_key_pair(self, seed: bytes) -> tuple[bytes, bytes] | None:
        """The key pair of d, the seed read big-endian, 0 < d < q (api.md, Section 8.1); None for another seed."""
        secret = scalar_of_owner_seed(seed, self.seed_length, self.largest_private_key)
        return None if secret is None else self.key_pair_of_scalar(secret)

    def key_pair_of_scalar(self, secret: int) -> tuple[bytes, bytes]:
        length = self.parameters.length
        public = self.parameters.signer.public_key_generate(bytearray(secret.to_bytes(length, "big")))
        public_key = bytes(reversed(public[:length])) + bytes(reversed(public[length:]))
        return secret.to_bytes(length, "little"), public_key

    def digest_number(self, message: bytes) -> int:
        """e = alpha mod q, or 1 where that is zero ([RFC7091], Section 6.1, steps 2 and 3)."""
        alpha = int.from_bytes(self.hash_function.digest(message), "little")
        return alpha % self.parameters.curve.order or 1

    def sign_number(self, secret: int, digest_number: int, nonce: int) -> tuple[int, int]:
        """(r, s) of [RFC7091], Section 6.1, steps 3 to 6, computed by gostcrypto, which reads the
        digest as a big-endian number."""
        length = self.parameters.length
        signature = self.parameters.signer.sign(
            bytearray(secret.to_bytes(length, "big")),
            bytearray(digest_number.to_bytes(length, "big")),
            bytearray(nonce.to_bytes(length, "big")),
        )
        return int.from_bytes(signature[:length], "big"), int.from_bytes(signature[length:], "big")

    def sign_with_nonce(self, private_key: bytes, message: bytes, nonce: int) -> bytes:
        length = self.parameters.length
        r, s = self.sign_number(int.from_bytes(private_key, "little"), self.digest_number(message), nonce)
        return r.to_bytes(length, "little") + s.to_bytes(length, "little")

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        """The nonce k is HMAC-Streebog-512 of the message under the private key, reduced into
        [1, q - 1]: this tool's own rule, so that the vectors can be written again byte for byte."""
        curve = self.parameters.curve
        nonce = int.from_bytes(hmac(STREEBOG512, private_key, SIGNATURE_NONCE_LABEL + message), "big")
        signature = self.sign_with_nonce(private_key, message, nonce % (curve.order - 1) + 1)
        public = curve.multiply(int.from_bytes(private_key, "little"), curve.generator)
        if not self.verify(curve.encode_little_endian(public), message, signature):
            raise SignatureMismatchError(f"{self.name}: gostcrypto made a signature that curves.py rejects")
        return signature

    def verify_number(self, public: tuple[int, int], digest_number: int, r: int, s: int) -> bool:
        """[RFC7091], Section 6.2, steps 1 and 4 to 7, on the arithmetic of curves.py."""
        curve = self.parameters.curve
        if not (0 < r < curve.order and 0 < s < curve.order):
            return False
        inverse = pow(digest_number, -1, curve.order)
        first = s * inverse % curve.order
        second = -r * inverse % curve.order
        point = curve.add(curve.multiply(first, curve.generator), curve.multiply(second, public))
        return point is not None and point[0] % curve.order == r

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        length = self.parameters.length
        if len(signature) != self.signature_length:
            return False
        curve = self.parameters.curve
        try:
            public = curve.decode_little_endian(public_key)
        except PointError:
            return False
        if curve.multiply(curve.order, public) is not None:
            # A point outside the subgroup of order q is no key of the algorithm: [RFC7091] makes
            # the public key Q = dP, which always lies in it.
            return False
        r = int.from_bytes(signature[:length], "little")
        s = int.from_bytes(signature[length:], "little")
        return self.verify_number(public, self.digest_number(message), r, s)


def gost_group(parameters: GostCurve) -> WeierstrassGroup:
    """The DH of format.md, Section 4.7: the ECDHE of [RFC9367], Section 6.1.1."""
    return WeierstrassGroup(parameters.identifier, parameters.curve, little_endian=True)


GOST256_SIGNATURE = GostSignature(GC256A, STREEBOG256)
GOST512_SIGNATURE = GostSignature(GC512A, STREEBOG512)
