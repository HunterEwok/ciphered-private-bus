# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Key encapsulation of the cipher suites (format.md, Sections 4.3 to 4.9).

`encap` takes its randomness as an argument, so that a vector is the same every time it is written:
the ikmE of DeriveKeyPair for DHKEM ([RFC9180], Section 7.1.3), eseed for X-Wing ([XWING],
Section 5.4.1), m for ML-KEM ([FIPS203], Algorithm 17). `decap` returns None where the algorithm
fails.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

from cpb_crypto.curves import CURVE_SM2, P256_CURVE, P256_ORDER, PointError, PrimeCurve
from cpb_crypto.hashing import SHA256, HashFunction, hkdf_expand, hkdf_extract

HPKE_VERSION_LABEL = b"HPKE-v1"
KEM_SUITE_LABEL = b"KEM"
KEM_IDENTIFIER_LENGTH = 2
LENGTH_PREFIX_LENGTH = 2
COUNTER_LENGTH = 1
MAXIMUM_CANDIDATES = 255
FULL_BYTE_MASK = 0xFF
P256_ELEMENT_LENGTH = 32
X25519_LENGTH = 32
# X25519 of [RFC7748], Section 5: the field prime 2^255 - 19, (A - 2) / 4 of curve25519, the bits of
# a scalar the ladder walks, the clamping of decodeScalar25519, the mask of the top bit of u, and u
# of the base point.
X25519_FIELD_BITS = 255
X25519_PRIME_BELOW_POWER = 19
X25519_PRIME = (1 << X25519_FIELD_BITS) - X25519_PRIME_BELOW_POWER
X25519_A24 = 121665
X25519_SCALAR_BITS = X25519_FIELD_BITS
X25519_LOWEST_BITS_CLEARED = 248
X25519_TOP_BIT_CLEARED = 127
X25519_SECOND_TOP_BIT = 64
X25519_U_MASK = (1 << X25519_FIELD_BITS) - 1
X25519_BASE_U = 9
MLKEM_SEED_LENGTH = 64
MLKEM_SEED_HALF = 32
MLKEM_RANDOMNESS_LENGTH = 32
XWING_SEED_LENGTH = 32
XWING_EXPANDED_LENGTH = 96
XWING_RANDOMNESS_LENGTH = 64
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
XWING_MLKEM_PUBLIC_KEY_LENGTH = 1184
XWING_MLKEM_CIPHERTEXT_LENGTH = 1088
# Encapsulation key and ciphertext lengths in bytes, [FIPS203], Section 8, Table 3.
MLKEM768_PUBLIC_KEY_LENGTH = 1184
MLKEM768_CIPHERTEXT_LENGTH = 1088
MLKEM1024_PUBLIC_KEY_LENGTH = 1568
MLKEM1024_CIPHERTEXT_LENGTH = 1568
# KEM identifier of DHKEM(P-256, HKDF-SHA256), [RFC9180], Section 7.1, Table 2.
DHKEM_P256_HKDF_SHA256_IDENTIFIER = 0x0010


class KemError(Exception):
    """Encap or Decap fails: a public key or an encapsulation that is not valid."""


class Kem(Protocol):
    name: str
    seed_length: int
    randomness_length: int
    public_key_length: int
    encapsulation_length: int
    shared_secret_length: int

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """(private key, public key)."""
        ...

    def encap(self, public_key: bytes, randomness: bytes) -> tuple[bytes, bytes]:
        """(shared secret, encapsulation); raises KemError."""
        ...

    def decap(self, encapsulation: bytes, private_key: bytes) -> bytes | None: ...


class DiffieHellmanGroup(Protocol):
    name: str
    private_key_length: int
    public_key_length: int
    order: int
    derive_mask: int
    byte_order: str

    def public_key(self, private_key: bytes) -> bytes: ...

    def shared_value(self, private_key: bytes, public_key: bytes) -> bytes:
        """DH of [RFC9180], Section 4.1; raises KemError."""
        ...


@dataclass(frozen=True)
class P256Group:
    name: str = "P-256"
    private_key_length: int = P256_ELEMENT_LENGTH
    public_key_length: int = 65
    order: int = P256_ORDER
    derive_mask: int = FULL_BYTE_MASK
    byte_order: str = "big"

    def public_key(self, private_key: bytes) -> bytes:
        private = ec.derive_private_key(int.from_bytes(private_key, "big"), ec.SECP256R1())
        return private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)

    def shared_value(self, private_key: bytes, public_key: bytes) -> bytes:
        if len(public_key) != self.public_key_length:
            raise KemError(f"P-256 public key of {len(public_key)} bytes")
        try:
            public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
        except ValueError as error:
            raise KemError(f"P-256 public key not on the curve: {error}") from error
        private = ec.derive_private_key(int.from_bytes(private_key, "big"), ec.SECP256R1())
        return private.exchange(ec.ECDH(), public)


@dataclass(frozen=True)
class WeierstrassGroup:
    """DH on a curve of tools/cpb_crypto/curves.py: the x coordinate of (h * d) * Q, where h is the
    cofactor; a public key not on the curve or a shared point at infinity makes it fail. Public keys
    are uncompressed points (curveSM2, format.md, Section 4.8) or x || y little-endian (GOST,
    Section 4.7); the private key d and the x coordinate have the byte order of the public key, as
    [RFC9367], Appendix A, prints d."""

    name: str
    curve: PrimeCurve
    little_endian: bool = False
    derive_mask: int = FULL_BYTE_MASK

    @property
    def private_key_length(self) -> int:
        return self.curve.element_length

    @property
    def public_key_length(self) -> int:
        return len(self.encode(self.curve.generator))

    @property
    def order(self) -> int:
        return self.curve.order

    @property
    def byte_order(self) -> str:
        return "little" if self.little_endian else "big"

    def encode(self, point: tuple[int, int] | None) -> bytes:
        if self.little_endian:
            return self.curve.encode_little_endian(point)
        return self.curve.encode_uncompressed(point)

    def decode(self, data: bytes) -> tuple[int, int] | None:
        if self.little_endian:
            return self.curve.decode_little_endian(data)
        return self.curve.decode_uncompressed(data)

    def public_key(self, private_key: bytes) -> bytes:
        return self.encode(self.curve.multiply(int.from_bytes(private_key, self.byte_order), self.curve.generator))

    def shared_value(self, private_key: bytes, public_key: bytes) -> bytes:
        try:
            point = self.decode(public_key)
        except PointError as error:
            raise KemError(str(error)) from error
        scalar = self.curve.cofactor * int.from_bytes(private_key, self.byte_order)
        shared = self.curve.multiply(scalar, point)
        if shared is None:
            raise KemError(f"{self.name}: the shared point is the point at infinity")
        return shared[0].to_bytes(self.curve.element_length, self.byte_order)


@dataclass(frozen=True)
class Dhkem:
    """DHKEM of [RFC9180], Section 4.1, with DeriveKeyPair of Section 7.1.3 for prime-order curves."""

    name: str
    group: DiffieHellmanGroup
    hash_function: HashFunction
    kem_id: int
    shared_secret_length: int = 32

    @property
    def seed_length(self) -> int:
        return self.group.private_key_length

    @property
    def randomness_length(self) -> int:
        return self.group.private_key_length

    @property
    def public_key_length(self) -> int:
        return self.group.public_key_length

    @property
    def encapsulation_length(self) -> int:
        return self.group.public_key_length

    @property
    def suite_id(self) -> bytes:
        return KEM_SUITE_LABEL + self.kem_id.to_bytes(KEM_IDENTIFIER_LENGTH, "big")

    def labeled_extract(self, salt: bytes, label: bytes, input_keying_material: bytes) -> bytes:
        return hkdf_extract(
            self.hash_function, salt, HPKE_VERSION_LABEL + self.suite_id + label + input_keying_material
        )

    def labeled_expand(self, pseudorandom_key: bytes, label: bytes, info: bytes, length: int) -> bytes:
        labeled_info = length.to_bytes(LENGTH_PREFIX_LENGTH, "big") + HPKE_VERSION_LABEL + self.suite_id + label + info
        return hkdf_expand(self.hash_function, pseudorandom_key, labeled_info, length)

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """DeriveKeyPair(ikm), [RFC9180], Section 7.1.3."""
        derive_key = self.labeled_extract(b"", b"dkp_prk", seed)
        for counter in range(MAXIMUM_CANDIDATES + 1):
            candidate = bytearray(
                self.labeled_expand(
                    derive_key, b"candidate", counter.to_bytes(COUNTER_LENGTH, "big"), self.group.private_key_length
                )
            )
            candidate[0] &= self.group.derive_mask
            scalar = int.from_bytes(candidate, self.group.byte_order)
            if 0 < scalar < self.group.order:
                private_key = bytes(candidate)
                return private_key, self.group.public_key(private_key)
        raise KemError("DeriveKeyPairError")

    def extract_and_expand(self, shared_value: bytes, kem_context: bytes) -> bytes:
        prk = self.labeled_extract(b"", b"eae_prk", shared_value)
        return self.labeled_expand(prk, b"shared_secret", kem_context, self.shared_secret_length)

    def encap(self, public_key: bytes, randomness: bytes) -> tuple[bytes, bytes]:
        ephemeral_private, ephemeral_public = self.key_pair(randomness)
        shared_value = self.group.shared_value(ephemeral_private, public_key)
        return self.extract_and_expand(shared_value, ephemeral_public + public_key), ephemeral_public

    def decap(self, encapsulation: bytes, private_key: bytes) -> bytes | None:
        try:
            shared_value = self.group.shared_value(private_key, encapsulation)
        except KemError:
            return None
        return self.extract_and_expand(shared_value, encapsulation + self.group.public_key(private_key))


_MLKEM_OF_PYTHON = {"ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}
_MLKEM_OF_OPENSSL = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}


@dataclass(frozen=True)
class MlKem:
    """ML-KEM [FIPS203]. The private key is the seed d || z (Algorithm 16); kyber-py makes keys and
    encapsulations, and every decapsulation is done again by OpenSSL through `cryptography`."""

    name: str
    public_key_length: int
    encapsulation_length: int
    shared_secret_length: int = 32
    seed_length: int = MLKEM_SEED_LENGTH
    randomness_length: int = MLKEM_RANDOMNESS_LENGTH

    def _check_seed(self, seed: bytes) -> None:
        if len(seed) != self.seed_length:
            raise ValueError(f"{self.name} seed of {len(seed)} bytes, not {self.seed_length}")

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        self._check_seed(seed)
        public, _ = _MLKEM_OF_PYTHON[self.name]._keygen_internal(seed[:MLKEM_SEED_HALF], seed[MLKEM_SEED_HALF:])
        return seed, public

    def encap(self, public_key: bytes, randomness: bytes) -> tuple[bytes, bytes]:
        if len(public_key) != self.public_key_length:
            raise KemError(f"{self.name} public key of {len(public_key)} bytes")
        try:
            return _MLKEM_OF_PYTHON[self.name]._encaps_internal(public_key, randomness)
        except ValueError as error:
            raise KemError(f"{self.name} public key fails the check of FIPS 203, 7.2: {error}") from error

    def decap(self, encapsulation: bytes, private_key: bytes) -> bytes | None:
        self._check_seed(private_key)
        if len(encapsulation) != self.encapsulation_length:
            return None
        _, decapsulation_key = _MLKEM_OF_PYTHON[self.name]._keygen_internal(
            private_key[:MLKEM_SEED_HALF], private_key[MLKEM_SEED_HALF:]
        )
        by_python = _MLKEM_OF_PYTHON[self.name].decaps(decapsulation_key, encapsulation)
        by_openssl = _MLKEM_OF_OPENSSL[self.name].from_seed_bytes(private_key).decapsulate(encapsulation)
        if by_python != by_openssl:
            raise AssertionError(f"{self.name}: kyber-py and OpenSSL decapsulate to different secrets")
        return by_openssl


MLKEM768 = MlKem("ML-KEM-768", MLKEM768_PUBLIC_KEY_LENGTH, MLKEM768_CIPHERTEXT_LENGTH)
MLKEM1024 = MlKem("ML-KEM-1024", MLKEM1024_PUBLIC_KEY_LENGTH, MLKEM1024_CIPHERTEXT_LENGTH)


def x25519_function(scalar: bytes, point: bytes) -> bytes:
    """X25519 of [RFC7748], Section 5, written out: the scalar is clamped, the top bit of u is
    masked, a u not below p is taken modulo p, and a result of all zeros is given as it is. X-Wing
    passes that result to its combiner without a check ([XWING], Section 5.3), so no library that
    refuses it may stand here."""
    if len(scalar) != X25519_LENGTH or len(point) != X25519_LENGTH:
        raise KemError("X25519 takes a scalar and a u-coordinate of 32 bytes")
    clamped = bytearray(scalar)
    clamped[0] &= X25519_LOWEST_BITS_CLEARED
    clamped[-1] &= X25519_TOP_BIT_CLEARED
    clamped[-1] |= X25519_SECOND_TOP_BIT
    k = int.from_bytes(clamped, "little")
    prime = X25519_PRIME
    x_1 = (int.from_bytes(point, "little") & X25519_U_MASK) % prime
    x_2, z_2, x_3, z_3 = 1, 0, x_1, 1
    swap = 0
    for bit_index in reversed(range(X25519_SCALAR_BITS)):
        bit = (k >> bit_index) & 1
        if swap ^ bit:
            x_2, x_3, z_2, z_3 = x_3, x_2, z_3, z_2
        swap = bit
        a = (x_2 + z_2) % prime
        aa = a * a % prime
        b = (x_2 - z_2) % prime
        bb = b * b % prime
        e = (aa - bb) % prime
        c = (x_3 + z_3) % prime
        d = (x_3 - z_3) % prime
        da = d * a % prime
        cb = c * b % prime
        x_3 = (da + cb) * (da + cb) % prime
        z_3 = x_1 * (da - cb) * (da - cb) % prime
        x_2 = aa * bb % prime
        z_2 = e * (aa + X25519_A24 * e) % prime
    if swap:
        x_2, z_2 = x_3, z_3
    return (x_2 * pow(z_2, prime - 2, prime) % prime).to_bytes(X25519_LENGTH, "little")


def x25519_public(scalar: bytes) -> bytes:
    return x25519_function(scalar, X25519_BASE_U.to_bytes(X25519_LENGTH, "little"))


@dataclass(frozen=True)
class XWing:
    """X-Wing of [XWING] (draft-connolly-cfrg-xwing-kem-11), Section 5: the private key is the
    32-byte seed; ML-KEM-768 is the MlKem above."""

    name: str = "X-Wing"
    seed_length: int = XWING_SEED_LENGTH
    randomness_length: int = XWING_RANDOMNESS_LENGTH
    public_key_length: int = 1216
    encapsulation_length: int = 1120
    shared_secret_length: int = 32

    @staticmethod
    def _expand(seed: bytes) -> tuple[bytes, bytes, bytes]:
        """expandDecapsulationKey (Section 5.2): the ML-KEM seed, skX and pkX."""
        expanded = hashlib.shake_256(seed).digest(XWING_EXPANDED_LENGTH)
        mlkem_seed, x25519_private = expanded[:MLKEM_SEED_LENGTH], expanded[MLKEM_SEED_LENGTH:]
        return mlkem_seed, x25519_private, x25519_public(x25519_private)

    @staticmethod
    def combiner(
        mlkem_secret: bytes, x25519_secret: bytes, x25519_ciphertext: bytes, x25519_public_key: bytes
    ) -> bytes:
        """Combiner (Section 5.3)."""
        return hashlib.sha3_256(
            mlkem_secret + x25519_secret + x25519_ciphertext + x25519_public_key + XWING_LABEL
        ).digest()

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """GenerateKeyPairDerand (Section 5.2.1)."""
        mlkem_seed, _, x25519_public_key = self._expand(seed)
        _, mlkem_public = MLKEM768.key_pair(mlkem_seed)
        return seed, mlkem_public + x25519_public_key

    def encap(self, public_key: bytes, randomness: bytes) -> tuple[bytes, bytes]:
        """EncapsulateDerand (Section 5.4.1)."""
        if len(public_key) != self.public_key_length:
            raise KemError(f"X-Wing public key of {len(public_key)} bytes")
        mlkem_public, x25519_public_key = (
            public_key[:XWING_MLKEM_PUBLIC_KEY_LENGTH],
            public_key[XWING_MLKEM_PUBLIC_KEY_LENGTH:],
        )
        ephemeral = randomness[MLKEM_RANDOMNESS_LENGTH:]
        x25519_ciphertext = x25519_public(ephemeral)
        x25519_secret = x25519_function(ephemeral, x25519_public_key)
        mlkem_secret, mlkem_ciphertext = MLKEM768.encap(mlkem_public, randomness[:MLKEM_RANDOMNESS_LENGTH])
        secret = self.combiner(mlkem_secret, x25519_secret, x25519_ciphertext, x25519_public_key)
        return secret, mlkem_ciphertext + x25519_ciphertext

    def decap(self, encapsulation: bytes, private_key: bytes) -> bytes | None:
        """Decapsulate (Section 5.5)."""
        if len(encapsulation) != self.encapsulation_length:
            return None
        mlkem_ciphertext = encapsulation[:XWING_MLKEM_CIPHERTEXT_LENGTH]
        x25519_ciphertext = encapsulation[XWING_MLKEM_CIPHERTEXT_LENGTH:]
        mlkem_seed, x25519_private, x25519_public_key = self._expand(private_key)
        mlkem_secret = MLKEM768.decap(mlkem_ciphertext, mlkem_seed)
        if mlkem_secret is None:
            return None
        x25519_secret = x25519_function(x25519_private, x25519_ciphertext)
        return self.combiner(mlkem_secret, x25519_secret, x25519_ciphertext, x25519_public_key)


P256 = P256Group()
DHKEM_P256_HKDF_SHA256 = Dhkem("DHKEM(P-256, HKDF-SHA256)", P256, SHA256, DHKEM_P256_HKDF_SHA256_IDENTIFIER)
XWING = XWing()
P256_OWN_ARITHMETIC = WeierstrassGroup("P-256", P256_CURVE)
"""P-256 on the arithmetic of curves.py, only to check that arithmetic and DHKEM over it."""
SM2_GROUP = WeierstrassGroup("curveSM2", CURVE_SM2)
