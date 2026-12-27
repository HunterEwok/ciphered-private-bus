# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Signature algorithms of the cipher suites (format.md, Sections 4.3 to 4.8 and 4.9).

Every scheme makes its key pair from a seed and signs deterministically, so that a vector is the same
every time it is written. How `key_pair` makes a key pair from a seed is this tool's own choice, except where the
defining standard has a key generation from a seed (ML-DSA, SLH-DSA): the bus only reads the public keys
and signatures that come out. `owner_key_pair` makes it as api.md, Section 8.1, says for the seed that a
group owner keeps.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from gmssl.sm2 import CryptSM2
from slhdsa import PublicKey as SlhDsaPublicKey
from slhdsa import SecretKey as SlhDsaSecretKey
from slhdsa import sha2_192s
from slhdsa.lowlevel.addresses import Address
from slhdsa.lowlevel.xmss import XMSS

from cpb_crypto.curves import CURVE_SM2, P256_ORDER, PointError, PrimeCurve
from cpb_crypto.hashing import SM3, hmac
from cpb_crypto.slhdsa_of_openssl import openssl_with

P256_SCALAR_LENGTH = 32
UNCOMPRESSED_POINT = 0x04
MLDSA_SEED_LENGTH = 32
SM2_DEFAULT_IDENTIFIER = b"1234567812345678"
BITS_PER_BYTE = 8
IDENTIFIER_LENGTH_FIELD = 2
SM2_NONCE_LABEL = b"SM2 nonce of the vector tools"
# Public key and signature lengths in bytes, [FIPS204], Section 4, Table 2.
MLDSA44_PUBLIC_KEY_LENGTH = 1312
MLDSA44_SIGNATURE_LENGTH = 2420
MLDSA65_PUBLIC_KEY_LENGTH = 1952
MLDSA65_SIGNATURE_LENGTH = 3309
MLDSA87_PUBLIC_KEY_LENGTH = 2592
MLDSA87_SIGNATURE_LENGTH = 4627
# How many key pairs and signatures a process keeps: of the longest signatures, 16 MiB.
KEPT_RESULTS = 1024


class SignatureScheme(Protocol):
    name: str
    seed_length: int
    public_key_length: int
    signature_length: int

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """(private key, public key) from a seed of seed_length bytes."""
        ...

    def owner_key_pair(self, seed: bytes) -> tuple[bytes, bytes] | None:
        """(private key, public key) that the seed of a group owner determines (api.md, Section 8.1), or
        None for a seed of another length or outside the range of the private keys."""
        ...

    def sign(self, private_key: bytes, message: bytes) -> bytes: ...

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...


@lru_cache(maxsize=KEPT_RESULTS)
def signature_of(scheme: SignatureScheme, private_key: bytes, message: bytes) -> bytes:
    """The signature of the scheme, made once: the same content under the same key has the same signature, and tests
    that begin many groups from one seed sign the same content in each. One of SLH-DSA-SHA2-192s takes
    seconds here."""
    return scheme.sign(private_key, message)


@lru_cache(maxsize=KEPT_RESULTS)
def key_pair_of(scheme: SignatureScheme, seed: bytes) -> tuple[bytes, bytes]:
    """The key pair of the scheme from a seed, made once."""
    return scheme.key_pair(seed)


def scalar_from_seed(seed: bytes, order: int) -> int:
    """A scalar in [1, order - 1] from a seed: this tool's own rule, not one of the bus."""
    return int.from_bytes(seed, "big") % (order - 1) + 1


def scalar_of_owner_seed(seed: bytes, length: int, largest: int) -> int | None:
    """The private key that a seed of a group owner is, big-endian, if it is in [1, largest] (api.md, Section 8.1)."""
    scalar = int.from_bytes(seed, "big")
    return scalar if len(seed) == length and 1 <= scalar <= largest else None


@dataclass(frozen=True)
class EcdsaP256:
    """ECDSA over P-256 with SHA-256 [FIPS186-5]; the nonce of [RFC6979]; r and s, 32 bytes each."""

    name: str = "ECDSA P-256 SHA-256"
    seed_length: int = 32
    public_key_length: int = 65
    signature_length: int = 64
    order: int = P256_ORDER

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        return self.key_pair_of_scalar(scalar_from_seed(seed, self.order))

    @property
    def largest_private_key(self) -> int:
        return self.order - 1

    def owner_key_pair(self, seed: bytes) -> tuple[bytes, bytes] | None:
        scalar = scalar_of_owner_seed(seed, self.seed_length, self.largest_private_key)
        return None if scalar is None else self.key_pair_of_scalar(scalar)

    def key_pair_of_scalar(self, scalar: int) -> tuple[bytes, bytes]:
        private = ec.derive_private_key(scalar, ec.SECP256R1())
        return scalar.to_bytes(P256_SCALAR_LENGTH, "big"), self.public_key_of(private)

    @staticmethod
    def public_key_of(private: ec.EllipticCurvePrivateKey) -> bytes:
        numbers = private.public_key().public_numbers()
        return (
            bytes([UNCOMPRESSED_POINT])
            + numbers.x.to_bytes(P256_SCALAR_LENGTH, "big")
            + numbers.y.to_bytes(P256_SCALAR_LENGTH, "big")
        )

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        private = ec.derive_private_key(int.from_bytes(private_key, "big"), ec.SECP256R1())
        der = private.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return r.to_bytes(P256_SCALAR_LENGTH, "big") + s.to_bytes(P256_SCALAR_LENGTH, "big")

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != self.public_key_length or len(signature) != self.signature_length:
            return False
        try:
            public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
        except ValueError:
            return False
        r = int.from_bytes(signature[:P256_SCALAR_LENGTH], "big")
        s = int.from_bytes(signature[P256_SCALAR_LENGTH:], "big")
        try:
            public.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True


_MLDSA_OF_PYTHON = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
_MLDSA_OF_OPENSSL = {
    "ML-DSA-44": mldsa.MLDSA44PublicKey,
    "ML-DSA-65": mldsa.MLDSA65PublicKey,
    "ML-DSA-87": mldsa.MLDSA87PublicKey,
}


@dataclass(frozen=True)
class MlDsa:
    """ML-DSA [FIPS204] in its pure form with an empty context (format.md, Section 4.4).

    Keys and signatures are made by dilithium-py, deterministically (rnd of 32 zero bytes, FIPS 204,
    Algorithm 2); every signature is checked again by OpenSSL through `cryptography`.
    """

    name: str
    public_key_length: int
    signature_length: int
    seed_length: int = MLDSA_SEED_LENGTH

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        public, private = _MLDSA_OF_PYTHON[self.name].key_derive(seed)
        return private, public

    def owner_key_pair(self, seed: bytes) -> tuple[bytes, bytes] | None:
        return self.key_pair(seed) if len(seed) == self.seed_length else None

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        signature = _MLDSA_OF_PYTHON[self.name].sign(private_key, message, deterministic=True)
        public = _MLDSA_OF_PYTHON[self.name].pk_from_sk(private_key)
        if not self.verify_with_openssl(public, message, signature):
            raise AssertionError(f"{self.name}: OpenSSL rejects a signature of dilithium-py")
        return signature

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        by_python = len(public_key) == self.public_key_length and _MLDSA_OF_PYTHON[self.name].verify(
            public_key, message, signature
        )
        by_openssl = self.verify_with_openssl(public_key, message, signature)
        if by_python != by_openssl:
            raise AssertionError(f"{self.name}: dilithium-py says {by_python}, OpenSSL says {by_openssl}")
        return by_openssl

    def verify_with_openssl(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            public = _MLDSA_OF_OPENSSL[self.name].from_public_bytes(public_key)
            public.verify(signature, message)
        except (InvalidSignature, ValueError):
            return False
        return True


@dataclass(frozen=True)
class SlhDsaSha2192s:
    """SLH-DSA-SHA2-192s [FIPS205] in its pure form with an empty context, deterministic
    (opt_rand = PK.seed, FIPS 205, Algorithm 19); the seed is SK.seed || SK.prf || PK.seed. OpenSSL makes keys and
    signatures where the system has one with SLH-DSA, and the slh-dsa library, several times slower, elsewhere: both
    give the same bytes."""

    name: str = "SLH-DSA-SHA2-192s"
    element_length: int = 24
    seed_length: int = 72
    public_key_length: int = 48
    signature_length: int = 16224

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """FIPS 205, Algorithm 18 (slh_keygen_internal)."""
        openssl = openssl_with(self.name)
        public_key = openssl.public_key(seed, self.public_key_length) if openssl else self.public_key_by_library(seed)
        # SK.seed || SK.prf || PK.seed || PK.root, and the public key is its second half.
        return seed + public_key[self.element_length :], public_key

    def public_key_by_library(self, seed: bytes) -> bytes:
        n = self.element_length
        secret_seed, public_seed = seed[:n], seed[2 * n :]
        root = XMSS(sha2_192s).node(secret_seed, 0, sha2_192s.h_m, public_seed, Address(sha2_192s.d - 1, 0))
        return public_seed + root

    def owner_key_pair(self, seed: bytes) -> tuple[bytes, bytes] | None:
        return self.key_pair(seed) if len(seed) == self.seed_length else None

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        openssl = openssl_with(self.name)
        if openssl:
            return openssl.sign(private_key, message, self.signature_length)
        return self.sign_by_library(private_key, message)

    def sign_by_library(self, private_key: bytes, message: bytes) -> bytes:
        secret = SlhDsaSecretKey.from_digest(private_key, sha2_192s)
        return secret.sign_pure(message, randomize=False)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != self.public_key_length or len(signature) != self.signature_length:
            return False
        return SlhDsaPublicKey.from_digest(public_key, sha2_192s).verify_pure(message, signature)


@dataclass(frozen=True)
class Sm2:
    """SM2 with SM3 of GB/T 32918.2, Sections 6 and 7 ([RFC8998], Section 3.2.1), written out over the
    arithmetic of curves.py: a public key is the uncompressed point and a signature is r || s, each
    32 bytes big-endian (format.md, Section 4.8). The nonce k is this tool's own deterministic choice;
    on curveSM2 with the default identifier, gmssl makes every signature again with the same k and
    must give the same bytes."""

    curve: PrimeCurve = CURVE_SM2
    identifier: bytes = SM2_DEFAULT_IDENTIFIER
    name: str = "SM2 with SM3"
    seed_length: int = 32
    public_key_length: int = 65
    signature_length: int = 64

    def z_value(self, public_point: tuple[int, int]) -> bytes:
        """Z = SM3(ENTL || ID || a || b || xG || yG || xA || yA), GB/T 32918.2, Section 5.5."""
        length = self.curve.element_length
        fields = (self.curve.a, self.curve.b, *self.curve.generator, *public_point)
        entl = (len(self.identifier) * BITS_PER_BYTE).to_bytes(IDENTIFIER_LENGTH_FIELD, "big")
        return SM3.digest(entl + self.identifier + b"".join(value.to_bytes(length, "big") for value in fields))

    def digest_of(self, public_point: tuple[int, int], message: bytes) -> int:
        return int.from_bytes(SM3.digest(self.z_value(public_point) + message), "big")

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """d in [1, n - 2] (GB/T 32918.1, Section 6.1)."""
        return self.key_pair_of_scalar(scalar_from_seed(seed, self.curve.order - 1))

    @property
    def largest_private_key(self) -> int:
        """n - 2: with d = n - 1 the inverse of 1 + d that a signature takes does not exist."""
        return self.curve.order - 2

    def owner_key_pair(self, seed: bytes) -> tuple[bytes, bytes] | None:
        scalar = scalar_of_owner_seed(seed, self.seed_length, self.largest_private_key)
        return None if scalar is None else self.key_pair_of_scalar(scalar)

    def key_pair_of_scalar(self, scalar: int) -> tuple[bytes, bytes]:
        public = self.curve.multiply(scalar, self.curve.generator)
        return scalar.to_bytes(self.curve.element_length, "big"), self.curve.encode_uncompressed(public)

    def sign_with_nonce(self, private_key: bytes, message: bytes, nonce: int) -> bytes | None:
        """GB/T 32918.2, Section 6.1, with the k given; None where that k gives r = 0, r + k = n or s = 0."""
        order = self.curve.order
        secret = int.from_bytes(private_key, "big")
        public_point = self.curve.multiply(secret, self.curve.generator)
        digest = self.digest_of(public_point, message)
        point = self.curve.multiply(nonce, self.curve.generator)
        r = (digest + point[0]) % order
        if r == 0 or r + nonce == order:
            return None
        s = pow(1 + secret, -1, order) * (nonce - r * secret) % order
        if s == 0:
            return None
        length = self.curve.element_length
        return r.to_bytes(length, "big") + s.to_bytes(length, "big")

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        counter = 0
        while True:
            label = SM2_NONCE_LABEL + counter.to_bytes(IDENTIFIER_LENGTH_FIELD, "big")
            nonce = scalar_from_seed(hmac(SM3, private_key, label + message), self.curve.order)
            signature = self.sign_with_nonce(private_key, message, nonce)
            if signature is not None:
                self.check_with_gmssl(private_key, message, nonce, signature)
                return signature
            counter += 1

    def check_with_gmssl(self, private_key: bytes, message: bytes, nonce: int, signature: bytes) -> None:
        if self.curve != CURVE_SM2 or self.identifier != SM2_DEFAULT_IDENTIFIER:
            return
        public = self.curve.multiply(int.from_bytes(private_key, "big"), self.curve.generator)
        public_hex = self.curve.encode_uncompressed(public)[1:].hex()
        other = CryptSM2(private_key=private_key.hex(), public_key=public_hex)
        # gmssl strips the characters "0" and "4" from the start of a key that begins with "04", which
        # also eats the first digits of an x that begins with them: the key is set again as it is.
        other.public_key = public_hex
        digest = self.digest_of(public, message).to_bytes(self.curve.element_length, "big")
        by_gmssl = other.sign(digest, f"{nonce:064x}")
        if by_gmssl != signature.hex() or not other.verify_with_sm3(signature.hex(), message):
            raise AssertionError("SM2: gmssl does not make or accept the same signature")

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """GB/T 32918.2, Section 7.1."""
        if len(signature) != self.signature_length:
            return False
        try:
            public_point = self.curve.decode_uncompressed(public_key)
        except PointError:
            return False
        order = self.curve.order
        length = self.curve.element_length
        r, s = int.from_bytes(signature[:length], "big"), int.from_bytes(signature[length:], "big")
        if not (0 < r < order and 0 < s < order):
            return False
        t = (r + s) % order
        if t == 0:
            return False
        point = self.curve.add(self.curve.multiply(s, self.curve.generator), self.curve.multiply(t, public_point))
        if point is None:
            return False
        return (self.digest_of(public_point, message) + point[0]) % order == r


ECDSA_P256 = EcdsaP256()
MLDSA44 = MlDsa("ML-DSA-44", MLDSA44_PUBLIC_KEY_LENGTH, MLDSA44_SIGNATURE_LENGTH)
MLDSA65 = MlDsa("ML-DSA-65", MLDSA65_PUBLIC_KEY_LENGTH, MLDSA65_SIGNATURE_LENGTH)
MLDSA87 = MlDsa("ML-DSA-87", MLDSA87_PUBLIC_KEY_LENGTH, MLDSA87_SIGNATURE_LENGTH)
SLHDSA_SHA2_192S = SlhDsaSha2192s()
SM2_WITH_SM3 = Sm2()
