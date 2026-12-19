# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Signature algorithms of the cipher suites (format.md, Sections 4.3 to 4.8 and 4.9).

Every scheme makes its key pair from a seed and signs deterministically, so that a vector is the same
every time it is written. How a seed becomes a key pair is this tool's own choice, except where the
defining standard has a key generation from a seed (ML-DSA, SLH-DSA): the bus never makes a key from
a seed of the tool, it only reads the public keys and signatures that come out.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from slhdsa import PublicKey as SlhDsaPublicKey
from slhdsa import SecretKey as SlhDsaSecretKey
from slhdsa import sha2_192s
from slhdsa.lowlevel.addresses import Address
from slhdsa.lowlevel.xmss import XMSS

P256_SCALAR_LENGTH = 32
UNCOMPRESSED_POINT = 0x04
MLDSA_SEED_LENGTH = 32
# Public key and signature lengths in bytes, [FIPS204], Section 4, Table 2.
MLDSA44_PUBLIC_KEY_LENGTH = 1312
MLDSA44_SIGNATURE_LENGTH = 2420
MLDSA65_PUBLIC_KEY_LENGTH = 1952
MLDSA65_SIGNATURE_LENGTH = 3309
MLDSA87_PUBLIC_KEY_LENGTH = 2592
MLDSA87_SIGNATURE_LENGTH = 4627


class SignatureScheme(Protocol):
    name: str
    seed_length: int
    public_key_length: int
    signature_length: int

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """(private key, public key) from a seed of seed_length bytes."""
        ...

    def sign(self, private_key: bytes, message: bytes) -> bytes: ...

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...


def scalar_from_seed(seed: bytes, order: int) -> int:
    """A scalar in [1, order - 1] from a seed: this tool's own rule, not one of the bus."""
    return int.from_bytes(seed, "big") % (order - 1) + 1


@dataclass(frozen=True)
class EcdsaP256:
    """ECDSA over P-256 with SHA-256 [FIPS186-5]; the nonce of [RFC6979]; r and s, 32 bytes each."""

    name: str = "ECDSA P-256 SHA-256"
    seed_length: int = 32
    public_key_length: int = 65
    signature_length: int = 64
    order: int = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        scalar = scalar_from_seed(seed, self.order)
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
    (opt_rand = PK.seed, FIPS 205, Algorithm 19); the seed is SK.seed || SK.prf || PK.seed."""

    name: str = "SLH-DSA-SHA2-192s"
    element_length: int = 24
    seed_length: int = 72
    public_key_length: int = 48
    signature_length: int = 16224

    def _parts(self, seed: bytes) -> tuple[bytes, bytes, bytes, bytes]:
        n = self.element_length
        secret_seed, secret_prf, public_seed = seed[:n], seed[n : 2 * n], seed[2 * n : 3 * n]
        root = XMSS(sha2_192s).node(secret_seed, 0, sha2_192s.h_m, public_seed, Address(sha2_192s.d - 1, 0))
        return secret_seed, secret_prf, public_seed, root

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """FIPS 205, Algorithm 18 (slh_keygen_internal)."""
        secret_seed, secret_prf, public_seed, root = self._parts(seed)
        return secret_seed + secret_prf + public_seed + root, public_seed + root

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        secret = SlhDsaSecretKey.from_digest(private_key, sha2_192s)
        return secret.sign_pure(message, randomize=False)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != self.public_key_length or len(signature) != self.signature_length:
            return False
        return SlhDsaPublicKey.from_digest(public_key, sha2_192s).verify_pure(message, signature)


ECDSA_P256 = EcdsaP256()
MLDSA44 = MlDsa("ML-DSA-44", MLDSA44_PUBLIC_KEY_LENGTH, MLDSA44_SIGNATURE_LENGTH)
MLDSA65 = MlDsa("ML-DSA-65", MLDSA65_PUBLIC_KEY_LENGTH, MLDSA65_SIGNATURE_LENGTH)
MLDSA87 = MlDsa("ML-DSA-87", MLDSA87_PUBLIC_KEY_LENGTH, MLDSA87_SIGNATURE_LENGTH)
SLHDSA_SHA2_192S = SlhDsaSha2192s()
