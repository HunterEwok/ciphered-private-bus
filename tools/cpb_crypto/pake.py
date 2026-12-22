# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The two password-authenticated key exchanges of the short bootstrapping code (format.md,
Section 8.6): SPAKE2+ [RFC9383] on P-256 and P-384, and SESPAKE [RFC8133] on the GOST curve
id-tc26-gost-3410-2012-256-paramSetA. Written from the two texts; the random values x, y, alpha and
beta are inputs, so that a vector is the same every time it is written. Slow, not constant time:
it only writes and checks vectors.
"""

from __future__ import annotations

from dataclasses import dataclass

from cpb_crypto import curves, gost, hashing
from cpb_crypto.curves import Point, PointError, PrimeCurve
from cpb_crypto.hashing import HashFunction

# [RFC9383], Section 3.2: lengths in the transcript are eight bytes, little-endian.
LENGTH_PREFIX_BYTES = 8
CONFIRMATION_KEYS_LABEL = b"ConfirmationKeys"
SHARED_KEY_LABEL = b"SharedKey"
CONFIRMATION_KEY_COUNT = 2
# [RFC8133], Section 4.3, Steps 20 and 26: the first byte of the input of MAC_A and of MAC_B.
MAC_A_PREFIX = b"\x01"
MAC_B_PREFIX = b"\x02"
# [RFC8133], Section 4.1: the iterations of F, and its output for a q of 256 bits (Appendix A.2).
SESPAKE_ITERATIONS = 2000
SESPAKE_F_LENGTH = 32
# format.md, Section 8.6: w0s || w1s, each half ceil(log2(p)) + 64 bits.
P256_REGISTRATION_LENGTH = 80
P384_REGISTRATION_LENGTH = 112


class PakeError(Exception):
    """A share that is not a point of the group, or that the exchange refuses."""


def length_prefixed(value: bytes) -> bytes:
    return len(value).to_bytes(LENGTH_PREFIX_BYTES, "little") + value


@dataclass(frozen=True)
class Spake2PlusKeys:
    """K_main, K_confirmP, K_confirmV and K_shared of [RFC9383], Section 3.4."""

    main: bytes
    confirm_p: bytes
    confirm_v: bytes
    shared: bytes


@dataclass(frozen=True)
class Spake2Plus:
    """One ciphersuite of [RFC9383], Section 4: the group with its points M and N, and the hash under
    its HKDF and HMAC; `registration_length` is the length of w0s || w1s (format.md, Section 8.6)."""

    name: str
    curve: PrimeCurve
    point_m: bytes
    point_n: bytes
    hash_function: HashFunction
    registration_length: int

    @property
    def m(self) -> Point:
        return self.curve.decode_compressed(self.point_m)

    @property
    def n(self) -> Point:
        return self.curve.decode_compressed(self.point_n)

    def encode(self, point: Point) -> bytes:
        return self.curve.encode_uncompressed(point)

    def encode_shared(self, point: Point) -> bytes:
        """Z or V: a side whose peer sent a share that makes either the point at infinity ends the
        attempt, as for a share that fails the check ([RFC9383], Section 6)."""
        if point is None:
            raise PakeError(f"{self.name}: Z or V is the point at infinity")
        return self.encode(point)

    def decode_share(self, data: bytes) -> Point:
        """A share as [RFC9383], Section 6, takes it: a point of the group, not the identity."""
        try:
            point = self.curve.decode_uncompressed(data)
        except PointError as error:
            raise PakeError(f"{self.name}: {error}") from error
        if point is None:
            raise PakeError(f"{self.name}: the identity")
        return point

    def scalar_bytes(self, value: int) -> bytes:
        return value.to_bytes(self.curve.element_length, "big")

    def registration(self, password: bytes, salt: bytes, iterations: int) -> tuple[int, int]:
        """w0 and w1 from PBKDF2 of len(pw) || pw || len(nil) || len(nil) (format.md, Section 8.6)."""
        material = length_prefixed(password) + length_prefixed(b"") + length_prefixed(b"")
        output = hashing.pbkdf2(self.hash_function, material, salt, iterations, self.registration_length)
        half = self.registration_length // CONFIRMATION_KEY_COUNT
        order = self.curve.order
        return int.from_bytes(output[:half], "big") % order, int.from_bytes(output[half:], "big") % order

    def verifier_record(self, w1: int) -> bytes:
        """L = w1*P, which the Verifier keeps beside w0."""
        return self.encode(self.curve.multiply(w1, self.curve.generator))

    def share_p(self, w0: int, x: int) -> bytes:
        point = self.curve.add(self.curve.multiply(x, self.curve.generator), self.curve.multiply(w0, self.m))
        return self.encode(point)

    def share_v(self, w0: int, y: int) -> bytes:
        point = self.curve.add(self.curve.multiply(y, self.curve.generator), self.curve.multiply(w0, self.n))
        return self.encode(point)

    def prover_values(self, w0: int, w1: int, x: int, share_v: bytes) -> tuple[bytes, bytes]:
        """Z and V of the Prover ([RFC9383], Section 3.3)."""
        base = self.curve.add(self.decode_share(share_v), self.curve.negate(self.curve.multiply(w0, self.n)))
        cofactor = self.curve.cofactor
        return (
            self.encode_shared(self.curve.multiply(cofactor * x, base)),
            self.encode_shared(self.curve.multiply(cofactor * w1, base)),
        )

    def verifier_values(self, w0: int, record: bytes, y: int, share_p: bytes) -> tuple[bytes, bytes]:
        """Z and V of the Verifier ([RFC9383], Section 3.3)."""
        base = self.curve.add(self.decode_share(share_p), self.curve.negate(self.curve.multiply(w0, self.m)))
        cofactor = self.curve.cofactor
        record_point = self.curve.decode_uncompressed(record)
        return (
            self.encode_shared(self.curve.multiply(cofactor * y, base)),
            self.encode_shared(self.curve.multiply(cofactor * y, record_point)),
        )

    def transcript(
        self,
        context: bytes,
        id_prover: bytes,
        id_verifier: bytes,
        shares: tuple[bytes, bytes],
        values: tuple[bytes, bytes],
        w0: int,
    ) -> bytes:
        """TT of [RFC9383], Section 3.3."""
        parts = (
            context,
            id_prover,
            id_verifier,
            self.encode(self.m),
            self.encode(self.n),
            *shares,
            *values,
            self.scalar_bytes(w0),
        )
        return b"".join(length_prefixed(part) for part in parts)

    def key_schedule(self, transcript: bytes) -> Spake2PlusKeys:
        """[RFC9383], Section 3.4: KDF is HKDF with an empty salt, each key of the hash's length."""
        length = self.hash_function.output_length
        main = self.hash_function.digest(transcript)
        confirmation = hashing.hkdf(
            self.hash_function, b"", main, CONFIRMATION_KEYS_LABEL, CONFIRMATION_KEY_COUNT * length
        )
        shared = hashing.hkdf(self.hash_function, b"", main, SHARED_KEY_LABEL, length)
        return Spake2PlusKeys(main, confirmation[:length], confirmation[length:], shared)

    def confirmation(self, key: bytes, share: bytes) -> bytes:
        """confirmP = MAC(K_confirmP, shareV), confirmV = MAC(K_confirmV, shareP)."""
        return hashing.hmac(self.hash_function, key, share)


P256_SHA256 = Spake2Plus(
    "P256-SHA256-HKDF-SHA256-HMAC-SHA256",
    curves.P256_CURVE,
    bytes.fromhex("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"),
    bytes.fromhex("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"),
    hashing.SHA256,
    registration_length=P256_REGISTRATION_LENGTH,
)
P384_SHA512 = Spake2Plus(
    "P384-SHA512-HKDF-SHA512-HMAC-SHA512",
    curves.P384_CURVE,
    bytes.fromhex("030ff0895ae5ebf6187080a82d82b42e2765e3b2f8749c7e05eba366434b363d3dc36f15314739074d2eb8613fceec2853"),
    bytes.fromhex("02c72cf2e390853a1c1c4ad816a62fd15824f56078918f43f922ca21518f9c543bb252c5490214cf9aa3f0baab4b665c10"),
    hashing.SHA512,
    registration_length=P384_REGISTRATION_LENGTH,
)


@dataclass(frozen=True)
class Sespake:
    """SESPAKE of [RFC8133] with N = 1 on one GOST curve: the point Q_1 of its Appendix A.1, the hash
    and HMAC of GOST R 34.11-2012 with 256 bits, and the PRF of F with 512 bits (Appendix A.2)."""

    curve: PrimeCurve
    point_q1: tuple[int, int]
    hash_function: HashFunction
    prf_hash: HashFunction

    def encode(self, point: Point) -> bytes:
        """BYTES(Q) of [RFC8133], Section 3: x and y, each little-endian."""
        return self.curve.encode_little_endian(point)

    def decode(self, data: bytes) -> Point:
        try:
            return self.curve.decode_little_endian(data)
        except PointError as error:
            raise PakeError(str(error)) from error

    def password_point(self, password: bytes, salt: bytes) -> Point:
        """Q_PW = int(F(PW, salt, 2000))*Q_1, int little-endian ([RFC8133], Sections 3 and 4.1)."""
        derived = hashing.pbkdf2(self.prf_hash, password, salt, SESPAKE_ITERATIONS, SESPAKE_F_LENGTH)
        return self.curve.multiply(int.from_bytes(derived, "little"), self.point_q1)

    def share_a(self, password_point: Point, alpha: int) -> bytes:
        """u_1 = alpha*P - Q_PW (Step 9)."""
        alpha_p = self.curve.multiply(alpha, self.curve.generator)
        return self.encode(self.curve.add(alpha_p, self.curve.negate(password_point)))

    def share_b(self, password_point: Point, beta: int) -> bytes:
        """u_2 = beta*P + Q_PW (Step 14)."""
        return self.encode(self.curve.add(self.curve.multiply(beta, self.curve.generator), password_point))

    def key(self, point: Point, scalar: int) -> tuple[bytes, bool]:
        """K = HASH(BYTES((m/q*scalar mod q)*Q)), and whether Q was the small-order case z = 1
        (Steps 12, 13, 17 and 18); with z = 1 the point is scalar*P."""
        cofactor = self.curve.cofactor
        small = self.curve.multiply(cofactor, point) is None
        if small:
            point = self.curve.multiply(scalar, self.curve.generator)
        factor = cofactor * scalar % self.curve.order
        return self.hash_function.digest(self.encode(self.curve.multiply(factor, point))), small

    def key_of_b(self, password_point: Point, share_a: bytes, beta: int) -> tuple[bytes, bool]:
        return self.key(self.curve.add(self.decode(share_a), password_point), beta)

    def key_of_a(self, password_point: Point, share_b: bytes, alpha: int) -> tuple[bytes, bool]:
        return self.key(self.curve.add(self.decode(share_b), self.curve.negate(password_point)), alpha)

    def mac_a(
        self, key: bytes, id_a: bytes, index: bytes, salt: bytes, shares: tuple[bytes, bytes], tail: bytes
    ) -> bytes:
        """MAC_A = HMAC(K_A, 0x01 || ID_A || ind || salt || U_1 || U_2 || ID_ALG || DATA_A)."""
        return hashing.hmac(self.hash_function, key, MAC_A_PREFIX + id_a + index + salt + b"".join(shares) + tail)

    def mac_b(
        self, key: bytes, id_b: bytes, index: bytes, salt: bytes, shares: tuple[bytes, bytes], tail: bytes
    ) -> bytes:
        """MAC_B = HMAC(K_B, 0x02 || ID_B || ind || salt || U_1 || U_2 || ID_ALG || DATA_A || DATA_B)."""
        return hashing.hmac(self.hash_function, key, MAC_B_PREFIX + id_b + index + salt + b"".join(shares) + tail)


# [RFC8133], Appendix A.1.6: Q_1 of id-tc26-gost-3410-2012-256-paramSetA, in the canonical form.
GC256A_Q1 = (
    0xB51ADF93A40AB15792164FAD3352F95B66369EB2A4EF5EFAE32829320363350E,
    0x74A358CC08593612F5955D249C96AFB7E8B0BB6D8BD2BBE491046650D822BE18,
)
SESPAKE_GC256A = Sespake(gost.GC256A.curve, GC256A_Q1, gost.STREEBOG256, gost.STREEBOG512)
