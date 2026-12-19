# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Arithmetic of short Weierstrass curves y^2 = x^3 + ax + b over a prime field, in affine
coordinates, for the curves no pinned library gives a Diffie-Hellman function on: curveSM2
([RFC8998], Section 3.2.1) and the GOST curves ([RFC7091], Section 5.2). It is slow and does not run
in constant time; it only writes and checks vectors.

The same code is checked on P-256 against the vectors of [RFC9180] and Project Wycheproof
(tools/crypto_tests/).
"""

from __future__ import annotations

from dataclasses import dataclass

Point = tuple[int, int] | None
"""A point in affine coordinates; None is the point at infinity."""

UNCOMPRESSED_POINT = 0x04
FIELD_ELEMENT_LENGTH = 32


class PointError(Exception):
    """Bytes that are not a point of the curve, or a point at infinity where one is not allowed."""


@dataclass(frozen=True)
class PrimeCurve:
    name: str
    p: int
    a: int
    b: int
    generator_x: int
    generator_y: int
    order: int
    cofactor: int = 1
    element_length: int = FIELD_ELEMENT_LENGTH

    @property
    def generator(self) -> Point:
        return (self.generator_x, self.generator_y)

    def contains(self, point: Point) -> bool:
        if point is None:
            return True
        x, y = point
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, first: Point, second: Point) -> Point:
        if first is None:
            return second
        if second is None:
            return first
        x1, y1 = first
        x2, y2 = second
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if first == second:
            slope = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p) % self.p
        else:
            slope = (y2 - y1) * pow(x2 - x1, -1, self.p) % self.p
        x3 = (slope * slope - x1 - x2) % self.p
        return (x3, (slope * (x1 - x3) - y1) % self.p)

    def multiply(self, scalar: int, point: Point) -> Point:
        result: Point = None
        addend = point
        while scalar > 0:
            if scalar & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)
            scalar >>= 1
        return result

    def check(self) -> None:
        """The generator is on the curve and has the order given."""
        if not self.contains(self.generator) or self.multiply(self.order, self.generator) is not None:
            raise PointError(f"{self.name}: the generator is not a point of order n")

    def encode_uncompressed(self, point: Point) -> bytes:
        """0x04 || x || y, big-endian ([RFC9180], Section 7.1.1; [RFC8998] as format.md, Section 4.8)."""
        if point is None:
            raise PointError("the point at infinity has no encoding")
        x, y = point
        return (
            bytes([UNCOMPRESSED_POINT])
            + x.to_bytes(self.element_length, "big")
            + y.to_bytes(self.element_length, "big")
        )

    def decode_uncompressed(self, data: bytes) -> Point:
        if len(data) != 1 + 2 * self.element_length or data[0] != UNCOMPRESSED_POINT:
            raise PointError(f"{self.name}: not an uncompressed point of {1 + 2 * self.element_length} bytes")
        point = (
            int.from_bytes(data[1 : 1 + self.element_length], "big"),
            int.from_bytes(data[1 + self.element_length :], "big"),
        )
        if not self.contains(point):
            raise PointError(f"{self.name}: the point is not on the curve")
        return point

    def encode_little_endian(self, point: Point) -> bytes:
        """x || y, each little-endian ([RFC9215], Section 4.3, as format.md, Section 4.7)."""
        if point is None:
            raise PointError("the point at infinity has no encoding")
        x, y = point
        return x.to_bytes(self.element_length, "little") + y.to_bytes(self.element_length, "little")

    def decode_little_endian(self, data: bytes) -> Point:
        if len(data) != 2 * self.element_length:
            raise PointError(f"{self.name}: not a point of {2 * self.element_length} bytes")
        point = (
            int.from_bytes(data[: self.element_length], "little"),
            int.from_bytes(data[self.element_length :], "little"),
        )
        if not self.contains(point):
            raise PointError(f"{self.name}: the point is not on the curve")
        return point


# P-256 of [FIPS186-5] (SP 800-186, Section 3.2.1.3): only to check this code against vectors.
P256_PRIME = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_COEFFICIENT_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
P256_COEFFICIENT_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_GENERATOR_X = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GENERATOR_Y = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# curveSM2 of [RFC8998], Section 3.2.1.
SM2_PRIME = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
SM2_COEFFICIENT_A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
SM2_COEFFICIENT_B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
SM2_GENERATOR_X = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
SM2_GENERATOR_Y = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
SM2_ORDER = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123

P256_CURVE = PrimeCurve(
    "P-256", P256_PRIME, P256_COEFFICIENT_A, P256_COEFFICIENT_B, P256_GENERATOR_X, P256_GENERATOR_Y, P256_ORDER
)
CURVE_SM2 = PrimeCurve(
    "curveSM2", SM2_PRIME, SM2_COEFFICIENT_A, SM2_COEFFICIENT_B, SM2_GENERATOR_X, SM2_GENERATOR_Y, SM2_ORDER
)
