# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""A second arithmetic on short Weierstrass curves, apart from tools/cpb_crypto/curves.py: Jacobian
coordinates and a Montgomery ladder, so that a value of the vectors is computed here by other
formulas than the ones that wrote it. Slow, not constant time: it only checks vectors.
"""

from __future__ import annotations

from dataclasses import dataclass

# A point in Jacobian coordinates (X, Y, Z) stands for (X / Z^2, Y / Z^3); Z = 0 is the point at
# infinity.
Jacobian = tuple[int, int, int]
Affine = tuple[int, int] | None
INFINITY: Jacobian = (1, 1, 0)
UNCOMPRESSED_PREFIX = b"\x04"
# The factors of the doubling and addition formulas in Jacobian coordinates (Hankerson, Menezes and
# Vanstone, "Guide to Elliptic Curve Cryptography", Springer 2004, Section 3.2.2).
DOUBLING_SLOPE_FACTOR = 3
DOUBLING_S_FACTOR = 4
DOUBLING_Y_FACTOR = 8
TWO = 2


@dataclass(frozen=True)
class SecondCurve:
    """y^2 = x^3 + a*x + b over the prime p, with a base point of prime order and its cofactor."""

    name: str
    p: int
    a: int
    b: int
    base: tuple[int, int]
    order: int
    cofactor: int
    element_length: int

    def on_curve(self, point: tuple[int, int]) -> bool:
        x, y = point
        in_range = 0 <= x < self.p and 0 <= y < self.p
        return in_range and (y * y - x * x * x - self.a * x - self.b) % self.p == 0

    def jacobian(self, point: Affine) -> Jacobian:
        if point is None:
            return INFINITY
        return (point[0], point[1], 1)

    def affine(self, point: Jacobian) -> Affine:
        x, y, z = point
        if z % self.p == 0:
            return None
        inverse = pow(z, -1, self.p)
        squared = inverse * inverse % self.p
        return (x * squared % self.p, y * squared * inverse % self.p)

    def double(self, point: Jacobian) -> Jacobian:
        x, y, z = point
        if z % self.p == 0 or y % self.p == 0:
            return INFINITY
        p = self.p
        y_squared = y * y % p
        s = DOUBLING_S_FACTOR * x * y_squared % p
        z_squared = z * z % p
        m = (DOUBLING_SLOPE_FACTOR * x * x + self.a * z_squared * z_squared) % p
        x3 = (m * m - TWO * s) % p
        y3 = (m * (s - x3) - DOUBLING_Y_FACTOR * y_squared * y_squared) % p
        return (x3, y3, TWO * y * z % p)

    def add(self, first: Jacobian, second: Jacobian) -> Jacobian:
        p = self.p
        if first[2] % p == 0:
            return second
        if second[2] % p == 0:
            return first
        x1, y1, z1 = first
        x2, y2, z2 = second
        z1_squared, z2_squared = z1 * z1 % p, z2 * z2 % p
        u1, u2 = x1 * z2_squared % p, x2 * z1_squared % p
        s1, s2 = y1 * z2_squared * z2 % p, y2 * z1_squared * z1 % p
        if u1 == u2:
            return self.double(first) if s1 == s2 else INFINITY
        h, r = (u2 - u1) % p, (s2 - s1) % p
        h_squared = h * h % p
        h_cubed = h_squared * h % p
        x3 = (r * r - h_cubed - TWO * u1 * h_squared) % p
        y3 = (r * (u1 * h_squared - x3) - s1 * h_cubed) % p
        return (x3, y3, h * z1 * z2 % p)

    def multiply(self, scalar: int, point: Affine) -> Affine:
        """scalar * point by a Montgomery ladder over the bits of the scalar."""
        low, high = INFINITY, self.jacobian(point)
        for position in reversed(range(scalar.bit_length())):
            if (scalar >> position) & 1:
                low, high = self.add(low, high), self.double(high)
            else:
                low, high = self.double(low), self.add(low, high)
        return self.affine(low)

    def sum(self, first: Affine, second: Affine) -> Affine:
        return self.affine(self.add(self.jacobian(first), self.jacobian(second)))

    def negate(self, point: Affine) -> Affine:
        if point is None:
            return None
        return (point[0], (-point[1]) % self.p)

    def big_endian(self, point: tuple[int, int]) -> bytes:
        """The uncompressed point: 0x04, then x and y big-endian."""
        length = self.element_length
        return UNCOMPRESSED_PREFIX + point[0].to_bytes(length, "big") + point[1].to_bytes(length, "big")

    def from_big_endian(self, data: bytes) -> tuple[int, int] | None:
        length = self.element_length
        if len(data) != len(UNCOMPRESSED_PREFIX) + TWO * length or not data.startswith(UNCOMPRESSED_PREFIX):
            return None
        body = data[len(UNCOMPRESSED_PREFIX) :]
        point = (int.from_bytes(body[:length], "big"), int.from_bytes(body[length:], "big"))
        return point if self.on_curve(point) else None

    def little_endian(self, point: tuple[int, int]) -> bytes:
        """x || y, each little-endian, as the GOST curves write a point ([RFC8133], Section 3)."""
        length = self.element_length
        return point[0].to_bytes(length, "little") + point[1].to_bytes(length, "little")

    def from_little_endian(self, data: bytes) -> tuple[int, int] | None:
        length = self.element_length
        if len(data) != TWO * length:
            return None
        point = (int.from_bytes(data[:length], "little"), int.from_bytes(data[length:], "little"))
        return point if self.on_curve(point) else None


def from_parameters(name: str, values: dict[str, int], element_length: int) -> SecondCurve:
    """A curve from p, a, b, m, q, x, y in the canonical form of [RFC7836], Section 5.1, as
    gostcrypto holds a GOST parameter set."""
    return SecondCurve(
        name,
        values["p"],
        values["a"],
        values["b"],
        (values["x"], values["y"]),
        values["q"],
        values["m"] // values["q"],
        element_length,
    )
