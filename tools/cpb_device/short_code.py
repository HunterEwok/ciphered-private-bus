# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The two sides of the exchange of a short bootstrapping code (format.md, Section 8.6) as a captured
device runs them: the host, which was given the digits, and the new device, which issued them, with
SPAKE2+ or, in suite 0x0005, SESPAKE. Each side holds the values of one attempt; the messages that
carry them are written and signed in tools/cpb_device/device.py."""

from __future__ import annotations

from typing import Any

from cpb_crypto import pake, suites
from cpb_crypto.curves import PrimeCurve

from cpb_device.wire import RandomSource, Wire

CONTEXT_LABEL = b"CPB short code"
SPAKE2PLUS_OF_SUITE = {
    suites.SUITE_0X0001: pake.P256_SHA256,
    suites.SUITE_0X0002: pake.P256_SHA256,
    suites.SUITE_0X0003: pake.P256_SHA256,
    suites.SUITE_0X0004: pake.P384_SHA512,
}
SESPAKE = pake.SESPAKE_GC256A
SESPAKE_INDEX = b"\x01"
SALT_LENGTH_NAME = "Ncs"
FEWEST_ITERATIONS_NAME = "min_pbkdf_iterations"
# Bytes taken for a random scalar, in lengths of a field element: enough that its bias does not show.
SCALAR_ELEMENTS = 2


def new_scalar(random: RandomSource, label: str, curve: PrimeCurve) -> int:
    """A random number from 1 to the order of the curve less one."""
    taken = random.take(label, SCALAR_ELEMENTS * curve.element_length)
    return int.from_bytes(taken, "big") % (curve.order - 1) + 1


def new_salt(wire: Wire, random: RandomSource) -> bytes:
    return random.take("short code salt", wire.schema.suite_length(wire.suite_number, SALT_LENGTH_NAME) or 0)


def iterations_of(wire: Wire) -> int:
    """The iterations of PBKDF2 a captured new device names: the fewest the format allows, and the one
    count of SESPAKE."""
    if wire.suite_number in SPAKE2PLUS_OF_SUITE:
        return wire.schema.numbers[FEWEST_ITERATIONS_NAME]
    return pake.SESPAKE_ITERATIONS


class Attempt:
    """What both sides of one attempt hold: the salt of the code, the two key references and the
    encoded ShortCodeContext; `shared` is K_shared, or K of SESPAKE, once this side has it."""

    def __init__(self, wire: Wire, salt: bytes, group: dict[str, Any], host: bytes, new_device: bytes) -> None:
        self.wire = wire
        self.salt = salt
        self.host = host
        self.new_device = new_device
        self.context = wire.write(
            "ShortCodeContext", {"label": CONTEXT_LABEL, "cipher_suite": wire.suite_number, "group": group}
        )
        self.shared = b""

    @property
    def spake2plus(self) -> pake.Spake2Plus | None:
        return SPAKE2PLUS_OF_SUITE.get(self.wire.suite_number)

    def mac_a(self, shares: tuple[bytes, bytes]) -> bytes:
        return SESPAKE.mac_a(self.shared, self.host, SESPAKE_INDEX, self.salt, shares, self.context)

    def mac_b(self, shares: tuple[bytes, bytes]) -> bytes:
        return SESPAKE.mac_b(self.shared, self.new_device, SESPAKE_INDEX, self.salt, shares, self.context)


class HostAttempt(Attempt):
    """The host: the Prover of SPAKE2+, or subject A of SESPAKE."""

    def begin(self, digits: bytes, iterations: int, random: RandomSource) -> bytes:
        """`share_p` of the ShortCodeHostAnnouncement."""
        exchange = self.spake2plus
        if exchange is None:
            self.password_point = SESPAKE.password_point(digits, self.salt)
            self.scalar = new_scalar(random, "SESPAKE alpha", SESPAKE.curve)
            self.share_p = SESPAKE.share_a(self.password_point, self.scalar)
        else:
            self.w0, self.w1 = exchange.registration(digits, self.salt, iterations)
            self.scalar = new_scalar(random, "SPAKE2+ x", exchange.curve)
            self.share_p = exchange.share_p(self.w0, self.scalar)
        return self.share_p

    def confirm(self, share_v: bytes, confirm_v: bytes) -> bytes | None:
        """`confirm_p` of the ShortCodeConfirmation, or None where `confirm_v` does not verify."""
        self.shares = (self.share_p, share_v)
        exchange = self.spake2plus
        if exchange is None:
            self.shared, _ = SESPAKE.key_of_a(self.password_point, share_v, self.scalar)
            return self.mac_a(self.shares)
        values = exchange.prover_values(self.w0, self.w1, self.scalar, share_v)
        transcript = exchange.transcript(self.context, self.host, self.new_device, self.shares, values, self.w0)
        keys = exchange.key_schedule(transcript)
        if exchange.confirmation(keys.confirm_v, self.share_p) != confirm_v:
            return None
        self.shared = keys.shared
        return exchange.confirmation(keys.confirm_p, share_v)

    def takes_device_confirmation(self, confirm_b: bytes) -> bool:
        return self.mac_b(self.shares) == confirm_b


class NewDeviceAttempt(Attempt):
    """The new device: the Verifier of SPAKE2+, or subject B of SESPAKE."""

    def answer(self, digits: bytes, iterations: int, share_p: bytes, random: RandomSource) -> tuple[bytes, bytes]:
        """`share_v` and `confirm_v` of the ShortCodeDeviceAnnouncement."""
        exchange = self.spake2plus
        if exchange is None:
            password_point = SESPAKE.password_point(digits, self.salt)
            scalar = new_scalar(random, "SESPAKE beta", SESPAKE.curve)
            share_v, confirm_v = SESPAKE.share_b(password_point, scalar), b""
            self.shares = (share_p, share_v)
            self.shared, _ = SESPAKE.key_of_b(password_point, share_p, scalar)
            self.expected = self.mac_a(self.shares)
            return share_v, confirm_v
        w0, w1 = exchange.registration(digits, self.salt, iterations)
        scalar = new_scalar(random, "SPAKE2+ y", exchange.curve)
        share_v = exchange.share_v(w0, scalar)
        self.shares = (share_p, share_v)
        values = exchange.verifier_values(w0, exchange.verifier_record(w1), scalar, share_p)
        keys = exchange.key_schedule(
            exchange.transcript(self.context, self.host, self.new_device, self.shares, values, w0)
        )
        self.shared = keys.shared
        self.expected = exchange.confirmation(keys.confirm_p, share_v)
        return share_v, exchange.confirmation(keys.confirm_v, share_p)

    def device_confirmation(self) -> bytes | None:
        """`confirm_b` of the ShortCodeDeviceConfirmation, which only SESPAKE has."""
        return self.mac_b(self.shares) if self.spake2plus is None else None
