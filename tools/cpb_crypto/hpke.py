# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""HPKE in base mode ([RFC9180], Sections 5.1, 5.1.1, 5.2 and 5.3), over any KEM, hash and AEAD of
tools/cpb_crypto, as format.md, Section 11, uses it. The sender's encapsulation takes its randomness
as an argument, so that a vector is written again byte for byte."""

from __future__ import annotations

from dataclasses import dataclass, field

from cpb_crypto.aead import Aead
from cpb_crypto.hashing import HashFunction, hkdf_expand, hkdf_extract
from cpb_crypto.kem import Kem

MODE_BASE = 0x00
IDENTIFIER_LENGTH = 2
LENGTH_PREFIX_LENGTH = 2
HPKE_SUITE_LABEL = b"HPKE"
HPKE_VERSION_LABEL = b"HPKE-v1"
BITS_PER_BYTE = 8


class HpkeError(Exception):
    """OpenError or MessageLimitReachedError of [RFC9180], Section 5.2."""


@dataclass(frozen=True)
class HpkeSuite:
    """A KEM, a KDF and an AEAD with their identifiers ([RFC9180], Section 7)."""

    kem: Kem
    hash_function: HashFunction
    aead: Aead
    kem_id: int
    kdf_id: int
    aead_id: int

    @property
    def suite_id(self) -> bytes:
        return HPKE_SUITE_LABEL + b"".join(
            number.to_bytes(IDENTIFIER_LENGTH, "big") for number in (self.kem_id, self.kdf_id, self.aead_id)
        )

    def labeled_extract(self, salt: bytes, label: bytes, input_keying_material: bytes) -> bytes:
        labeled_input = HPKE_VERSION_LABEL + self.suite_id + label + input_keying_material
        return hkdf_extract(self.hash_function, salt, labeled_input)

    def labeled_expand(self, pseudorandom_key: bytes, label: bytes, info: bytes, length: int) -> bytes:
        labeled_info = length.to_bytes(LENGTH_PREFIX_LENGTH, "big") + HPKE_VERSION_LABEL + self.suite_id + label + info
        return hkdf_expand(self.hash_function, pseudorandom_key, labeled_info, length)

    def key_schedule(self, shared_secret: bytes, info: bytes) -> Context:
        """KeySchedule of [RFC9180], Section 5.1, in base mode: no PSK and an empty PSK identifier."""
        psk_id_hash = self.labeled_extract(b"", b"psk_id_hash", b"")
        info_hash = self.labeled_extract(b"", b"info_hash", info)
        key_schedule_context = bytes([MODE_BASE]) + psk_id_hash + info_hash
        secret = self.labeled_extract(shared_secret, b"secret", b"")
        return Context(
            suite=self,
            key=self.labeled_expand(secret, b"key", key_schedule_context, self.aead.key_length),
            base_nonce=self.labeled_expand(secret, b"base_nonce", key_schedule_context, self.aead.nonce_length),
            exporter_secret=self.labeled_expand(secret, b"exp", key_schedule_context, self.hash_function.output_length),
        )

    def setup_base_sender(self, public_key: bytes, info: bytes, randomness: bytes) -> tuple[bytes, Context]:
        """SetupBaseS of [RFC9180], Section 5.1.1: (enc, context)."""
        shared_secret, encapsulation = self.kem.encap(public_key, randomness)
        return encapsulation, self.key_schedule(shared_secret, info)

    def setup_base_receiver(self, encapsulation: bytes, private_key: bytes, info: bytes) -> Context:
        """SetupBaseR of [RFC9180], Section 5.1.1; raises HpkeError where Decap fails."""
        shared_secret = self.kem.decap(encapsulation, private_key)
        if shared_secret is None:
            raise HpkeError("Decap failed")
        return self.key_schedule(shared_secret, info)


@dataclass
class Context:
    """The encryption context of [RFC9180], Sections 5.2 and 5.3."""

    suite: HpkeSuite
    key: bytes
    base_nonce: bytes
    exporter_secret: bytes
    sequence_number: int = field(default=0)

    def compute_nonce(self, sequence_number: int) -> bytes:
        counter = sequence_number.to_bytes(len(self.base_nonce), "big")
        return bytes(left ^ right for left, right in zip(self.base_nonce, counter, strict=True))

    def _advance(self) -> None:
        if self.sequence_number >= (1 << (BITS_PER_BYTE * len(self.base_nonce))) - 1:
            raise HpkeError("MessageLimitReachedError")
        self.sequence_number += 1

    def seal(self, associated_data: bytes, plaintext: bytes) -> bytes:
        sealed = self.suite.aead.seal(self.key, self.compute_nonce(self.sequence_number), associated_data, plaintext)
        self._advance()
        return sealed

    def open(self, associated_data: bytes, ciphertext: bytes) -> bytes:
        nonce = self.compute_nonce(self.sequence_number)
        plaintext = self.suite.aead.open(self.key, nonce, associated_data, ciphertext)
        if plaintext is None:
            raise HpkeError("OpenError")
        self._advance()
        return plaintext

    def export(self, exporter_context: bytes, length: int) -> bytes:
        return self.suite.labeled_expand(self.exporter_secret, b"sec", exporter_context, length)
