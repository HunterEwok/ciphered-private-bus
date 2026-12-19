# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Authenticated encryption of the cipher suites: `seal` returns the ciphertext with the tag at its
end, `open` returns the plaintext or None (format.md, Section 4.9)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

TAG_LENGTH = 16
NONCE_LENGTH = 12


class Aead(Protocol):
    name: str
    key_length: int
    nonce_length: int
    tag_length: int

    def seal(self, key: bytes, nonce: bytes, associated_data: bytes, plaintext: bytes) -> bytes: ...

    def open(self, key: bytes, nonce: bytes, associated_data: bytes, ciphertext: bytes) -> bytes | None: ...


def _check_lengths(aead: Aead, key: bytes, nonce: bytes) -> None:
    if len(key) != aead.key_length or len(nonce) != aead.nonce_length:
        raise ValueError(f"{aead.name}: key of {len(key)} bytes or nonce of {len(nonce)} bytes")


@dataclass(frozen=True)
class ChaCha20Poly1305Aead:
    """AEAD_CHACHA20_POLY1305 [RFC8439], Section 2.8."""

    name: str = "ChaCha20-Poly1305"
    key_length: int = 32
    nonce_length: int = NONCE_LENGTH
    tag_length: int = TAG_LENGTH

    def seal(self, key: bytes, nonce: bytes, associated_data: bytes, plaintext: bytes) -> bytes:
        _check_lengths(self, key, nonce)
        return ChaCha20Poly1305(key).encrypt(nonce, plaintext, associated_data)

    def open(self, key: bytes, nonce: bytes, associated_data: bytes, ciphertext: bytes) -> bytes | None:
        _check_lengths(self, key, nonce)
        try:
            return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, associated_data)
        except InvalidTag:
            return None


@dataclass(frozen=True)
class AesGcmAead:
    """AEAD_AES_256_GCM [RFC5116], Section 5.2 (and AES-128-GCM of the same section, for its vectors)."""

    name: str = "AES-256-GCM"
    key_length: int = 32
    nonce_length: int = NONCE_LENGTH
    tag_length: int = TAG_LENGTH

    def seal(self, key: bytes, nonce: bytes, associated_data: bytes, plaintext: bytes) -> bytes:
        _check_lengths(self, key, nonce)
        return AESGCM(key).encrypt(nonce, plaintext, associated_data)

    def open(self, key: bytes, nonce: bytes, associated_data: bytes, ciphertext: bytes) -> bytes | None:
        _check_lengths(self, key, nonce)
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
        except InvalidTag:
            return None


@dataclass(frozen=True)
class Sm4GcmAead:
    """AEAD_SM4_GCM ([RFC8998], Section 3.5.1): GCM of NIST SP 800-38D over the block cipher SM4."""

    name: str = "SM4-GCM"
    key_length: int = 16
    nonce_length: int = NONCE_LENGTH
    tag_length: int = TAG_LENGTH

    def seal(self, key: bytes, nonce: bytes, associated_data: bytes, plaintext: bytes) -> bytes:
        _check_lengths(self, key, nonce)
        encryptor = Cipher(algorithms.SM4(key), modes.GCM(nonce)).encryptor()
        encryptor.authenticate_additional_data(associated_data)
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        return ciphertext + encryptor.tag

    def open(self, key: bytes, nonce: bytes, associated_data: bytes, ciphertext: bytes) -> bytes | None:
        _check_lengths(self, key, nonce)
        if len(ciphertext) < self.tag_length:
            return None
        body, tag = ciphertext[: -self.tag_length], ciphertext[-self.tag_length :]
        decryptor = Cipher(algorithms.SM4(key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(associated_data)
        try:
            return decryptor.update(body) + decryptor.finalize()
        except InvalidTag:
            return None


CHACHA20_POLY1305 = ChaCha20Poly1305Aead()
AES_256_GCM = AesGcmAead()
SM4_GCM = Sm4GcmAead()
