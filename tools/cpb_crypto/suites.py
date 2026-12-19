# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The cipher suites of format.md, Section 4: for each, its algorithms, the lengths of Section 4.2
and the HPKE identifiers of Section 11.2, and the steps of Sections 9 to 11 built from them."""

from __future__ import annotations

from dataclasses import dataclass

from cpb_crypto import aead, gost, hashing, hpke, kem, signatures
from cpb_crypto.aead import Aead
from cpb_crypto.hashing import HashFunction, hkdf_expand, hkdf_extract
from cpb_crypto.kem import Kem
from cpb_crypto.signatures import SignatureScheme

# format.md, Section 10.1: the label of KDFLabel begins with this prefix; its length fields.
LABEL_PREFIX = b"CPB "
KDF_LENGTH_FIELD = 2
KDF_LABEL_LENGTH_FIELD = 1
KDF_CONTEXT_LENGTH_FIELD = 2
# format.md, Section 10.4: the length fields of RefHashInput.
REF_LABEL_LENGTH_FIELD = 1
REF_VALUE_LENGTH_FIELD = 4
# format.md, Section 9.1: Nkp, the length of a key pointer, and of a sequence number.
KEY_POINTER_LENGTH = 8
SEQUENCE_NUMBER_LENGTH = 8
# The identifiers of the HPKE algorithms ([RFC9180], Section 7; [HPKE-PQ], Section 8.1; [XWING],
# Section 7) that format.md, Section 11.2, names.
KEM_DHKEM_P256 = 0x0010
KEM_XWING = 0x647A
KEM_MLKEM1024 = 0x0042
KDF_HKDF_SHA256 = 0x0001
KDF_HKDF_SHA384 = 0x0002
AEAD_AES_256_GCM = 0x0002
AEAD_CHACHA20_POLY1305 = 0x0003
# The numbers of the cipher suites (format.md, Section 4.1); suites 0x0005 and 0x0006 also use theirs
# as their HPKE identifiers (Section 11.2).
SUITE_0X0001 = 0x0001
SUITE_0X0002 = 0x0002
SUITE_0X0003 = 0x0003
SUITE_0X0004 = 0x0004
SUITE_0X0005 = 0x0005
SUITE_0X0006 = 0x0006


@dataclass(frozen=True)
class PacketAead:
    """The authenticated encryption of packets (format.md, Sections 9.1 and 9.2): the nonce is the
    sequence number XORed into the IV; in suite 0x0005 the key is TLSTREE(key, sequence_number)."""

    aead: Aead
    tlstree: bool = False

    def nonce(self, iv: bytes, sequence_number: int) -> bytes:
        counter = sequence_number.to_bytes(len(iv), "big")
        return bytes(left ^ right for left, right in zip(iv, counter, strict=True))

    def key(self, key: bytes, sequence_number: int) -> bytes:
        return gost.tlstree(key, sequence_number) if self.tlstree else key

    def seal(self, key: bytes, iv: bytes, sequence_number: int, header: bytes, content: bytes) -> bytes:
        nonce = self.nonce(iv, sequence_number)
        return self.aead.seal(self.key(key, sequence_number), nonce, header, content)

    def open(self, key: bytes, iv: bytes, sequence_number: int, header: bytes, sealed: bytes) -> bytes | None:
        nonce = self.nonce(iv, sequence_number)
        return self.aead.open(self.key(key, sequence_number), nonce, header, sealed)


@dataclass(frozen=True)
class CipherSuite:
    """One cipher suite of format.md, Sections 4.3 to 4.8."""

    number: int
    device_signature: SignatureScheme
    owner_signature: SignatureScheme
    kem: Kem
    hash_function: HashFunction
    aead: Aead
    packet_aead: PacketAead
    hpke_identifiers: tuple[int, int, int]

    @property
    def lengths(self) -> dict[str, int]:
        """The lengths of format.md, Section 4.2, that the algorithms give."""
        return {
            "Nkd": self.device_signature.public_key_length,
            "Nsd": self.device_signature.signature_length,
            "Nko": self.owner_signature.public_key_length,
            "Nso": self.owner_signature.signature_length,
            "Nks": self.kem.public_key_length,
            "Nenc": self.kem.encapsulation_length,
            "Nss": self.kem.shared_secret_length,
            "Nh": self.hash_function.output_length,
            "Nk": self.aead.key_length,
            "Nn": self.aead.nonce_length,
            "Nt": self.aead.tag_length,
            "Nr": max(self.aead.nonce_length, self.aead.key_length),
        }

    @property
    def hpke(self) -> hpke.HpkeSuite:
        kem_id, kdf_id, aead_id = self.hpke_identifiers
        return hpke.HpkeSuite(self.kem, self.hash_function, self.aead, kem_id, kdf_id, aead_id)

    def hkdf_extract(self, salt: bytes, input_keying_material: bytes) -> bytes:
        return hkdf_extract(self.hash_function, salt, input_keying_material)

    def hmac(self, key: bytes, message: bytes) -> bytes:
        return hashing.hmac(self.hash_function, key, message)

    def expand_with_label(self, secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
        """ExpandWithLabel of format.md, Section 10.1."""
        full_label = LABEL_PREFIX + label
        kdf_label = (
            length.to_bytes(KDF_LENGTH_FIELD, "big")
            + len(full_label).to_bytes(KDF_LABEL_LENGTH_FIELD, "big")
            + full_label
            + len(context).to_bytes(KDF_CONTEXT_LENGTH_FIELD, "big")
            + context
        )
        return hkdf_expand(self.hash_function, secret, kdf_label, length)

    def ref_hash(self, label: bytes, value: bytes) -> bytes:
        """RefHash of format.md, Section 10.4; the label is given whole, "CPB ..." included."""
        ref_hash_input = (
            len(label).to_bytes(REF_LABEL_LENGTH_FIELD, "big")
            + label
            + len(value).to_bytes(REF_VALUE_LENGTH_FIELD, "big")
            + value
        )
        return self.hash_function.digest(ref_hash_input)

    def packet_keys(self, input_keying_material: bytes, key_context: bytes) -> dict[str, bytes]:
        """format.md, Section 10.2: prk, key, iv and key pointer of one direction."""
        prk = self.hkdf_extract(b"", input_keying_material)
        return {
            "prk": prk,
            "key": self.expand_with_label(prk, b"packet key", key_context, self.aead.key_length),
            "iv": self.expand_with_label(prk, b"packet iv", key_context, self.aead.nonce_length),
            "key_pointer": self.expand_with_label(prk, b"key pointer", key_context, KEY_POINTER_LENGTH),
        }


def _dhkem(name: str, group: kem.DiffieHellmanGroup, hash_function: HashFunction, kem_id: int) -> kem.Dhkem:
    return kem.Dhkem(name, group, hash_function, kem_id)


GOST_KUZNYECHIK_MGM = gost.KUZNYECHIK_MGM

SUITES = {
    SUITE_0X0001: CipherSuite(
        SUITE_0X0001,
        signatures.ECDSA_P256,
        signatures.ECDSA_P256,
        kem.DHKEM_P256_HKDF_SHA256,
        hashing.SHA256,
        aead.CHACHA20_POLY1305,
        PacketAead(aead.CHACHA20_POLY1305),
        (KEM_DHKEM_P256, KDF_HKDF_SHA256, AEAD_CHACHA20_POLY1305),
    ),
    SUITE_0X0002: CipherSuite(
        SUITE_0X0002,
        signatures.MLDSA44,
        signatures.SLHDSA_SHA2_192S,
        kem.XWING,
        hashing.SHA256,
        aead.CHACHA20_POLY1305,
        PacketAead(aead.CHACHA20_POLY1305),
        (KEM_XWING, KDF_HKDF_SHA256, AEAD_CHACHA20_POLY1305),
    ),
    SUITE_0X0003: CipherSuite(
        SUITE_0X0003,
        signatures.MLDSA65,
        signatures.MLDSA87,
        kem.XWING,
        hashing.SHA256,
        aead.CHACHA20_POLY1305,
        PacketAead(aead.CHACHA20_POLY1305),
        (KEM_XWING, KDF_HKDF_SHA256, AEAD_CHACHA20_POLY1305),
    ),
    SUITE_0X0004: CipherSuite(
        SUITE_0X0004,
        signatures.MLDSA87,
        signatures.MLDSA87,
        kem.MLKEM1024,
        hashing.SHA384,
        aead.AES_256_GCM,
        PacketAead(aead.AES_256_GCM),
        (KEM_MLKEM1024, KDF_HKDF_SHA384, AEAD_AES_256_GCM),
    ),
    SUITE_0X0005: CipherSuite(
        SUITE_0X0005,
        gost.GOST256_SIGNATURE,
        gost.GOST512_SIGNATURE,
        _dhkem("DHKEM(GC256A, HKDF-Streebog-256)", gost.gost_group(gost.GC256A), gost.STREEBOG256, SUITE_0X0005),
        gost.STREEBOG256,
        GOST_KUZNYECHIK_MGM,
        PacketAead(GOST_KUZNYECHIK_MGM, tlstree=True),
        (SUITE_0X0005, SUITE_0X0005, SUITE_0X0005),
    ),
    SUITE_0X0006: CipherSuite(
        SUITE_0X0006,
        signatures.SM2_WITH_SM3,
        signatures.SM2_WITH_SM3,
        _dhkem("DHKEM(curveSM2, HKDF-SM3)", kem.SM2_GROUP, hashing.SM3, SUITE_0X0006),
        hashing.SM3,
        aead.SM4_GCM,
        PacketAead(aead.SM4_GCM),
        (SUITE_0X0006, SUITE_0X0006, SUITE_0X0006),
    ),
}
