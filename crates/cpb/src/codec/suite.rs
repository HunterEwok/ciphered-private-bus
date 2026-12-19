// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Cipher suites and the lengths each sets (format 4.1, 4.2).

/// A registered cipher suite (format 4.1, A.3). The private range 0xF000-0xFFFF (format 4.10)
/// has no suite this implementation knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    /// `cpb_p256_chacha20poly1305_sha256` (format 4.3).
    P256ChaCha20Poly1305Sha256,
    /// `cpb_mldsa44_slhdsa192s_xwing_chacha20poly1305_sha256` (format 4.4).
    MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256,
    /// `cpb_mldsa65_mldsa87_xwing_chacha20poly1305_sha256` (format 4.5).
    MlDsa65MlDsa87XWingChaCha20Poly1305Sha256,
    /// `cpb_mldsa87_mlkem1024_aes256gcm_sha384` (format 4.6).
    MlDsa87MlKem1024Aes256GcmSha384,
    /// `cpb_gost256_gost512_kuznyechikmgm_streebog256` (format 4.7).
    Gost256Gost512KuznyechikMgmStreebog256,
    /// `cpb_sm2_sm4gcm_sm3` (format 4.8).
    Sm2Sm4GcmSm3,
}

/// Every registered cipher suite, in order of value.
pub const REGISTERED_SUITES: [CipherSuite; 6] = [
    CipherSuite::P256ChaCha20Poly1305Sha256,
    CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256,
    CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256,
    CipherSuite::MlDsa87MlKem1024Aes256GcmSha384,
    CipherSuite::Gost256Gost512KuznyechikMgmStreebog256,
    CipherSuite::Sm2Sm4GcmSm3,
];

const SUITE_0001: u16 = 0x0001;
const SUITE_0002: u16 = 0x0002;
const SUITE_0003: u16 = 0x0003;
const SUITE_0004: u16 = 0x0004;
const SUITE_0005: u16 = 0x0005;
const SUITE_0006: u16 = 0x0006;

impl CipherSuite {
    /// The value on the wire (format 4.1).
    #[must_use]
    pub const fn value(self) -> u16 {
        match self {
            Self::P256ChaCha20Poly1305Sha256 => SUITE_0001,
            Self::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256 => SUITE_0002,
            Self::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256 => SUITE_0003,
            Self::MlDsa87MlKem1024Aes256GcmSha384 => SUITE_0004,
            Self::Gost256Gost512KuznyechikMgmStreebog256 => SUITE_0005,
            Self::Sm2Sm4GcmSm3 => SUITE_0006,
        }
    }

    /// The registered suite of a value on the wire, or `None` for the reserved value 0x0000, an
    /// unassigned value and the private range.
    #[must_use]
    pub const fn from_value(value: u16) -> Option<Self> {
        match value {
            SUITE_0001 => Some(Self::P256ChaCha20Poly1305Sha256),
            SUITE_0002 => Some(Self::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256),
            SUITE_0003 => Some(Self::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256),
            SUITE_0004 => Some(Self::MlDsa87MlKem1024Aes256GcmSha384),
            SUITE_0005 => Some(Self::Gost256Gost512KuznyechikMgmStreebog256),
            SUITE_0006 => Some(Self::Sm2Sm4GcmSm3),
            _ => None,
        }
    }

    /// The lengths the suite sets (format 4.2).
    #[must_use]
    pub const fn lengths(self) -> &'static SuiteLengths {
        match self {
            Self::P256ChaCha20Poly1305Sha256 => &LENGTHS_0001,
            Self::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256 => &LENGTHS_0002,
            Self::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256 => &LENGTHS_0003,
            Self::MlDsa87MlKem1024Aes256GcmSha384 => &LENGTHS_0004,
            Self::Gost256Gost512KuznyechikMgmStreebog256 => &LENGTHS_0005,
            Self::Sm2Sm4GcmSm3 => &LENGTHS_0006,
        }
    }
}

/// The lengths in bytes that a cipher suite sets, and its two limits on keys (format 4.2).
/// What one packet that fails to open under a key adds to the count of that key (format 9.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureUnit {
    /// Its weight L + 1, L being the 16-byte blocks of its associated data and plaintext.
    WeightedBlocks,
    /// One, whatever its length.
    Packet,
}

/// A length the suite does not define is `None`, and so is everything that uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteLengths {
    /// The suite.
    pub suite: CipherSuite,
    /// `Nkd`: public key of a device.
    pub device_key: usize,
    /// `Nsd`: signature of a device.
    pub device_signature: usize,
    /// `Nko`: public owner key.
    pub owner_key: usize,
    /// `Nso`: signature of the group owner.
    pub owner_signature: usize,
    /// `Nks`: public key of a session key pair.
    pub session_key: usize,
    /// `Nenc`: encapsulation.
    pub encapsulation: usize,
    /// `Nss`: shared secret of the key encapsulation.
    pub shared_secret: usize,
    /// `Nh`: output of the hash.
    pub hash: usize,
    /// `Nk`: key of the authenticated encryption.
    pub aead_key: usize,
    /// `Nn`: nonce of the authenticated encryption.
    pub aead_nonce: usize,
    /// `Nt`: authentication tag.
    pub aead_tag: usize,
    /// `Nr`: response nonce, max(Nn, Nk).
    pub response_nonce: usize,
    /// `Ncs`: salt of a short bootstrapping code.
    pub short_code_salt: Option<usize>,
    /// `Npe`: element of the group of the password-authenticated key exchange.
    pub short_code_element: Option<usize>,
    /// `Npc`: key confirmation tag of the host and shared key of that exchange.
    pub short_code_host_confirmation: Option<usize>,
    /// `Nvc`: key confirmation tag in the short code device announcement.
    pub short_code_device_announcement_confirmation: Option<usize>,
    /// `Ndc`: key confirmation tag of the short code device confirmation.
    pub short_code_device_confirmation: Option<usize>,
    /// The decimal digits of a short bootstrapping code (format 8.6).
    pub short_code_digits: Option<usize>,
    /// What one packet that fails to open adds to the count of its key (format 9.10).
    pub failure_unit: FailureUnit,
    /// `Nfail`: the count of failed packets, in [`Self::failure_unit`], at which a receiver drops
    /// the key (format 9.10).
    pub failure_limit: u64,
    /// `Nseal`: blocks sealed under one key.
    pub sealed_blocks_limit: Option<u64>,
    /// P: the most 16-byte blocks of associated data and plaintext that a packet of the suite
    /// holds, where a receiver discards a longer packet before it looks for its key (format 9.2,
    /// 9.10; suite 0x0005 only).
    pub packet_blocks_limit: Option<u64>,
}

/// The digits of a short bootstrapping code in the suites with SPAKE2+ (format 8.6).
pub const SPAKE2_PLUS_CODE_DIGITS: usize = 8;
/// The digits of a short bootstrapping code in the suite with SESPAKE (format 8.6).
pub const SESPAKE_CODE_DIGITS: usize = 11;

/// `2^46`, Nfail of the suites with ChaCha20-Poly1305 (format 9.10).
const CHACHA20_POLY1305_FAILED_BLOCKS: u64 = 1 << 46;
/// `2^63`, Nfail of the suites with AES-256-GCM and SM4-GCM (format 9.10).
const GCM_FAILED_BLOCKS: u64 = 1 << 63;
/// `2^21`, Nfail of the suite with Kuznyechik-MGM, counted in packets (format 9.10).
const MGM_FAILED_PACKETS: u64 = 1 << 21;
/// `2^36 - 1`, Nseal of the suites with AES-256-GCM and SM4-GCM (format 9.2).
const GCM_SEALED_BLOCKS: u64 = (1 << 36) - 1;
/// `2^42`, Nseal of the suite with Kuznyechik-MGM (format 9.2).
const MGM_SEALED_BLOCKS: u64 = 1 << 42;
/// P = 1 889 921: the blocks of associated data and plaintext of the longest packet of the suite
/// with Kuznyechik-MGM, a group state update packet (format 9.2, 9.10).
pub const MGM_LONGEST_PACKET_BLOCKS: u64 = 1_889_921;

const LENGTHS_0001: SuiteLengths = SuiteLengths {
    suite: CipherSuite::P256ChaCha20Poly1305Sha256,
    device_key: 65,
    device_signature: 64,
    owner_key: 65,
    owner_signature: 64,
    session_key: 65,
    encapsulation: 65,
    shared_secret: 32,
    hash: 32,
    aead_key: 32,
    aead_nonce: 12,
    aead_tag: 16,
    response_nonce: 32,
    short_code_salt: Some(32),
    short_code_element: Some(65),
    short_code_host_confirmation: Some(32),
    short_code_device_announcement_confirmation: Some(32),
    short_code_device_confirmation: None,
    short_code_digits: Some(SPAKE2_PLUS_CODE_DIGITS),
    failure_unit: FailureUnit::WeightedBlocks,
    failure_limit: CHACHA20_POLY1305_FAILED_BLOCKS,
    sealed_blocks_limit: None,
    packet_blocks_limit: None,
};

const LENGTHS_0002: SuiteLengths = SuiteLengths {
    suite: CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256,
    device_key: 1312,
    device_signature: 2420,
    owner_key: 48,
    owner_signature: 16_224,
    session_key: 1216,
    encapsulation: 1120,
    shared_secret: 32,
    hash: 32,
    aead_key: 32,
    aead_nonce: 12,
    aead_tag: 16,
    response_nonce: 32,
    short_code_salt: Some(32),
    short_code_element: Some(65),
    short_code_host_confirmation: Some(32),
    short_code_device_announcement_confirmation: Some(32),
    short_code_device_confirmation: None,
    short_code_digits: Some(SPAKE2_PLUS_CODE_DIGITS),
    failure_unit: FailureUnit::WeightedBlocks,
    failure_limit: CHACHA20_POLY1305_FAILED_BLOCKS,
    sealed_blocks_limit: None,
    packet_blocks_limit: None,
};

const LENGTHS_0003: SuiteLengths = SuiteLengths {
    suite: CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256,
    device_key: 1952,
    device_signature: 3309,
    owner_key: 2592,
    owner_signature: 4627,
    session_key: 1216,
    encapsulation: 1120,
    shared_secret: 32,
    hash: 32,
    aead_key: 32,
    aead_nonce: 12,
    aead_tag: 16,
    response_nonce: 32,
    short_code_salt: Some(32),
    short_code_element: Some(65),
    short_code_host_confirmation: Some(32),
    short_code_device_announcement_confirmation: Some(32),
    short_code_device_confirmation: None,
    short_code_digits: Some(SPAKE2_PLUS_CODE_DIGITS),
    failure_unit: FailureUnit::WeightedBlocks,
    failure_limit: CHACHA20_POLY1305_FAILED_BLOCKS,
    sealed_blocks_limit: None,
    packet_blocks_limit: None,
};

const LENGTHS_0004: SuiteLengths = SuiteLengths {
    suite: CipherSuite::MlDsa87MlKem1024Aes256GcmSha384,
    device_key: 2592,
    device_signature: 4627,
    owner_key: 2592,
    owner_signature: 4627,
    session_key: 1568,
    encapsulation: 1568,
    shared_secret: 32,
    hash: 48,
    aead_key: 32,
    aead_nonce: 12,
    aead_tag: 16,
    response_nonce: 32,
    short_code_salt: Some(32),
    short_code_element: Some(97),
    short_code_host_confirmation: Some(64),
    short_code_device_announcement_confirmation: Some(64),
    short_code_device_confirmation: None,
    short_code_digits: Some(SPAKE2_PLUS_CODE_DIGITS),
    failure_unit: FailureUnit::WeightedBlocks,
    failure_limit: GCM_FAILED_BLOCKS,
    sealed_blocks_limit: Some(GCM_SEALED_BLOCKS),
    packet_blocks_limit: None,
};

const LENGTHS_0005: SuiteLengths = SuiteLengths {
    suite: CipherSuite::Gost256Gost512KuznyechikMgmStreebog256,
    device_key: 64,
    device_signature: 64,
    owner_key: 128,
    owner_signature: 128,
    session_key: 64,
    encapsulation: 64,
    shared_secret: 32,
    hash: 32,
    aead_key: 32,
    aead_nonce: 16,
    aead_tag: 16,
    response_nonce: 32,
    short_code_salt: Some(16),
    short_code_element: Some(64),
    short_code_host_confirmation: Some(32),
    short_code_device_announcement_confirmation: Some(0),
    short_code_device_confirmation: Some(32),
    short_code_digits: Some(SESPAKE_CODE_DIGITS),
    failure_unit: FailureUnit::Packet,
    failure_limit: MGM_FAILED_PACKETS,
    sealed_blocks_limit: Some(MGM_SEALED_BLOCKS),
    packet_blocks_limit: Some(MGM_LONGEST_PACKET_BLOCKS),
};

const LENGTHS_0006: SuiteLengths = SuiteLengths {
    suite: CipherSuite::Sm2Sm4GcmSm3,
    device_key: 65,
    device_signature: 64,
    owner_key: 65,
    owner_signature: 64,
    session_key: 65,
    encapsulation: 65,
    shared_secret: 32,
    hash: 32,
    aead_key: 16,
    aead_nonce: 12,
    aead_tag: 16,
    response_nonce: 16,
    short_code_salt: None,
    short_code_element: None,
    short_code_host_confirmation: None,
    short_code_device_announcement_confirmation: None,
    short_code_device_confirmation: None,
    short_code_digits: None,
    failure_unit: FailureUnit::WeightedBlocks,
    failure_limit: GCM_FAILED_BLOCKS,
    sealed_blocks_limit: Some(GCM_SEALED_BLOCKS),
    packet_blocks_limit: None,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_round_trip_and_reserved_values_are_unknown() {
        for suite in REGISTERED_SUITES {
            assert_eq!(CipherSuite::from_value(suite.value()), Some(suite));
            assert_eq!(suite.lengths().suite, suite);
        }
        for value in [0x0000, 0x0007, 0xEFFF, 0xF000, 0xFFFF] {
            assert_eq!(CipherSuite::from_value(value), None);
        }
    }

    /// Format 4.2: Nr is max(Nn, Nk); every Nh is at most the 64 bytes of the interface
    /// (api.md 2.3).
    #[test]
    fn derived_lengths_agree() {
        const INTERFACE_HASH_CEILING: usize = 64;
        for suite in REGISTERED_SUITES {
            let lengths = suite.lengths();
            assert_eq!(lengths.response_nonce, lengths.aead_nonce.max(lengths.aead_key));
            assert!(lengths.hash <= INTERFACE_HASH_CEILING);
        }
    }
}
