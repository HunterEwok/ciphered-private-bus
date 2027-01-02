// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `Hash` of a cipher suite (format 4.3 to 4.8), from the crates that the core takes it from too.

use cpb::codec::CipherSuite;
use cpb::device::log::KeyReference;

// The crates of the hashes give one and the same trait.
#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004"
))]
use sha2::Digest;
#[cfg(all(
    feature = "suite-0x0006",
    not(any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0005"
    ))
))]
use sm3::Digest;
#[cfg(all(
    feature = "suite-0x0005",
    not(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003", feature = "suite-0x0004"))
))]
use streebog::Digest;

/// The hash of a cipher suite of this build while it is computed.
#[derive(Clone)]
pub(crate) enum Hash {
    #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
    Sha256(sha2::Sha256),
    #[cfg(feature = "suite-0x0004")]
    Sha384(sha2::Sha384),
    #[cfg(feature = "suite-0x0005")]
    Streebog256(streebog::Streebog256),
    #[cfg(feature = "suite-0x0006")]
    Sm3(sm3::Sm3),
    /// A build may have no cipher suite at all.
    #[cfg(not(any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0005",
        feature = "suite-0x0006"
    )))]
    #[allow(dead_code, reason = "nothing makes it: it stands for the hash in a build without a cipher suite")]
    NoSuite,
}

impl Hash {
    /// The hash of `suite` (format 4.3 to 4.8); `None` if this build does not have it. Here alone a cipher
    /// suite is given its hash.
    pub(crate) fn of_suite(suite: CipherSuite) -> Option<Self> {
        match suite {
            #[cfg(feature = "suite-0x0001")]
            CipherSuite::P256ChaCha20Poly1305Sha256 => Some(Self::Sha256(sha2::Sha256::default())),
            #[cfg(feature = "suite-0x0002")]
            CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256 => Some(Self::Sha256(sha2::Sha256::default())),
            #[cfg(feature = "suite-0x0003")]
            CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256 => Some(Self::Sha256(sha2::Sha256::default())),
            #[cfg(feature = "suite-0x0004")]
            CipherSuite::MlDsa87MlKem1024Aes256GcmSha384 => Some(Self::Sha384(sha2::Sha384::default())),
            #[cfg(feature = "suite-0x0005")]
            CipherSuite::Gost256Gost512KuznyechikMgmStreebog256 => {
                Some(Self::Streebog256(streebog::Streebog256::default()))
            }
            #[cfg(feature = "suite-0x0006")]
            CipherSuite::Sm2Sm4GcmSm3 => Some(Self::Sm3(sm3::Sm3::default())),
            _ => None,
        }
    }

    /// Takes the next part of what is hashed.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        match self {
            #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
            Self::Sha256(hash) => hash.update(bytes),
            #[cfg(feature = "suite-0x0004")]
            Self::Sha384(hash) => hash.update(bytes),
            #[cfg(feature = "suite-0x0005")]
            Self::Streebog256(hash) => hash.update(bytes),
            #[cfg(feature = "suite-0x0006")]
            Self::Sm3(hash) => hash.update(bytes),
            #[cfg(not(any(
                feature = "suite-0x0001",
                feature = "suite-0x0002",
                feature = "suite-0x0003",
                feature = "suite-0x0004",
                feature = "suite-0x0005",
                feature = "suite-0x0006"
            )))]
            Self::NoSuite => {
                let _ = bytes;
            }
        }
    }

    /// The hash of everything taken so far; `None` only without a cipher suite.
    pub(crate) fn finish(&self) -> Option<KeyReference> {
        match self {
            #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
            Self::Sha256(hash) => KeyReference::new(&hash.clone().finalize()),
            #[cfg(feature = "suite-0x0004")]
            Self::Sha384(hash) => KeyReference::new(&hash.clone().finalize()),
            #[cfg(feature = "suite-0x0005")]
            Self::Streebog256(hash) => KeyReference::new(&hash.clone().finalize()),
            #[cfg(feature = "suite-0x0006")]
            Self::Sm3(hash) => KeyReference::new(&hash.clone().finalize()),
            #[cfg(not(any(
                feature = "suite-0x0001",
                feature = "suite-0x0002",
                feature = "suite-0x0003",
                feature = "suite-0x0004",
                feature = "suite-0x0005",
                feature = "suite-0x0006"
            )))]
            Self::NoSuite => None,
        }
    }
}

/// The label of the number of a bootstrapping code.
const CODE_NUMBER_LABEL: &[u8] = b"CPB code number";

/// The code number of a bootstrapping code with this secret: `RefHash("CPB code number", code_secret)`
/// (format 8.2, 10.4). `None` for a cipher suite that this build does not have.
pub(crate) fn code_number(suite: CipherSuite, code_secret: &[u8]) -> Option<KeyReference> {
    let mut hash = Hash::of_suite(suite)?;
    // RefHashInput: the label with its length in one byte, the value with its length in four.
    hash.update(&[u8::try_from(CODE_NUMBER_LABEL.len()).ok()?]);
    hash.update(CODE_NUMBER_LABEL);
    hash.update(&u32::try_from(code_secret.len()).ok()?.to_be_bytes());
    hash.update(code_secret);
    hash.finish()
}
