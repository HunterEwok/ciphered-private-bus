// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The object hash (`object-transfer.md` 2.3): `Hash` of the cipher suite over the content alone.

use core::fmt;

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

use crate::refusal::Refusal;

/// The hash of the content of an object, which names it. It is made without a label, so it is a type
/// of its own and is never used as another hash of the bus, such as a key reference.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct ObjectHash(KeyReference);

impl ObjectHash {
    /// The object hash with these bytes, or `None` if they are more than any cipher suite has.
    #[must_use]
    pub fn new(hash: &[u8]) -> Option<Self> {
        KeyReference::new(hash).map(Self)
    }

    /// Its bytes; empty for none.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Whether it is an application data hash that says that there are no data (`object-transfer.md` 6.1).
    pub(crate) fn is_zero(&self) -> bool {
        self.as_bytes().iter().all(|byte| *byte == 0)
    }
}

impl fmt::Debug for ObjectHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ObjectHash(")?;
        for byte in self.as_bytes() {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

/// The hash of a cipher suite of this build while it is computed.
#[derive(Clone)]
enum Hash {
    #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
    Sha256(sha2::Sha256),
    #[cfg(feature = "suite-0x0004")]
    Sha384(sha2::Sha384),
    #[cfg(feature = "suite-0x0005")]
    Streebog256(streebog::Streebog256),
    #[cfg(feature = "suite-0x0006")]
    Sm3(sm3::Sm3),
    /// A build may have no cipher suite at all.
    #[allow(dead_code, reason = "nothing makes it: it stands for the hash in a build without a cipher suite")]
    NoSuite,
}

impl Hash {
    /// The hash of `suite` (format 4.3 to 4.8); `None` if this build does not have it. Here alone a cipher
    /// suite is given its hash.
    fn of_suite(suite: CipherSuite) -> Option<Self> {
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
}

/// Computes an object hash from the content, given in order in parts of any length.
#[derive(Clone)]
pub struct ObjectHasher(Hash);

impl fmt::Debug for ObjectHasher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ObjectHasher")
    }
}

impl ObjectHasher {
    /// Begins the hash of an object in a group with this cipher suite.
    ///
    /// # Errors
    ///
    /// [`Refusal::SuiteNotBuilt`] for a cipher suite that this build does not have.
    pub fn new(suite: CipherSuite) -> Result<Self, Refusal> {
        Hash::of_suite(suite).map(Self).ok_or(Refusal::SuiteNotBuilt)
    }

    /// Takes the next part of the content.
    pub fn update(&mut self, content: &[u8]) {
        match &mut self.0 {
            #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
            Hash::Sha256(hash) => hash.update(content),
            #[cfg(feature = "suite-0x0004")]
            Hash::Sha384(hash) => hash.update(content),
            #[cfg(feature = "suite-0x0005")]
            Hash::Streebog256(hash) => hash.update(content),
            #[cfg(feature = "suite-0x0006")]
            Hash::Sm3(hash) => hash.update(content),
            Hash::NoSuite => {
                let _ = content;
            }
        }
    }

    /// The hash of everything taken so far.
    #[must_use]
    pub fn finish(&self) -> ObjectHash {
        match &self.0 {
            #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
            Hash::Sha256(hash) => ObjectHash::new(&hash.clone().finalize()),
            #[cfg(feature = "suite-0x0004")]
            Hash::Sha384(hash) => ObjectHash::new(&hash.clone().finalize()),
            #[cfg(feature = "suite-0x0005")]
            Hash::Streebog256(hash) => ObjectHash::new(&hash.clone().finalize()),
            #[cfg(feature = "suite-0x0006")]
            Hash::Sm3(hash) => ObjectHash::new(&hash.clone().finalize()),
            Hash::NoSuite => None,
        }
        .unwrap_or_default()
    }
}
