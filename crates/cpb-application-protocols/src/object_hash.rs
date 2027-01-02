// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The object hash (`object-transfer.md` 2.3): `Hash` of the cipher suite over the content alone.

use core::fmt;

use cpb::codec::CipherSuite;
use cpb::device::log::KeyReference;

use crate::hash::Hash;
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
        self.0.update(content);
    }

    /// The hash of everything taken so far.
    #[must_use]
    pub fn finish(&self) -> ObjectHash {
        self.0.finish().map(ObjectHash).unwrap_or_default()
    }
}
