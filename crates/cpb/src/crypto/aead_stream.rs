// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The AEAD of a suite over a text that comes in parts, for a packet too long to be held whole: a
//! group state update packet with owner key updates (format 9.7, 13.3; `api.md` 2.6).
//!
//! The algorithms of the suites, ChaCha20-Poly1305 (RFC 8439), AES-256-GCM and SM4-GCM (NIST SP
//! 800-38D; RFC 8998) and Kuznyechik-MGM (RFC 9058), have one form: a key stream that does not
//! depend on the text, and a tag over 16-byte blocks of the associated data, then of the
//! ciphertext, each padded with zeros to whole blocks, then of their lengths. So each is an
//! `Engine`, and [`AeadStream`] cuts the text into blocks whatever the parts. What it seals and
//! opens is the same bytes as [`super::SuiteCrypto::aead_seal`] and
//! [`super::SuiteCrypto::aead_open`].
//!
//! The plaintext of a part is given before the tag is checked: the caller acts on none of it until
//! [`AeadStream::finish_open`] succeeds.

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{CryptoError, equal_in_constant_time, write_exact};

/// Bytes of a block of the tag's input, and of the tag, in every suite.
pub(super) const TAG_BLOCK: usize = 16;

/// One AEAD with its key and nonce.
pub(super) trait Engine {
    /// XORs the next bytes of the key stream into `text`.
    fn apply_key_stream(&mut self, text: &mut [u8]) -> Result<(), CryptoError>;

    /// Takes the next whole blocks of the tag's input.
    fn take_blocks(&mut self, blocks: &[u8]);

    /// The tag, after the block of the lengths in bytes of the associated data and of the text.
    fn finish(&mut self, associated_length: u64, text_length: u64) -> Result<[u8; TAG_BLOCK], CryptoError>;
}

/// The engine of each suite of the build.
enum AnyEngine {
    #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
    ChaCha20Poly1305(super::sha256_chacha20poly1305::Stream),
    #[cfg(feature = "suite-0x0004")]
    Aes256Gcm(super::gcm_stream::GcmStream<aes_gcm::aes::Aes256>),
    #[cfg(feature = "suite-0x0005")]
    KuznyechikMgm(super::mgm::MgmStream<kuznyechik::Kuznyechik>),
    #[cfg(feature = "suite-0x0006")]
    Sm4Gcm(super::gcm_stream::GcmStream<sm4::Sm4>),
}

impl AnyEngine {
    /// The engine, whichever it is.
    fn engine(&mut self) -> &mut dyn Engine {
        match *self {
            #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
            Self::ChaCha20Poly1305(ref mut engine) => engine,
            #[cfg(feature = "suite-0x0004")]
            Self::Aes256Gcm(ref mut engine) => engine,
            #[cfg(feature = "suite-0x0005")]
            Self::KuznyechikMgm(ref mut engine) => engine,
            #[cfg(feature = "suite-0x0006")]
            Self::Sm4Gcm(ref mut engine) => engine,
        }
    }
}

/// The sealing or the opening of one text in parts. Every secret in it is erased when dropped.
pub struct AeadStream {
    engine: AnyEngine,
    /// The bytes of the block of the tag's input that is not yet whole.
    block: [u8; TAG_BLOCK],
    /// How many of them are given.
    block_length: usize,
    associated_length: u64,
    text_length: u64,
}

impl core::fmt::Debug for AeadStream {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("AeadStream").field("text_length", &self.text_length).finish_non_exhaustive()
    }
}

impl Drop for AeadStream {
    fn drop(&mut self) {
        // The engine erases itself.
        self.block.zeroize();
    }
}

impl ZeroizeOnDrop for AeadStream {}

/// The length of `bytes`.
fn length_of(bytes: &[u8]) -> Result<u64, CryptoError> {
    u64::try_from(bytes.len()).map_err(|_| CryptoError::Length)
}

impl AeadStream {
    /// Begins with the associated data, given whole.
    #[cfg(any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0005",
        feature = "suite-0x0006"
    ))]
    fn new(engine: AnyEngine, associated_data: &[u8]) -> Result<Self, CryptoError> {
        let associated_length = length_of(associated_data)?;
        let mut stream = Self { engine, block: [0; TAG_BLOCK], block_length: 0, associated_length, text_length: 0 };
        stream.take(associated_data);
        stream.pad();
        Ok(stream)
    }

    /// Takes `bytes` of the tag's input, cut into blocks.
    fn take(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        if self.block_length > 0 {
            let room = TAG_BLOCK.saturating_sub(self.block_length);
            let (first, after) = rest.split_at(room.min(rest.len()));
            for (to, from) in self.block.iter_mut().skip(self.block_length).zip(first) {
                *to = *from;
            }
            self.block_length = self.block_length.saturating_add(first.len());
            rest = after;
            if self.block_length < TAG_BLOCK {
                return;
            }
            self.pad();
        }
        let (blocks, last) = rest.as_chunks::<TAG_BLOCK>();
        self.engine.engine().take_blocks(blocks.as_flattened());
        for (to, from) in self.block.iter_mut().zip(last) {
            *to = *from;
        }
        self.block_length = last.len();
    }

    /// Takes the block that is not whole, if any, padded with zeros.
    fn pad(&mut self) {
        if self.block_length > 0 {
            self.engine.engine().take_blocks(&self.block);
            self.block.zeroize();
            self.block_length = 0;
        }
    }

    /// Counts as much text as the stream can, so that any part that follows is longer than the algorithm
    /// takes: a test reaches that end without the text before it.
    #[cfg(all(
        test,
        any(
            feature = "suite-0x0001",
            feature = "suite-0x0002",
            feature = "suite-0x0003",
            feature = "suite-0x0004",
            feature = "suite-0x0005",
            feature = "suite-0x0006"
        )
    ))]
    pub(crate) const fn count_every_text(&mut self) {
        self.text_length = u64::MAX;
    }

    /// Counts `part` as text.
    fn count(&mut self, part: &[u8]) -> Result<(), CryptoError> {
        self.text_length = self.text_length.checked_add(length_of(part)?).ok_or(CryptoError::Length)?;
        Ok(())
    }

    /// Seals the next part of the plaintext in place.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a text longer than the algorithm takes.
    pub fn seal_part(&mut self, part: &mut [u8]) -> Result<(), CryptoError> {
        self.count(part)?;
        self.engine.engine().apply_key_stream(part)?;
        self.take(part);
        Ok(())
    }

    /// Opens the next part of the ciphertext, the tag not in it, in place. Its plaintext is not
    /// authentic before [`Self::finish_open`] succeeds.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a text longer than the algorithm takes.
    pub fn open_part(&mut self, part: &mut [u8]) -> Result<(), CryptoError> {
        self.count(part)?;
        self.take(part);
        self.engine.engine().apply_key_stream(part)
    }

    fn tag(&mut self) -> Result<[u8; TAG_BLOCK], CryptoError> {
        self.pad();
        self.engine.engine().finish(self.associated_length, self.text_length)
    }

    /// Writes the tag of all that was sealed into `tag`, Nt bytes.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `tag` is not Nt bytes.
    pub fn finish_seal(mut self, tag: &mut [u8]) -> Result<(), CryptoError> {
        write_exact(tag, &self.tag()?)
    }

    /// Checks `tag`, the last Nt bytes of what was opened.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Open`] if it does not match.
    pub fn finish_open(mut self, tag: &[u8]) -> Result<(), CryptoError> {
        if equal_in_constant_time(&self.tag()?, tag) { Ok(()) } else { Err(CryptoError::Open) }
    }

    /// Begins ChaCha20-Poly1305.
    #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
    pub(super) fn chacha20_poly1305(key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<Self, CryptoError> {
        Self::new(AnyEngine::ChaCha20Poly1305(super::sha256_chacha20poly1305::Stream::new(key, nonce)?), aad)
    }

    /// Begins AES-256-GCM.
    #[cfg(feature = "suite-0x0004")]
    pub(super) fn aes_256_gcm(key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<Self, CryptoError> {
        Self::new(AnyEngine::Aes256Gcm(super::gcm_stream::GcmStream::new(key, nonce)?), aad)
    }

    /// Begins MGM with Kuznyechik.
    #[cfg(feature = "suite-0x0005")]
    pub(super) fn kuznyechik_mgm(
        cipher: kuznyechik::Kuznyechik,
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Self, CryptoError> {
        Self::new(AnyEngine::KuznyechikMgm(super::mgm::MgmStream::new(cipher, nonce)?), aad)
    }

    /// Begins SM4-GCM.
    #[cfg(feature = "suite-0x0006")]
    pub(super) fn sm4_gcm(key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<Self, CryptoError> {
        Self::new(AnyEngine::Sm4Gcm(super::gcm_stream::GcmStream::new(key, nonce)?), aad)
    }
}

#[cfg(test)]
#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
mod tests;
