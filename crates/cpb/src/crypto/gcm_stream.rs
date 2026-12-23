// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! GCM of NIST SP 800-38D over a block cipher of 128-bit blocks, with a 96-bit nonce and a 128-bit
//! tag, as an [`Engine`] of [`super::aead_stream`]: AES-256 in suite 0x0004, SM4 in suite 0x0006.
//! The counter mode is that of the `ctr` crate and GHASH that of the `ghash` crate, on which the
//! `aes-gcm` crate is built.

use ctr::Ctr32BE;
use ctr::cipher::common::array::Array;
use ctr::cipher::consts::U16;
use ctr::cipher::{BlockCipherEncrypt, BlockSizeUser, InnerIvInit, KeyInit, StreamCipher, StreamCipherCoreWrapper};
use ghash::GHash;
use ghash::universal_hash::UniversalHash;
use zeroize::Zeroizing;

use super::CryptoError;
use super::aead_stream::{Engine, TAG_BLOCK};

/// Bytes of the nonce (NIST SP 800-38D, Section 5.2.1.1).
const NONCE_LENGTH: usize = 12;
/// The 32-bit counter in the pre-counter block J0 of a 96-bit nonce (NIST SP 800-38D, Section
/// 7.1, step 2).
const FIRST_COUNTER: [u8; TAG_BLOCK - NONCE_LENGTH] = [0, 0, 0, 1];
/// The most bytes of text under one nonce: 2^39 - 256 bits (NIST SP 800-38D, Section 5.2.1.1).
const LONGEST_TEXT: u64 = (1 << 36) - 32;
/// Bits in a byte.
const BITS_PER_BYTE: u64 = 8;
/// Bytes of each of the two lengths in the last block of GHASH.
const LENGTH_FIELD: usize = 8;

/// GCM with one key and nonce.
pub(super) struct GcmStream<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>> {
    key_stream: Ctr32BE<C>,
    ghash: GHash,
    /// `E_K(J0)`, which masks the tag.
    mask: Zeroizing<[u8; TAG_BLOCK]>,
}

impl<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit> GcmStream<C> {
    /// GCM with `key` of the length of the cipher and `nonce` of 12 bytes.
    pub(super) fn new(key: &[u8], nonce: &[u8]) -> Result<Self, CryptoError> {
        if nonce.len() != NONCE_LENGTH {
            return Err(CryptoError::Length);
        }
        let cipher = C::new_from_slice(key).map_err(|_| CryptoError::Length)?;
        let mut hash_key = Zeroizing::new([0; TAG_BLOCK]);
        cipher.encrypt_block(<&mut Array<u8, U16>>::from(&mut *hash_key));
        let ghash = GHash::new(<&Array<u8, U16>>::from(&*hash_key));
        let mut first_block = [0; TAG_BLOCK];
        for (to, from) in first_block.iter_mut().zip(nonce.iter().chain(&FIRST_COUNTER)) {
            *to = *from;
        }
        let mut key_stream =
            StreamCipherCoreWrapper::from_core(InnerIvInit::inner_iv_init(cipher, &Array::from(first_block)));
        // The first block of the counter mode masks the tag; the text begins with the next.
        let mut mask = Zeroizing::new([0; TAG_BLOCK]);
        StreamCipher::try_apply_keystream(&mut key_stream, &mut *mask).map_err(|_| CryptoError::Length)?;
        Ok(Self { key_stream, ghash, mask })
    }
}

impl<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>> Engine for GcmStream<C> {
    fn apply_key_stream(&mut self, text: &mut [u8]) -> Result<(), CryptoError> {
        self.key_stream.try_apply_keystream(text).map_err(|_| CryptoError::Length)
    }

    fn take_blocks(&mut self, blocks: &[u8]) {
        self.ghash.update_padded(blocks);
    }

    fn finish(&mut self, associated_length: u64, text_length: u64) -> Result<[u8; TAG_BLOCK], CryptoError> {
        if text_length > LONGEST_TEXT {
            return Err(CryptoError::Length);
        }
        let mut lengths = [0; TAG_BLOCK];
        for (field, length) in
            lengths.as_chunks_mut::<LENGTH_FIELD>().0.iter_mut().zip([associated_length, text_length])
        {
            *field = length.checked_mul(BITS_PER_BYTE).ok_or(CryptoError::Length)?.to_be_bytes();
        }
        self.ghash.update_padded(&lengths);
        let mut tag: [u8; TAG_BLOCK] = self.ghash.clone().finalize().into();
        for (byte, mask) in tag.iter_mut().zip(self.mask.iter()) {
            *byte ^= mask;
        }
        Ok(tag)
    }
}
