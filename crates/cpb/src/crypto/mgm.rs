// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The Multilinear Galois Mode, MGM (RFC 9058), over a block cipher of 128-bit blocks, with a tag
//! of a whole block, as suite 0x0005 uses it with Kuznyechik (format 4.7; RFC 9367,
//! Section 4.1.1).
//!
//! - The nonce is a whole block whose first bit is not used: RFC 9367, Section 4.1.1, step 1,
//!   clears it, and `Y_1 = E_K(0 || ICN)`, `Z_1 = E_K(1 || ICN)` (RFC 9058, Section 4.1) set it to
//!   0 and to 1.
//! - A block is read as a number with its first bit the most significant, and multiplied in
//!   GF(2^128) modulo `x^128 + x^7 + x^2 + x + 1` (RFC 9058, Section 3), in time that does not
//!   depend on the values.
//! - `Open` checks the tag before it decrypts, so a packet that fails gives no plaintext.
//! - The lengths are checked first: `0 < |A| + |P| < 2^64` bits (RFC 9058, Section 4.1).
//! - The counters, each block of the key stream, each `H_i` and the sum before its encryption are
//!   erased once used: they come from the secret key.

use kuznyechik::cipher::array::Array;
use kuznyechik::cipher::consts::U16;
use kuznyechik::cipher::{BlockCipherEncrypt, BlockSizeUser};

use zeroize::{Zeroize, Zeroizing};

use super::CryptoError;
use super::aead_stream::Engine;

/// Bytes of a block, of the nonce and of the tag (RFC 9367, Section 4.1.1: `IVlen = S = n`).
pub(super) const BLOCK_LENGTH: usize = 16;
/// Bytes of each half of a block, the part `incr_l` or `incr_r` counts in (RFC 9058, Section 3).
const HALF_BLOCK: usize = 8;
/// Bits in a byte, for the lengths of the last block (RFC 9058, Section 4.1).
const BITS_PER_BYTE: u64 = 8;
/// The first bit of the nonce: 0 in `Y_1`, 1 in `Z_1`.
const FIRST_BIT: u8 = 0x80;
/// `x^7 + x^2 + x + 1`: what `x^128` is in the field (RFC 9058, Section 3).
const REDUCTION: u128 = 0x87;
/// Bits of a field element.
const FIELD_BITS: u32 = 128;
/// The top bit of a field element, the coefficient of `x^127`.
const TOP_BIT_SHIFT: u32 = 127;

/// A block cipher of 128-bit blocks.
pub(super) trait BlockCipher: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> {}

impl<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>> BlockCipher for C {}

/// `a (x) b`, the product in GF(2^128) that RFC 9058, Section 3, writes with a circled times
/// sign, with the same operations whatever the values.
fn multiply(left: u128, right: u128) -> u128 {
    let mut product: u128 = 0;
    let mut shifted = left;
    let mut bit: u32 = 0;
    while bit < FIELD_BITS {
        // All ones when bit `bit` of `right` is set, else zero.
        let take = 0_u128.wrapping_sub(right.wrapping_shr(bit) & 1);
        product ^= shifted & take;
        let carry = 0_u128.wrapping_sub(shifted.wrapping_shr(TOP_BIT_SHIFT) & 1);
        shifted = shifted.wrapping_shl(1) ^ (REDUCTION & carry);
        bit = bit.wrapping_add(1);
    }
    product
}

/// A block read as a field element.
fn element(block: &[u8; BLOCK_LENGTH]) -> u128 {
    u128::from_be_bytes(*block)
}

/// Up to a block of bytes, padded with zeros on the right to a whole block (RFC 9058,
/// Section 4.1).
fn padded(bytes: &[u8]) -> [u8; BLOCK_LENGTH] {
    let mut block = [0; BLOCK_LENGTH];
    for (to, from) in block.iter_mut().zip(bytes) {
        *to = *from;
    }
    block
}

/// Adds 1 to the half of `block` from `start` on, modulo 2^64 (`incr_l` and `incr_r` of RFC 9058,
/// Section 3).
fn increment_half(block: &mut [u8; BLOCK_LENGTH], start: usize) {
    let mut half = [0; HALF_BLOCK];
    if let Some(part) = block.get(start..start.saturating_add(HALF_BLOCK)) {
        half.copy_from_slice(part);
    }
    let next = u64::from_be_bytes(half).wrapping_add(1).to_be_bytes();
    if let Some(part) = block.get_mut(start..start.saturating_add(HALF_BLOCK)) {
        part.copy_from_slice(&next);
    }
}

/// The two counters of MGM, erased when dropped.
struct Counters {
    /// `Y_i`: the next counter of the encryption.
    encryption: [u8; BLOCK_LENGTH],
    /// `Z_i`: the next counter of the authentication.
    authentication: [u8; BLOCK_LENGTH],
}

impl Drop for Counters {
    fn drop(&mut self) {
        self.encryption.zeroize();
        self.authentication.zeroize();
    }
}

impl Counters {
    /// `Y_1` and `Z_1` of the nonce (RFC 9058, Section 4.1).
    fn new<C: BlockCipher>(cipher: &C, nonce: &[u8; BLOCK_LENGTH]) -> Self {
        let mut counters = Self { encryption: *nonce, authentication: *nonce };
        if let Some(first) = counters.encryption.first_mut() {
            *first &= !FIRST_BIT;
        }
        if let Some(first) = counters.authentication.first_mut() {
            *first |= FIRST_BIT;
        }
        encrypt_in_place(cipher, &mut counters.encryption);
        encrypt_in_place(cipher, &mut counters.authentication);
        counters
    }

    /// `E_K(Y_i)` into `stream`, and `Y_{i+1} = incr_r(Y_i)`.
    fn next_key_stream<C: BlockCipher>(&mut self, cipher: &C, stream: &mut [u8; BLOCK_LENGTH]) {
        stream.copy_from_slice(&self.encryption);
        encrypt_in_place(cipher, stream);
        increment_half(&mut self.encryption, HALF_BLOCK);
    }

    /// `H_i = E_K(Z_i)`, and `Z_{i+1} = incr_l(Z_i)`.
    fn next_hash_key<C: BlockCipher>(&mut self, cipher: &C) -> Zeroizing<u128> {
        let mut block = Zeroizing::new(self.authentication);
        encrypt_in_place(cipher, &mut block);
        increment_half(&mut self.authentication, 0);
        Zeroizing::new(element(&block))
    }
}

/// `E_K(block)` in place.
fn encrypt_in_place<C: BlockCipher>(cipher: &C, block: &mut [u8; BLOCK_LENGTH]) {
    cipher.encrypt_block(<&mut Array<u8, U16>>::from(block));
}

/// The length of `bytes`.
fn length_of(bytes: &[u8]) -> Result<u64, CryptoError> {
    u64::try_from(bytes.len()).map_err(|_| CryptoError::Length)
}

/// `len(A) || len(C)` in bits, each in half a block, once `0 < |A| + |C| < 2^64` bits (RFC 9058,
/// Section 4.1).
fn length_block(associated_length: u64, text_length: u64) -> Result<[u8; BLOCK_LENGTH], CryptoError> {
    let bits = |length: u64| length.checked_mul(BITS_PER_BYTE).ok_or(CryptoError::Length);
    let (associated_bits, text_bits) = (bits(associated_length)?, bits(text_length)?);
    associated_bits.checked_add(text_bits).filter(|total| *total > 0).ok_or(CryptoError::Length)?;
    let mut lengths = [0; BLOCK_LENGTH];
    let (associated_half, text_half) = lengths.split_at_mut(HALF_BLOCK);
    associated_half.copy_from_slice(&associated_bits.to_be_bytes());
    text_half.copy_from_slice(&text_bits.to_be_bytes());
    Ok(lengths)
}

/// The sum of `H_i (x) A_i` over the associated data, `H_{h+j} (x) C_j` over the ciphertext and
/// `H_{h+q+1} (x) (len(A) || len(C))`, encrypted: the whole tag (RFC 9058, Section 4.1).
fn tag<C: BlockCipher>(
    cipher: &C,
    counters: &mut Counters,
    associated_data: &[u8],
    ciphertext: &[u8],
    lengths: &[u8; BLOCK_LENGTH],
) -> [u8; BLOCK_LENGTH] {
    let mut sum = Zeroizing::new(0_u128);
    for part in [associated_data, ciphertext] {
        for block in part.chunks(BLOCK_LENGTH) {
            *sum ^= multiply(*counters.next_hash_key(cipher), element(&padded(block)));
        }
    }
    *sum ^= multiply(*counters.next_hash_key(cipher), element(lengths));
    let mut tag = sum.to_be_bytes();
    encrypt_in_place(cipher, &mut tag);
    tag
}

/// XORs the key stream of `E_K(Y_i)` into `data`, the last block cut to its length.
fn apply_key_stream<C: BlockCipher>(cipher: &C, counters: &mut Counters, data: &mut [u8]) {
    let mut stream = Zeroizing::new([0; BLOCK_LENGTH]);
    for block in data.chunks_mut(BLOCK_LENGTH) {
        counters.next_key_stream(cipher, &mut stream);
        for (byte, key) in block.iter_mut().zip(stream.iter()) {
            *byte ^= key;
        }
    }
}

/// The nonce as a block.
fn nonce_block(nonce: &[u8]) -> Result<[u8; BLOCK_LENGTH], CryptoError> {
    <[u8; BLOCK_LENGTH]>::try_from(nonce).map_err(|_| CryptoError::Length)
}

/// `MGM-Encrypt` in place: `buffer` holds the plaintext followed by a block, and afterwards the
/// ciphertext with its tag.
pub(super) fn seal<C: BlockCipher>(
    cipher: &C,
    nonce: &[u8],
    associated_data: &[u8],
    buffer: &mut [u8],
) -> Result<(), CryptoError> {
    let nonce = nonce_block(nonce)?;
    let plaintext_length = buffer.len().checked_sub(BLOCK_LENGTH).ok_or(CryptoError::Length)?;
    let (text, tag_out) = buffer.split_at_mut(plaintext_length);
    let lengths = length_block(length_of(associated_data)?, length_of(text)?)?;
    let mut counters = Counters::new(cipher, &nonce);
    apply_key_stream(cipher, &mut counters, text);
    tag_out.copy_from_slice(&tag(cipher, &mut counters, associated_data, text, &lengths));
    Ok(())
}

/// `MGM-Decrypt` in place: `buffer` holds the ciphertext with its tag; on success its first bytes
/// hold the plaintext, and on failure it keeps the ciphertext.
pub(super) fn open<C: BlockCipher>(
    cipher: &C,
    nonce: &[u8],
    associated_data: &[u8],
    buffer: &mut [u8],
) -> Result<(), CryptoError> {
    let nonce = nonce_block(nonce)?;
    let ciphertext_length = buffer.len().checked_sub(BLOCK_LENGTH).ok_or(CryptoError::Length)?;
    let (text, received) = buffer.split_at_mut(ciphertext_length);
    let lengths = length_block(length_of(associated_data)?, length_of(text)?)?;
    let mut counters = Counters::new(cipher, &nonce);
    let expected = tag(cipher, &mut counters, associated_data, text, &lengths);
    if !super::equal_in_constant_time(&expected, received) {
        return Err(CryptoError::Open);
    }
    apply_key_stream(cipher, &mut counters, text);
    Ok(())
}

/// MGM with one key and nonce, as an [`Engine`] of [`super::aead_stream`]. Every secret in it is
/// erased when dropped.
pub(super) struct MgmStream<C> {
    cipher: C,
    counters: Counters,
    /// The sum of `H_i (x)` each block taken.
    sum: Zeroizing<u128>,
    /// The last block of the key stream, and how many of its bytes are used.
    stream: Zeroizing<[u8; BLOCK_LENGTH]>,
    used: usize,
}

impl<C: BlockCipher> MgmStream<C> {
    /// MGM with `cipher` and `nonce` of a whole block.
    pub(super) fn new(cipher: C, nonce: &[u8]) -> Result<Self, CryptoError> {
        let counters = Counters::new(&cipher, &nonce_block(nonce)?);
        Ok(Self {
            cipher,
            counters,
            sum: Zeroizing::new(0),
            stream: Zeroizing::new([0; BLOCK_LENGTH]),
            used: BLOCK_LENGTH,
        })
    }
}

impl<C: BlockCipher> Engine for MgmStream<C> {
    fn apply_key_stream(&mut self, text: &mut [u8]) -> Result<(), CryptoError> {
        let mut rest = text;
        while !rest.is_empty() {
            if self.used == BLOCK_LENGTH {
                self.counters.next_key_stream(&self.cipher, &mut self.stream);
                self.used = 0;
            }
            let room = BLOCK_LENGTH.saturating_sub(self.used).min(rest.len());
            let (now, after) = rest.split_at_mut(room);
            for (byte, key) in now.iter_mut().zip(self.stream.iter().skip(self.used)) {
                *byte ^= key;
            }
            self.used = self.used.saturating_add(room);
            rest = after;
        }
        Ok(())
    }

    fn take_blocks(&mut self, blocks: &[u8]) {
        for block in blocks.as_chunks::<BLOCK_LENGTH>().0 {
            *self.sum ^= multiply(*self.counters.next_hash_key(&self.cipher), element(block));
        }
    }

    fn finish(&mut self, associated_length: u64, text_length: u64) -> Result<[u8; BLOCK_LENGTH], CryptoError> {
        self.take_blocks(&length_block(associated_length, text_length)?);
        let mut tag = self.sum.to_be_bytes();
        encrypt_in_place(&self.cipher, &mut tag);
        Ok(tag)
    }
}

#[cfg(test)]
mod tests;
