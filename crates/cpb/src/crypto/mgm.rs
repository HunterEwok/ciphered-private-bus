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

use kuznyechik::cipher::array::Array;
use kuznyechik::cipher::consts::U16;
use kuznyechik::cipher::{BlockCipherEncrypt, BlockSizeUser};

use super::CryptoError;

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

/// The two counters of MGM and the cipher.
struct Counters<'c, C> {
    cipher: &'c C,
    /// `Y_i`: the next counter of the encryption.
    encryption: [u8; BLOCK_LENGTH],
    /// `Z_i`: the next counter of the authentication.
    authentication: [u8; BLOCK_LENGTH],
}

impl<'c, C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>> Counters<'c, C> {
    /// `Y_1` and `Z_1` of the nonce (RFC 9058, Section 4.1).
    fn new(cipher: &'c C, nonce: &[u8; BLOCK_LENGTH]) -> Self {
        let mut encryption = *nonce;
        let mut authentication = *nonce;
        if let Some(first) = encryption.first_mut() {
            *first &= !FIRST_BIT;
        }
        if let Some(first) = authentication.first_mut() {
            *first |= FIRST_BIT;
        }
        let mut counters = Self { cipher, encryption, authentication };
        counters.encryption = counters.encrypt(&counters.encryption);
        counters.authentication = counters.encrypt(&counters.authentication);
        counters
    }

    fn encrypt(&self, block: &[u8; BLOCK_LENGTH]) -> [u8; BLOCK_LENGTH] {
        let mut value = Array::from(*block);
        self.cipher.encrypt_block(&mut value);
        value.into()
    }

    /// `E_K(Y_i)`, and `Y_{i+1} = incr_r(Y_i)`.
    fn next_key_stream(&mut self) -> [u8; BLOCK_LENGTH] {
        let stream = self.encrypt(&self.encryption);
        increment_half(&mut self.encryption, HALF_BLOCK);
        stream
    }

    /// `H_i = E_K(Z_i)`, and `Z_{i+1} = incr_l(Z_i)`.
    fn next_hash_key(&mut self) -> u128 {
        let key = element(&self.encrypt(&self.authentication));
        increment_half(&mut self.authentication, 0);
        key
    }
}

/// The sum of `H_i (x) A_i` over the associated data, `H_{h+j} (x) C_j` over the ciphertext and
/// `H_{h+q+1} (x) (len(A) || len(C))`, encrypted: the whole tag (RFC 9058, Section 4.1).
fn tag<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>>(
    counters: &mut Counters<'_, C>,
    associated_data: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; BLOCK_LENGTH], CryptoError> {
    let mut sum: u128 = 0;
    for part in [associated_data, ciphertext] {
        for block in part.chunks(BLOCK_LENGTH) {
            sum ^= multiply(counters.next_hash_key(), element(&padded(block)));
        }
    }
    let bits = |bytes: &[u8]| {
        u64::try_from(bytes.len()).ok().and_then(|length| length.checked_mul(BITS_PER_BYTE)).ok_or(CryptoError::Length)
    };
    let mut lengths = [0; BLOCK_LENGTH];
    let (associated_bits, ciphertext_bits) = lengths.split_at_mut(HALF_BLOCK);
    associated_bits.copy_from_slice(&bits(associated_data)?.to_be_bytes());
    ciphertext_bits.copy_from_slice(&bits(ciphertext)?.to_be_bytes());
    sum ^= multiply(counters.next_hash_key(), element(&lengths));
    Ok(counters.encrypt(&sum.to_be_bytes()))
}

/// XORs the key stream of `E_K(Y_i)` into `data`, the last block cut to its length.
fn apply_key_stream<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>>(
    counters: &mut Counters<'_, C>,
    data: &mut [u8],
) {
    for block in data.chunks_mut(BLOCK_LENGTH) {
        let stream = counters.next_key_stream();
        for (byte, key) in block.iter_mut().zip(stream) {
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
pub(super) fn seal<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>>(
    cipher: &C,
    nonce: &[u8],
    associated_data: &[u8],
    buffer: &mut [u8],
) -> Result<(), CryptoError> {
    let nonce = nonce_block(nonce)?;
    let plaintext_length = buffer.len().checked_sub(BLOCK_LENGTH).ok_or(CryptoError::Length)?;
    let (text, tag_out) = buffer.split_at_mut(plaintext_length);
    let mut counters = Counters::new(cipher, &nonce);
    apply_key_stream(&mut counters, text);
    tag_out.copy_from_slice(&tag(&mut counters, associated_data, text)?);
    Ok(())
}

/// `MGM-Decrypt` in place: `buffer` holds the ciphertext with its tag; on success its first bytes
/// hold the plaintext, and on failure it keeps the ciphertext.
pub(super) fn open<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>>(
    cipher: &C,
    nonce: &[u8],
    associated_data: &[u8],
    buffer: &mut [u8],
) -> Result<(), CryptoError> {
    let nonce = nonce_block(nonce)?;
    let ciphertext_length = buffer.len().checked_sub(BLOCK_LENGTH).ok_or(CryptoError::Length)?;
    let (text, received) = buffer.split_at_mut(ciphertext_length);
    let mut counters = Counters::new(cipher, &nonce);
    let expected = tag(&mut counters, associated_data, text)?;
    if !super::equal_in_constant_time(&expected, received) {
        return Err(CryptoError::Open);
    }
    apply_key_stream(&mut counters, text);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `x` and `x^127` as field elements.
    const X: u128 = 2;
    const X_TO_127: u128 = 1 << 127;

    #[test]
    fn multiplication_reduces_by_the_polynomial_of_the_mode() {
        // x^127 · x = x^128 = x^7 + x^2 + x + 1.
        assert_eq!(multiply(X_TO_127, X), REDUCTION);
        assert_eq!(multiply(X, X_TO_127), REDUCTION);
        assert_eq!(multiply(1, u128::MAX), u128::MAX);
        assert_eq!(multiply(0, u128::MAX), 0);
    }

    #[test]
    fn each_half_counts_modulo_two_to_the_64() {
        let mut block = [0xFF; BLOCK_LENGTH];
        increment_half(&mut block, HALF_BLOCK);
        assert_eq!(block[..HALF_BLOCK], [0xFF; HALF_BLOCK]);
        assert_eq!(block[HALF_BLOCK..], [0; HALF_BLOCK]);
        increment_half(&mut block, 0);
        assert_eq!(block, [0; BLOCK_LENGTH]);
    }
}
