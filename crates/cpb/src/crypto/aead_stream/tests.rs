// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The AEAD of each suite over a text in parts gives the same bytes as over the whole text, which
//! the vectors of the algorithms check.

use std::vec;
use std::vec::Vec;

use crate::codec::REGISTERED_SUITES;
use crate::crypto::{CryptoError, SuiteCrypto, suite_crypto};

/// The byte every key and every nonce of these tests is made of.
const KEY_BYTE: u8 = 0x42;
const NONCE_BYTE: u8 = 0x17;
/// The bit a test changes in a tag, a ciphertext or the associated data.
const ONE_BIT: u8 = 1;
/// Lengths of texts: nothing, less than a block, whole blocks of 16 and of 64 bytes, one byte
/// more and less, and many blocks.
const TEXT_LENGTHS: [usize; 9] = [0, 1, 15, 16, 17, 63, 64, 65, 1000];
/// Lengths of parts, whole blocks and not.
const PART_LENGTHS: [usize; 6] = [1, 7, 16, 33, 64, 1000];
/// Lengths of associated data: less than a block, the header of a packet, whole blocks.
const ASSOCIATED_LENGTHS: [usize; 3] = [1, 19, 32];

/// The suites of the build with their keys and nonces.
fn suites() -> impl Iterator<Item = (&'static dyn SuiteCrypto, Vec<u8>, Vec<u8>)> {
    REGISTERED_SUITES.into_iter().filter_map(suite_crypto).map(|crypto| {
        let lengths = crypto.suite().lengths();
        (crypto, vec![KEY_BYTE; lengths.aead_key], vec![NONCE_BYTE; lengths.aead_nonce])
    })
}

/// `length` bytes that differ from each other.
fn counted(length: usize) -> Vec<u8> {
    (0..=u8::MAX).cycle().take(length).collect()
}

/// `text` sealed whole, with its tag at the end.
fn sealed_whole(crypto: &dyn SuiteCrypto, key: &[u8], nonce: &[u8], aad: &[u8], text: &[u8]) -> Vec<u8> {
    let mut buffer = text.to_vec();
    buffer.resize(text.len().saturating_add(crypto.suite().lengths().aead_tag), 0);
    crypto.aead_seal(key, nonce, aad, &mut buffer).unwrap();
    buffer
}

#[test]
fn a_text_sealed_in_parts_is_the_text_sealed_whole() {
    for (crypto, key, nonce) in suites() {
        for associated in ASSOCIATED_LENGTHS {
            let aad = counted(associated);
            for length in TEXT_LENGTHS {
                let text = counted(length);
                let whole = sealed_whole(crypto, &key, &nonce, &aad, &text);
                for part_length in PART_LENGTHS {
                    let mut sealed = text.clone();
                    let mut stream = crypto.aead_stream(&key, &nonce, &aad).unwrap();
                    for part in sealed.chunks_mut(part_length) {
                        stream.seal_part(part).unwrap();
                    }
                    let mut tag = vec![0; crypto.suite().lengths().aead_tag];
                    stream.finish_seal(&mut tag).unwrap();
                    sealed.extend(tag);
                    assert_eq!(sealed, whole, "{:?} {length} in {part_length}", crypto.suite());
                }
            }
        }
    }
}

/// `sealed` opened in parts of `part_length` bytes.
fn opened(
    crypto: &dyn SuiteCrypto,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
    part_length: usize,
) -> Result<Vec<u8>, CryptoError> {
    let (text, tag) = sealed.split_at(sealed.len().saturating_sub(crypto.suite().lengths().aead_tag));
    let mut text = text.to_vec();
    let mut stream = crypto.aead_stream(key, nonce, aad)?;
    for part in text.chunks_mut(part_length) {
        stream.open_part(part)?;
    }
    stream.finish_open(tag).map(|()| text)
}

#[test]
fn a_text_opens_in_parts_only_with_its_tag_and_its_associated_data() {
    for (crypto, key, nonce) in suites() {
        for associated in ASSOCIATED_LENGTHS {
            let aad = counted(associated);
            for length in TEXT_LENGTHS {
                let text = counted(length);
                let sealed = sealed_whole(crypto, &key, &nonce, &aad, &text);
                for part_length in PART_LENGTHS {
                    let open = |aad: &[u8], sealed: &[u8]| opened(crypto, &key, &nonce, aad, sealed, part_length);
                    assert_eq!(open(&aad, &sealed), Ok(text.clone()));
                    for place in [0, sealed.len() - 1] {
                        let mut changed = sealed.clone();
                        changed[place] ^= ONE_BIT;
                        assert_eq!(open(&aad, &changed), Err(CryptoError::Open));
                    }
                    let mut other_data = aad.clone();
                    other_data[0] ^= ONE_BIT;
                    assert_eq!(open(&other_data, &sealed), Err(CryptoError::Open));
                }
            }
        }
    }
}

#[test]
fn wrong_lengths_are_refused() {
    for (crypto, key, nonce) in suites() {
        let refused = |key: &[u8], nonce: &[u8]| crypto.aead_stream(key, nonce, &[]).map(|_| ()).unwrap_err();
        assert_eq!(refused(&key[1..], &nonce), CryptoError::Length);
        assert_eq!(refused(&key, &nonce[1..]), CryptoError::Length);
        let stream = crypto.aead_stream(&key, &nonce, &nonce).unwrap();
        assert_eq!(stream.finish_seal(&mut []), Err(CryptoError::Length));
        let stream = crypto.aead_stream(&key, &nonce, &nonce).unwrap();
        assert_eq!(stream.finish_open(&[]), Err(CryptoError::Open));
    }
}
