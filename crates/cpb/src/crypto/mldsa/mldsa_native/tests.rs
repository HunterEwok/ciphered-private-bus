// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `mldsa::mldsa_native`.

use cpb_mldsa_native::{MlDsa44, ParameterSet as _};

use super::super::{EMPTY_CONTEXT, SEED_LENGTH};
use super::*;

/// The seed of the key of the tests, and the byte of its `rnd`.
const SEED_BYTE: u8 = 7;
const RANDOMNESS_BYTE: u8 = 9;
const RANDOMNESS: [u8; RANDOMNESS_LENGTH] = [RANDOMNESS_BYTE; RANDOMNESS_LENGTH];
/// The longest context (FIPS 204, Algorithm 2, line 1), and one byte more.
const LONGEST_CONTEXT: usize = 255;
const TOO_LONG_CONTEXT: usize = LONGEST_CONTEXT + 1;

/// The key pair of the tests: seed and public key.
fn keys() -> ([u8; SEED_LENGTH], Vec<u8>) {
    let mut private = [0; SEED_LENGTH];
    let mut public = vec![0; MlDsa44::PUBLIC_KEY_LENGTH];
    key_pair::<MlDsa44>(&[SEED_BYTE; SEED_LENGTH], &mut private, &mut public).unwrap();
    (private, public)
}

fn signature_of(private: &[u8], message: &[&[u8]], context: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut signature = vec![0; MlDsa44::SIGNATURE_LENGTH];
    sign_with_context::<MlDsa44>(private, message, context, &RANDOMNESS, &mut signature)?;
    Ok(signature)
}

#[test]
fn the_seed_is_the_private_key() {
    let (private, _) = keys();
    assert_eq!(private, [SEED_BYTE; SEED_LENGTH]);
}

/// The hash of the public key is read out of the encoded private key when signing and made of the
/// public key when checking: both are the same bytes.
#[test]
fn the_private_key_holds_the_hash_of_its_public_key_where_it_is_read() {
    let (private, public) = keys();
    let mut expanded = MlDsa44::EMPTY_PRIVATE_KEY;
    MlDsa44::private_key(&private, &mut expanded).unwrap();
    let held = expanded[PUBLIC_KEY_HASH_OFFSET..].first_chunk::<PUBLIC_KEY_HASH_LENGTH>().unwrap();
    assert_eq!(*held, public_key_hash(&public));
}

#[test]
fn a_message_in_parts_and_the_same_message_whole_have_one_signature() {
    let (private, public) = keys();
    let whole = signature_of(&private, &[b"signature content"], EMPTY_CONTEXT).unwrap();
    let parts = signature_of(&private, &[b"signature", b"", b" content"], EMPTY_CONTEXT).unwrap();
    assert_eq!(whole, parts);
    assert_eq!(verify_with_context::<MlDsa44>(&public, &[b"signature content"], EMPTY_CONTEXT, &whole), Ok(()));
}

#[test]
fn a_signature_under_another_context_or_message_does_not_verify() {
    let (private, public) = keys();
    let signature = signature_of(&private, &[b"content"], b"context").unwrap();
    let verify =
        |message: &[u8], context: &[u8]| verify_with_context::<MlDsa44>(&public, &[message], context, &signature);
    assert_eq!(verify(b"content", b"context"), Ok(()));
    assert_eq!(verify(b"content", EMPTY_CONTEXT), Err(CryptoError::Verify));
    assert_eq!(verify(b"another", b"context"), Err(CryptoError::Verify));
}

#[test]
fn a_context_of_255_bytes_signs_and_a_longer_one_is_refused() {
    let (private, public) = keys();
    let longest = [SEED_BYTE; LONGEST_CONTEXT];
    let signature = signature_of(&private, &[b"content"], &longest).unwrap();
    assert_eq!(verify_with_context::<MlDsa44>(&public, &[b"content"], &longest, &signature), Ok(()));
    let too_long = [SEED_BYTE; TOO_LONG_CONTEXT];
    assert_eq!(signature_of(&private, &[b"content"], &too_long), Err(CryptoError::Length));
    let checked = verify_with_context::<MlDsa44>(&public, &[b"content"], &too_long, &signature);
    assert_eq!(checked, Err(CryptoError::Verify));
}

#[test]
fn slices_of_another_length_are_refused() {
    let (private, public) = keys();
    let signature = signature_of(&private, &[b"content"], EMPTY_CONTEXT).unwrap();
    let verify = |public: &[u8], signature: &[u8]| {
        verify_with_context::<MlDsa44>(public, &[b"content"], EMPTY_CONTEXT, signature)
    };
    assert_eq!(verify(&public[1..], &signature), Err(CryptoError::Encoding));
    assert_eq!(verify(&public, &signature[1..]), Err(CryptoError::Encoding));
    assert_eq!(signature_of(&private[1..], &[b"content"], EMPTY_CONTEXT), Err(CryptoError::Length));
    let mut short = vec![0; MlDsa44::SIGNATURE_LENGTH - 1];
    let signed = sign_with_context::<MlDsa44>(&private, &[b"content"], EMPTY_CONTEXT, &RANDOMNESS, &mut short);
    assert_eq!(signed, Err(CryptoError::Length));
    let mut out = signature;
    let signed = sign_with_context::<MlDsa44>(&private, &[b"content"], EMPTY_CONTEXT, &RANDOMNESS[1..], &mut out);
    assert_eq!(signed, Err(CryptoError::Length));
}
