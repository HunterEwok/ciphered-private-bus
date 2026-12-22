// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of owner keys kept as bytes (`api.md` 8.1).

use super::*;
use crate::codec::REGISTERED_SUITES;

/// The random bytes of the tests, one byte repeated.
const RANDOM: [u8; MIN_ENTROPY_LENGTH] = [0x5A; MIN_ENTROPY_LENGTH];
/// Other random bytes.
const OTHER_RANDOM: [u8; MIN_ENTROPY_LENGTH] = [0x5B; MIN_ENTROPY_LENGTH];
/// Content to sign.
const CONTENT: &[u8] = b"the content of a request";
/// Other content.
const OTHER_CONTENT: &[u8] = b"the content of another request";
/// A cipher suite no text defines, and one beyond the numbers of suites.
const UNKNOWN_SUITES: [u32; 2] = [0xFFFF, 0x0001_0001];
/// The bit flipped in a changed key.
const FLIPPED_BIT: u8 = 1;
/// The byte the output buffers hold before a call.
const BEFORE: u8 = 0xEE;

/// The suites of this build.
fn built() -> Vec<CipherSuite> {
    REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_some()).collect()
}

/// The number of `suite` as the interface gives it.
fn number(suite: CipherSuite) -> u32 {
    u32::from(suite.value())
}

/// The key pair of `suite` made from `random`.
fn key_pair(suite: CipherSuite, random: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let lengths = owner_key_pair_lengths(number(suite)).unwrap();
    let (mut private, mut public) = (vec![BEFORE; lengths.private_key], vec![BEFORE; lengths.public_key]);
    make_owner_key_pair(number(suite), random, &mut private, &mut public).unwrap();
    (private, public)
}

/// The signature of `content` with `private`, or why there is none; the buffer holds zeros then.
fn signature(suite: CipherSuite, private: &[u8], random: &[u8], content: &[u8]) -> Result<Vec<u8>, Status> {
    let mut signature = vec![BEFORE; owner_signature_length(number(suite)).unwrap()];
    let signed = sign_with_owner_key(number(suite), private, random, content, &mut signature);
    if signed.is_err() {
        assert!(signature.iter().all(|byte| *byte == 0));
    }
    signed.map(|()| signature)
}

#[test]
fn a_signature_with_a_key_made_here_verifies_with_its_public_key() {
    for suite in built() {
        let crypto = suite_crypto(suite).unwrap();
        let (private, public) = key_pair(suite, &RANDOM);
        assert_eq!(private[..FORM_LENGTH], PRIVATE_KEY_FORM.to_be_bytes());
        let signed = signature(suite, &private, &OTHER_RANDOM, CONTENT).unwrap();
        crypto.verify(Signer::Owner, &public, &[CONTENT], &signed).unwrap();
        assert!(crypto.verify(Signer::Owner, &public, &[OTHER_CONTENT], &signed).is_err());
        // The same random bytes make the same key pair, others another one.
        assert_eq!(key_pair(suite, &RANDOM), (private.clone(), public.clone()));
        let (other_private, other_public) = key_pair(suite, &OTHER_RANDOM);
        assert!(other_private != private && other_public != public);
    }
}

#[test]
fn every_random_byte_counts() {
    let Some(suite) = built().first().copied() else { return };
    let mut more = RANDOM.to_vec();
    more.push(BEFORE);
    let mut last_differs = more.clone();
    *last_differs.last_mut().unwrap() ^= FLIPPED_BIT;
    let keys = [&RANDOM[..], &more, &last_differs].map(|random| key_pair(suite, random).1);
    assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2]);
}

#[test]
fn too_few_random_bytes_are_refused() {
    let few = &RANDOM[1..];
    for suite in built() {
        let (private, _) = key_pair(suite, &RANDOM);
        assert_eq!(signature(suite, &private, few, CONTENT), Err(Status::NeedsEntropy));
        let lengths = owner_key_pair_lengths(number(suite)).unwrap();
        let (mut made, mut public) = (vec![BEFORE; lengths.private_key], vec![BEFORE; lengths.public_key]);
        assert_eq!(make_owner_key_pair(number(suite), few, &mut made, &mut public), Err(Status::NeedsEntropy));
        assert!(made.iter().chain(&public).all(|byte| *byte == 0));
    }
}

#[test]
fn a_private_key_of_another_form_suite_or_length_is_refused() {
    for suite in built() {
        let (private, _) = key_pair(suite, &RANDOM);
        let mut other_form = private.clone();
        other_form[FORM_LENGTH - 1] ^= FLIPPED_BIT;
        let mut other_suite = private.clone();
        other_suite[HEADER_LENGTH - 1] ^= FLIPPED_BIT;
        let longer = [&private[..], &[0]].concat();
        let shorter = &private[..private.len() - 1];
        for key in [&other_form[..], &other_suite, &longer, shorter, &private[..FORM_LENGTH], &[]] {
            assert_eq!(signature(suite, key, &OTHER_RANDOM, CONTENT), Err(Status::InvalidArgument));
        }
    }
}

#[test]
fn a_suite_this_build_does_not_carry_is_refused() {
    let absent = REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_none()).map(number);
    for suite in absent.chain(UNKNOWN_SUITES) {
        let refused = Status::UnsupportedCipherSuite;
        assert_eq!(owner_key_pair_lengths(suite), Err(refused));
        assert_eq!(owner_signature_length(suite), Err(refused));
        assert_eq!(make_owner_key_pair(suite, &RANDOM, &mut [], &mut []), Err(refused));
        assert_eq!(sign_with_owner_key(suite, &[], &RANDOM, CONTENT, &mut []), Err(refused));
    }
}

#[test]
fn what_is_drawn_at_once_has_its_place_in_every_suite() {
    for suite in built() {
        let lengths = suite_crypto(suite).unwrap().private_lengths().signature(Signer::Owner);
        assert!(lengths.candidate <= MAX_DRAWN_BYTES && lengths.randomness <= MAX_DRAWN_BYTES);
    }
}
