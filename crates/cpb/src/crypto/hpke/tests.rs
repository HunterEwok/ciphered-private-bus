// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `hpke`.

use super::*;
use crate::codec::REGISTERED_SUITES;
use crate::crypto::suite_crypto;

/// The byte of the input keying material of the recipient's key pair.
const RECIPIENT_SEED_BYTE: u8 = 0x11;
/// The byte of the randomness of `Encap`.
const ENCAP_BYTE: u8 = 0x22;
/// The info, the associated data and the plaintext of the tests.
const INFO: &[u8] = b"info of the test";
const AAD: &[u8] = b"associated data";
const PLAINTEXT: &[u8] = b"a message";

/// A sender's and a receiver's context of one exchange in the suite of `crypto`.
fn contexts(crypto: &dyn SuiteCrypto) -> (HpkeContext, HpkeContext) {
    let lengths = crypto.suite().lengths();
    let private_lengths = crypto.private_lengths();
    let mut private = vec![0; private_lengths.kem_private_key];
    let mut public = vec![0; lengths.session_key];
    let seed = vec![RECIPIENT_SEED_BYTE; private_lengths.kem_seed];
    crypto.kem_derive_key_pair(&seed, &mut private, &mut public).unwrap();
    let mut enc = vec![0; lengths.encapsulation];
    let randomness = vec![ENCAP_BYTE; private_lengths.kem_encapsulation_randomness];
    let sender = HpkeContext::setup_base_sender(crypto, &public, INFO, &randomness, &mut enc).unwrap();
    let receiver = HpkeContext::setup_base_receiver(crypto, &enc, &private, &public, INFO).unwrap();
    (sender, receiver)
}

/// Each provider of the build.
fn providers() -> impl Iterator<Item = &'static dyn SuiteCrypto> {
    REGISTERED_SUITES.into_iter().filter_map(suite_crypto)
}

/// The plaintext followed by room for the tag of the suite of `crypto`.
fn plaintext_buffer(crypto: &dyn SuiteCrypto) -> Vec<u8> {
    let mut buffer = PLAINTEXT.to_vec();
    buffer.extend(core::iter::repeat_n(0, crypto.suite().lengths().aead_tag));
    buffer
}

#[test]
fn the_sender_seals_what_the_receiver_opens_and_each_does_only_its_own() {
    for crypto in providers() {
        let (mut sender, mut receiver) = contexts(crypto);
        let mut buffer = plaintext_buffer(crypto);
        // A receiver does not seal: its key and nonce are those the sender used already.
        assert_eq!(receiver.seal(crypto, AAD, &mut buffer), Err(CryptoError::WrongUse));
        assert_eq!(buffer, plaintext_buffer(crypto));
        sender.seal(crypto, AAD, &mut buffer).unwrap();
        let sealed = buffer.clone();
        assert_eq!(sender.open(crypto, AAD, &mut buffer), Err(CryptoError::WrongUse));
        assert_eq!(buffer, sealed);
        receiver.open(crypto, AAD, &mut buffer).unwrap();
        assert_eq!(&buffer[..PLAINTEXT.len()], PLAINTEXT);
        // Both export the same secret.
        let length = crypto.suite().lengths().hash;
        let (mut first, mut second) = (vec![0; length], vec![0; length]);
        sender.export(crypto, AAD, &mut first).unwrap();
        receiver.export(crypto, AAD, &mut second).unwrap();
        assert_eq!(first, second);
    }
}

#[test]
fn a_context_takes_no_provider_of_another_suite() {
    for crypto in providers() {
        let (mut sender, mut receiver) = contexts(crypto);
        for other in providers().filter(|other| other.suite() != crypto.suite()) {
            let mut buffer = plaintext_buffer(crypto);
            assert_eq!(sender.seal(other, AAD, &mut buffer), Err(CryptoError::WrongUse));
            assert_eq!(buffer, plaintext_buffer(crypto));
            assert_eq!(receiver.open(other, AAD, &mut buffer), Err(CryptoError::WrongUse));
            let mut out = vec![0; crypto.suite().lengths().hash];
            assert_eq!(sender.export(other, AAD, &mut out), Err(CryptoError::WrongUse));
        }
    }
}

#[test]
fn the_last_sequence_number_seals_and_opens_nothing() {
    for crypto in providers() {
        let (mut sender, mut receiver) = contexts(crypto);
        sender.sequence = u64::MAX;
        receiver.sequence = u64::MAX;
        let mut buffer = plaintext_buffer(crypto);
        assert_eq!(sender.seal(crypto, AAD, &mut buffer), Err(CryptoError::Length));
        assert_eq!(buffer, plaintext_buffer(crypto), "nothing sealed under a nonce that would serve again");
        assert_eq!(receiver.open(crypto, AAD, &mut buffer), Err(CryptoError::Length));
        assert_eq!(sender.sequence, u64::MAX);
    }
}

#[test]
fn each_message_takes_the_next_nonce() {
    for crypto in providers() {
        let (mut sender, mut receiver) = contexts(crypto);
        let mut first = plaintext_buffer(crypto);
        let mut second = plaintext_buffer(crypto);
        sender.seal(crypto, AAD, &mut first).unwrap();
        sender.seal(crypto, AAD, &mut second).unwrap();
        assert_ne!(first, second);
        // The receiver opens them in order only.
        let mut out_of_order = second.clone();
        assert_eq!(receiver.open(crypto, AAD, &mut out_of_order), Err(CryptoError::Open));
        receiver.open(crypto, AAD, &mut first).unwrap();
        receiver.open(crypto, AAD, &mut second).unwrap();
        assert_eq!(&second[..PLAINTEXT.len()], PLAINTEXT);
    }
}
