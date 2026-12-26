// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Signatures over `SignatureContent` against the prefix the codec writes, in every suite of the
//! build.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::*;
use crate::codec::{CipherSuite, REGISTERED_SUITES, SignatureContentPrefix, Sink};
use crate::crypto::suite_crypto;

/// Signs, by `signer` with `private_key`, the `SignatureContent` of `group` and `to_be_signed`
/// (format 3.4, 4.9), with `randomness` from the generator of the core.
///
/// # Errors
///
/// [`CryptoError::Length`] if a field of `group` has the wrong length for the suite, and every
/// error of [`SuiteCrypto::sign`].
pub(crate) fn sign_signed(
    crypto: &dyn SuiteCrypto,
    signer: Signer,
    private_key: &[u8],
    group: &Group<'_>,
    to_be_signed: &[u8],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    let prefix = prefix(crypto, group)?;
    crypto.sign(signer, private_key, &content(&prefix, group, to_be_signed), randomness, signature)
}

/// The bytes of every key the tests make, and of the hash in their Group.
const FILL: u8 = 0x42;
/// A to-be-signed input.
const TO_BE_SIGNED: &[u8] = b"to be signed";
/// The epoch of the Group of the tests.
const EPOCH: u16 = 3;
/// The bit changed in a byte to make it another.
const FLIPPED_BIT: u8 = 1;

/// A sink into a vector, as the codec's tests have.
#[derive(Default)]
struct Bytes(Vec<u8>);

impl Sink for Bytes {
    fn put(&mut self, bytes: &[u8], _place: crate::codec::Place) -> Result<(), crate::codec::EncodeError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// A key pair of the group owner of `crypto`, from the first candidate that is a key.
fn owner_key_pair(crypto: &dyn SuiteCrypto) -> (Vec<u8>, Vec<u8>) {
    let lengths = crypto.private_lengths().signature(Signer::Owner);
    let mut private = vec![0; lengths.private_key];
    let mut public = vec![0; crypto.suite().lengths().owner_key];
    for byte in 1..=u8::MAX {
        if crypto.signature_key_pair(Signer::Owner, &vec![byte; lengths.candidate], &mut private, &mut public).is_ok() {
            return (private, public);
        }
    }
    panic!("no candidate is a key");
}

#[test]
fn a_signature_covers_the_suite_the_group_and_the_message() {
    for suite in REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_some()) {
        let crypto = suite_crypto(suite).unwrap();
        let lengths = suite.lengths();
        let (private, public) = owner_key_pair(crypto);
        let hash = vec![FILL; lengths.hash];
        let group = Group { confirming_key: &public, epoch: EPOCH, recovery_key_hash: &hash };
        let randomness = vec![FILL; crypto.private_lengths().signature(Signer::Owner).randomness];
        let mut signature = vec![0; lengths.owner_signature];
        sign_signed(crypto, Signer::Owner, &private, &group, TO_BE_SIGNED, &randomness, &mut signature).unwrap();
        verify_signed(crypto, Signer::Owner, &public, &group, TO_BE_SIGNED, &signature).unwrap();

        // The content is the prefix the codec writes, then the message (format 3.4).
        let mut content = Bytes::default();
        SignatureContentPrefix { cipher_suite: suite, group }.write(&mut content).unwrap();
        content.0.extend_from_slice(TO_BE_SIGNED);
        crypto.verify(Signer::Owner, &public, &[&content.0], &signature).unwrap();

        // Another epoch, another message, a Group of the wrong length.
        let later = Group { epoch: EPOCH.checked_add(1).unwrap(), ..group };
        assert!(verify_signed(crypto, Signer::Owner, &public, &later, TO_BE_SIGNED, &signature).is_err());
        let mut changed = TO_BE_SIGNED.to_vec();
        changed[0] ^= FLIPPED_BIT;
        assert!(verify_signed(crypto, Signer::Owner, &public, &group, &changed, &signature).is_err());
        let short = Group { recovery_key_hash: &hash[1..], ..group };
        assert_eq!(
            verify_signed(crypto, Signer::Owner, &public, &short, TO_BE_SIGNED, &signature),
            Err(CryptoError::Length)
        );
    }
}

#[test]
fn a_signature_of_one_suite_does_not_verify_as_another() {
    let built: Vec<CipherSuite> =
        REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_some()).collect();
    let mut compared = 0_usize;
    for (position, first) in built.iter().enumerate() {
        for second in &built[position.checked_add(1).unwrap()..] {
            if first.lengths().owner_key != second.lengths().owner_key || first.lengths().hash != second.lengths().hash
            {
                continue;
            }
            let (one, other) = (suite_crypto(*first).unwrap(), suite_crypto(*second).unwrap());
            let (private, public) = owner_key_pair(one);
            let hash = vec![FILL; first.lengths().hash];
            let group = Group { confirming_key: &public, epoch: EPOCH, recovery_key_hash: &hash };
            let randomness = vec![FILL; one.private_lengths().signature(Signer::Owner).randomness];
            let mut signature = vec![0; first.lengths().owner_signature];
            sign_signed(one, Signer::Owner, &private, &group, TO_BE_SIGNED, &randomness, &mut signature).unwrap();
            assert!(verify_signed(other, Signer::Owner, &public, &group, TO_BE_SIGNED, &signature).is_err());
            compared = compared.checked_add(1).unwrap();
        }
    }
    // Suites 0x0001 and 0x0006 have owner keys and hashes of the same lengths, so a Group of one
    // has the lengths of the other: at least that pair is compared.
    let both = [CipherSuite::P256ChaCha20Poly1305Sha256, CipherSuite::Sm2Sm4GcmSm3];
    if both.iter().all(|suite| built.contains(suite)) {
        assert!(compared > 0);
    }
}
