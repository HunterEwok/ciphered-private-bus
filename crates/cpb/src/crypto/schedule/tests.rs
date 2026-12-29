// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `schedule`.

use super::*;
use crate::codec::{Counter, Group, Number};

/// The length of `KeyContext` that format 4.10 gives with both encapsulation references:
/// 13 + Nko + 7 Nh.
const KEY_CONTEXT_FIXED_BYTES: usize = 13;

/// Every registered suite: its largest `KeyContext` is as long as computed, and its
/// `KDFLabel` with the longest label fits the buffer.
#[test]
fn the_kdf_label_buffer_holds_the_largest_key_context_of_every_suite() {
    for suite in REGISTERED_SUITES {
        let lengths = suite.lengths();
        let owner_key = vec![0; lengths.owner_key];
        let hash = vec![0; lengths.hash];
        // Every exchange gives a context of one length; each suite has bootstrapping.
        let context = KeyContext {
            exchange: Exchange::Bootstrapping,
            cipher_suite: suite,
            group: Group { confirming_key: &owner_key, epoch: u16::MAX, recovery_key_hash: &hash },
            sender: &hash,
            sender_session: &hash,
            sender_boot_count: Number::LAST,
            sender_encapsulation: &hash,
            receiver: &hash,
            receiver_session: &hash,
            receiver_boot_count: Number::LAST,
            receiver_encapsulation: &hash,
        };
        let mut counter = Counter::new();
        context.write(&mut counter).unwrap();
        assert_eq!(Some(counter.total()), key_context_length(lengths), "{suite:?}");
        assert_eq!(counter.total(), KEY_CONTEXT_FIXED_BYTES + lengths.owner_key + KEY_CONTEXT_HASHES * lengths.hash);
        for label in label::ALL {
            let mut buffer = [0; KDF_LABEL_CAPACITY];
            let kdf_label = KdfLabel { length: u16::MAX, label: *label, context: KdfContext::Key(context) };
            kdf_label.write(&mut SliceWriter::new(&mut buffer)).unwrap();
        }
    }
}

/// A sequence number of every byte: the nonce is the IV with the number combined by XOR into
/// its last eight bytes, and an IV shorter than a sequence number is refused.
#[test]
fn packet_nonce_takes_the_sequence_number_into_the_end_of_the_iv() {
    const IV_LENGTH: usize = 12;
    const IV_BYTE: u8 = 0xF0;
    let iv = [IV_BYTE; IV_LENGTH];
    let mut nonce = [0; IV_LENGTH];
    packet_nonce(&iv, u64::MAX, &mut nonce).unwrap();
    assert_eq!(nonce[..IV_LENGTH - SEQUENCE_NUMBER_BYTES], iv[..IV_LENGTH - SEQUENCE_NUMBER_BYTES]);
    assert!(nonce[IV_LENGTH - SEQUENCE_NUMBER_BYTES..].iter().all(|byte| *byte == !IV_BYTE));
    let mut short = [0; SEQUENCE_NUMBER_BYTES - 1];
    assert_eq!(packet_nonce(&short.clone(), 0, &mut short), Err(CryptoError::Length));
    assert_eq!(packet_nonce(&iv, 0, &mut short), Err(CryptoError::Length));
}
