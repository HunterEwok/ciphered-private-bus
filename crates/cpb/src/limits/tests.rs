// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `limits`.

use super::*;
use crate::codec::{
    CLOSURE_STATE_NUMBER, MAX_EPOCH, MAX_PAYLOAD_LENGTH, PACKET_BLOCK_LENGTH as BLOCK_LENGTH, REGISTERED_SUITES,
};

const GCM: CipherSuite = CipherSuite::MlDsa87MlKem1024Aes256GcmSha384;
const MGM: CipherSuite = CipherSuite::Gost256Gost512KuznyechikMgmStreebog256;
const CHACHA: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;
const TAG: usize = 16;
/// `sealed` of a data packet with the largest payload: 14 bytes of fields, the payload, the
/// tag (format 9.5).
const LARGEST_DATA_SEALED: usize = 1 + 4 + 4 + 4 + 1 + MAX_PAYLOAD_LENGTH + TAG;

/// A name that two implementations give to a type that is `Copy`, and one to any other: the
/// checks below stop the build of the tests if a counter becomes `Copy` (or `Clone`), the way
/// the crate `static_assertions` checks that a trait is not implemented.
trait AmbiguousIfCopy<Marker> {
    fn named() {}
}
impl<T: ?Sized> AmbiguousIfCopy<()> for T {}
impl<T: Copy> AmbiguousIfCopy<u8> for T {}

/// As [`AmbiguousIfCopy`], for `Clone`.
trait AmbiguousIfClone<Marker> {
    fn named() {}
}
impl<T: ?Sized> AmbiguousIfClone<()> for T {}
impl<T: Clone> AmbiguousIfClone<u8> for T {}

// A counter lives in one place, beside its key: no copy hands out its numbers or its
// allowance a second time.
const _: fn() = || {
    <SealCounter as AmbiguousIfCopy<_>>::named();
    <SealCounter as AmbiguousIfClone<_>>::named();
    <FailedOpenCounter as AmbiguousIfCopy<_>>::named();
    <FailedOpenCounter as AmbiguousIfClone<_>>::named();
};

#[test]
fn weights_are_those_of_the_text() {
    // Format 9.10: a data packet of the largest payload adds 68.
    assert_eq!(packet_weight(LARGEST_DATA_SEALED, TAG), 68);
    // One byte of plaintext: two blocks of header, one of plaintext, plus one.
    assert_eq!(packet_weight(TAG + 1, TAG), 4);
    assert_eq!(packet_weight(TAG + 16, TAG), 4);
    assert_eq!(packet_weight(TAG + 17, TAG), 5);
}

#[test]
fn sequence_number_stops_at_its_largest_value() {
    for suite in REGISTERED_SUITES {
        let largest = SealCounter::max_sequence_number(suite);
        let mut counter = SealCounter::at(suite, Some(largest), 0);
        assert_eq!(counter.take(TAG + 1), Ok(largest), "{suite:?}");
        assert_eq!(counter.take(TAG + 1), Err(SealLimit::SequenceNumber), "{suite:?}");
        assert_eq!(counter.take(TAG + 1), Err(SealLimit::SequenceNumber), "{suite:?}");
    }
    assert_eq!(SealCounter::max_sequence_number(MGM), (1 << 42) - 1);
    assert_eq!(SealCounter::max_sequence_number(CHACHA), u64::MAX);
}

#[test]
fn sealed_count_stops_at_nseal() {
    for suite in [GCM, MGM, CipherSuite::Sm2Sm4GcmSm3] {
        let limit = suite.lengths().sealed_blocks_limit.unwrap();
        let weight = packet_weight(LARGEST_DATA_SEALED, TAG);
        // The last packet that brings the count exactly to Nseal is sealed.
        let mut counter = SealCounter::at(suite, Some(7), limit - weight);
        assert_eq!(counter.take(LARGEST_DATA_SEALED), Ok(7));
        assert_eq!(counter.sealed_blocks(), limit);
        // The next one would pass Nseal: refused, nothing changes.
        assert_eq!(counter.take(TAG + 1), Err(SealLimit::SealedBlocks));
        assert_eq!(counter.sealed_blocks(), limit);
        // A packet that would pass by one block is refused, and so is every later one, even
        // one that would fit: the sender begins a new session.
        let mut counter = SealCounter::at(suite, Some(7), limit - weight + 1);
        assert_eq!(counter.take(LARGEST_DATA_SEALED), Err(SealLimit::SealedBlocks));
        assert_eq!(counter.take(TAG + 1), Err(SealLimit::SealedBlocks));
        assert_eq!(counter.sealed_blocks(), limit - weight + 1);
    }
    assert_eq!(GCM.lengths().sealed_blocks_limit, Some((1 << 36) - 1));
    assert_eq!(MGM.lengths().sealed_blocks_limit, Some(1 << 42));
}

#[test]
fn no_packet_longer_than_the_longest_of_the_suite_is_sealed() {
    let tag = MGM.lengths().aead_tag;
    let longest_blocks = MGM.lengths().packet_blocks_limit.unwrap();
    // The packet of P blocks: the blocks of its header and P minus those of plaintext.
    let header_blocks = packet_blocks(tag, tag);
    let plaintext_blocks = usize::try_from(longest_blocks - header_blocks).unwrap();
    let longest = tag + plaintext_blocks * BLOCK_LENGTH;
    assert_eq!(packet_blocks(longest, tag), longest_blocks);
    let mut counter = SealCounter::new(MGM);
    // One byte more is one block more: refused alone, and the key seals on.
    assert_eq!(counter.take(longest + 1), Err(SealLimit::PacketLength));
    assert_eq!((counter.sealed_blocks(), counter.next_sequence_number), (0, Some(0)));
    assert_eq!(counter.take(longest), Ok(0));
    assert_eq!(counter.take(TAG + 1), Ok(1));
    // Suites without a longest packet seal any length.
    assert_eq!(SealCounter::new(CHACHA).take(longest + 1), Ok(0));
}

#[test]
fn suites_without_nseal_count_nothing() {
    let mut counter = SealCounter::at(CHACHA, Some(0), u64::MAX);
    assert_eq!(counter.take(LARGEST_DATA_SEALED), Ok(0));
    assert_eq!(counter.sealed_blocks(), u64::MAX);
}

/// What one failed packet of `sealed_length` bytes adds in `suite`.
fn added_by(suite: CipherSuite, sealed_length: usize) -> u64 {
    match suite.lengths().failure_unit {
        FailureUnit::WeightedBlocks => packet_weight(sealed_length, suite.lengths().aead_tag),
        FailureUnit::Packet => ONE_PACKET,
    }
}

#[test]
fn failed_count_drops_the_key_at_nfail() {
    for suite in REGISTERED_SUITES {
        let limit = suite.lengths().failure_limit;
        let tag = suite.lengths().aead_tag;
        let added = added_by(suite, tag + 1);
        let mut counter = FailedOpenCounter::at(suite, limit - added - 1);
        assert_eq!(counter.count_failure(tag + 1), FailedOpen::KeepKey, "{suite:?}");
        assert_eq!(counter.count_failure(tag + 1), FailedOpen::DropKey, "{suite:?}");
        assert_eq!(counter.verdict(), FailedOpen::DropKey, "{suite:?}");
        let mut counter = FailedOpenCounter::at(suite, limit - added);
        assert_eq!(counter.count_failure(tag + 1), FailedOpen::DropKey, "{suite:?}");
        let mut counter = FailedOpenCounter::at(suite, u64::MAX);
        assert_eq!(counter.count_failure(tag + 1), FailedOpen::DropKey, "{suite:?}");
    }
    assert_eq!(CHACHA.lengths().failure_limit, 1 << 46);
    assert_eq!(GCM.lengths().failure_limit, 1 << 63);
    assert_eq!(MGM.lengths().failure_limit, 1 << 21);
    for suite in REGISTERED_SUITES {
        let expected = if suite == MGM { FailureUnit::Packet } else { FailureUnit::WeightedBlocks };
        assert_eq!(suite.lengths().failure_unit, expected, "{suite:?}");
    }
}

/// Blocks of associated data of a packet: its 19-byte header, rounded up (format 9.10).
const HEADER_BLOCKS: usize = 2;

/// Format 9.10 in suite 0x0005: each failed packet adds one, whatever its length; 2^21 - 1
/// failed packets keep the key and the next drops it.
#[test]
fn mgm_counts_failed_packets_one_by_one() {
    let tag = MGM.lengths().aead_tag;
    let longest_blocks = usize::try_from(crate::codec::MGM_LONGEST_PACKET_BLOCKS).unwrap();
    let longest_sealed = (longest_blocks - HEADER_BLOCKS) * BLOCK_LENGTH + tag;
    let mut counter = FailedOpenCounter::new(MGM);
    assert_eq!(counter.count_failure(longest_sealed), FailedOpen::KeepKey);
    assert_eq!(counter.failed(), ONE_PACKET);
    assert_eq!(counter.count_failure(tag), FailedOpen::KeepKey);
    assert_eq!(counter.failed(), ONE_PACKET + ONE_PACKET);

    let limit = MGM.lengths().failure_limit;
    let mut counter = FailedOpenCounter::at(MGM, limit - ONE_PACKET - ONE_PACKET);
    assert_eq!(counter.count_failure(longest_sealed), FailedOpen::KeepKey);
    assert_eq!(counter.failed(), limit - ONE_PACKET);
    assert_eq!(counter.count_failure(tag), FailedOpen::DropKey);
    assert_eq!(counter.count_failure(longest_sealed), FailedOpen::DropKey);
}

#[test]
fn transfer_numbers_run_from_one_to_the_largest() {
    assert_eq!(next_transfer_number(None), Ok(Number::FIRST));
    assert_eq!(next_transfer_number(Some(Number::of(u32::MAX - 1))), Ok(Number::LAST));
    assert_eq!(next_transfer_number(Some(Number::LAST)), Err(NumberLimit::NewSession));
}

#[test]
fn group_state_number_leaves_the_closure_number_free() {
    assert_eq!(next_group_state_number(Number::of(CLOSURE_STATE_NUMBER - 2)), Ok(Number::of(CLOSURE_STATE_NUMBER - 1)));
    assert_eq!(next_group_state_number(Number::of(CLOSURE_STATE_NUMBER - 1)), Err(NumberLimit::NoGroupStateInEpoch));
    assert_eq!(next_group_state_number(Number::of(CLOSURE_STATE_NUMBER)), Err(NumberLimit::NoGroupStateInEpoch));
}

#[test]
fn host_number_and_epoch_stop_at_their_largest_values() {
    assert_eq!(next_host_number(Number::of(u32::MAX - 1)), Ok(Number::LAST));
    assert_eq!(next_host_number(Number::LAST), Err(NumberLimit::NoCertificateInGroupState));
    assert_eq!(next_epoch(MAX_EPOCH - 1), Ok(MAX_EPOCH));
    assert_eq!(next_epoch(MAX_EPOCH), Err(NumberLimit::NoOwnerKeyUpdate));
}

#[test]
fn boot_count_ends_with_a_last_session() {
    assert_eq!(next_boot_count(Some(Number::of(u32::MAX - 2))), Ok(NextBootCount::Session(Number::of(u32::MAX - 1))));
    assert_eq!(next_boot_count(Some(Number::of(u32::MAX - 1))), Ok(NextBootCount::LastSession(Number::LAST)));
    assert_eq!(next_boot_count(Some(Number::LAST)), Err(NumberLimit::NoFurtherSession));
}
