// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The counters at the limits of the format: what may still be sealed, opened or numbered under
//! a key, a session, a group state or an epoch, and what follows when a limit is reached
//! (format 9.2, 9.5, 9.10, 13.1, 13.2).
//!
//! No number wraps (format 13.2). Each counter refuses the step that would pass its limit and
//! says what the text asks instead: a new session, dropping a key, or no further step.

use crate::codec::{CipherSuite, FailureUnit, Number, packet_blocks};

/// The largest sequence number under a key (format 9.2, 13.1).
pub(crate) const MAX_SEQUENCE_NUMBER: u64 = u64::MAX;

/// The largest sequence number under a key in suite 0x0005: SNMAX of
/// `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S`, 2^42 - 1 (format 9.2; RFC 9367, Section 4.1.3).
pub(crate) const MGM_MAX_SEQUENCE_NUMBER: u64 = (1 << 42) - 1;

/// The weight of one packet in the count of sealed packets, and of failed packets where the suite
/// counts blocks: L + 1, where L is the number of 16-byte blocks of its associated data and of
/// its plaintext, each rounded up (format 9.2, 9.10).
///
/// `sealed_length` is the length of `sealed`: plaintext and tag. A length shorter than the tag
/// counts as an empty plaintext; such a packet is not read (format 9.1).
#[must_use]
pub(crate) fn packet_weight(sealed_length: usize, tag_length: usize) -> u64 {
    packet_blocks(sealed_length, tag_length).saturating_add(1)
}

/// Why a key seals no further packet: its sender begins a new session, which brings new keys
/// (format 9.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealLimit {
    /// The next packet would need a sequence number above the largest of the suite.
    SequenceNumber,
    /// The packet would bring the weighted count above Nseal of the suite.
    SealedBlocks,
    /// The packet is longer than the longest packet of the suite (format 9.2, 9.10): it is never
    /// sealed, under this key or another; the key stays as it was.
    PacketLength,
}

/// What a sender counts for one key: the next sequence number and the weighted count of the
/// packets sealed under it (format 9.2).
///
/// The counter is neither `Copy` nor `Clone`: a copy would hand out the same sequence numbers a
/// second time under the same key. It lives in one place, beside its key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SealCounter {
    suite: CipherSuite,
    next_sequence_number: Option<u64>,
    sealed_blocks: u64,
    /// The limit that refused a packet: once one has, the key seals nothing more.
    refused: Option<SealLimit>,
}

impl SealCounter {
    /// The counter of a new key: sequence number 0 first, nothing sealed (format 9.2).
    #[must_use]
    pub(crate) const fn new(suite: CipherSuite) -> Self {
        Self { suite, next_sequence_number: Some(0), sealed_blocks: 0, refused: None }
    }

    /// A counter that has already sealed under the key: for tests at the limits.
    #[cfg(any(test, kani))]
    pub(crate) const fn at(suite: CipherSuite, next_sequence_number: Option<u64>, sealed_blocks: u64) -> Self {
        Self { suite, next_sequence_number, sealed_blocks, refused: None }
    }

    /// The sequence number the next packet takes: for the tests of a core with a suite.
    #[cfg(all(
        test,
        any(
            feature = "suite-0x0001",
            feature = "suite-0x0002",
            feature = "suite-0x0003",
            feature = "suite-0x0004",
            feature = "suite-0x0005",
            feature = "suite-0x0006"
        )
    ))]
    pub(crate) const fn next_for_tests(&self) -> Option<u64> {
        self.next_sequence_number
    }

    /// The largest sequence number of the suite (format 9.2).
    #[must_use]
    pub(crate) const fn max_sequence_number(suite: CipherSuite) -> u64 {
        match suite {
            CipherSuite::Gost256Gost512KuznyechikMgmStreebog256 => MGM_MAX_SEQUENCE_NUMBER,
            CipherSuite::P256ChaCha20Poly1305Sha256
            | CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256
            | CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256
            | CipherSuite::MlDsa87MlKem1024Aes256GcmSha384
            | CipherSuite::Sm2Sm4GcmSm3 => MAX_SEQUENCE_NUMBER,
        }
    }

    /// Takes the sequence number for a packet whose `sealed` is `sealed_length` bytes, and counts
    /// it. The first refusal is final: the key seals no further packet, not even a shorter one,
    /// and the sender begins a new session (format 9.2).
    ///
    /// # Errors
    ///
    /// The key may seal no further packet; the sender begins a new session. A packet longer than
    /// any packet of the suite is refused alone, [`SealLimit::PacketLength`]: no sender seals it.
    pub(crate) fn take(&mut self, sealed_length: usize) -> Result<u64, SealLimit> {
        if let Some(limit) = self.refused {
            return Err(limit);
        }
        if crate::codec::longer_than_any_packet(sealed_length, self.suite) {
            return Err(SealLimit::PacketLength);
        }
        let taken = self.next(sealed_length);
        match taken {
            Ok((sequence_number, sealed_blocks)) => {
                self.sealed_blocks = sealed_blocks;
                self.next_sequence_number = sequence_number.checked_add(1);
                Ok(sequence_number)
            }
            Err(limit) => {
                self.refused = Some(limit);
                Err(limit)
            }
        }
    }

    /// The sequence number and the count after a packet of `sealed_length` bytes, if the key may
    /// seal it.
    fn next(&self, sealed_length: usize) -> Result<(u64, u64), SealLimit> {
        let lengths = self.suite.lengths();
        let sequence_number = self.next_sequence_number.ok_or(SealLimit::SequenceNumber)?;
        if sequence_number > Self::max_sequence_number(self.suite) {
            return Err(SealLimit::SequenceNumber);
        }
        let sealed_blocks = match lengths.sealed_blocks_limit {
            None => self.sealed_blocks,
            Some(limit) => {
                let count = self.sealed_blocks.checked_add(packet_weight(sealed_length, lengths.aead_tag));
                match count {
                    Some(count) if count <= limit => count,
                    _ => return Err(SealLimit::SealedBlocks),
                }
            }
        };
        Ok((sequence_number, sealed_blocks))
    }

    /// The weighted count of the packets sealed so far.
    #[must_use]
    #[cfg(any(test, kani))]
    pub(crate) const fn sealed_blocks(&self) -> u64 {
        self.sealed_blocks
    }
}

/// What one failed packet adds where the suite counts packets (format 9.10).
const ONE_PACKET: u64 = 1;

/// What a receiver does with a key after a packet fails to open under it (format 9.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailedOpen {
    /// The key stays.
    KeepKey,
    /// The count has reached Nfail: the receiver drops the key, takes no further packet under it
    /// and reports this to the application.
    DropKey,
}

/// What a receiver counts for one key: the packets that failed to open under it, each by its
/// weight or as one, as the suite says (format 9.10). Only a packet for which `AEAD-Open` was
/// called and failed is counted.
///
/// The counter is neither `Copy` nor `Clone`: a copy would give the key a second allowance of
/// failures. It lives in one place, beside its key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FailedOpenCounter {
    suite: CipherSuite,
    failed: u64,
}

impl FailedOpenCounter {
    /// The counter of a new key.
    #[must_use]
    pub(crate) const fn new(suite: CipherSuite) -> Self {
        Self { suite, failed: 0 }
    }

    /// A counter that has already counted failures: for tests at the limits.
    #[cfg(any(test, kani))]
    pub(crate) const fn at(suite: CipherSuite, failed: u64) -> Self {
        Self { suite, failed }
    }

    /// Counts a packet whose `sealed` is `sealed_length` bytes that failed to open, and says
    /// whether the key stays. Once the count reaches Nfail it stays there.
    pub(crate) fn count_failure(&mut self, sealed_length: usize) -> FailedOpen {
        self.failed = self.failed_with(sealed_length);
        self.verdict()
    }

    /// Whether the key would be dropped if a packet whose `sealed` is `sealed_length` bytes failed to open.
    #[must_use]
    pub(crate) fn would_drop(&self, sealed_length: usize) -> bool {
        self.failed_with(sealed_length) >= self.suite.lengths().failure_limit
    }

    /// The count after a packet whose `sealed` is `sealed_length` bytes failed to open.
    fn failed_with(&self, sealed_length: usize) -> u64 {
        let lengths = self.suite.lengths();
        let added = match lengths.failure_unit {
            FailureUnit::WeightedBlocks => packet_weight(sealed_length, lengths.aead_tag),
            FailureUnit::Packet => ONE_PACKET,
        };
        self.failed.saturating_add(added)
    }

    /// The count so far, in the unit of the suite.
    #[must_use]
    #[cfg(test)]
    pub(crate) const fn failed(&self) -> u64 {
        self.failed
    }

    /// Whether the key stays, by the count so far.
    #[must_use]
    pub(crate) const fn verdict(&self) -> FailedOpen {
        if self.failed >= self.suite.lengths().failure_limit { FailedOpen::DropKey } else { FailedOpen::KeepKey }
    }
}

/// The next transfer number of a sender in one session and group state: 1 first, then one more
/// each time, up to 2^32 - 1 (format 9.5, 13.1).
///
/// # Errors
///
/// [`NumberLimit::NewSession`]: the sender has used 2^32 - 1 and begins a new session.
pub(crate) const fn next_transfer_number(last: Option<Number>) -> Result<Number, NumberLimit> {
    match last {
        None => Ok(crate::codec::MIN_TRANSFER_NUMBER),
        Some(last) => match last.next() {
            Some(next) => Ok(next),
            None => Err(NumberLimit::NewSession),
        },
    }
}

/// What follows when a number of format 13.2 has reached its largest value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NumberLimit {
    /// The sender begins a new session (transfer number, format 13.1).
    NewSession,
    /// The group owner approves no further group state in this epoch; the group goes on only by
    /// an owner key update or a group closure (format 13.2).
    NoGroupStateInEpoch,
    /// The host certifies nothing more until a new group state (format 13.2).
    NoCertificateInGroupState,
    /// The owner key no longer changes; the group goes on in this epoch or ends by a group
    /// closure (format 13.2).
    NoOwnerKeyUpdate,
    /// The device starts no further session; it returns only by bootstrapping with a new
    /// device key (format 13.2).
    NoFurtherSession,
}

/// The number one above `current` in the same epoch, if a group state may have it: at most
/// 2^32 - 2, since 2^32 - 1 belongs to the group closure (format 5, 13.2).
///
/// # Errors
///
/// [`NumberLimit::NoGroupStateInEpoch`].
pub(crate) const fn next_group_state_number(current: Number) -> Result<Number, NumberLimit> {
    match current.next() {
        Some(next) if next.get() < crate::codec::CLOSURE_STATE_NUMBER => Ok(next),
        _ => Err(NumberLimit::NoGroupStateInEpoch),
    }
}

/// The next host number within one group state, up to 2^32 - 1 (format 13.2).
///
/// # Errors
///
/// [`NumberLimit::NoCertificateInGroupState`].
pub(crate) const fn next_host_number(current: Number) -> Result<Number, NumberLimit> {
    match current.next() {
        Some(next) => Ok(next),
        None => Err(NumberLimit::NoCertificateInGroupState),
    }
}

/// The next epoch, up to `max_epoch` (format 13.2).
///
/// # Errors
///
/// [`NumberLimit::NoOwnerKeyUpdate`].
pub(crate) const fn next_epoch(current: u16) -> Result<u16, NumberLimit> {
    match current.checked_add(1) {
        Some(next) => Ok(next),
        None => Err(NumberLimit::NoOwnerKeyUpdate),
    }
}

// `max_epoch` is the largest value of the `uint16` epoch, so the next epoch is the one the
// type holds (format 2.4, 13.1).
const _: () = {
    assert!(crate::codec::MAX_EPOCH == u16::MAX);
};

/// The boot count of a session the device begins by its own start (format 13.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NextBootCount {
    /// A session with this count; another may follow.
    Session(Number),
    /// A session with the largest count, 2^32 - 1: the device announces it and starts no other;
    /// when it ends, the device stops (format 13.2).
    LastSession(Number),
}

/// The boot count of the next session the device begins by its own start, the first one after `None`
/// (format 13.2).
///
/// # Errors
///
/// [`NumberLimit::NoFurtherSession`]: the count is already 2^32 - 1.
pub(crate) const fn next_boot_count(current: Option<Number>) -> Result<NextBootCount, NumberLimit> {
    let next = match current {
        None => Some(crate::codec::FIRST_BOOT_COUNT),
        Some(current) => current.next(),
    };
    match next {
        Some(next) if next.get() == Number::LAST.get() => Ok(NextBootCount::LastSession(next)),
        Some(next) => Ok(NextBootCount::Session(next)),
        None => Err(NumberLimit::NoFurtherSession),
    }
}

impl NextBootCount {
    /// The boot count itself.
    pub(crate) const fn count(self) -> Number {
        match self {
            Self::Session(count) | Self::LastSession(count) => count,
        }
    }
}

#[cfg(test)]
mod tests;

/// Proofs over every value of the counters (format 9.2, 9.10, 13.2), for the Kani model checker.
#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::codec::REGISTERED_SUITES;

    /// The longest length tried: past every packet that the format allows.
    const LONGEST_LENGTH_TRIED: usize = 1 << 32;

    fn any_suite() -> CipherSuite {
        let index: usize = kani::any();
        kani::assume(index < REGISTERED_SUITES.len());
        REGISTERED_SUITES[index]
    }

    /// A sealed packet never has a sequence number above the largest of its suite, never brings
    /// the count above Nseal, and never repeats a sequence number under the key.
    #[kani::proof]
    fn seal_counter_keeps_its_limits() {
        let suite = any_suite();
        let next: Option<u64> = kani::any();
        let blocks: u64 = kani::any();
        let limit = suite.lengths().sealed_blocks_limit;
        kani::assume(limit.is_none_or(|limit| blocks <= limit));
        let mut counter = SealCounter::at(suite, next, blocks);
        let length: usize = kani::any();
        kani::assume(length <= LONGEST_LENGTH_TRIED);
        match counter.take(length) {
            Ok(number) => {
                assert!(number <= SealCounter::max_sequence_number(suite));
                assert!(limit.is_none_or(|limit| counter.sealed_blocks() <= limit));
                assert!(counter.next_sequence_number.is_none_or(|next| next > number));
                assert!(!crate::codec::longer_than_any_packet(length, suite));
            }
            Err(refusal) => {
                assert_eq!(counter.sealed_blocks(), blocks);
                assert_eq!(counter.next_sequence_number, next);
                if refusal == SealLimit::PacketLength {
                    // Refused alone: the packet is longer than any of its suite.
                    assert!(crate::codec::longer_than_any_packet(length, suite));
                } else {
                    // After a refusal at a limit the key seals nothing more, whatever the length.
                    let later: usize = kani::any();
                    kani::assume(later <= LONGEST_LENGTH_TRIED);
                    assert!(counter.take(later).is_err());
                }
            }
        }
    }

    /// Once the count of failures reaches Nfail, the key is dropped and stays dropped.
    #[kani::proof]
    fn failed_open_counter_never_forgets() {
        let suite = any_suite();
        let blocks: u64 = kani::any();
        let mut counter = FailedOpenCounter::at(suite, blocks);
        let first: usize = kani::any();
        let second: usize = kani::any();
        kani::assume(first <= LONGEST_LENGTH_TRIED && second <= LONGEST_LENGTH_TRIED);
        let verdict = counter.count_failure(first);
        assert_eq!(verdict == FailedOpen::DropKey, counter.failed >= suite.lengths().failure_limit);
        if verdict == FailedOpen::DropKey {
            assert_eq!(counter.count_failure(second), FailedOpen::DropKey);
        }
    }

    /// No number of format 13.2 wraps.
    #[kani::proof]
    fn numbers_do_not_wrap() {
        let current = Number::new(kani::any());
        if let Ok(next) = next_transfer_number(current) {
            assert!(Some(next) > current);
        }
        if let Some(current) = current {
            if let Ok(next) = next_group_state_number(current) {
                assert!(next > current && next.get() < crate::codec::CLOSURE_STATE_NUMBER);
            }
            if let Ok(next) = next_host_number(current) {
                assert!(next > current);
            }
        }
        match next_boot_count(current) {
            Ok(NextBootCount::Session(next)) => {
                assert!(Some(next) > current && next < Number::LAST);
            }
            Ok(NextBootCount::LastSession(next)) => {
                assert!(next == Number::LAST && current < Some(Number::LAST));
            }
            Err(_) => {
                assert!(current == Some(Number::LAST));
            }
        }
        let epoch: u16 = kani::any();
        if let Ok(next) = next_epoch(epoch) {
            assert!(next > epoch);
        }
    }
}
