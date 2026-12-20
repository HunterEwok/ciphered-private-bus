// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit test that the records the application gives back are read as untrusted input
//! (`api.md` 2.7, 5.2): no record of any kind, cut short, longer, with any byte changed or given
//! as another kind, makes the core panic while it is loaded or when the session starts.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Config, Limits};
use super::names::{KeyLocation, RecordKind};
use super::unit_group_support::{Bytes, TestGroup, key_pair, key_pair_from};
use super::unit_session_support::{START, external_core};
use super::unit_support::*;
use crate::codec::{
    AnnouncedSession, Announcement, CopiedKeyEvidence, Element, OWN_MINOR_VERSION, Reader, SessionAnnouncement,
};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::sign_signed;

/// The copied keys the core of the test keeps, so that their records have places.
const INPUT_COPIED_KEYS: u32 = 2;
/// The lines of the group of the test.
const INPUT_MEMBERS: usize = 3;
/// The line of the device of the test, and the host's.
const OWN_LINE: u16 = 0;
/// The host's line.
const INPUT_HOST_LINE: u16 = 2;
/// The changes of each kind made to each record: positions changed, lengths cut to.
const CHANGES_PER_RECORD: usize = 12;
/// The part length in which records are given back.
const INPUT_PART: usize = 13;
/// The byte that changed positions are combined with.
const CHANGE_MASK: u8 = 0xA5;
/// A byte added after the end of a record.
const EXTRA_BYTE: u8 = 0x01;
/// Values of `kind` that no record has.
const UNKNOWN_KINDS: [u32; 3] = [0, 14, 31];

/// A configuration that can host the group of the test and keep copied keys, with the device
/// key held outside the library.
fn input_config() -> Config {
    config_with(
        Limits { max_hosted_members: TEST_HOSTED_MEMBERS, max_copied_keys: INPUT_COPIED_KEYS, ..test_limits() },
        KeyLocation::External,
    )
}

/// The records of a copied key of the test: of its evidence about the device key `public` in
/// `group`, signed with `private`, and of its key reference.
fn copied_records(group: &TestGroup, private: &[u8], device_key: &[u8]) -> Vec<(RecordKind, Vec<u8>)> {
    let suite = first_suite();
    let lengths = suite.lengths();
    let header = |kind: RecordKind| {
        let mut bytes = Vec::new();
        for value in [kind.value(), RECORD_FORM, u32::from(suite.value())] {
            bytes.extend_from_slice(&u16::try_from(value).unwrap().to_be_bytes());
        }
        bytes
    };
    let device = group.key_reference(device_key);
    let mut reference = header(RecordKind::CopiedKeyReference);
    reference.extend_from_slice(&device);
    let first_key = vec![FIRST_SESSION_BYTE; lengths.session_key];
    let second_key = vec![SECOND_SESSION_BYTE; lengths.session_key];
    let crypto = suite_crypto(suite).unwrap();
    let randomness = vec![RANDOMNESS_BYTE; crypto.private_lengths().signature(Signer::Device).randomness];
    let announced = |session_key: &[u8]| {
        let unsigned = SessionAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            epoch: group.epoch,
            device: &device,
            session_key,
            boot_count: RECORD_BOOT_COUNT,
            tail: &[],
            device_signature: &[],
        };
        let mut to_be_signed = Bytes::default();
        unsigned.write_to_be_signed(suite, &mut to_be_signed).unwrap();
        let mut signature = vec![0; lengths.device_signature];
        sign_signed(crypto, Signer::Device, private, &group.group(), &to_be_signed.0, &randomness, &mut signature)
            .unwrap();
        let mut bytes = Bytes::default();
        SessionAnnouncement { device_signature: &signature, ..unsigned }.write(suite, &mut bytes).unwrap();
        bytes.0
    };
    let (first, second) = (announced(&first_key), announced(&second_key));
    let read = |bytes| Announcement::Session(SessionAnnouncement::read(&mut Reader::new(bytes), suite).unwrap());
    let evidence = CopiedKeyEvidence {
        minor_version: OWN_MINOR_VERSION,
        cipher_suite: suite,
        device_key,
        first: AnnouncedSession { group: group.group(), announcement: read(&first) },
        second: AnnouncedSession { group: group.group(), announcement: read(&second) },
        tail: &[],
    };
    let mut record = Bytes(header(RecordKind::CopiedKeyEvidence));
    evidence.write(suite, &mut record).unwrap();
    vec![(RecordKind::CopiedKeyReference, reference), (RecordKind::CopiedKeyEvidence, record.0)]
}

/// The changed copies of `bytes`: cut at several lengths, one byte longer, and with one byte
/// changed at several positions.
fn changed(bytes: &[u8]) -> Vec<Vec<u8>> {
    let step = bytes.len().div_ceil(CHANGES_PER_RECORD).max(1);
    let mut copies = Vec::new();
    for position in (0..bytes.len()).step_by(step) {
        copies.push(bytes[..position].to_vec());
        let mut flipped = bytes.to_vec();
        flipped[position] ^= CHANGE_MASK;
        copies.push(flipped);
    }
    let mut longer = bytes.to_vec();
    longer.push(EXTRA_BYTE);
    copies.push(longer);
    copies
}

/// Gives `records` back to a new core of the device key `public` in `memory`, the one at
/// `changed_at` as `copy` under the kind `given_as`, and starts its session; whether it started.
fn load_and_start(
    memory: &mut Memory,
    public: &[u8],
    records: &[(RecordKind, Vec<u8>)],
    changed_at: Option<(usize, u32, &[u8])>,
) -> bool {
    let mut core = external_core(memory, input_config(), public);
    for (position, (kind, bytes)) in records.iter().enumerate() {
        let (given_as, bytes) = match changed_at {
            Some((at, given_as, copy)) if at == position => (given_as, copy),
            _ => (kind.value(), bytes.as_slice()),
        };
        let length = u64::try_from(bytes.len()).unwrap();
        let mut offset: u64 = 0;
        for part in bytes.chunks(INPUT_PART) {
            let _ = core.load_record(given_as, 0, length, offset, part);
            offset = offset.checked_add(u64::try_from(part.len()).unwrap()).unwrap();
        }
    }
    let started = core.start_session(START).is_ok();
    let _ = core.poll_store();
    started
}

#[test]
fn no_record_given_back_makes_the_core_panic() {
    let suite = first_suite();
    let crypto = suite_crypto(suite).unwrap();
    let (_, public) = key_pair(crypto, Signer::Device);
    // The keys of the other lines are only hashed: any bytes do.
    let key_length = suite.lengths().device_key;
    let mut members: Vec<Vec<u8>> =
        (1..INPUT_MEMBERS).map(|line| vec![u8::try_from(line).unwrap(); key_length]).collect();
    members.insert(usize::from(OWN_LINE), public.clone());
    // The evidence is about the key of the host's line, and verifies.
    let (copied_private, copied_public) = key_pair_from(crypto, Signer::Device, COPIED_KEY_CANDIDATE);
    members[usize::from(INPUT_HOST_LINE)] = copied_public.clone();
    let member_group = TestGroup::new(suite, &members, INPUT_HOST_LINE);
    let host_group = TestGroup::new(suite, &members, OWN_LINE);
    let mut member_records = member_group.member_records(OWN_LINE);
    member_records.extend(copied_records(&member_group, &copied_private, &copied_public));
    let mut host_records = host_group.host_records();
    host_records.extend(copied_records(&host_group, &copied_private, &copied_public));
    let kinds: Vec<u32> = RecordKind::ALL.iter().map(|kind| kind.value()).chain(UNKNOWN_KINDS).collect();
    let mut memory = Memory::new(&input_config(), PIPE_BYTE);
    let mut trials: usize = 0;
    for records in [&member_records, &host_records] {
        assert!(load_and_start(&mut memory, &public, records, None), "the records as written start a session");
        for (at, (kind, bytes)) in records.iter().enumerate() {
            // The record as written, as every other kind.
            for given_as in kinds.iter().copied().filter(|other| *other != kind.value()) {
                load_and_start(&mut memory, &public, records, Some((at, given_as, bytes)));
                trials = trials.checked_add(1).unwrap();
            }
            for copy in changed(bytes) {
                load_and_start(&mut memory, &public, records, Some((at, kind.value(), &copy)));
                trials = trials.checked_add(1).unwrap();
            }
        }
    }
    assert!(trials > MIN_TRIALS);
}

/// The boot count of the announcements of the evidence the test makes.
const RECORD_BOOT_COUNT: u32 = 3;
/// A byte of the first `session_key` value of that evidence.
const FIRST_SESSION_BYTE: u8 = 0x11;
/// A byte of the second.
const SECOND_SESSION_BYTE: u8 = 0x22;
/// The first byte of the candidates of the key the evidence is about: not the device's own, and
/// below the group order of every suite.
const COPIED_KEY_CANDIDATE: u8 = 0x20;
/// A byte of the random input of the signatures of that evidence.
const RANDOMNESS_BYTE: u8 = 0x33;
/// The fewest cores the test starts.
const MIN_TRIALS: usize = 300;
/// The form of the records the test makes.
const RECORD_FORM: u32 = 1;
/// The byte the memory of the core is filled with before the test.
const PIPE_BYTE: u8 = 0x6E;
