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
use super::records::REMOVED_FORM;
use super::unit_group_support::{Bytes, TestGroup, key_pair, key_pair_from};
use super::unit_kept::kept_records;
use super::unit_session_support::{SESSION_ENTROPY_BYTE, START, external_core};
use super::unit_support::*;
use crate::codec::{
    AnnouncedSession, Announcement, CopiedKeyEvidence, Element, LineIndex, Number, OWN_MINOR_VERSION, Reader,
    SessionAnnouncement,
};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::tests::sign_signed;
use crate::status::Status;

/// The copied keys the core of the test keeps, so that their records have places.
const INPUT_COPIED_KEYS: u32 = 2;
/// The owner key updates it keeps, and the Groups of earlier epochs.
const INPUT_KEPT_UPDATES: u32 = 2;
/// The lines of the group of the test.
const INPUT_MEMBERS: usize = 3;
/// The line of the device of the test, and the host's.
const OWN_LINE: LineIndex = LineIndex::FIRST;
/// The host's line.
const INPUT_HOST_LINE: LineIndex = LineIndex::of(2);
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
    config_with(input_limits(), KeyLocation::External)
}

/// The limits of every core of the test.
fn input_limits() -> Limits {
    Limits {
        max_hosted_members: TEST_HOSTED_MEMBERS,
        max_copied_keys: INPUT_COPIED_KEYS,
        kept_owner_key_updates: INPUT_KEPT_UPDATES,
        max_hosted_epochs: INPUT_KEPT_UPDATES,
        ..test_limits()
    }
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

/// The records of one device, given back in a test: to a core of the external device key
/// `external`, or to one that keeps its key in the library if `None`; and what its session start
/// answers when they are given as written.
struct RecordSet<'r> {
    records: Vec<(RecordKind, u32, Vec<u8>)>,
    external: Option<&'r [u8]>,
    start: Result<(), Status>,
}

/// `records`, each under its index.
fn first_of_kind(records: Vec<(RecordKind, Vec<u8>)>) -> Vec<(RecordKind, u32, Vec<u8>)> {
    records.into_iter().map(|(kind, bytes)| (kind, index_of(kind, &bytes, &input_config()), bytes)).collect()
}

/// One record given otherwise than as written: the one at `position` of the set, as `bytes`,
/// under the kind `kind` and the index `index`.
#[derive(Clone, Copy)]
struct Given<'b> {
    position: usize,
    kind: u32,
    index: u32,
    bytes: &'b [u8],
}

/// Gives the records of `set` back to a new core in `memory`, the one `given` names as it says,
/// and starts its session; what the start answers.
fn load_and_start(memory: &mut Memory, set: &RecordSet<'_>, given: Option<Given<'_>>) -> Result<(), Status> {
    let mut core = if let Some(public) = set.external {
        external_core(memory, input_config(), public)
    } else {
        let mut core = memory.core(in_library_config());
        core.add_entropy(&entropy(SESSION_ENTROPY_BYTE)).unwrap();
        core
    };
    for (position, (kind, index, bytes)) in set.records.iter().enumerate() {
        let given = match given {
            Some(given) if given.position == position => given,
            _ => Given { position, kind: kind.value(), index: *index, bytes },
        };
        let length = u64::try_from(given.bytes.len()).unwrap();
        // A record of no bytes is given as one empty part.
        if given.bytes.is_empty() {
            let _ = core.load_record(given.kind, given.index, length, 0, given.bytes);
        }
        let mut offset: u64 = 0;
        for part in given.bytes.chunks(INPUT_PART) {
            let _ = core.load_record(given.kind, given.index, length, offset, part);
            offset = offset.checked_add(u64::try_from(part.len()).unwrap()).unwrap();
        }
    }
    let started = core.start_session(START);
    let _ = core.poll_store();
    started
}

/// The configuration of a core that keeps its device key in the library.
fn in_library_config() -> Config {
    config_with(input_limits(), KeyLocation::InLibrary)
}

/// The records of a device that keeps its key in the library, outside any group: its device key
/// and its boot count with the random seed.
fn device_records() -> Vec<(RecordKind, Vec<u8>)> {
    let mut memory = Memory::new(&in_library_config(), PIPE_BYTE);
    let mut core = memory.core(in_library_config());
    core.add_entropy(&entropy(SESSION_ENTROPY_BYTE)).unwrap();
    let suite = u32::from(first_suite().value());
    assert!(core.generate_device_key(suite).is_err(), "the seed of the startup is stored first");
    let mut written = vec![store_next(&mut core)];
    core.generate_device_key(suite).unwrap();
    take_records_again(&mut core);
    written.push(store_next(&mut core));
    let kinds: Vec<RecordKind> = written.iter().map(|polled| polled.kind).collect();
    assert_eq!(kinds, [RecordKind::BootCountAndSeed, RecordKind::DeviceKey]);
    written.into_iter().map(|polled| (polled.kind, polled.bytes)).collect()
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
    // The record of the removal of the member stops it before its session.
    let mut removed_records = member_group.member_records(OWN_LINE);
    let removed_kind = u16::try_from(RecordKind::Removed.value()).unwrap();
    let removed =
        [&removed_kind.to_be_bytes()[..], &REMOVED_FORM.to_be_bytes(), &REMOVING.get().to_be_bytes()].concat();
    removed_records.push((RecordKind::Removed, removed));
    // A host that kept the updates of two epochs before, and was the host in one before those.
    let mut epochs = vec![host_group.naming_recovery_key()];
    for _ in 0..=INPUT_KEPT_UPDATES {
        let next = epochs.last().unwrap().in_next_epoch(NEXT_NUMBER);
        epochs.push(next);
    }
    let mut kept_records_given = first_of_kind(epochs.last().unwrap().host_records());
    kept_records_given.extend(kept_records(&epochs[1..]));
    kept_records_given.push((RecordKind::HostedGroup, u32::from(epochs[0].epoch), epochs[0].hosted_group_record()));
    let sets = [
        RecordSet { records: kept_records_given, external: Some(&public), start: Ok(()) },
        RecordSet { records: first_of_kind(member_records), external: Some(&public), start: Ok(()) },
        RecordSet { records: first_of_kind(host_records), external: Some(&public), start: Ok(()) },
        RecordSet { records: first_of_kind(removed_records), external: Some(&public), start: Err(Status::Stopped) },
        RecordSet { records: first_of_kind(device_records()), external: None, start: Ok(()) },
    ];
    let kinds: Vec<u32> = RecordKind::ALL.iter().map(|kind| kind.value()).chain(UNKNOWN_KINDS).collect();
    let mut memory = Memory::new(&input_config(), PIPE_BYTE);
    let mut trials: usize = 0;
    for set in &sets {
        assert_eq!(load_and_start(&mut memory, set, None), set.start, "the records as written");
        for (position, (kind, index, bytes)) in set.records.iter().enumerate() {
            let as_written = Given { position, kind: kind.value(), index: *index, bytes };
            // The record as written, as every other kind and under other indexes.
            for kind in kinds.iter().copied().filter(|other| *other != kind.value()) {
                let _ = load_and_start(&mut memory, set, Some(Given { kind, ..as_written }));
                trials = trials.checked_add(1).unwrap();
            }
            for index in OTHER_INDEXES {
                let _ = load_and_start(&mut memory, set, Some(Given { index, ..as_written }));
                trials = trials.checked_add(1).unwrap();
            }
            for copy in changed(bytes) {
                let _ = load_and_start(&mut memory, set, Some(Given { bytes: &copy, ..as_written }));
                trials = trials.checked_add(1).unwrap();
            }
        }
    }
    assert!(trials > MIN_TRIALS);
}

/// Indexes other than 0 a record is given under: the second generation or copied key, the place
/// of the evidence about the own key, past every place, and the largest.
const OTHER_INDEXES: [u32; 4] = [1, INPUT_COPIED_KEYS, INPUT_COPIED_KEYS + 1, u32::MAX];
/// The number of the group state whose removal the removed record names.
const REMOVING: Number = Number::of(7);

/// The number of the group state of each later epoch.
const NEXT_NUMBER: Number = Number::of(8);
/// The boot count of the announcements of the evidence the test makes.
const RECORD_BOOT_COUNT: Number = Number::of(3);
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
