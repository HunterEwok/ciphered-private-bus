// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the group the host holds (format 6.4, 6.7, 6.8; C.1, host): the sizes of its
//! records, a host that starts from its full group state, each check that refuses the set, the
//! index of its keys, and the announcements it checks with the lines it holds (format 7.5).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::{Config, Limits};
use super::copied;
use super::host::{self, KeyIndex};
use super::names::{KeyLocation, RecordKind, Role, Rule};
use super::records;
use super::removal;
use super::transmit::{Destination, TransportAddress};
use super::unit_group_support::*;
use super::unit_packets_support::{CertificateFields, device_private, issued_record};
use super::unit_pipes_support::*;
use super::unit_session_support::{join, poll_message};
use super::unit_support::*;
use crate::codec::{
    AnnouncementWithLine, AnyMessage, CipherSuite, Element, LineIndex, MAX_MEMBERS, MAX_TAIL_LENGTH,
    MESSAGE_HEADER_LENGTH, Number, REGISTERED_SUITES, SALT_LENGTH, SessionAnnouncement,
};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// The largest `FullGroupState` in suite 0x0001 (format 13.3).
const LARGEST_FULL_GROUP_STATE_0X0001: usize = 562_479_471;
/// The largest `FullGroupState` in suite 0x0004 (format 13.3).
const LARGEST_FULL_GROUP_STATE_0X0004: usize = 729_149_236;
/// The place of suite 0x0001 among the registered suites.
const SUITE_0X0001: usize = 0;
/// The place of suite 0x0004 among the registered suites.
const SUITE_0X0004: usize = 3;
/// Parts of a record given back.
const LOAD_PART: usize = 31;
/// A time of the tests, in milliseconds.
const NOW: u64 = 1_000;
/// The bit changed in a byte to make it another.
const FLIPPED_BIT: u8 = 1;
/// The line of the host in the tests of this module.
const HOST_INDEX: LineIndex = LineIndex::FIRST;
/// The line of a group member.
const MEMBER_INDEX: LineIndex = LineIndex::of(1);
/// The lines of the test group: the host and two group members.
const TEST_LINES: u8 = 3;
/// A host number of a group state certificate.
const HOST_NUMBER: Number = Number::of(5);
/// A host that holds fewer lines than the test group has.
const TOO_FEW_HOSTED: u32 = 2;

#[test]
fn the_largest_full_group_state_is_that_of_13_3() {
    let suites = REGISTERED_SUITES;
    assert_eq!(host::longest_full_group_state(suites[SUITE_0X0001], MAX_MEMBERS), LARGEST_FULL_GROUP_STATE_0X0001);
    assert_eq!(host::longest_full_group_state(suites[SUITE_0X0004], MAX_MEMBERS), LARGEST_FULL_GROUP_STATE_0X0004);
    for suite in suites {
        assert_eq!(host::longest_full_group_state_record(suite, 0), 0, "a device that never hosts keeps none");
        assert_eq!(host::issued_certificate_record_length(suite, 0), 0);
        assert_eq!(host::hosted_keys_length(suite, 0), 0);
    }
    let limits = Limits { max_hosted_members: u32::MAX, ..Limits::default() };
    assert_eq!(host::hosted_members(&limits), MAX_MEMBERS);
}

/// A core of the host configuration with its device key made; its public key.
fn host_core(memory: &mut Memory) -> (Core<'_>, Vec<u8>) {
    super::unit_session_support::keyed_core(memory, host_config())
}

/// Keys for the other lines: bytes of their length, distinct for each line.
fn other_key(suite: CipherSuite, byte: u8) -> Vec<u8> {
    vec![byte; suite.lengths().device_key]
}

/// The test group with `public` at `HOST_INDEX`, the host.
fn hosted_group(public: &[u8]) -> TestGroup {
    let suite = first_suite();
    let mut members = vec![public.to_vec()];
    members.extend((1..TEST_LINES).map(|byte| other_key(suite, byte)));
    TestGroup::new(suite, &members, HOST_INDEX)
}

/// Gives back `records` in order.
fn load_all(core: &mut Core<'_>, records: &[(RecordKind, Vec<u8>)]) {
    for (kind, bytes) in records {
        load(core, *kind, bytes, LOAD_PART).unwrap();
    }
}

#[test]
fn the_host_starts_from_its_full_group_state_with_every_line() {
    let mut memory = Memory::new(&host_config(), 0);
    let (mut core, public) = host_core(&mut memory);
    let group = hosted_group(&public);
    let mut records = group.host_records();
    records.reverse();
    load_all(&mut core, &records);
    core.start_session(NOW).unwrap();
    assert_eq!(core.state().role, Role::Host);
    let held = core.group.unwrap();
    assert_eq!((held.own_index, held.host, held.line_count), (Some(HOST_INDEX), HOST_INDEX, group.line_count()));
    assert_eq!(held.group_state_number, TEST_GROUP_STATE_NUMBER);
    assert_eq!(core.hosted.unwrap().issued, None, "no group state certificate issued yet");

    // The group state and the own line, with its proof and name, as a group member keeps them.
    let made_state = &core.areas.group_state[..core.group_records.group_state.unwrap().get()];
    assert_eq!(made_state, group.group_state_record().as_slice());
    let made_line = &core.areas.own_line[..core.group_records.own_line.unwrap().get()];
    assert_eq!(made_line, group.own_line_record(HOST_INDEX).as_slice());

    // The line of each key, the place a key not in the group would stand, the key root.
    let suite = group.suite;
    let index = KeyIndex::new(core.areas.hosted_keys, suite.lengths().hash, group.line_count()).unwrap();
    for (line, test_line) in group.lines.iter().enumerate() {
        assert_eq!(index.find(&group.key_reference(&test_line.member_key)), Ok(LineIndex::at(line).unwrap()));
    }
    let sorted = group.sorted_key_references();
    for (position, key) in sorted.iter().enumerate() {
        assert_eq!(index.key_at_position(position), Some(key.as_slice()));
    }
    let below_all = vec![0; suite.lengths().hash];
    assert_eq!(index.find(&below_all), Err(0));
    let above_all = vec![u8::MAX; suite.lengths().hash];
    assert_eq!(index.find(&above_all), Err(sorted.len()));
    let crypto = suite_crypto(suite).unwrap();
    assert_eq!(index.root(crypto).unwrap().as_bytes(), group.key_root().as_slice());
}

/// Gives back the host's records of `group`, changed by `change`, and checks the refusal.
fn host_refused_with(
    config: Config,
    change: impl FnOnce(&mut TestGroup, &[u8]) -> Vec<(RecordKind, Vec<u8>)>,
    rule: Rule,
) {
    let mut memory = Memory::new(&config, 0);
    let (mut core, public) = super::unit_session_support::keyed_core(&mut memory, config);
    let mut group = hosted_group(&public);
    let records = change(&mut group, &public);
    load_all(&mut core, &records);
    assert_eq!(core.start_session(NOW), Err(Status::InvalidRecord));
    assert_eq!(core.last_error().unwrap().rule, rule);
    assert_eq!(core.state().role, Role::Outside);
    assert!(core.areas.full_group_state.iter().all(|byte| *byte == 0), "a refused set is erased");
    assert!(core.areas.hosted_keys.iter().all(|byte| *byte == 0));
}

#[test]
fn host_records_of_another_suite_than_the_device_key_are_refused() {
    let Some(other) = built_suites().get(1).copied() else {
        return;
    };
    let mut memory = Memory::new(&host_config(), 0);
    let (mut core, _) = host_core(&mut memory);
    let members: Vec<Vec<u8>> = (0..TEST_LINES).map(|byte| other_key(other, byte)).collect();
    let group = TestGroup::new(other, &members, HOST_INDEX);
    load_all(&mut core, &group.host_records());
    assert_eq!(core.start_session(NOW), Err(Status::InvalidRecord));
    assert_eq!(core.last_error().unwrap().rule, Rule::CipherSuite);
    assert_eq!(core.state().role, Role::Outside);
}

#[test]
fn a_full_group_state_whose_group_state_does_not_verify_or_is_of_another_group_is_refused() {
    host_refused_with(
        host_config(),
        |group, _| {
            *group.state.last_mut().unwrap() ^= FLIPPED_BIT;
            group.host_records()
        },
        Rule::Signature,
    );
    host_refused_with(
        host_config(),
        |group, _| {
            // The Group of the epoch before that of the group state.
            let full = group.full_group_state_record();
            group.epoch = group.epoch.checked_sub(1).unwrap();
            vec![
                (RecordKind::Group, group.group_record()),
                (RecordKind::HostedGroup, group.hosted_group_record()),
                (RecordKind::FullGroupState, full),
            ]
        },
        Rule::Epoch,
    );
    host_refused_with(
        host_config(),
        |group, _| {
            // The next epoch under an owner key the Group before does not name.
            let full = group.full_group_state_record();
            group.epoch = group.epoch.checked_add(1).unwrap();
            vec![
                (RecordKind::Group, group.group_record()),
                (RecordKind::HostedGroup, group.hosted_group_record()),
                (RecordKind::FullGroupState, full),
            ]
        },
        Rule::RecoveryKey,
    );
}

#[test]
fn lines_that_do_not_lead_to_the_roots_are_refused() {
    // A line changed after the group state was signed.
    host_refused_with(
        host_config(),
        |group, _| {
            group.lines[usize::from(MEMBER_INDEX)].permissions.clear();
            group.host_records()
        },
        Rule::InclusionProof,
    );
    // A key root other than that of the keys of the lines.
    host_refused_with(
        host_config(),
        |group, _| {
            group.key_root_override = Some(vec![FLIPPED_BIT; group.suite.lengths().hash]);
            group.sign();
            group.host_records()
        },
        Rule::InclusionProof,
    );
}

#[test]
fn two_lines_with_one_key_are_refused() {
    host_refused_with(
        host_config(),
        |group, _| {
            let key = group.lines[usize::from(MEMBER_INDEX)].member_key.clone();
            group.lines.last_mut().unwrap().member_key = key;
            group.sign();
            group.host_records()
        },
        Rule::Malformed,
    );
}

#[test]
fn names_whose_hashes_differ_are_refused() {
    // The last byte of the record is the last byte of the name of the last line.
    host_refused_with(
        host_config(),
        |group, _| {
            let mut records = group.host_records();
            *records.last_mut().unwrap().1.last_mut().unwrap() ^= FLIPPED_BIT;
            records
        },
        Rule::Malformed,
    );
    // The first byte of the salt of the name of the group, before the names of the lines.
    host_refused_with(
        host_config(),
        |group, _| {
            let names: usize = (0..group.line_count()).map(|index| group.salted_name(LineIndex::of(index)).len()).sum();
            let group_name = SALT_LENGTH + 1 + b"test group".len();
            let mut records = group.host_records();
            let record = &mut records.last_mut().unwrap().1;
            let offset = record.len() - names - LIST_LENGTH - group_name;
            record[offset] ^= FLIPPED_BIT;
            records
        },
        Rule::Malformed,
    );
}

/// Bytes of the length of `member_names` (format 6.3).
const LIST_LENGTH: usize = 4;

#[test]
fn a_full_group_state_that_does_not_name_the_device_as_host_is_refused() {
    host_refused_with(
        host_config(),
        |group, _| {
            group.host = MEMBER_INDEX;
            group.lines.iter_mut().for_each(|line| line.permissions.clear());
            group.sign();
            group.host_records()
        },
        Rule::Host,
    );
    host_refused_with(
        host_config(),
        |group, _| {
            group.lines[usize::from(HOST_INDEX)].member_key = other_key(group.suite, TEST_LINES);
            group.sign();
            group.host_records()
        },
        Rule::LineNotHeld,
    );
}

#[test]
fn a_host_with_fewer_lines_than_the_group_state_refuses_it() {
    let limits = Limits { max_hosted_members: TOO_FEW_HOSTED, ..test_limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memory = Memory::new(&config, 0);
    let (core, public) = super::unit_session_support::keyed_core(&mut memory, config);
    let record = hosted_group(&public).full_group_state_record();
    if record.len() > core.areas.full_group_state.len() {
        // Where the keys are long, three lines are longer than the area of two: the record is
        // refused when it is given back.
        let mut core = core;
        assert_eq!(load(&mut core, RecordKind::FullGroupState, &record, LOAD_PART), Err(Status::InvalidRecord));
    } else {
        host_refused_with(config, |group, _| group.host_records(), Rule::Capacity);
    }
}

#[test]
fn a_host_holds_no_more_lines_than_it_hosts_in_a_suite_of_shorter_hashes() {
    // Beside the suite of the group, a suite whose hashes are the longest of the build: the index of
    // keys is sized for it and holds more lines of the shorter hashes than the core hosts.
    let suite = first_suite();
    let Some(longest) = built_suites().into_iter().max_by_key(|other| other.lengths().hash) else {
        return;
    };
    if longest.lengths().hash <= suite.lengths().hash {
        return;
    }
    let config = Config::new(&[suite, longest], test_limits(), KeyLocation::InLibrary, 0).unwrap();
    let mut memory = Memory::new(&config, 0);
    let (mut core, public) = super::unit_session_support::keyed_core(&mut memory, config);
    let hosted = u8::try_from(TEST_HOSTED_MEMBERS).unwrap();
    // The host and as many other lines as the core hosts: one line more than it holds.
    let mut members = vec![public.clone()];
    members.extend((1..=hosted).map(|byte| other_key(suite, byte)));
    let records = TestGroup::new(suite, &members, HOST_INDEX).host_records();
    let full = records.iter().find(|(kind, _)| *kind == RecordKind::FullGroupState).unwrap();
    if full.1.len() > core.areas.full_group_state.len() {
        return;
    }
    load_all(&mut core, &records);
    assert_eq!(core.start_session(NOW), Err(Status::InvalidRecord));
    assert_eq!(core.last_error().unwrap().rule, Rule::Capacity);
}

/// More fields of a later minor version at the end of a group state than any version has.
const TOO_LONG_TAIL: &[u8] = &[0; MAX_TAIL_LENGTH + 1];

/// The record `record` of a full group state with `state` in the place of its group state `before`.
fn with_group_state(record: &[u8], before: &[u8], state: &[u8]) -> Vec<u8> {
    /// The bytes of the length in the header of a message (format 3.1).
    const LENGTH_FIELD: core::ops::Range<usize> = 3..MESSAGE_HEADER_LENGTH;
    let start = record.windows(before.len()).position(|bytes| bytes == before).unwrap();
    let (header, rest) = record.split_at(start);
    // The header of the full group state stands before its first field, the group state.
    let (outer, header) = header.split_at(start.checked_sub(MESSAGE_HEADER_LENGTH).unwrap());
    let rest = &rest[before.len()..];
    let mut header = header.to_vec();
    let length = u32::try_from(state.len().checked_add(rest.len()).unwrap()).unwrap();
    header[LENGTH_FIELD].copy_from_slice(&length.to_be_bytes());
    [outer, &header, state, rest].concat()
}

#[test]
fn a_full_group_state_whose_group_state_is_longer_than_the_core_holds_is_refused_when_given_back() {
    let config = host_config();
    let mut memory = Memory::new(&config, 0);
    let (mut core, public) = super::unit_session_support::keyed_core(&mut memory, config);
    let mut group = hosted_group(&public);
    let (state, whole) = (group.state.clone(), group.full_group_state_record());
    group.sign_with_tail(super::unit_packets_support::LATER_MINOR_VERSION, TOO_LONG_TAIL);
    let record = with_group_state(&whole, &state, &group.state);
    assert!(record.len() <= core.areas.full_group_state.len(), "the whole record fits its area");
    assert_eq!(load(&mut core, RecordKind::FullGroupState, &record, LOAD_PART), Err(Status::InvalidRecord));
}

/// `max_hosted_members` of a device that never hosts.
const NEVER_HOSTS: u32 = 0;

#[test]
fn a_device_that_never_hosts_takes_no_full_group_state() {
    let config = config_with(Limits { max_hosted_members: NEVER_HOSTS, ..test_limits() }, KeyLocation::InLibrary);
    let mut memory = Memory::new(&config, 0);
    let (mut core, public) = super::unit_session_support::keyed_core(&mut memory, config);
    let group = hosted_group(&public);
    let record = group.full_group_state_record();
    assert_eq!(load(&mut core, RecordKind::FullGroupState, &record, LOAD_PART), Err(Status::InvalidRecord));
    assert!(core.areas.full_group_state.is_empty());
}

#[test]
fn host_records_without_the_group_are_refused() {
    host_refused_with(
        host_config(),
        |group, _| {
            vec![
                (RecordKind::FullGroupState, group.full_group_state_record()),
                (RecordKind::HostedGroup, group.hosted_group_record()),
            ]
        },
        Rule::None,
    );
}

#[test]
fn the_certificate_issued_last_applies_to_the_group_state_it_names() {
    let mut memory = Memory::new(&host_config(), 0);
    let (mut core, public) = host_core(&mut memory);
    let group = hosted_group(&public);
    let private = device_private(&core);
    let mut records = group.host_records();
    records.push((
        RecordKind::GroupStateCertificate,
        issued_record(&group, &CertificateFields::of(&group, HOST_NUMBER), &private),
    ));
    load_all(&mut core, &records);
    core.start_session(NOW).unwrap();
    assert_eq!(core.hosted.unwrap().issued.map(|issued| issued.host_number), Some(HOST_NUMBER));

    // One of another group state is left as it is: none is issued for this one.
    let mut memory = Memory::new(&host_config(), 0);
    let (mut core, public) = host_core(&mut memory);
    let group = hosted_group(&public);
    let private = device_private(&core);
    let mut fields = CertificateFields::of(&group, HOST_NUMBER);
    fields.group_state_number = TEST_GROUP_STATE_NUMBER.minus(1);
    let mut records = group.host_records();
    records.push((RecordKind::GroupStateCertificate, issued_record(&group, &fields, &private)));
    load_all(&mut core, &records);
    core.start_session(NOW).unwrap();
    assert_eq!(core.hosted.unwrap().issued, None);
}

#[test]
fn a_certificate_of_the_group_state_not_signed_by_the_host_is_refused() {
    host_refused_with(
        host_config(),
        |group, _| {
            let (other_private, _) = key_pair(suite_crypto(group.suite).unwrap(), Signer::Device);
            let mut records = group.host_records();
            records.push((
                RecordKind::GroupStateCertificate,
                issued_record(group, &CertificateFields::of(group, HOST_NUMBER), &other_private),
            ));
            records
        },
        Rule::Signature,
    );
}

#[test]
fn the_area_of_records_lent_holds_the_longest_certificate_the_host_issues() {
    for suite in built_suites() {
        let limits = Limits { max_hosted_members: TEST_HOSTED_MEMBERS, ..test_limits() };
        let config = Config::new(&[suite], limits, KeyLocation::InLibrary, 0).unwrap();
        let hosted = host::hosted_members(&limits);
        let areas = config.plan().unwrap().areas;
        assert!(areas.record_out >= host::issued_certificate_record_length(suite, hosted), "{suite:?}");
        assert!(areas.record_out >= records::largest_record(suite));
        assert!(areas.record_out >= copied::reference_record_length(suite));
    }
}

#[test]
fn a_device_is_the_host_only_with_the_record_that_it_is_the_host_in_the_epoch_it_holds() {
    // A group member of the epoch before that became the host, with and without that record.
    for hosts in [true, false] {
        let mut memory = Memory::new(&host_config(), 0);
        let (mut core, public) = host_core(&mut memory);
        let mut member = hosted_group(&public);
        member.host = MEMBER_INDEX;
        member.lines.iter_mut().for_each(|line| line.permissions.clear());
        let member = member.naming_recovery_key();
        let hosting = hosted_group(&public).naming_recovery_key().in_next_epoch(TEST_GROUP_STATE_NUMBER);
        let mut records = member.member_records(HOST_INDEX);
        records.retain(|(kind, _)| *kind != RecordKind::Group);
        records
            .extend(hosting.host_records().into_iter().filter(|(kind, _)| hosts || *kind != RecordKind::HostedGroup));
        load_all(&mut core, &records);
        core.start_session(NOW).unwrap();
        let state = core.state();
        assert_eq!((state.epoch, state.role), (hosting.epoch, if hosts { Role::Host } else { Role::Member }));
        assert_eq!(core.hosted.is_some(), hosts);
        assert_eq!(core.group.unwrap().state_epoch, if hosts { hosting.epoch } else { member.epoch });
    }
}

#[test]
fn records_of_a_group_member_of_a_later_epoch_are_later_than_a_full_group_state_of_a_higher_number() {
    let mut memory = Memory::new(&host_config(), 0);
    let (mut core, public) = host_core(&mut memory);
    let mut hosting = hosted_group(&public);
    hosting.group_state_number = TEST_GROUP_STATE_NUMBER.plus(1);
    hosting.sign();
    // A host that became a group member in the next epoch, whose numbers start again.
    let mut member = hosted_group(&public);
    member.host = MEMBER_INDEX;
    member.lines.iter_mut().for_each(|line| line.permissions.clear());
    member.epoch = TEST_EPOCH.checked_add(EPOCH_STEP).unwrap();
    member.sign();
    let mut records = member.member_records(HOST_INDEX);
    records.push((RecordKind::FullGroupState, hosting.full_group_state_record()));
    load_all(&mut core, &records);
    core.start_session(NOW).unwrap();
    assert_eq!(core.state().role, Role::Member);
    assert_eq!((core.state().epoch, core.state().group_state_number), (member.epoch, Some(TEST_GROUP_STATE_NUMBER)));
    assert!(core.hosted.is_none());
}

// ---------------------------------------------------------------------------------------------
// Announcements at the host (format 7.5; C.3, host, `session_announcement`).

/// The announcement inside the `AnnouncementWithLine` `bytes`, alone.
fn alone(bytes: &[u8]) -> Vec<u8> {
    let Ok(AnyMessage::AnnouncementWithLine(message)) = AnyMessage::decode(bytes, first_suite()) else {
        panic!("not an announcement with a line")
    };
    let mut out = Bytes::default();
    message.announcement.write(first_suite(), &mut out).unwrap();
    out.0
}

/// `bytes`, an `AnnouncementWithLine`, with `group_state_number` changed to `number`.
fn with_number(bytes: &[u8], number: Number) -> Vec<u8> {
    let Ok(AnyMessage::AnnouncementWithLine(message)) = AnyMessage::decode(bytes, first_suite()) else {
        panic!("not an announcement with a line")
    };
    let changed = AnnouncementWithLine { group_state_number: number, ..message };
    let mut out = Bytes::default();
    changed.write(first_suite(), &mut out).unwrap();
    out.0
}

#[test]
fn the_host_takes_the_announcement_of_a_member_that_comes_alone() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    let passed = announcements(&mut nodes);
    let lone = alone(&from_node(&passed, FIRST));
    give_to(&mut nodes, HOST, FIRST, &lone).unwrap();
    let first = nodes[FIRST].device();
    assert!(nodes[HOST].core.peer_slot(first.as_bytes()).is_some(), "the host holds the session");
    // Without a line it may be a former host that does not know this one: the HostLine goes first.
    let answers = [0, 1].map(|_| poll_message(&mut nodes[HOST].core).unwrap());
    for answer in &answers {
        assert!(matches!(answer.destination, Destination::Device { device, .. } if device == first));
    }
    let [host_line, addressed] = answers.each_ref().map(|answer| AnyMessage::decode(&answer.bytes, first_suite()));
    assert!(matches!(host_line, Ok(AnyMessage::HostLine(_))));
    assert!(matches!(addressed, Ok(AnyMessage::AddressedSessionAnnouncement(_))));
    assert!(poll_message(&mut nodes[HOST].core).is_none());
    // The same announcement again gets the same answer again, the HostLine once in the session.
    give_to(&mut nodes, HOST, FIRST, &lone).unwrap();
    assert_eq!(poll_message(&mut nodes[HOST].core).unwrap().bytes, answers[1].bytes);
    assert!(poll_message(&mut nodes[HOST].core).is_none());
}

#[test]
fn the_host_checks_an_announcement_with_the_line_it_holds_whatever_line_comes_beside_it() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    let passed = announcements(&mut nodes);
    let earlier = with_number(&from_node(&passed, FIRST), TEST_GROUP_STATE_NUMBER.minus(1));
    give_to(&mut nodes, HOST, FIRST, &earlier).unwrap();
    assert!(nodes[HOST].core.peer_slot(nodes[FIRST].device().as_bytes()).is_some());
    // A group member discards it.
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::GroupStateNumber);
}

/// `bytes`, an `AnnouncementWithLine`, as a lone announcement naming `device`: none can tell it
/// from one of that device without a key to check it with.
pub(super) fn alone_naming(bytes: &[u8], device: &[u8]) -> Vec<u8> {
    let Ok(AnyMessage::AnnouncementWithLine(message)) = AnyMessage::decode(bytes, first_suite()) else {
        panic!("not an announcement with a line")
    };
    let crate::codec::Announcement::Session(announcement) = message.announcement else {
        panic!("not a session announcement")
    };
    let changed = SessionAnnouncement { device, ..announcement };
    let mut out = Bytes::default();
    changed.write(first_suite(), &mut out).unwrap();
    out.0
}

/// The first byte of the key references the strangers of a test give.
const FIRST_STRANGER: u8 = 0x70;

#[test]
fn announcements_of_strangers_never_keep_the_host_from_answering_others() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    let passed = announcements(&mut nodes);
    let sample = from_node(&passed, FIRST);
    let reference_length = first_suite().lengths().hash;
    let strangers: Vec<Vec<u8>> = (0..=removal::ANSWERED_KEYS)
        .map(|index| vec![FIRST_STRANGER.checked_add(u8::try_from(index).unwrap()).unwrap(); reference_length])
        .collect();
    let address = TransportAddress::new(b"stranger").unwrap();
    let host = &mut nodes[HOST].core;
    let answer = |host: &mut Core<'_>, device: &[u8]| {
        let given = give(host, &address, &alone_naming(&sample, device));
        given.map(|()| poll_message(host).is_some())
    };
    // One more key than the host keeps: each is answered once.
    for device in &strangers {
        assert_eq!(answer(host, device), Ok(true));
    }
    assert_eq!(answer(host, strangers.last().unwrap()), Err(Status::Discarded));
    assert_eq!(host.last_error().unwrap().rule, Rule::Once);
    // The key answered first gave its entry up: it is answered again, once the answer before is
    // sent.
    give(host, &address, &alone_naming(&sample, &strangers[0])).unwrap();
    assert_eq!(answer(host, &strangers[1]), Err(Status::Discarded));
    assert_eq!(host.last_error().unwrap().rule, Rule::Capacity);
    assert!(poll_message(host).is_some());
    assert_eq!(answer(host, &strangers[1]), Ok(true));
}

/// `bytes`, a lone session announcement, with every byte of its session public key set to `fill`: an
/// announcement of another session of the same device to one with no key to check it with.
fn of_session(bytes: &[u8], fill: u8) -> Vec<u8> {
    let announcement = session_in(bytes);
    let session_key = vec![fill; announcement.session_key.len()];
    let mut out = Bytes::default();
    SessionAnnouncement { session_key: &session_key, ..announcement }.write(first_suite(), &mut out).unwrap();
    out.0
}

#[test]
fn sessions_of_one_stranger_take_the_entries_of_the_host_as_strangers_do() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    let passed = announcements(&mut nodes);
    let stranger = vec![FIRST_STRANGER; first_suite().lengths().hash];
    let sample = alone_naming(&from_node(&passed, FIRST), &stranger);
    let sessions: Vec<Vec<u8>> = (0..=removal::ANSWERED_KEYS)
        .map(|index| of_session(&sample, FIRST_STRANGER.checked_add(u8::try_from(index).unwrap()).unwrap()))
        .collect();
    let address = TransportAddress::new(b"stranger").unwrap();
    let host = &mut nodes[HOST].core;
    let answer = |host: &mut Core<'_>, announcement: &[u8]| {
        give(host, &address, announcement).map(|()| poll_message(host).is_some())
    };
    // One more session of the key than the host keeps entries: each is answered once.
    for announcement in &sessions {
        assert_eq!(answer(host, announcement), Ok(true));
    }
    assert_eq!(answer(host, sessions.last().unwrap()), Err(Status::Discarded));
    assert_eq!(host.last_error().unwrap().rule, Rule::Once);
    // The session answered first gave its entry up, and the one after it does next.
    assert_eq!(answer(host, &sessions[0]), Ok(true));
    assert_eq!(answer(host, &sessions[1]), Ok(true));
}

#[test]
fn the_host_answers_the_announcement_of_a_key_of_no_line_with_a_key_not_in_group() {
    let mut memories = memories(&host_config(), DEVICES + 1);
    let (group_memories, outsider) = memories.split_at_mut(DEVICES);
    let (mut nodes, _) = hosted_nodes(group_memories);
    let mut stranger = device_core(&mut outsider[0], host_config(), DEVICES);
    let suite = first_suite();
    let members: Vec<Vec<u8>> = vec![stranger.public.clone(), other_key(suite, TEST_LINES), nodes[HOST].public.clone()];
    let strangers_group = TestGroup::new(suite, &members, HOST_LINE);
    join(&mut stranger.core, &strangers_group, LineIndex::FIRST);
    let lone = alone(&poll_message(&mut stranger.core).unwrap().bytes);
    let address = stranger.address;
    announcements(&mut nodes);
    let host = &mut nodes[HOST].core;
    give(host, &address, &lone).unwrap();
    // It answers the address of the announcement with a KeyNotInGroup naming the key (format 7.6),
    // and keeps no session of it.
    let answer = poll_message(host).unwrap();
    assert_eq!(answer.destination, Destination::Reply { address });
    let AnyMessage::KeyNotInGroup(notice) = AnyMessage::decode(&answer.bytes, suite).unwrap() else {
        panic!("not a KeyNotInGroup");
    };
    assert_eq!(notice.device, stranger.device().as_bytes());
    assert!(poll_message(host).is_none());
    assert_eq!(host.peer_slot(stranger.device().as_bytes()), None);
}
