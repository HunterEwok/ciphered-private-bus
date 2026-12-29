// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the group a group member keeps in its records (`api.md` 5.2; format 6.1, 6.2,
//! 6.7): the sizes of the records, a member that starts from them, and each check that refuses a
//! set of records.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::group;
use super::names::{RecordKind, Role, Rule};
use super::unit_group_support::*;
use super::unit_support::*;
use crate::codec::{CipherSuite, Counter, LineIndex, MAX_TAIL_LENGTH, Number, REGISTERED_SUITES, encode_line_set};
use crate::status::Status;

/// A byte of the application's random source in the tests.
const ENTROPY_BYTE: u8 = 0x3C;
/// A byte the memory is filled with before the core is made.
const FILL_BYTE: u8 = 0xEE;
/// A time of the tests, in milliseconds.
const NOW: u64 = 1_000;
/// Parts of a record given back.
const LOAD_PART: usize = 13;
/// The bit changed in a byte to make it another.
const FLIPPED_BIT: u8 = 1;
/// Devices of the test group: the member under test, another member and the host.
const TEST_MEMBERS: usize = 3;
/// The line of the member under test.
const OWN_INDEX: LineIndex = LineIndex::FIRST;
/// The line of the other member.
const OTHER_INDEX: LineIndex = LineIndex::of(1);
/// The line of the host.
const HOST_INDEX: LineIndex = LineIndex::of(2);
/// A host number of a group state certificate.
const HOST_NUMBER: Number = Number::of(9);
/// The byte of the hash of a group state certificate in the tests.
const CERTIFICATE_HASH_BYTE: u8 = 0xC4;
/// The minor version of a group state with a tail.
const LATER_MINOR_VERSION: u8 = 1;
/// One byte more than the longest tail.
const TOO_LONG_TAIL: &[u8] = &[0; MAX_TAIL_LENGTH + 1];

/// `GroupState` in each registered suite (format 13.4).
const GROUP_STATE_SIZES: [usize; 6] = [448, 32_734, 14_628, 14_708, 702, 448];
/// The longest `GroupStateLine` in each registered suite (format 13.4, "at most").
const LONGEST_LINE_SIZES: [usize; 6] = [8295, 9542, 10_182, 10_838, 8294, 8295];
/// The longest `InclusionProof` in each registered suite (format 13.4, "at most").
const LONGEST_PROOF_SIZES: [usize; 6] = [516, 516, 516, 772, 516, 516];

#[test]
fn the_lengths_of_the_records_are_those_of_13_4() {
    for (position, suite) in REGISTERED_SUITES.into_iter().enumerate() {
        assert_eq!(group::group_state_length(suite), GROUP_STATE_SIZES[position], "{suite:?}");
        assert_eq!(group::longest_line(suite), LONGEST_LINE_SIZES[position], "{suite:?}");
        assert_eq!(group::longest_proof(suite), LONGEST_PROOF_SIZES[position], "{suite:?}");
    }
    // Every other line of the most lines is the longest line set: as a bitmap, the three lengths
    // and ceil(max_members / 8) bytes.
    let every_other: Vec<LineIndex> = LineIndex::all_of(crate::codec::MAX_MEMBERS).step_by(2).collect();
    let mut counter = Counter::new();
    encode_line_set(&mut counter, &every_other, crate::codec::MAX_MEMBERS).unwrap();
    assert_eq!(counter.total(), group::longest_line_set());
}

/// A core of a device with its device key made and stored, in `memory`; its public key.
fn device_with_key(memory: &mut Memory) -> (Core<'_>, Vec<u8>) {
    let config = test_config();
    let mut core = memory.core(config);
    let suite = u32::from(first_suite().value());
    core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
    store_next(&mut core);
    core.generate_device_key(suite).unwrap();
    take_records_again(&mut core);
    store_next(&mut core);
    let public = core.device_public_key().unwrap().to_vec();
    (core, public)
}

/// Keys for the other lines of the test group: not keys of a core, only bytes of their length.
fn other_key(suite: CipherSuite, byte: u8) -> Vec<u8> {
    vec![byte; suite.lengths().device_key]
}

/// The test group with the device's own key at `OWN_INDEX`.
fn group_of(public: &[u8]) -> TestGroup {
    let suite = first_suite();
    let mut members = vec![public.to_vec()];
    for byte in 1..TEST_MEMBERS {
        members.push(other_key(suite, u8::try_from(byte).unwrap()));
    }
    TestGroup::new(suite, &members, HOST_INDEX)
}

/// Gives back `records` in order.
fn load_all(core: &mut Core<'_>, records: &[(RecordKind, Vec<u8>)]) {
    for (kind, bytes) in records {
        load(core, *kind, bytes, LOAD_PART).unwrap();
    }
}

/// Starts the session of a core whose records are given back and checks that the set is refused
/// with `rule`: the core then takes no further step.
fn assert_refused(core: &mut Core<'_>, rule: Rule) {
    assert_eq!(core.start_session(NOW), Err(Status::InvalidRecord));
    assert_eq!(core.last_error().unwrap().rule, rule);
    assert_eq!(core.state().role, Role::Outside);
    assert_eq!(core.start_session(NOW), Err(Status::WrongState), "a refused set leaves the core unusable");
}

#[test]
fn a_member_starts_from_its_records_given_in_any_order() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let group = group_of(&public);
    let mut records = group.member_records(OWN_INDEX);
    records.reverse();
    load_all(&mut core, &records);
    core.start_session(NOW).unwrap();
    let state = core.state();
    assert_eq!(state.role, Role::Member);
    assert_eq!(state.cipher_suite, Some(group.suite));
    assert_eq!((state.epoch, state.group_state_number), (TEST_EPOCH, Some(TEST_GROUP_STATE_NUMBER)));
    assert!(!state.ready, "no group state certificate in this session yet");
    let held = core.group.unwrap();
    assert_eq!((held.own_index, held.host, held.line_count), (Some(OWN_INDEX), HOST_INDEX, 3));
    assert_eq!(held.max_session_lifetime, TEST_SESSION_LIFETIME);
    assert_eq!(held.certificate, None);
}

/// The record index of the second generation of the records of a group state and its lines.
const SECOND_INDEX: u32 = group::NEXT_INDEX;
/// A generation after [`FIRST_GENERATION`].
const LATER_GENERATION: u32 = FIRST_GENERATION + 1;

/// The records of the group state of `group` and the lines of `OWN_INDEX` and of the host, of
/// `generation`.
fn generation_records(group: &TestGroup, generation: u32) -> Vec<(RecordKind, Vec<u8>)> {
    vec![
        (RecordKind::GroupState, group.group_state_record_of(generation, true)),
        (RecordKind::OwnLine, group.own_line_record_of(OWN_INDEX, generation, true)),
        (RecordKind::HostLine, group.host_line_record_of(HOST_INDEX, generation)),
    ]
}

/// Gives back `records` under `index`.
fn load_all_at(core: &mut Core<'_>, index: u32, records: &[(RecordKind, Vec<u8>)]) {
    for (kind, bytes) in records {
        load_at(core, *kind, index, bytes, LOAD_PART).unwrap();
    }
}

#[test]
fn the_generations_held_are_the_record_indexes_written() {
    let indexes = group::NEXT_INDEX.checked_add(1).unwrap();
    assert_eq!(usize::try_from(indexes), Ok(group::GENERATIONS));
}

#[test]
fn of_two_whole_generations_the_later_one_is_taken_under_either_index() {
    for (first_index, later_index) in [(0, SECOND_INDEX), (SECOND_INDEX, 0)] {
        let mut memory = Memory::new(&test_config(), FILL_BYTE);
        let (mut core, public) = device_with_key(&mut memory);
        let mut group = group_of(&public);
        load(&mut core, RecordKind::Group, &group.group_record(), LOAD_PART).unwrap();
        load_all_at(&mut core, first_index, &generation_records(&group, FIRST_GENERATION));
        group.group_state_number = group.group_state_number.plus(1);
        group.sign();
        load_all_at(&mut core, later_index, &generation_records(&group, LATER_GENERATION));
        core.start_session(NOW).unwrap();
        assert_eq!(core.state().group_state_number, Some(TEST_GROUP_STATE_NUMBER.plus(1)), "later under {later_index}");
        assert_eq!(core.held_index, later_index);
        assert_eq!(core.group.unwrap().generation, LATER_GENERATION);
    }
}

#[test]
fn a_generation_cut_short_by_a_restart_leaves_the_one_before() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let mut group = group_of(&public);
    load(&mut core, RecordKind::Group, &group.group_record(), LOAD_PART).unwrap();
    load_all_at(&mut core, 0, &generation_records(&group, FIRST_GENERATION));
    group.group_state_number = group.group_state_number.plus(1);
    group.sign();
    // The lines of the next generation were written, its group state not yet.
    let cut = generation_records(&group, LATER_GENERATION);
    load_all_at(&mut core, SECOND_INDEX, &cut[1..]);
    core.start_session(NOW).unwrap();
    assert_eq!(core.state().group_state_number, Some(TEST_GROUP_STATE_NUMBER));
    assert_eq!(core.held_index, 0);
}

/// The records of one generation: a group state and two lines.
const GENERATION_RECORDS: usize = 3;
/// The first byte of the salts that the display name of that member has in the later group states.
const FIRST_LATER_SALT_BYTE: u8 = 0xB0;

/// `group` with the group state number `number`, in which the display name of another group member
/// has the salt of `salt_byte`: the root of its lines is that of no other group state.
fn with_other_lines(group: &TestGroup, number: Number, salt_byte: u8) -> TestGroup {
    let mut later = group.clone();
    later.group_state_number = number;
    later.lines[usize::from(OTHER_INDEX)].salt.fill(salt_byte);
    later.sign();
    later
}

/// Starts a group member that has the records of `group` as the first generation under the first index,
/// and `left` under the second: it holds the first, as `left` is no whole set.
fn assert_holds_first_generation(group: &TestGroup, left: &[(RecordKind, Vec<u8>)], case: &str) {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    assert_eq!(public, group.lines[usize::from(OWN_INDEX)].member_key);
    load(&mut core, RecordKind::Group, &group.group_record(), LOAD_PART).unwrap();
    load_all_at(&mut core, 0, &generation_records(group, FIRST_GENERATION));
    load_all_at(&mut core, SECOND_INDEX, left);
    assert_eq!(core.start_session(NOW), Ok(()), "{case}");
    assert_eq!(core.state().group_state_number, Some(TEST_GROUP_STATE_NUMBER), "{case}");
    assert_eq!((core.held_index, core.group.unwrap().generation), (0, FIRST_GENERATION), "{case}");
}

/// The group of a device with the key of [`device_with_key`].
fn own_group() -> TestGroup {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    group_of(&device_with_key(&mut memory).1)
}

#[test]
fn records_of_one_generation_left_of_two_group_states_are_no_whole_set() {
    let group = own_group();
    // Two later group states were written one after the other under the second index, as the same
    // generation, and neither wholly: one record is left of the first.
    let first = with_other_lines(&group, TEST_GROUP_STATE_NUMBER.plus(1), FIRST_LATER_SALT_BYTE);
    let second = with_other_lines(&group, TEST_GROUP_STATE_NUMBER.plus(2), FIRST_LATER_SALT_BYTE + 1);
    for odd in 0..GENERATION_RECORDS {
        let mut left = generation_records(&second, LATER_GENERATION);
        left[odd] = generation_records(&first, LATER_GENERATION).swap_remove(odd);
        assert_holds_first_generation(&group, &left, &format!("record {odd}"));
    }
}

#[test]
fn a_line_of_the_host_left_of_a_group_state_with_another_host_makes_no_whole_set() {
    let group = own_group();
    // The later group state has the same lines and names another of them as the host: the line left of
    // the host before leads to its root.
    let mut moved = group.clone();
    moved.group_state_number = moved.group_state_number.plus(1);
    moved.host = OTHER_INDEX;
    moved.sign();
    assert_holds_first_generation(&group, &generation_records(&moved, LATER_GENERATION), "another host");
}

#[test]
fn a_line_of_another_suite_makes_no_whole_set() {
    let Some(other) = built_suites().get(1).copied() else {
        return;
    };
    let group = own_group();
    let members: Vec<Vec<u8>> = (1..=TEST_MEMBERS).map(|byte| other_key(other, u8::try_from(byte).unwrap())).collect();
    let of_other_suite = generation_records(&TestGroup::new(other, &members, HOST_INDEX), LATER_GENERATION);
    let later = with_other_lines(&group, TEST_GROUP_STATE_NUMBER.plus(1), FIRST_LATER_SALT_BYTE);
    for odd in 1..GENERATION_RECORDS {
        let mut left = generation_records(&later, LATER_GENERATION);
        left[odd] = of_other_suite[odd].clone();
        assert_holds_first_generation(&group, &left, &format!("record {odd}"));
    }
}

/// The record of a device key made by an earlier startup, and its public key.
fn device_key_record() -> (Vec<u8>, Vec<u8>) {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let mut core = memory.core(test_config());
    let suite = u32::from(first_suite().value());
    core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
    store_next(&mut core);
    core.generate_device_key(suite).unwrap();
    take_records_again(&mut core);
    let record = store_next(&mut core);
    assert_eq!(record.kind, RecordKind::DeviceKey);
    (record.bytes, core.device_public_key().unwrap().to_vec())
}

#[test]
fn a_start_tried_again_after_a_refusal_takes_the_later_generation() {
    let (key_record, public) = device_key_record();
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let mut core = memory.core(test_config());
    load(&mut core, RecordKind::DeviceKey, &key_record, LOAD_PART).unwrap();
    let mut group = group_of(&public);
    load(&mut core, RecordKind::Group, &group.group_record(), LOAD_PART).unwrap();
    load_all_at(&mut core, 0, &generation_records(&group, FIRST_GENERATION));
    group.group_state_number = group.group_state_number.plus(1);
    group.sign();
    load_all_at(&mut core, SECOND_INDEX, &generation_records(&group, LATER_GENERATION));
    // No random seed of this startup and no bytes of the application yet.
    assert_eq!(core.start_session(NOW), Err(Status::NeedsEntropy));
    // The refusal took none of the records.
    assert!(!core.group_taken.taken && core.group.is_none());
    core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    core.start_session(NOW).unwrap();
    assert_eq!(core.state().group_state_number, Some(TEST_GROUP_STATE_NUMBER.plus(1)));
    assert_eq!(core.held_index, SECOND_INDEX, "the next generation goes under the other index");
    assert_eq!(core.group.unwrap().generation, LATER_GENERATION);
}

#[test]
fn a_generation_whose_line_of_the_host_was_not_written_leaves_the_one_before() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let mut group = group_of(&public);
    load(&mut core, RecordKind::Group, &group.group_record(), LOAD_PART).unwrap();
    load_all_at(&mut core, 0, &generation_records(&group, FIRST_GENERATION));
    group.group_state_number = group.group_state_number.plus(1);
    group.sign();
    // The group state and the own line of the next generation were written, the host's line not.
    let cut = generation_records(&group, LATER_GENERATION);
    load_all_at(&mut core, SECOND_INDEX, &cut[..2]);
    core.start_session(NOW).unwrap();
    assert_eq!(core.state().group_state_number, Some(TEST_GROUP_STATE_NUMBER));
    assert_eq!(core.held_index, 0);
}

#[test]
fn a_generation_whose_line_of_the_host_is_of_another_generation_leaves_the_one_before() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let mut group = group_of(&public);
    load(&mut core, RecordKind::Group, &group.group_record(), LOAD_PART).unwrap();
    load_all_at(&mut core, 0, &generation_records(&group, FIRST_GENERATION));
    group.group_state_number = group.group_state_number.plus(1);
    group.sign();
    // The record of the host's line under the next index still holds the line of the generation before.
    let mut later = generation_records(&group, LATER_GENERATION);
    *record_of(&mut later, RecordKind::HostLine) = group.host_line_record_of(HOST_INDEX, FIRST_GENERATION);
    load_all_at(&mut core, SECOND_INDEX, &later);
    core.start_session(NOW).unwrap();
    assert_eq!(core.state().group_state_number, Some(TEST_GROUP_STATE_NUMBER));
    assert_eq!(core.held_index, 0);
}

#[test]
fn records_of_one_group_state_with_other_generations_are_refused() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let group = group_of(&public);
    let mut records = group.member_records(OWN_INDEX);
    *record_of(&mut records, RecordKind::OwnLine) = group.own_line_record_of(OWN_INDEX, LATER_GENERATION, true);
    load_all(&mut core, &records);
    assert_refused(&mut core, Rule::None);
}

#[test]
fn only_the_records_of_a_group_state_and_its_lines_take_a_second_index() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let group = group_of(&public);
    let third_index = group::NEXT_INDEX.checked_add(1).unwrap();
    assert_eq!(
        load_at(&mut core, RecordKind::GroupState, third_index, &group.group_state_record(), LOAD_PART),
        Err(Status::InvalidRecord)
    );
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, _) = device_with_key(&mut memory);
    assert_eq!(
        load_at(&mut core, RecordKind::Group, SECOND_INDEX, &group.group_record(), LOAD_PART),
        Err(Status::InvalidRecord)
    );
}

#[test]
fn records_of_a_group_member_that_name_the_device_host_are_refused() {
    // A host keeps the full group state it hosts (C.1).
    let suite = first_suite();
    for with_host_line in [false, true] {
        let mut memory = Memory::new(&test_config(), FILL_BYTE);
        let (mut core, public) = device_with_key(&mut memory);
        let group = TestGroup::new(suite, &[public, other_key(suite, 1)], OWN_INDEX);
        let mut records = group.member_records(OWN_INDEX);
        if with_host_line {
            records.push((RecordKind::HostLine, group.host_line_record_of(OWN_INDEX, FIRST_GENERATION)));
        }
        load_all(&mut core, &records);
        assert_refused(&mut core, Rule::Host);
    }
}

#[test]
fn a_device_without_records_of_a_group_is_outside() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, _) = device_with_key(&mut memory);
    core.start_session(NOW).unwrap();
    assert_eq!(core.state().role, Role::Outside);
    assert_eq!(core.state().cipher_suite, None);
}

#[test]
fn a_certificate_number_applies_only_to_the_group_state_it_names() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let group = group_of(&public);
    let hash = vec![CERTIFICATE_HASH_BYTE; group.suite.lengths().hash];
    let mut records = group.member_records(OWN_INDEX);
    records.push((
        RecordKind::CertificateNumber,
        group.certificate_number_record(group.state_to_be_signed(), HOST_NUMBER, &hash),
    ));
    load_all(&mut core, &records);
    core.start_session(NOW).unwrap();
    let accepted = core.group.unwrap().certificate.unwrap();
    assert_eq!(accepted.host_number, HOST_NUMBER);
    assert_eq!(&accepted.hash[..hash.len()], &hash[..]);

    // The number of a certificate of another group state: none accepted for the one held.
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let group = group_of(&public);
    let mut other_state = group.state_to_be_signed().to_vec();
    *other_state.last_mut().unwrap() ^= FLIPPED_BIT;
    let mut records = group.member_records(OWN_INDEX);
    records.push((RecordKind::CertificateNumber, group.certificate_number_record(&other_state, HOST_NUMBER, &hash)));
    load_all(&mut core, &records);
    core.start_session(NOW).unwrap();
    assert_eq!(core.group.unwrap().certificate, None);
}

/// Gives back the member's records with `change` applied to them, and checks the refusal.
fn refused_with(change: impl FnOnce(&mut TestGroup, &mut Vec<(RecordKind, Vec<u8>)>), rule: Rule) {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let mut group = group_of(&public);
    let mut records = group.member_records(OWN_INDEX);
    change(&mut group, &mut records);
    load_all(&mut core, &records);
    assert_refused(&mut core, rule);
}

/// The record of `kind` among `records`.
fn record_of(records: &mut [(RecordKind, Vec<u8>)], kind: RecordKind) -> &mut Vec<u8> {
    &mut records.iter_mut().find(|(held, _)| *held == kind).unwrap().1
}

#[test]
fn a_set_without_a_record_a_member_needs_is_refused() {
    for missing in [RecordKind::Group, RecordKind::GroupState, RecordKind::OwnLine, RecordKind::HostLine] {
        let rule = if missing == RecordKind::HostLine { Rule::Host } else { Rule::None };
        refused_with(|_, records| records.retain(|(kind, _)| *kind != missing), rule);
    }
}

#[test]
fn a_group_state_whose_signature_does_not_verify_is_refused() {
    refused_with(
        |_, records| *record_of(records, RecordKind::GroupState).last_mut().unwrap() ^= FLIPPED_BIT,
        Rule::Signature,
    );
}

/// The Group and the group state of `group`, with the Group of another group of the same epoch.
fn records_of_two_groups(group: &TestGroup) -> [(RecordKind, Vec<u8>); 2] {
    let mut other = group.clone();
    *other.recovery_key_hash.last_mut().unwrap() ^= FLIPPED_BIT;
    [(RecordKind::Group, other.group_record()), (RecordKind::GroupState, group.group_state_record())]
}

#[test]
fn a_group_state_of_another_group_is_refused_as_it_is_given_back_after_the_group_or_before_it() {
    for group_first in [true, false] {
        let mut memory = Memory::new(&test_config(), FILL_BYTE);
        let (mut core, public) = device_with_key(&mut memory);
        let mut records = records_of_two_groups(&group_of(&public));
        if !group_first {
            records.reverse();
        }
        let [(first, first_bytes), (second, second_bytes)] = records;
        load(&mut core, first, &first_bytes, LOAD_PART).unwrap();
        assert_eq!(load(&mut core, second, &second_bytes, LOAD_PART), Err(Status::InvalidRecord), "{second:?}");
        assert_eq!(core.last_error().unwrap().rule, Rule::Epoch);
        assert_eq!(core.start_session(NOW), Err(Status::WrongState));
        assert_eq!(core.state().role, Role::Outside);
        assert!(core.areas.group.iter().chain(&*core.areas.group_state).all(|byte| *byte == 0));
    }
}

#[test]
fn a_group_state_that_a_bootstrapping_left_of_another_group_does_not_keep_the_device_from_its_own() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let group = group_of(&public);
    let [_, (_, left)] = records_of_two_groups(&group);
    let mut own = group;
    *own.recovery_key_hash.last_mut().unwrap() ^= FLIPPED_BIT;
    own.sign();
    load_all(&mut core, &own.member_records(OWN_INDEX));
    load_at(&mut core, RecordKind::GroupState, SECOND_INDEX, &left, LOAD_PART).unwrap();
    core.start_session(NOW).unwrap();
    assert_eq!(core.state().role, Role::Member);
}

#[test]
fn an_own_line_without_the_device_key_is_refused() {
    refused_with(
        |group, records| *record_of(records, RecordKind::OwnLine) = group.own_line_record(OTHER_INDEX),
        Rule::LineNotHeld,
    );
}

#[test]
fn an_own_line_of_another_display_name_is_refused() {
    refused_with(
        |group, records| {
            let line = group.own_line_record(OWN_INDEX);
            group.lines[usize::from(OWN_INDEX)].name.push(b'!');
            let renamed = group.own_line_record(OWN_INDEX);
            // The line and its proof as signed, the display name of another.
            let name_start = line.len() - group.salted_name(OWN_INDEX).len();
            let mut changed = line[..name_start].to_vec();
            changed.extend_from_slice(&renamed[name_start..]);
            *record_of(records, RecordKind::OwnLine) = changed;
        },
        Rule::Malformed,
    );
}

#[test]
fn a_line_whose_proof_does_not_lead_to_the_root_is_refused() {
    for kind in [RecordKind::OwnLine, RecordKind::HostLine] {
        refused_with(
            |group, records| {
                // The last path hash of the proof: of the own line, the byte before the display
                // name; of the host's line, the last byte.
                let record = record_of(records, kind);
                let offset = match kind {
                    RecordKind::OwnLine => record.len() - group.salted_name(OWN_INDEX).len() - size_of::<u8>() - 1,
                    _ => record.len() - 1,
                };
                record[offset] ^= FLIPPED_BIT;
            },
            Rule::InclusionProof,
        );
    }
}

#[test]
fn a_line_of_the_host_at_another_index_or_with_a_permission_is_refused() {
    refused_with(
        |group, records| {
            *record_of(records, RecordKind::HostLine) = group.host_line_record_of(OTHER_INDEX, FIRST_GENERATION);
        },
        Rule::Host,
    );
    refused_with(
        |group, records| {
            group.lines[usize::from(HOST_INDEX)].permissions = vec![OWN_INDEX];
            group.sign();
            *records = group.member_records(OWN_INDEX);
        },
        Rule::Malformed,
    );
}

#[test]
fn an_own_line_that_may_send_to_itself_is_refused() {
    refused_with(
        |group, records| {
            group.lines[usize::from(OWN_INDEX)].permissions = vec![OWN_INDEX, OTHER_INDEX];
            group.sign();
            *records = group.member_records(OWN_INDEX);
        },
        Rule::Malformed,
    );
}

#[test]
fn the_host_with_a_line_of_the_host_is_refused() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let suite = first_suite();
    let group = TestGroup::new(suite, &[public, other_key(suite, 1)], OWN_INDEX);
    let mut records = group.member_records(OWN_INDEX);
    records.push((RecordKind::HostLine, group.host_line_record()));
    load_all(&mut core, &records);
    assert_refused(&mut core, Rule::Host);
}

#[test]
fn a_record_of_the_group_read_alone_is_refused_when_it_is_given_back() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (_, public) = device_with_key(&mut memory);
    let group = group_of(&public);
    let mut longer = group.group_record();
    longer.push(0);
    let mut shorter = group.own_line_record(OWN_INDEX);
    shorter.pop();
    let mut tailed = group_of(&public);
    tailed.sign_with_tail(LATER_MINOR_VERSION, TOO_LONG_TAIL);
    // The core writes no record of such a group state: the fields before the message are those of the
    // record it writes of the group state without the tail.
    let written = group.group_state_record();
    let before_message = written.len() - group.state.len();
    let tailed_record = [&written[..before_message], &tailed.state[..]].concat();
    // A value that names no suite: a registered suite this configuration lacks is refused as
    // unsupported instead (see `records_of_another_suite_than_the_device_key_are_refused`).
    let mut other_suite = group.host_line_record();
    let no_suite = crate::codec::NO_SUITE.to_be_bytes();
    other_suite[RECORD_SUITE_OFFSET..RECORD_SUITE_OFFSET + no_suite.len()].copy_from_slice(&no_suite);
    let cases = [
        (RecordKind::Group, longer, Status::InvalidRecord),
        (RecordKind::OwnLine, shorter, Status::InvalidRecord),
        (RecordKind::GroupState, tailed_record, Status::InvalidRecord),
        (RecordKind::HostLine, other_suite, Status::InvalidRecord),
    ];
    for (kind, bytes, status) in cases {
        let mut memory = Memory::new(&test_config(), FILL_BYTE);
        let (mut core, _) = device_with_key(&mut memory);
        assert_eq!(load(&mut core, kind, &bytes, LOAD_PART), Err(status), "{kind:?}");
        assert_eq!(core.start_session(NOW), Err(Status::WrongState));
    }

    // A second record of one kind.
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, _) = device_with_key(&mut memory);
    load(&mut core, RecordKind::Group, &group.group_record(), LOAD_PART).unwrap();
    assert_eq!(load(&mut core, RecordKind::Group, &group.group_record(), LOAD_PART), Err(Status::InvalidRecord));
}

/// The offset of `cipher_suite` in a record of the group: after its kind and form.
const RECORD_SUITE_OFFSET: usize = super::records::RECORD_HEADER_LENGTH;

#[test]
fn a_refused_set_is_erased() {
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, public) = device_with_key(&mut memory);
    let group = group_of(&public);
    let mut records = group.member_records(OWN_INDEX);
    *record_of(&mut records, RecordKind::GroupState).last_mut().unwrap() ^= FLIPPED_BIT;
    load_all(&mut core, &records);
    assert_refused(&mut core, Rule::Signature);
    assert!(core.areas.group_state.iter().all(|byte| *byte == 0));
    assert!(core.areas.own_line.iter().all(|byte| *byte == 0));
}

#[test]
fn records_of_another_suite_than_the_device_key_are_refused() {
    let suites = built_suites();
    let Some(other) = suites.get(1).copied() else {
        return;
    };
    let mut memory = Memory::new(&test_config(), FILL_BYTE);
    let (mut core, _) = device_with_key(&mut memory);
    let members: Vec<Vec<u8>> = (1..=TEST_MEMBERS).map(|byte| other_key(other, u8::try_from(byte).unwrap())).collect();
    let group = TestGroup::new(other, &members, HOST_INDEX);
    load_all(&mut core, &group.member_records(OWN_INDEX));
    assert_refused(&mut core, Rule::CipherSuite);
}
