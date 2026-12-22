// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a core and the group owner's tool do with the records the application keeps for them
//! (api.md 5.2, 8, 9.2, A.5): a write that failed is confirmed and logged as a warning; a record
//! refused at the start leaves the object able only to log, report its last error, give its state
//! and be wiped; a part given out of order changes nothing; a call that cannot change the core logs
//! nothing; the tool sends nothing that hangs on a record before the record is confirmed.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{Group, group_with_members, hosted_group, settle_network, state_of, step_ok};
use cpb_conformance::observe::{announced_session, suite_lengths, supported_suites};
use cpb_conformance::states::{message_kind, snapshot};
use cpb_conformance::{Claim, Failure, Strength, check, life_cycle_suite};
use cpb_simulator::device::{Call, StoreRequest};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::storage::{Record, RecordName};
use cpb_simulator::{DeviceConfig, Participant, RecordOrder, Start, World};
use cpb_sys::{
    CPB_MIN_ENTROPY_LENGTH, cpb_draft_kind, cpb_event_kind, cpb_log_level, cpb_message_kind, cpb_record_kind,
    cpb_status, cpb_suite_lengths,
};

/// The seed of every run in this file.
const SEED: u64 = 0x0052_4543_4f52_4453;
/// Every value of `cpb_record_kind` the header of this version names.
const KNOWN_RECORD_KINDS: [cpb_record_kind; 29] = [
    cpb_record_kind::CPB_RECORD_DEVICE_KEY,
    cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED,
    cpb_record_kind::CPB_RECORD_GROUP,
    cpb_record_kind::CPB_RECORD_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_OWN_LINE,
    cpb_record_kind::CPB_RECORD_HOST_LINE,
    cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER,
    cpb_record_kind::CPB_RECORD_SHOWN_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE,
    cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE,
    cpb_record_kind::CPB_RECORD_UPDATE_UNAVAILABLE,
    cpb_record_kind::CPB_RECORD_REMOVED,
    cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION,
    cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES,
    cpb_record_kind::CPB_RECORD_NEXT_OWNER_KEY,
    cpb_record_kind::CPB_RECORD_GROUP_CLOSURE,
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_OLDEST_KEPT_EPOCH,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST,
    cpb_record_kind::CPB_RECORD_OWNER_KEY,
    cpb_record_kind::CPB_RECORD_TOOL_GROUP,
    cpb_record_kind::CPB_RECORD_TOOL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_TOOL_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_TOOL_OWNER_KEY_UPDATES_HASH,
    cpb_record_kind::CPB_RECORD_TOOL_RANDOM_SEED,
    cpb_record_kind::CPB_RECORD_TOOL_GROUP_CLOSURE,
];
/// The version of its form the simulator notes beside a record the test puts in the store.
const PUT_RECORD_VERSION: u16 = 1;
/// The bytes of a record the test puts in the store.
const PUT_RECORD_BYTES: &[u8] = b"a record this core never asked to store";
/// The index of a record the test puts in the store.
const PUT_RECORD_INDEX: u32 = 0;
/// The fewest bytes a record needs for the test to give it in two parts.
const TWO_PARTS: usize = 2;
/// The byte of the random bytes the test gives a core it starts by hand: the core only adds them to
/// the seed it holds (api.md 2.5).
const ENTROPY_BYTE: u8 = 0x5a;
/// The offset of the first part of a record.
const START_OF_RECORD: u64 = 0;
/// A structure size smaller than any structure of the interface (api.md 2.3).
const TOO_SMALL_STRUCT_SIZE: u32 = 0;

/// A kind one above the largest value of `cpb_record_kind` this version of the library names: only
/// a later library could have written a record of it.
fn kind_of_a_later_library() -> u32 {
    KNOWN_RECORD_KINDS.iter().map(|kind| kind.0).max().unwrap_or_default().saturating_add(1)
}

/// The name the tool gives the group in the group state it approves while its records are watched.
const NEW_GROUP_NAME: &[u8] = b"renamed group";

/// The calls of `function` on `participant` since `mark`.
fn calls_of<'a>(world: &'a World, participant: Participant, mark: usize, function: &str) -> Vec<&'a Call> {
    world.calls_since(participant, mark).into_iter().filter(|call| call.function == function).collect()
}

/// The status of `cpb_core_last_error` of `device`, and the status of the record it copies.
fn last_error(world: &mut World, device: usize) -> Result<(cpb_status, Option<cpb_status>), Failure> {
    let (call, record) = world.devices.get_mut(device).ok_or("no such device")?.last_error()?;
    Ok((call.status, record.map(|record| record.status)))
}

/// A device that started once in `life_cycle_suite()` and lost its power: it holds the records of a
/// device key and a boot count.
fn started_then_off(world: &mut World, test: &str) -> Result<usize, Failure> {
    Ok(started_then_off_at(world, test)?.0)
}

/// As `started_then_off`, with the boot count of the state snapshot before the power was lost.
fn started_then_off_at(world: &mut World, test: &str) -> Result<(usize, u32), Failure> {
    let device = world.add_device("device", DeviceConfig::new(life_cycle_suite()));
    let call = world.start_device(device, Start { generate_key: Some(life_cycle_suite()), ..Start::default() })?;
    step_ok(world, test, "api.md 3.1", call)?;
    let boot_count = state_of(world, device)?.boot_count;
    world.lose_power(device)?;
    Ok((device, boot_count))
}

/// A write the application could not make is confirmed: `cpb_core_confirm_store` with
/// `CPB_STATUS_STORAGE_FAILED` returns `CPB_STATUS_OK`, the core logs a warning that names the
/// failure and the code of the platform, and its last error stays as it was. What hung on the
/// write is dropped: the device key is made again, and a start whose boot count was not written is
/// made again by the application.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_failed_write_is_confirmed_and_logged_as_a_warning() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records.rs::a_failed_write_is_confirmed_and_logged_as_a_warning";
    let mut world = World::new(SEED);
    let device = world.add_device("device", DeviceConfig::new(life_cycle_suite()));
    let participant = Participant::Device(device);
    let code = world.store_policy.underlying_code;
    let prepared = world.prepare_device(device, Start::default())?;
    step_ok(&world, TEST, "api.md 3.1", prepared)?;
    let first = world.devices.get_mut(device).ok_or("no such device")?.generate_device_key(life_cycle_suite())?;
    world.settle(participant)?;
    let seeded = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.5",
        expected: "the first cpb_core_generate_device_key of a startup returns CPB_STATUS_SEED_NOT_STORED until \
                   the record of the random seed is confirmed",
        strength: Strength::Required,
    };
    let observed = format!("{} returned {:?}", first.function, first.status);
    check(&world, seeded, &observed, first.status == cpb_status::CPB_STATUS_SEED_NOT_STORED)?;
    let before = last_error(&mut world, device)?;
    world.store_policy.failure_one_in = 1;
    let mark = world.mark();
    let made = world.devices.get_mut(device).ok_or("no such device")?.generate_device_key(life_cycle_suite())?;
    world.settle(participant)?;
    let confirmations: Vec<cpb_status> =
        calls_of(&world, participant, mark, "cpb_core_confirm_store").iter().map(|call| call.status).collect();
    let confirmed =
        !confirmations.is_empty() && confirmations.iter().all(|status| *status == cpb_status::CPB_STATUS_OK);
    let warned = world.logs_since(participant, mark).iter().any(|record| {
        record.level == cpb_log_level::CPB_LOG_WARNING
            && record.status == cpb_status::CPB_STATUS_STORAGE_FAILED
            && record.underlying_code == code
    });
    let after = last_error(&mut world, device)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 5.2, 9.2",
        expected: "with the random seed stored, cpb_core_generate_device_key returns CPB_STATUS_OK; \
                   cpb_core_confirm_store with CPB_STATUS_STORAGE_FAILED for the record of the device key returns \
                   CPB_STATUS_OK; the core logs a CPB_LOG_WARNING record with CPB_STATUS_STORAGE_FAILED and the \
                   code of the platform; cpb_core_last_error gives what it gave before the write",
        strength: Strength::Required,
    };
    let observed = format!(
        "{} returned {:?}; confirmations {confirmations:?}; warning logged: {warned}; last error before {before:?}, \
         after {after:?}",
        made.function, made.status
    );
    check(&world, claim, &observed, made.is_ok() && confirmed && warned && after == before)?;
    world.store_policy.failure_one_in = 0;
    let again = world.make_device_key(device, life_cycle_suite())?;
    let claim = Claim {
        expected: "the device key whose record failed is dropped: cpb_core_generate_device_key returns \
                   CPB_STATUS_OK again",
        ..claim
    };
    check(&world, claim, &format!("cpb_core_generate_device_key returned {:?}", again.status), again.is_ok())?;
    world.store_policy.failure_one_in = 1;
    let mark = world.mark();
    let started = world.start_session(device)?;
    let first_writes = world.writes_since(participant, mark);
    let first_sent = world.sent_since(participant, mark).len();
    world.store_policy.failure_one_in = 0;
    let mark = world.mark();
    let restarted = world.start_session(device)?;
    let second_writes = world.writes_since(participant, mark);
    let second_sent = world.sent_since(participant, mark).len();
    let claim = Claim {
        section: "api.md 5.2, 9.2; format C.3",
        expected: "a start whose write of the boot count fails returns CPB_STATUS_OK and its write is confirmed \
                   as failed; the application starts the session again and that write is made; as a device \
                   without a group the new device sends nothing in either start",
        ..claim
    };
    let observed = format!(
        "first start {:?}, writes answered {first_writes:?}, messages sent {first_sent}; second start {:?}, writes \
         answered {second_writes:?}, messages sent {second_sent}",
        started.status, restarted.status
    );
    let held = started.is_ok()
        && first_writes.iter().any(|made| !*made)
        && restarted.is_ok()
        && second_writes.iter().any(|made| *made)
        && first_sent == 0
        && second_sent == 0;
    check(&world, claim, &observed, held)
}

/// A group member and a host whose write of the boot count and the random seed fails announce no
/// session and send nothing else, until the application begins the session again: then the write is
/// made and the session is announced under a boot count above every one announced before (api.md 2.5,
/// 5.2; format 15).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_session_whose_boot_count_was_not_written_is_not_announced() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/records.rs::a_session_whose_boot_count_was_not_written_is_not_announced";
    let mut world = World::new(SEED);
    let suite = life_cycle_suite();
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths for a suite it supports")?;
    let group = group_with_members(&mut world, TEST, suite, 1)?;
    let member = group.members.first().cloned().ok_or("the group has no member")?;
    for device in [member.device, group.host.device] {
        let participant = Participant::Device(device);
        let before = highest_announced(&world, device, 0, &lengths);
        world.store_policy.failure_one_in = 1;
        let mark = world.mark();
        let failed = world.start_session(device)?;
        settle_network(&mut world, TEST)?;
        let writes = world.writes_since(participant, mark);
        let sent = world.sent_since(participant, mark).len();
        world.store_policy.failure_one_in = 0;
        let mark = world.mark();
        let again = world.start_session(device)?;
        settle_network(&mut world, TEST)?;
        let after = highest_announced(&world, device, mark, &lengths);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md 5.2, 2.5; format 7.1, 15",
            expected: "a group member or host whose write of the boot count and the random seed fails sends nothing; \
                       the session begun again is announced under a boot count above every one announced before",
            strength: Strength::Required,
        };
        let observed = format!(
            "device {device}: start {:?}, writes answered {writes:?}, messages sent {sent}; start again {:?}; boot \
             count announced before {before:?}, after {after:?}",
            failed.status, again.status
        );
        let held = failed.is_ok()
            && !writes.is_empty()
            && writes.iter().all(|made| !*made)
            && sent == 0
            && again.is_ok()
            && before.is_some()
            && after > before;
        check(&world, claim, &observed, held)?;
    }
    Ok(())
}

/// The highest boot count under which `device` announced a session since `mark`.
fn highest_announced(world: &World, device: usize, mark: usize, lengths: &cpb_suite_lengths) -> Option<u32> {
    world
        .sent_since(Participant::Device(device), mark)
        .iter()
        .filter_map(|envelope| announced_session(&envelope.bytes, lengths))
        .map(|session| session.boot_count)
        .max()
}

/// A startup whose first write of the random seed fails makes no device key: every call of
/// `cpb_core_generate_device_key` returns `CPB_STATUS_SEED_NOT_STORED` and asks to write a seed again,
/// until one is written (api.md 2.5, 5.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_device_key_is_made_before_a_random_seed_is_written() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records.rs::no_device_key_is_made_before_a_random_seed_is_written";
    const FAILED_WRITES: usize = 2;
    let mut world = World::new(SEED);
    let device = world.add_device("device", DeviceConfig::new(life_cycle_suite()));
    let participant = Participant::Device(device);
    let prepared = world.prepare_device(device, Start::default())?;
    step_ok(&world, TEST, "api.md 3.1", prepared)?;
    let mut attempts = Vec::new();
    for failure_one_in in std::iter::repeat_n(1, FAILED_WRITES).chain([0]) {
        world.store_policy.failure_one_in = failure_one_in;
        let mark = world.mark();
        let holder = world.devices.get_mut(device).ok_or("no such device")?;
        let made = holder.generate_device_key(life_cycle_suite())?;
        world.settle(participant)?;
        attempts.push((made.status, world.writes_since(participant, mark)));
    }
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let made = holder.generate_device_key(life_cycle_suite())?;
    world.settle(participant)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.5, 5.2",
        expected: "while no random seed of the startup is written, cpb_core_generate_device_key returns \
                   CPB_STATUS_SEED_NOT_STORED and the core asks once to write one, also after such a write failed; \
                   once one is written it returns CPB_STATUS_OK",
        strength: Strength::Required,
    };
    let refused = cpb_status::CPB_STATUS_SEED_NOT_STORED;
    let expected = [(refused, vec![false]), (refused, vec![false]), (refused, vec![true])];
    let observed = format!("statuses and writes answered: {attempts:?}; then {:?}", made.status);
    check(&world, claim, &observed, attempts == expected && made.is_ok())
}

/// A core given at its start a record it refuses goes no further (api.md 5.2): a kind no value of
/// `cpb_record_kind` of this library names gives `CPB_STATUS_RECORD_TOO_NEW`, a kind of the tool
/// `CPB_STATUS_INVALID_RECORD`. Afterwards `cpb_core_start_session` and a further
/// `cpb_core_load_record` return `CPB_STATUS_WRONG_STATE`, while the last error, the state snapshot,
/// the log and the wipe still work.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_refused_record_leaves_the_core_able_only_to_report_and_be_wiped() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/records.rs::a_refused_record_leaves_the_core_able_only_to_report_and_be_wiped";
    let cases = [
        (kind_of_a_later_library(), cpb_status::CPB_STATUS_RECORD_TOO_NEW, "of a kind a later library names"),
        (
            cpb_record_kind::CPB_RECORD_TOOL_GROUP.0,
            cpb_status::CPB_STATUS_INVALID_RECORD,
            "of a kind only the tool stores",
        ),
    ];
    for (kind, refusal, what) in cases {
        let mut world = World::new(SEED);
        let device = started_then_off(&mut world, TEST)?;
        let name = RecordName { kind, index: PUT_RECORD_INDEX };
        let record = Record { version: PUT_RECORD_VERSION, secret: false, bytes: PUT_RECORD_BYTES.to_vec() };
        let holder = world.devices.get_mut(device).ok_or("no such device")?;
        holder.store.put(name, record);
        let known = holder.store.records().map(|(name, record)| (*name, record.bytes.clone())).next();
        let mark = world.mark();
        let loaded = world.prepare_device(device, Start::default())?;
        let mut logged: Vec<cpb_status> =
            world.logs_since(Participant::Device(device), mark).iter().map(|record| record.status).collect();
        let last = last_error(&mut world, device)?;
        let now = world.now;
        let holder = world.devices.get_mut(device).ok_or("no such device")?;
        let started = holder.start_session(now)?;
        let further = match &known {
            Some((name, bytes)) => {
                let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                Some(holder.load_record_part(*name, length, START_OF_RECORD, bytes)?.status)
            }
            None => None,
        };
        let state = holder.state().is_ok();
        logged.extend(holder.poll_logs()?.iter().map(|record| record.status));
        let (wiped, _) = world.wipe_device(device)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md 5.2, 9.2, A.5",
            expected: "a refused record goes no further: cpb_core_load_record returns its refusal, which \
                       cpb_core_last_error then gives and cpb_core_poll_log among its log records; then \
                       cpb_core_start_session and cpb_core_load_record return CPB_STATUS_WRONG_STATE, while \
                       cpb_core_get_state and cpb_core_wipe work",
            strength: Strength::Required,
        };
        let observed = format!(
            "a record {what}: load {:?}; start {:?}; further load {further:?}; last error {last:?}; state \
             {state}; statuses of the log {logged:?}; wipe {:?}",
            loaded.status, started.status, wiped.status
        );
        let wrong_state = cpb_status::CPB_STATUS_WRONG_STATE;
        let held = loaded.status == refusal
            && started.status == wrong_state
            && further.is_none_or(|status| status == wrong_state)
            && last == (cpb_status::CPB_STATUS_OK, Some(refusal))
            && state
            && logged.contains(&refusal)
            && wiped.is_ok();
        check(&world, claim, &observed, held)?;
    }
    Ok(())
}

/// How the records an application gives back at a start disagree with what the core stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disagreement {
    /// A record is given a second time.
    GivenTwice,
    /// A record of which the core keeps one is given under another index.
    AnotherIndex,
    /// The group state is that of another group than the Group the device holds.
    GroupStateOfAnotherGroup,
    /// The device key is of a cipher suite the configuration leaves out.
    SuiteLeftOut,
}

/// What the text says of the record that disagrees: the status, and the disagreement in words.
const fn refusal_of(disagreement: Disagreement) -> (cpb_status, &'static str) {
    match disagreement {
        Disagreement::GivenTwice => (cpb_status::CPB_STATUS_INVALID_RECORD, "a record given a second time"),
        Disagreement::AnotherIndex => {
            (cpb_status::CPB_STATUS_INVALID_RECORD, "a record under an index the core did not store it by")
        }
        Disagreement::GroupStateOfAnotherGroup => (
            cpb_status::CPB_STATUS_INVALID_RECORD,
            "the group state of another group after the Group of the group member",
        ),
        Disagreement::SuiteLeftOut => (
            cpb_status::CPB_STATUS_UNSUPPORTED_CIPHER_SUITE,
            "the records of a device whose cipher suite its configuration no longer names",
        ),
    }
}

/// A record as the store holds it: its name and its bytes.
type Kept = (RecordName, Vec<u8>);

/// The record of `kind` the device keeps.
fn kept(world: &World, device: usize, kind: cpb_record_kind) -> Result<Kept, Failure> {
    let holder = world.devices.get(device).ok_or("no such device")?;
    holder
        .store
        .records()
        .find(|(name, _)| name.kind == kind.0)
        .map(|(name, record)| (*name, record.bytes.clone()))
        .ok_or_else(|| Failure::from(format!("the device keeps no record {kind:?}")))
}

/// A device without power and the records to give it back: the last one disagrees as `disagreement`
/// says, those before it do not. None where the library supports one cipher suite only and the
/// disagreement needs two.
fn records_that_disagree(
    world: &mut World,
    test: &str,
    disagreement: Disagreement,
) -> Result<Option<(usize, Vec<Kept>)>, Failure> {
    const ONE_MEMBER: usize = 1;
    match disagreement {
        Disagreement::GivenTwice | Disagreement::AnotherIndex => {
            let device = started_then_off(world, test)?;
            let key = kept(world, device, cpb_record_kind::CPB_RECORD_DEVICE_KEY)?;
            let records = if disagreement == Disagreement::GivenTwice {
                vec![key.clone(), key]
            } else {
                let (name, bytes) = key;
                vec![(RecordName { index: name.index.saturating_add(1), ..name }, bytes)]
            };
            Ok(Some((device, records)))
        }
        Disagreement::GroupStateOfAnotherGroup => {
            let group = group_with_members(world, test, life_cycle_suite(), ONE_MEMBER)?;
            let other = group_with_members(world, test, life_cycle_suite(), ONE_MEMBER)?;
            let device = group.members.first().ok_or("the group has no member")?.device;
            let stranger = other.members.first().ok_or("the group has no member")?.device;
            let records = vec![
                kept(world, device, cpb_record_kind::CPB_RECORD_DEVICE_KEY)?,
                kept(world, device, cpb_record_kind::CPB_RECORD_GROUP)?,
                kept(world, stranger, cpb_record_kind::CPB_RECORD_GROUP_STATE)?,
            ];
            world.lose_power(device)?;
            Ok(Some((device, records)))
        }
        Disagreement::SuiteLeftOut => {
            let Some(other) = supported_suites().into_iter().find(|suite| *suite != life_cycle_suite()) else {
                return Ok(None);
            };
            let device = started_then_off(world, test)?;
            let records = vec![kept(world, device, cpb_record_kind::CPB_RECORD_DEVICE_KEY)?];
            world.devices.get_mut(device).ok_or("no such device")?.config.cipher_suites = vec![other];
            Ok(Some((device, records)))
        }
    }
}

/// A record that does not agree with the records given before it, or with what the core stored, is
/// refused, and the core goes no further (api.md 5.2, A.5): a record given twice or under another
/// index, and the group state of another group, give `CPB_STATUS_INVALID_RECORD`; a device key of a
/// cipher suite the configuration does not name gives `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_record_that_disagrees_with_the_others_is_refused() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records.rs::a_record_that_disagrees_with_the_others_is_refused";
    for disagreement in [
        Disagreement::GivenTwice,
        Disagreement::AnotherIndex,
        Disagreement::GroupStateOfAnotherGroup,
        Disagreement::SuiteLeftOut,
    ] {
        let mut world = World::new(SEED);
        let Some((device, records)) = records_that_disagree(&mut world, TEST, disagreement)? else {
            continue;
        };
        let now = world.now;
        let holder = world.devices.get_mut(device).ok_or("no such device")?;
        let call = holder.power_on()?;
        if !call.is_ok() {
            return Err(Failure::from(format!("{TEST}: {} returned {:?}", call.function, call.status)));
        }
        let mut statuses = Vec::new();
        for (name, bytes) in &records {
            let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            statuses.push(holder.load_record_part(*name, length, START_OF_RECORD, bytes)?.status);
        }
        let started = holder.start_session(now)?.status;
        let last = statuses.pop();
        let (refusal, what) = refusal_of(disagreement);
        let expected = format!(
            "{what}: cpb_core_load_record returns {refusal:?} for it and CPB_STATUS_OK for those before it; then \
             cpb_core_start_session returns CPB_STATUS_WRONG_STATE"
        );
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md 5.2, A.5",
            expected: &expected,
            strength: Strength::Required,
        };
        let observed = format!("records before it {statuses:?}; it {last:?}; start {started:?}");
        let held = statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_OK)
            && last == Some(refusal)
            && started == cpb_status::CPB_STATUS_WRONG_STATE;
        check(&world, claim, &observed, held)?;
    }
    Ok(())
}

/// A part of a record given out of order, or a part of another record in the middle of the first,
/// is an error of the call: `CPB_STATUS_INVALID_ARGUMENT`, and the core stays as it was, so the rest
/// given in order loads and the session starts (api.md 5.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_part_given_out_of_order_changes_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records.rs::a_part_given_out_of_order_changes_nothing";
    let mut world = World::new(SEED);
    let (device, boot_count_before) = started_then_off_at(&mut world, TEST)?;
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let records: Vec<(RecordName, Vec<u8>)> =
        holder.store.records().map(|(name, record)| (*name, record.bytes.clone())).collect();
    let (first, other) = match records.as_slice() {
        [first, other, ..] if first.1.len() >= TWO_PARTS => (first.clone(), other.clone()),
        _ => return Err(Failure::from(format!("{TEST}: the device holds no two records to give in parts"))),
    };
    let call = holder.power_on()?;
    if !call.is_ok() {
        return Err(Failure::from(format!("{TEST}: {} returned {:?}", call.function, call.status)));
    }
    holder.add_entropy(&[ENTROPY_BYTE; CPB_MIN_ENTROPY_LENGTH as usize])?;
    let length = |bytes: &[u8]| u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let half = first.1.len() / TWO_PARTS;
    let (first_half, second_half) = first.1.split_at(half);
    let skipped = holder.load_record_part(first.0, length(&first.1), length(first_half), second_half)?;
    let head_call = holder.load_record_part(first.0, length(&first.1), START_OF_RECORD, first_half)?;
    let between = holder.load_record_part(other.0, length(&other.1), START_OF_RECORD, &other.1)?;
    let tail_call = holder.load_record_part(first.0, length(&first.1), length(first_half), second_half)?;
    let mut rest = Vec::new();
    for (name, bytes) in records.iter().skip(1) {
        rest.push(holder.load_record_part(*name, length(bytes), START_OF_RECORD, bytes)?.status);
    }
    let started = world.start_session(device)?;
    let boot_count = state_of(&mut world, device)?.boot_count;
    let invalid = cpb_status::CPB_STATUS_INVALID_ARGUMENT;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 5.2, A.5",
        expected: "cpb_core_load_record of a part out of order, or of a part of another record in the middle of the \
                   first, returns CPB_STATUS_INVALID_ARGUMENT and changes nothing: the parts in order load, \
                   cpb_core_start_session returns CPB_STATUS_OK and the boot count is larger than before",
        strength: Strength::Required,
    };
    let observed = format!(
        "second half first {:?}; first half {:?}; another record in between {:?}; second half {:?}; the other \
         records {rest:?}; start {:?}; boot count {boot_count_before} then {boot_count}",
        skipped.status, head_call.status, between.status, tail_call.status, started.status
    );
    let held = skipped.status == invalid
        && head_call.is_ok()
        && between.status == invalid
        && tail_call.is_ok()
        && rest.iter().all(|status| *status == cpb_status::CPB_STATUS_OK)
        && started.is_ok()
        && boot_count > boot_count_before;
    check(&world, claim, &observed, held)
}

/// A call through `const cpb_core *` that fails, here `cpb_core_get_state` with a structure size
/// smaller than any of the interface, returns its status and leaves no log record and the last error
/// as it was: it cannot change the core (api.md 9.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_failed_const_call_logs_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records.rs::a_failed_const_call_logs_nothing";
    let mut world = World::new(SEED);
    let device = world.add_device("device", DeviceConfig::new(life_cycle_suite()));
    let call = world.start_device(device, Start { generate_key: Some(life_cycle_suite()), ..Start::default() })?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let before = last_error(&mut world, device)?;
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let _ = holder.poll_logs()?;
    let refused = holder.get_state_sized(TOO_SMALL_STRUCT_SIZE)?;
    let logs = holder.poll_logs()?;
    let after = last_error(&mut world, device)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.3, 9.2",
        expected: "cpb_core_get_state with a structure size smaller than the interface's returns \
                   CPB_STATUS_INVALID_ARGUMENT, queues no log record and leaves the last error as it was",
        strength: Strength::Required,
    };
    let observed =
        format!("{:?}; {} log records after it; last error {before:?} then {after:?}", refused.status, logs.len());
    let held = refused.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT && logs.is_empty() && before == after;
    check(&world, claim, &observed, held)
}

/// The next group state stands two above the one it follows: the number between them belongs to the
/// alternate group state (format 6.1).
const NEXT_STATE_STEP: u32 = 2;

/// The records that hold a group state the tool approves: the last number it approved, and the group
/// state (api.md 8, A.4).
const APPROVED_RECORDS: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_TOOL_GROUP, cpb_record_kind::CPB_RECORD_TOOL_GROUP_STATE];

/// The tool of `group` approves a group state that renames the group.
fn approve_a_new_name(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_set_group_name(group.tool, NEW_GROUP_NAME)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)
}

/// The tool keeps its records as the core does: the group state it approves is sent to the host only
/// once the application has confirmed the records that hold it (api.md 5.2, 8). The test confirms
/// the tool's store requests one at a time, oldest first: until the record of the last group state
/// number it approved (`CPB_RECORD_TOOL_GROUP`) and the record of its group state
/// (`CPB_RECORD_TOOL_GROUP_STATE`) are confirmed it sends nothing; once they are, it sends owner
/// requests only, and the host takes the group state the tool approved: number N + 2 after N, the new
/// name.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_tool_sends_a_group_state_only_after_its_records_are_confirmed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/records.rs::the_tool_sends_a_group_state_only_after_its_records_are_confirmed";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let tool = Participant::Tool(group.tool);
    let host = group.host.device;
    let number_before = state_of(&mut world, host)?.group_state_number;
    world.store_policy.hold = true;
    let mark = world.mark();
    approve_a_new_name(&mut world, TEST, &group)?;
    let mut confirmed = Vec::new();
    let mut sent_too_early = Vec::new();
    while let Some(oldest) = oldest_held_tool_store(&mut world, group.tool)? {
        world.answer_store(tool, &oldest)?;
        world.settle(tool)?;
        confirmed.push(oldest.name.kind);
        let both = APPROVED_RECORDS.iter().all(|kind| confirmed.contains(&kind.0));
        let sent = world.sent_since(tool, mark).len();
        if !both && sent > 0 {
            sent_too_early.push(format!("{sent} after confirming kinds {confirmed:?}"));
        }
    }
    world.store_policy.hold = false;
    settle_network(&mut world, TEST)?;
    let sent: Vec<Option<cpb_message_kind>> =
        world.sent_since(tool, mark).iter().map(|envelope| message_kind(&envelope.bytes)).collect();
    let only_requests =
        !sent.is_empty() && sent.iter().all(|kind| *kind == Some(cpb_message_kind::CPB_MESSAGE_OWNER_REQUEST));
    let taken: Vec<(u32, Vec<u8>)> = world
        .events_since(Participant::Device(host), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED)
        .filter_map(|event| match &event.detail {
            EventDetail::GroupState { group_state_number, group_display_name, .. } => {
                Some((*group_state_number, group_display_name.clone()))
            }
            _ => None,
        })
        .collect();
    let written = APPROVED_RECORDS.iter().all(|kind| confirmed.contains(&kind.0));
    let approved = [(number_before.saturating_add(NEXT_STATE_STEP), NEW_GROUP_NAME.to_vec())];
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 5.2, 8, A.4; format 6.1",
        expected: "the tool asks to store CPB_RECORD_TOOL_GROUP and CPB_RECORD_TOOL_GROUP_STATE, and, its requests \
                   confirmed one at a time, sends nothing until both are confirmed; then it sends owner requests only, \
                   and the host accepts the group state the tool approved: number N + 2 after N, the new group name",
        strength: Strength::Required,
    };
    let observed = format!(
        "record kinds confirmed in order {confirmed:?}; sent before both were confirmed: {sent_too_early:?}; sent in \
         all {sent:?}; group states the host accepted (number, group name) {taken:?}, approved {approved:?}"
    );
    let held = written && sent_too_early.is_empty() && only_requests && taken == approved;
    check(&world, claim, &observed, held)
}

/// The oldest store request the tool at `position` holds unconfirmed, if any.
fn oldest_held_tool_store(world: &mut World, position: usize) -> Result<Option<StoreRequest>, Failure> {
    let tool = world.tools.get(position).ok_or("the group has no tool")?;
    Ok(tool.store.pending().first().map(|pending| StoreRequest {
        store_id: pending.store_id,
        name: pending.name,
        operation: pending.operation.clone(),
    }))
}

/// A write of the tool that the application could not make is confirmed as a core's is:
/// `cpb_tool_confirm_store` with `CPB_STATUS_STORAGE_FAILED` returns `CPB_STATUS_OK`, the tool logs a
/// warning that names the failure and the code of the platform, and what hung on the write, here the
/// group state it approved, is dropped and not sent.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_failed_write_of_the_tool_is_confirmed_and_what_hung_on_it_is_not_sent() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/records.rs::a_failed_write_of_the_tool_is_confirmed_and_what_hung_on_it_is_not_sent";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let tool = Participant::Tool(group.tool);
    let code = world.store_policy.underlying_code;
    world.store_policy.failure_one_in = 1;
    let mark = world.mark();
    approve_a_new_name(&mut world, TEST, &group)?;
    settle_network(&mut world, TEST)?;
    world.store_policy.failure_one_in = 0;
    let confirmations: Vec<cpb_status> =
        calls_of(&world, tool, mark, "cpb_tool_confirm_store").iter().map(|call| call.status).collect();
    let confirmed =
        !confirmations.is_empty() && confirmations.iter().all(|status| *status == cpb_status::CPB_STATUS_OK);
    let warned = world.logs_since(tool, mark).iter().any(|record| {
        record.level == cpb_log_level::CPB_LOG_WARNING
            && record.status == cpb_status::CPB_STATUS_STORAGE_FAILED
            && record.underlying_code == code
    });
    let sent = world.sent_since(tool, mark).len();
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 5.2, 8, 9.2",
        expected: "cpb_tool_confirm_store with CPB_STATUS_STORAGE_FAILED returns CPB_STATUS_OK; the tool logs a \
                   CPB_LOG_WARNING record with CPB_STATUS_STORAGE_FAILED and the code of the platform, and sends \
                   nothing of the group state whose records failed",
        strength: Strength::Required,
    };
    let observed = format!("confirmations {confirmations:?}; warning logged: {warned}; messages sent {sent}");
    check(&world, claim, &observed, confirmed && warned && sent == 0)
}

/// A tool given at its start a record it refuses goes no further, as a core does (api.md 5.2, A.5):
/// a kind no value of `cpb_record_kind` of this library names gives `CPB_STATUS_RECORD_TOO_NEW`, a
/// kind only a core stores `CPB_STATUS_INVALID_RECORD`. Afterwards a command of the group owner
/// returns `CPB_STATUS_WRONG_STATE`, while the wipe still works.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_refused_record_leaves_the_tool_able_only_to_report_and_be_wiped() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/records.rs::a_refused_record_leaves_the_tool_able_only_to_report_and_be_wiped";
    let cases = [
        (kind_of_a_later_library(), cpb_status::CPB_STATUS_RECORD_TOO_NEW, "of a kind a later library names"),
        (
            cpb_record_kind::CPB_RECORD_DEVICE_KEY.0,
            cpb_status::CPB_STATUS_INVALID_RECORD,
            "of a kind only a core stores",
        ),
    ];
    for (kind, refusal, what) in cases {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
        let mut copy = world.tools.get(group.tool).ok_or("the group has no tool")?.store.clone();
        copy.put(
            RecordName { kind, index: PUT_RECORD_INDEX },
            Record { version: PUT_RECORD_VERSION, secret: false, bytes: PUT_RECORD_BYTES.to_vec() },
        );
        let tool = world.add_tool("tool started again", life_cycle_suite());
        world.tools.get_mut(tool).ok_or("the tool was not added")?.store.restore(&copy);
        let loaded = world.start_tool(tool)?;
        let begun = world.draft_begin(tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
        let (wiped, _) = world.wipe_tool(tool)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md 5.2, 8, A.5",
            expected: "a refused record goes no further: cpb_tool_load_record returns its refusal, then \
                       cpb_tool_draft_begin returns CPB_STATUS_WRONG_STATE, while cpb_tool_wipe works",
            strength: Strength::Required,
        };
        let observed =
            format!("a record {what}: load {:?}; draft {:?}; wipe {:?}", loaded.status, begun.status, wiped.status);
        let held = loaded.status == refusal && begun.status == cpb_status::CPB_STATUS_WRONG_STATE && wiped.is_ok();
        check(&world, claim, &observed, held)?;
    }
    Ok(())
}

/// What a state snapshot keeps across a restart: role, cipher suite, epoch, group state, host and
/// device key reference.
fn kept_across_a_restart(state: &cpb_sys::cpb_core_state) -> String {
    let reference = state.device.bytes.get(..usize::from(state.device.length)).unwrap_or_default();
    format!(
        "role {:?}, cipher suite {:?}, epoch {}, group state {}, host {}, device key reference {reference:02x?}",
        state.role, state.cipher_suite, state.epoch, state.group_state_number, state.host_number
    )
}

/// The application may give back the records in any order (api.md 3.1, step 3): a host started
/// with its records in the reverse order of their names starts as it was, with a boot count one
/// higher.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn records_given_back_in_reverse_order_start_the_same_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records.rs::records_given_back_in_reverse_order_start_the_same_device";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let host = group.host.device;
    let before = state_of(&mut world, host)?;
    let records = world.devices.get(host).ok_or("the group has no host")?.store.len();
    world.lose_power(host)?;
    let call = world.start_device(host, Start { record_order: RecordOrder::Reversed, ..Start::default() })?;
    let after = state_of(&mut world, host)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 3.1",
        expected: "a host given back its records in the reverse order of their names starts with CPB_STATUS_OK, \
                   keeps its role, cipher suite, epoch, group state, host and device key reference, and counts one \
                   more boot",
        strength: Strength::Required,
    };
    let observed = format!(
        "{records} records; {} returned {:?}; before: {}, boot count {}; after: {}, boot count {}",
        call.function,
        call.status,
        kept_across_a_restart(&before),
        before.boot_count,
        kept_across_a_restart(&after),
        after.boot_count
    );
    let same = kept_across_a_restart(&before) == kept_across_a_restart(&after);
    check(&world, claim, &observed, call.is_ok() && same && after.boot_count == before.boot_count.saturating_add(1))
}

/// Once `cpb_core_start_session` has taken the records of the group, the start is over:
/// `cpb_core_load_record` of a record the group member keeps returns `CPB_STATUS_WRONG_STATE`, and the
/// snapshot and records stay as they were (api.md 3.1, 5.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_record_given_after_the_session_started_is_refused() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records.rs::a_record_given_after_the_session_started_is_refused";
    const ONE_MEMBER: usize = 1;
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
    let device = group.members.first().ok_or("the group has no member")?.device;
    let before = snapshot(&mut world, device)?;
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let wanted = RecordName { kind: cpb_record_kind::CPB_RECORD_GROUP_STATE.0, index: 0 };
    let bytes = holder.store.get(wanted).map(|record| record.bytes.clone()).ok_or("the member keeps no group state")?;
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let loaded = holder.load_record_part(wanted, length, START_OF_RECORD, &bytes)?;
    let after = snapshot(&mut world, device)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 3.1, 5.2",
        expected: "after cpb_core_start_session took the records of the group, cpb_core_load_record of the group \
                   member's own group state record returns CPB_STATUS_WRONG_STATE and the snapshot and records stay as they were",
        strength: Strength::Required,
    };
    let observed = format!("{:?}; snapshot unchanged {}", loaded.status, before == after);
    check(&world, claim, &observed, loaded.status == cpb_status::CPB_STATUS_WRONG_STATE && before == after)
}
