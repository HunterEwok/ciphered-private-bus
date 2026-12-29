// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The application gives the records back in any order (api.md 3.1, step 3) and may poll the core after each
//! of them, as after every input (api.md 3.2), or tell it the time: in each role a device takes them all and is, once
//! it has started, the device it is when the records come in the order of their names and nothing is called between
//! them. A command that the application calls between the first of them and the start, at which the core takes
//! them, is refused and changes nothing of that. A call that gives a device its key takes the records too, where
//! that of a key is not among them: such a device is new, and holds nothing but what is written when it is made.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::{BTreeMap, BTreeSet};

use cpb_conformance::captured::{Captured, bytes_of, join};
use cpb_conformance::catalog::short_code_digits;
use cpb_conformance::core_commands::{Arguments, Command, arguments, donor, invoke};
use cpb_conformance::group::{
    application_data_hash_of, draft_first_state, group_with_members, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{
    FormerHost, approve_draft, give_group_copy, last_group_copy, move_host, update_owner_key_on,
};
use cpb_conformance::observe::{asks_to_store, holds_record, required};
use cpb_conformance::runs::member_at;
use cpb_conformance::states::{DeviceState, Subject, expect_state, reach};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::commands::{ShownGroupState, ShownLine};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, RecordName, RecordStore};
use cpb_simulator::{Call, Participant, RecordOrder, Start, World};
use cpb_sys::{cpb_group_state_source, cpb_key_location, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x414e_594f_5244_4552;

const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
const COPIED_KEY_EVIDENCE: cpb_record_kind = cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE;
const COPIED_KEY_REFERENCE: cpb_record_kind = cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE;
const GROUP: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP;
const DEVICE_KEY: cpb_record_kind = cpb_record_kind::CPB_RECORD_DEVICE_KEY;
const BOOT_COUNT_AND_SEED: cpb_record_kind = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;
const SHORT_CODE_REGISTRATION: cpb_record_kind = cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION;
const WITHOUT_GROUP_STATE: cpb_role = cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE;

/// The group states a device can show with all their lines (api.md 8.3).
const SOURCES: [cpb_group_state_source; 2] =
    [cpb_group_state_source::CPB_GROUP_STATE_SOURCE_HOSTED, cpb_group_state_source::CPB_GROUP_STATE_SOURCE_COPY];

/// The records that hold something new after every start: a random seed, and a group state certificate with
/// its number, which the host issues anew.
const NEW_AT_EACH_START: [cpb_record_kind; 3] = [
    cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER,
];

/// What the device had done before its power failed, beside being in a state of format C.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum With {
    /// Nothing more.
    Nothing,
    /// The group owner approved a group state on it, and the group copy of it is not saved yet.
    AnApprovalNotTaken,
    /// It took a group copy.
    ACopy,
    /// It took a group copy, and the group owner updated the owner key on it.
    ACopyAndAnOwnerKeyUpdate,
    /// It was a group member that passed evidence of a copied key on to the host; then the group owner moved the host
    /// to it, and the former host passed the evidence on to it: it holds the evidence, which the host keeps, and the
    /// key reference, which it kept as a group member (format 7.3, 11.6; api.md A.3).
    EvidenceItHadPassedOn,
    /// It was the host until the group owner moved the host to another device.
    ANewHostInItsPlace,
}

/// The devices whose records are given back.
const HOLDERS: [(DeviceState, With); 16] = [
    (DeviceState::NewDevice, With::Nothing),
    (DeviceState::HostWithoutGroupState, With::Nothing),
    (DeviceState::HostWithoutGroupState, With::AnApprovalNotTaken),
    (DeviceState::NewDevice, With::ACopy),
    (DeviceState::NewDevice, With::ACopyAndAnOwnerKeyUpdate),
    (DeviceState::Bootstrapped, With::ACopy),
    (DeviceState::Bootstrapped, With::ACopyAndAnOwnerKeyUpdate),
    (DeviceState::Member, With::ACopy),
    (DeviceState::Member, With::ACopyAndAnOwnerKeyUpdate),
    (DeviceState::Bootstrapped, With::Nothing),
    (DeviceState::Member, With::Nothing),
    (DeviceState::Host, With::Nothing),
    (DeviceState::HostAfterClosure, With::Nothing),
    (DeviceState::Host, With::EvidenceItHadPassedOn),
    (DeviceState::Member, With::ANewHostInItsPlace),
    (DeviceState::Stopped, With::Nothing),
];

/// The commands that give a device its key (api.md 3.1, 5.4).
const GIVE_A_KEY: [Command; 2] = [Command::GenerateDeviceKey, Command::SetExternalDeviceKey];

/// The other commands for a new device (api.md 7.2, 7.3, 8.2, 8.5).
const FOR_A_NEW_DEVICE: [Command; 6] = [
    Command::IssueDeviceBootstrappingCode,
    Command::StartBootstrapping,
    Command::IssueShortCode,
    Command::OpenShortCodeWindow,
    Command::CreateGroup,
    Command::TakeGroupCopy,
];

/// What a device is once it has started.
#[derive(Debug, PartialEq, Eq)]
struct Started {
    role: cpb_role,
    stop_reason: cpb_stop_reason,
    epoch: u16,
    group_state_number: u32,
    application_data_hash: Vec<u8>,
    host_number: u32,
    boot_count: u32,
    /// Its answer about each of `SOURCES`, with the group state and its lines if it shows it.
    shown: Vec<(cpb_status, Option<ShownGroupState>, Vec<ShownLine>)>,
    /// Whether it lets the group owner begin a draft.
    draft: cpb_status,
    /// Its records, those of `NEW_AT_EACH_START` without their bytes.
    records: BTreeMap<RecordName, Vec<u8>>,
}

impl Started {
    /// The parts in which it differs from `other`, by their names.
    fn differs_in(&self, other: &Self) -> Vec<&'static str> {
        let same = [
            ("role", self.role == other.role),
            ("stop reason", self.stop_reason == other.stop_reason),
            ("epoch", self.epoch == other.epoch),
            ("group state number", self.group_state_number == other.group_state_number),
            ("application data hash", self.application_data_hash == other.application_data_hash),
            ("host number", self.host_number == other.host_number),
            ("boot count", self.boot_count == other.boot_count),
            ("group state shown", self.shown == other.shown),
            ("cpb_core_draft_begin", self.draft == other.draft),
            ("names of the records", self.records.keys().eq(other.records.keys())),
            ("records", self.records == other.records),
        ];
        same.into_iter().filter(|(_, is_same)| !is_same).map(|(name, _)| name).collect()
    }
}

/// A device without power, with its records.
struct Off {
    world: World,
    subject: Subject,
    device: usize,
    records: RecordStore,
}

/// A group whose host moved from a device that stays a group member. Both had taken evidence that the key of another
/// device is copied: the subject is the new host, or the former one.
fn after_a_move(world: &mut World, test: &str, state: DeviceState) -> Result<Subject, Failure> {
    const ONE_MEMBER: usize = 1;
    let captured = Captured::attach(world)?;
    let mut group = group_with_members(world, test, life_cycle_suite(), ONE_MEMBER)?;
    let copied = join(world, test, &captured, &mut group, "copied member")?;
    let (former, new_host) = (group.host.clone(), member_at(&group, 0)?);
    let call = world.start_session(new_host.device)?;
    step_ok(world, test, "api.md 4.3", call)?;
    captured.command(world, &copied, "start_session", [])?;
    settle_network(world, test)?;
    let evidence = bytes_of(&captured.command(world, &copied, "evidence", [])?, "bytes")?;
    let _ = world.inject(Participant::Device(new_host.device), &copied.address, evidence)?;
    settle_network(world, test)?;
    move_host(world, test, &mut group, &new_host, FormerHost::Stays)?;
    let device = if state == DeviceState::Host { new_host.device } else { former.device };
    let kept = [COPIED_KEY_EVIDENCE, COPIED_KEY_REFERENCE].map(|kind| holds_record(world, new_host.device, kind));
    step(
        world,
        test,
        "format 7.3, 11.6; api.md A.3",
        "the new host, which kept the key reference as a group member, takes the evidence from the former host and \
         keeps it",
        &format!("(evidence, reference) held {kept:?}"),
        kept == [true; 2],
    )?;
    expect_state(world, test, device, state)?;
    Ok(Subject { group, device, state, held: Vec::new() })
}

/// Brings a device into `state`, lets it take what `with` says and takes its power away.
fn off_after(test: &str, state: DeviceState, with: With) -> Result<Off, Failure> {
    let mut world = World::new(SEED);
    let subject = if matches!(with, With::EvidenceItHadPassedOn | With::ANewHostInItsPlace) {
        after_a_move(&mut world, test, state)?
    } else {
        reach(&mut world, test, state, life_cycle_suite())?
    };
    let (group, device) = (&subject.group, subject.device);
    if with == With::AnApprovalNotTaken {
        draft_first_state(&mut world, test, device)?;
        world.left_unconfirmed.push((device, GROUP_COPY));
        let call = approve_draft(&mut world, group, device)?;
        step_ok(&world, test, "api.md 8.3, format 11.3", call)?;
        let asked = asks_to_store(&world, device, GROUP_COPY);
        step(
            &world,
            test,
            "api.md 8.3, format 11.3",
            "a device on which the group owner approved a group state asks to save the group copy of it",
            &format!("asked: {asked}"),
            asked,
        )?;
    }
    if matches!(with, With::ACopy | With::ACopyAndAnOwnerKeyUpdate) {
        let copy = last_group_copy(&world, group)?;
        give_group_copy(&mut world, test, group, device, &copy)?;
    }
    if with == With::ACopyAndAnOwnerKeyUpdate {
        update_owner_key_on(&mut world, test, group, device)?;
    }
    world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
    world.left_unconfirmed.clear();
    let _ = world.take_in_flight();
    let records = world.devices.get(device).ok_or("no such device")?.store.clone();
    Ok(Off { world, subject, device, records })
}

/// The device starts from its records, given back as `start` says, and nobody hears what it sends; the
/// application saves a group copy only after the core was told the time (api.md 8.3). Gives the first call that
/// did not return `CPB_STATUS_OK`, or what the device then is.
fn starts(off: &mut Off, start: Start) -> Result<Result<Started, String>, Failure> {
    starts_after(off, |world, device| Ok(vec![world.prepare_device(device, start)?]))
}

/// As `starts`, with the records given back by `load`, which gives the calls that have to return
/// `CPB_STATUS_OK`.
fn starts_after(
    off: &mut Off,
    load: impl FnOnce(&mut World, usize) -> Result<Vec<Call>, Failure>,
) -> Result<Result<Started, String>, Failure> {
    let Off { world, device, records, .. } = off;
    let device = *device;
    world.left_unconfirmed.clear();
    world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
    world.restore_records(device, records)?;
    world.left_unconfirmed.push((device, GROUP_COPY));
    let mut calls = load(world, device)?;
    if calls.iter().all(|call| call.is_ok()) {
        let role = state_of(world, device)?.role;
        calls.push(if role == WITHOUT_GROUP_STATE {
            world.tell_time(device, world.now)?
        } else {
            world.start_session(device)?
        });
    }
    world.left_unconfirmed.clear();
    let state = state_of(world, device)?;
    let stopped = state.role == cpb_role::CPB_ROLE_STOPPED;
    let refused = calls
        .iter()
        .find(|call| !(call.is_ok() || (stopped && call.status == cpb_status::CPB_STATUS_STOPPED)))
        .map(|call| format!("{} returned {:?}, role {:?}", call.function, call.status, state.role));
    if let Some(refused) = refused {
        return Ok(Err(refused));
    }
    world.answer_held_stores(device)?;
    let _ = world.take_in_flight();
    let state = state_of(world, device)?;
    let mut shown = Vec::new();
    for source in SOURCES {
        let (call, whole) = world.shown_group_state(device, source)?;
        let lines = if whole.is_some() { world.shown_lines(device, source)?.1 } else { Vec::new() };
        shown.push((call.status, whole, lines));
    }
    let draft = world.draft_begin(device)?.status;
    let _ = world.take_in_flight();
    Ok(Ok(Started {
        role: state.role,
        stop_reason: state.stop_reason,
        epoch: state.epoch,
        group_state_number: state.group_state_number,
        application_data_hash: application_data_hash_of(&state),
        host_number: state.host_number,
        boot_count: state.boot_count,
        shown,
        draft,
        records: records_of(world, device)?,
    }))
}

/// The records of `device`, those of `NEW_AT_EACH_START` without their bytes.
fn records_of(world: &World, device: usize) -> Result<BTreeMap<RecordName, Vec<u8>>, Failure> {
    let is_new = |name: &RecordName| NEW_AT_EACH_START.iter().any(|kind| kind.0 == name.kind);
    let store = &world.devices.get(device).ok_or("no such device")?.store;
    let held = store.records();
    Ok(held.map(|(name, held)| (*name, if is_new(name) { Vec::new() } else { held.bytes.clone() })).collect())
}

/// The orders in which `count` records are given back: that of their names and its reverse, then each record
/// before all the others and each after all the others.
fn orders(count: usize) -> Vec<RecordOrder> {
    let whole = [RecordOrder::ByName, RecordOrder::Reversed];
    whole.into_iter().chain((0..count).map(RecordOrder::First)).chain((0..count).map(RecordOrder::Last)).collect()
}

/// What `asked_while_loading` says of a device that asked for nothing.
const NOTHING_ASKED: &str = "nothing";

/// What the device asked to write and to delete while its records were given back, by the kinds and the
/// indexes, for a result line.
fn asked_while_loading(world: &World, device: usize, mark: usize) -> String {
    let asked: Vec<String> = world
        .stores_asked_since(Participant::Device(device), mark)
        .into_iter()
        .map(|(name, writes)| format!("{} {:?} [{}]", if writes { "write" } else { "delete" }, name.kind, name.index))
        .collect();
    if asked.is_empty() { NOTHING_ASKED.to_owned() } else { asked.join(", ") }
}

/// Each device of `HOLDERS` gets its records back in every one of `orders`, with the core polled after each
/// record, and each time takes them all and is the device it is without.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn records_given_back_with_polls_between_them_start_the_same_device() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/record_orders.rs::records_given_back_with_polls_between_them_start_the_same_device";
    let mut failed = Vec::new();
    for (state, with) in HOLDERS {
        let mut off = off_after(TEST, state, with)?;
        let plain = Start { record_order: RecordOrder::ByName, ..Start::default() };
        let expected = starts(&mut off, plain)?.map_err(|refused| {
            Failure::from(format!("{}, {with:?}: records given back without polls: {refused}", state.name()))
        });
        let expected = match expected {
            Ok(expected) => expected,
            Err(failure) => {
                failed.push(format!("{failure:?}"));
                continue;
            }
        };
        for record_order in orders(off.records.len()) {
            let mark = off.world.mark();
            let start = Start { record_order, polls_between_records: true, ..Start::default() };
            let came = starts(&mut off, start).unwrap_or_else(|failure| Err(format!("{failure:?}")));
            let (told, held) = match &came {
                Ok(started) => {
                    let differs = started.differs_in(&expected);
                    (format!("role {:?}; it differs in {differs:?}", started.role), differs.is_empty())
                }
                Err(refused) => (refused.clone(), false),
            };
            let place = match record_order {
                RecordOrder::First(place) | RecordOrder::Last(place) => {
                    off.records.names().get(place).map(|name| (name.kind, name.index))
                }
                _ => None,
            };
            let observed = format!(
                "{}, {with:?}, {} records, {record_order:?} {place:?}: {told}; asked for: {}",
                state.name(),
                off.records.len(),
                asked_while_loading(&off.world, off.device, mark)
            );
            let claim = required(
                TEST,
                &[],
                "api.md 3.1, 3.2, 5.2, 5.3, 8.3; format C.3 startup",
                "in whatever order the application gives back the records, and though it polls the core after each of \
                 them and answers what it asks for, each cpb_core_load_record returns CPB_STATUS_OK and the device \
                 then starts as the one it is without those polls: the same role, epoch, group state, boot count and \
                 records",
            );
            if record(&off.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What a command called while records were given back did, and what the device then started as.
struct AfterACommand {
    answer: cpb_status,
    /// What the core gave after the command and before the next record: store requests, events, signature
    /// requests and messages, in words.
    gave: Vec<String>,
    started: Result<Started, String>,
}

/// What `device` gave since `mark` beside log records.
fn given_since(world: &World, device: usize, mark: usize) -> Vec<String> {
    let participant = Participant::Device(device);
    let mut gave = Vec::new();
    if !world.stores_asked_since(participant, mark).is_empty() {
        gave.push(asked_while_loading(world, device, mark));
    }
    gave.extend(world.events_since(participant, mark).iter().map(|event| format!("{:?}", event.kind)));
    gave.extend(world.signature_requests_since(participant, mark).iter().map(|id| format!("signature request {id}")));
    gave.extend(world.sent_since(participant, mark).iter().map(|sent| format!("message {}", sent.id)));
    gave
}

/// The first `count` of the records `in_order` that `record_order` gives back, and the others.
fn split_at(in_order: Vec<RecordName>, record_order: RecordOrder, count: usize) -> (Vec<RecordName>, Vec<RecordName>) {
    let mut names = in_order;
    if record_order == RecordOrder::Reversed {
        names.reverse();
    }
    let others = names.split_off(count.min(names.len()));
    (names, others)
}

/// Whether the record of the device key is among `names`.
fn holds_the_key(names: &[RecordName]) -> bool {
    names.iter().any(|name| name.kind == DEVICE_KEY.0)
}

/// The device gets the first `count` of its records back, then `command` is called, then it gets the others and
/// starts.
fn starts_with_a_command_between(
    off: &mut Off,
    (record_order, count): (RecordOrder, usize),
    command: Command,
    given: &Arguments,
) -> Result<AfterACommand, Failure> {
    let (_, others) = split_at(off.records.names(), record_order, count);
    let mut answer = cpb_status::CPB_STATUS_OK;
    let mut gave = Vec::new();
    let started = starts_after(off, |world, device| {
        let first = world.prepare_device(device, Start { record_order, first_records: count, ..Start::default() })?;
        // What the records alone give rise to is not the work of the command.
        world.settle(Participant::Device(device))?;
        let mark = world.mark();
        answer = invoke(world, device, command, given)?.status;
        gave = given_since(world, device, mark);
        Ok(vec![first, world.give_back(device, &others)?])
    })?;
    Ok(AfterACommand { answer, gave, started })
}

/// After which of the records given back a command is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum After {
    /// Any number of them, none and all among them.
    AnyNumber,
    /// Any number that holds the record of the device key.
    TheDeviceKey,
}

/// Each device of `HOLDERS` gets some of its records back, as many as `after` says, then each of `commands` is
/// called, then it gets the others and starts. Gives what was not as the text says.
fn commands_before_the_start(test: &str, commands: &[Command], after: After) -> Result<Vec<String>, Failure> {
    let has_short_code = short_code_digits(life_cycle_suite()) > 0;
    let commands: Vec<Command> =
        commands.iter().copied().filter(|command| has_short_code || !command.needs_short_code()).collect();
    let mut failed = Vec::new();
    for (state, with) in HOLDERS {
        let mut off = off_after(test, state, with)?;
        let codes = donor(&mut off.world, test, life_cycle_suite())?;
        let given = arguments(&mut off.world, &off.subject, &codes)?;
        let plain = Start { record_order: RecordOrder::ByName, ..Start::default() };
        let expected = match starts(&mut off, plain)? {
            Ok(expected) => expected,
            Err(refused) => {
                failed.push(format!("{}, {with:?}: records given back without a command: {refused}", state.name()));
                continue;
            }
        };
        let names = off.records.names();
        let points = [RecordOrder::ByName, RecordOrder::Reversed]
            .into_iter()
            .flat_map(|order| (0..=names.len()).map(move |count| (order, count)))
            .filter(|(order, count)| {
                after == After::AnyNumber || holds_the_key(&split_at(names.clone(), *order, *count).0)
            });
        let runs: Vec<_> = points.flat_map(|point| commands.iter().map(move |command| (point, *command))).collect();
        for (point, command) in runs {
            let (order, count) = point;
            let came = starts_with_a_command_between(&mut off, point, command, &given);
            let (told, held) = match &came {
                Ok(AfterACommand { answer, gave, started: Ok(started) }) => {
                    let differs = started.differs_in(&expected);
                    let is_refused = *answer == cpb_status::CPB_STATUS_WRONG_STATE && gave.is_empty();
                    let is_lawful = if count > 0 { is_refused } else { *answer != cpb_status::CPB_STATUS_INTERNAL };
                    let told = format!(
                        "{answer:?} and gave {gave:?}; then role {:?}; it differs in {differs:?}",
                        started.role
                    );
                    (told, differs.is_empty() && is_lawful)
                }
                Ok(AfterACommand { answer, gave, started: Err(refused) }) => {
                    (format!("{answer:?} and gave {gave:?}; then {refused}"), false)
                }
                Err(failure) => (format!("{failure:?}"), false),
            };
            let observed = format!(
                "{}, {with:?}, after {count} of {} records, {order:?}, {} returned {told}",
                state.name(),
                off.records.len(),
                command.function()
            );
            let claim = required(
                test,
                &[],
                "api.md 3.1, 5.2, 5.3, A.1, A.4; format C.3 startup",
                "a command called before the core takes the records given back, with its first \
                 cpb_core_start_session or, on a host without a group state, its next cpb_core_handle_timeout, keeps \
                 no record from being given back: each cpb_core_load_record returns CPB_STATUS_OK and the device then \
                 starts as the one it is without that command: the same role, epoch, group state, boot count and \
                 records; once a record is given back, the command returns CPB_STATUS_WRONG_STATE and gives rise to \
                 no store request, event, signature request or message",
            );
            if record(&off.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    Ok(failed)
}

/// Each device of `HOLDERS` gets some of its records back or all of them, then a command for a new device is
/// called, then it gets the others and starts: it takes them all and is the device it is without that command.
/// Once a record is back, the core refuses the command and gives nothing.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_command_called_before_all_records_are_back_keeps_none_from_loading() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/record_orders.rs::a_command_called_before_all_records_are_back_keeps_none_from_loading";
    fail_if_any(TEST, SEED, &commands_before_the_start(TEST, &FOR_A_NEW_DEVICE, After::AnyNumber)?)
}

/// A device that got the record of its device key back makes no other key and takes none from outside before it
/// starts, whichever of its other records it got.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_device_key_is_made_or_taken_between_the_first_record_and_the_start() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/record_orders.rs::no_device_key_is_made_or_taken_between_the_first_record_and_the_start";
    fail_if_any(TEST, SEED, &commands_before_the_start(TEST, &GIVE_A_KEY, After::TheDeviceKey)?)
}

/// Whether a new device without a device key can hold the record `name`: its random seed and the registration of a
/// short code printed on it are written when it is made.
fn written_when_made(name: RecordName) -> bool {
    name.kind == BOOT_COUNT_AND_SEED.0 || name.kind == SHORT_CODE_REGISTRATION.0
}

/// The parts of the records `names` that lack the device key and hold a record that no device without a key holds:
/// each such record alone, and the last ones by their names, from two on.
fn parts_of_no_new_device(names: &[RecordName]) -> Vec<(RecordOrder, usize)> {
    const ALONE: usize = 1;
    let alone = names
        .iter()
        .enumerate()
        .filter(|(_, name)| name.kind != DEVICE_KEY.0 && !written_when_made(**name))
        .map(|(place, _)| (RecordOrder::First(place), ALONE));
    let last =
        (ALONE.saturating_add(1)..names.len()).map(|count| (RecordOrder::Reversed, count)).filter(|(order, count)| {
            let part = split_at(names.to_vec(), *order, *count).0;
            !holds_the_key(&part) && !part.into_iter().all(written_when_made)
        });
    alone.chain(last).collect()
}

/// A device got records back that no new device holds, and that of its device key is not among them. A call that
/// gives it a key takes the records, as a start does, and finds that they do not agree: it returns
/// `CPB_STATUS_INVALID_RECORD` and makes and takes no key, and no record can be given back after it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_call_for_a_device_key_refuses_records_of_no_new_device() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/record_orders.rs::a_call_for_a_device_key_refuses_records_of_no_new_device";
    const CALLS: [(Command, cpb_key_location); 2] = [
        (Command::GenerateDeviceKey, cpb_key_location::CPB_KEY_IN_LIBRARY),
        (Command::SetExternalDeviceKey, cpb_key_location::CPB_KEY_EXTERNAL),
    ];
    let mut failed = Vec::new();
    for (state, with) in HOLDERS {
        let mut off = off_after(TEST, state, with)?;
        let codes = donor(&mut off.world, TEST, life_cycle_suite())?;
        let given = arguments(&mut off.world, &off.subject, &codes)?;
        let Off { world, device, records, .. } = &mut off;
        let device = *device;
        let names = records.names();
        let Some(key) = names.iter().find(|name| name.kind == DEVICE_KEY.0).copied() else { continue };
        for (record_order, count) in parts_of_no_new_device(&names) {
            for (command, location) in CALLS {
                world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
                world.restore_records(device, records)?;
                world.devices.get_mut(device).ok_or("no such device")?.config.device_key_location = location;
                let start = Start { record_order, first_records: count, ..Start::default() };
                let prepared = world.prepare_device(device, start)?;
                step_ok(world, TEST, "api.md 3.1, 5.2", prepared)?;
                world.settle(Participant::Device(device))?;
                let mark = world.mark();
                let answer = invoke(world, device, command, &given)?.status;
                let gave = given_since(world, device, mark);
                let further = world.give_back(device, &[key])?.status;
                let claim = required(
                    TEST,
                    &[],
                    "api.md 3.1, 5.2, 5.4, A.4",
                    "with records given back that no new device holds, and not that of the device key, \
                     cpb_core_generate_device_key, or cpb_core_set_external_device_key where the key is held \
                     outside, returns CPB_STATUS_INVALID_RECORD and gives rise to no store request, event, signature \
                     request or message; cpb_core_load_record then returns CPB_STATUS_WRONG_STATE",
                );
                let observed = format!(
                    "{}, {with:?}, after {count} of {} records, {record_order:?}: {} returned {answer:?} and gave \
                     {gave:?}; the record of the key then {further:?}",
                    state.name(),
                    names.len(),
                    command.function()
                );
                let held = answer == cpb_status::CPB_STATUS_INVALID_RECORD
                    && gave.is_empty()
                    && further == cpb_status::CPB_STATUS_WRONG_STATE;
                if record(world, claim, &observed, held)? == Outcome::Failed {
                    failed.push(observed);
                }
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The parts of the records `names` after which the time is told: the device key with each other record, and the
/// first ones in the order of their names and in its reverse. None holds the record of the Group, without which no
/// device has a group.
fn parts_without_the_group(names: &[RecordName]) -> Vec<Vec<RecordName>> {
    let key = names.iter().copied().find(|name| name.kind == DEVICE_KEY.0);
    let others = names.iter().copied().filter(|name| name.kind != DEVICE_KEY.0);
    let with_the_key = others.filter_map(|other| key.map(|key| vec![key, other]));
    let first = [RecordOrder::ByName, RecordOrder::Reversed]
        .into_iter()
        .flat_map(|order| (1..names.len()).map(move |count| (order, count)))
        .map(|(order, count)| split_at(names.to_vec(), order, count).0);
    let parts: BTreeSet<Vec<RecordName>> = with_the_key.chain(first).collect();
    parts.into_iter().filter(|part| part.iter().all(|name| name.kind != GROUP.0)).collect()
}

/// The time is told while records are given back and that of the Group is not among them yet, as it is when a
/// platform calls back in the middle of a startup. The core takes nothing from the records that are there and asks
/// for nothing: above all it deletes none of them as left over. It takes the others and starts as the same device.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_time_told_between_records_deletes_none_and_ends_no_loading() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/record_orders.rs::the_time_told_between_records_deletes_none_and_ends_no_loading";
    let mut failed = Vec::new();
    for (state, with) in HOLDERS {
        let mut off = off_after(TEST, state, with)?;
        let plain = Start { record_order: RecordOrder::ByName, ..Start::default() };
        let expected = match starts(&mut off, plain)? {
            Ok(expected) => expected,
            Err(refused) => {
                failed.push(format!("{}, {with:?}: records given back without the time: {refused}", state.name()));
                continue;
            }
        };
        let names = off.records.names();
        for part in parts_without_the_group(&names) {
            let others: Vec<RecordName> = names.iter().copied().filter(|name| !part.contains(name)).collect();
            let mut asked = String::new();
            let came = starts_after(&mut off, |world, device| {
                let begun = world.prepare_device(device, Start { first_records: 0, ..Start::default() })?;
                let given = world.give_back(device, &part)?;
                let mark = world.mark();
                let told = world.tell_time(device, world.now)?;
                asked = asked_while_loading(world, device, mark);
                // The application did what the core asked for: the records are those of the device no more.
                let holder = world.devices.get(device).ok_or("no such device")?;
                if names.iter().any(|name| holder.store.get(*name).is_none()) {
                    return Err(Failure::from("a record is deleted"));
                }
                Ok(vec![begun, given, told, world.give_back(device, &others)?])
            });
            let (told, held) = match &came {
                Ok(Ok(started)) => {
                    let differs = started.differs_in(&expected);
                    (format!("role {:?}; it differs in {differs:?}", started.role), differs.is_empty())
                }
                Ok(Err(refused)) => (refused.clone(), false),
                Err(failure) => (format!("{failure:?}"), false),
            };
            let kinds: Vec<_> = part.iter().map(|name| (cpb_record_kind(name.kind), name.index)).collect();
            let observed = format!(
                "{}, {with:?}, the time told after {kinds:?} of {} records: asked for {asked}; then {told}",
                state.name(),
                names.len()
            );
            let claim = required(
                TEST,
                &[],
                "api.md 3.1, 5.2; format C.3 startup",
                "cpb_core_handle_timeout before the record of the Group is given back returns CPB_STATUS_OK and gives \
                 rise to no store request; each later cpb_core_load_record returns CPB_STATUS_OK, and the device then \
                 starts as the one it is without that call: the same role, epoch, group state, boot count and records",
            );
            let is_quiet = asked == NOTHING_ASKED;
            if record(&off.world, claim, &observed, held && is_quiet)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Gives back the records `names` one by one and tells the time after each, or only after the last if
/// `after_the_last_alone` says so. Gives the calls until one does not return `CPB_STATUS_OK`, and notes in `asked` what
/// the core asked to write or to delete before the last record.
fn load_telling_the_time(
    world: &mut World,
    device: usize,
    (names, after_the_last_alone): (&[RecordName], bool),
    asked: &mut Vec<String>,
) -> Result<Vec<Call>, Failure> {
    let mut calls = vec![world.prepare_device(device, Start { first_records: 0, ..Start::default() })?];
    for (place, name) in names.iter().enumerate() {
        let is_last = place.saturating_add(1) == names.len();
        let after = (cpb_record_kind(name.kind), name.index);
        if world.devices.get(device).ok_or("no such device")?.store.get(*name).is_none() {
            return Err(Failure::from(format!("the record {after:?} is deleted before it is given back; {asked:?}")));
        }
        let mark = world.mark();
        calls.push(world.give_back(device, &[*name])?);
        if is_last || !after_the_last_alone {
            calls.push(world.tell_time(device, world.now)?);
        }
        let while_loading = asked_while_loading(world, device, mark);
        if !is_last && while_loading != NOTHING_ASKED {
            asked.push(format!("{while_loading} after {after:?}"));
        }
        if calls.iter().any(|call| !call.is_ok()) {
            asked.push(format!("a call after {after:?} was refused"));
            break;
        }
    }
    Ok(calls)
}

/// The time is told after each record given back, that of the Group among them, in the order of the names of the
/// records and in its reverse. The core cannot know that more records come, and asks to write and to delete nothing
/// before the last of them: the evidence of a copied key, which only the host keeps beside the key reference, is not left
/// over because the records do not show yet that the device is the host. A host without a group state takes its records
/// when it is told the time (api.md 3.1), so it is told the time after the last of them alone.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_time_told_after_each_record_asks_for_nothing_and_changes_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/record_orders.rs::the_time_told_after_each_record_asks_for_nothing_and_changes_nothing";
    let mut failed = Vec::new();
    for (state, with) in HOLDERS {
        let mut off = off_after(TEST, state, with)?;
        let plain = Start { record_order: RecordOrder::ByName, ..Start::default() };
        let expected = match starts(&mut off, plain)? {
            Ok(expected) => expected,
            Err(refused) => {
                failed.push(format!("{}, {with:?}: records given back without the time: {refused}", state.name()));
                continue;
            }
        };
        // One of them becomes the host only once it takes the group state that the group owner approved on it.
        let after_the_last_alone = state == DeviceState::HostWithoutGroupState || expected.role == WITHOUT_GROUP_STATE;
        for record_order in [RecordOrder::ByName, RecordOrder::Reversed] {
            let (names, _) = split_at(off.records.names(), record_order, off.records.len());
            let mut asked = Vec::new();
            let came = starts_after(&mut off, |world, device| {
                load_telling_the_time(world, device, (&names, after_the_last_alone), &mut asked)
            });
            let (told, held) = match &came {
                Ok(Ok(started)) => {
                    let differs = started.differs_in(&expected);
                    (format!("role {:?}; it differs in {differs:?}", started.role), differs.is_empty())
                }
                Ok(Err(refused)) => (refused.clone(), false),
                Err(failure) => (format!("{failure:?}"), false),
            };
            let observed = format!(
                "{}, {with:?}, {} records, {record_order:?}, the time told after {}: asked for {asked:?}; then {told}",
                state.name(),
                names.len(),
                if after_the_last_alone { "the last" } else { "each" }
            );
            let claim = required(
                TEST,
                &[],
                "api.md 3.1, 5.2, A.3; format C.3 startup",
                "each cpb_core_load_record, and each cpb_core_handle_timeout called between two of them, returns \
                 CPB_STATUS_OK, and before the last record the core asks to write and to delete nothing; the device \
                 then starts as the one it is without those calls: the same role, epoch, group state, boot count and \
                 records",
            );
            if record(&off.world, claim, &observed, held && asked.is_empty())? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
