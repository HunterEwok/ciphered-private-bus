// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The application gives the records back in any order (api.md 3.1, step 3) and may poll the core after each
//! of them, as after every input (api.md 3.2): in each role a device takes them all and is, once it has
//! started, the device it is when the records come in the order of their names and nothing is polled between
//! them.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeMap;

use cpb_conformance::group::{application_data_hash_of, draft_first_state, state_of, step, step_ok};
use cpb_conformance::manage::{approve_draft, give_group_copy, last_group_copy, update_owner_key_on};
use cpb_conformance::observe::{asks_to_store, required};
use cpb_conformance::states::{DeviceState, reach};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::commands::{ShownGroupState, ShownLine};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, RecordName, RecordStore};
use cpb_simulator::{Participant, RecordOrder, Start, World};
use cpb_sys::{cpb_group_state_source, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x414e_594f_5244_4552;

const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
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
}

/// The devices whose records are given back.
const HOLDERS: [(DeviceState, With); 13] = [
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
    (DeviceState::Stopped, With::Nothing),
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
    device: usize,
    records: RecordStore,
}

/// Brings a device into `state`, lets it take what `with` says and takes its power away.
fn off_after(test: &str, state: DeviceState, with: With) -> Result<Off, Failure> {
    let mut world = World::new(SEED);
    let subject = reach(&mut world, test, state, life_cycle_suite())?;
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
    Ok(Off { world, device, records })
}

/// The device starts from its records, given back as `start` says, and nobody hears what it sends; the
/// application saves a group copy only after the core was told the time (api.md 8.3). Gives the first call that
/// did not return `CPB_STATUS_OK`, or what the device then is.
fn starts(off: &mut Off, start: Start) -> Result<Result<Started, String>, Failure> {
    let Off { world, device, records } = off;
    let device = *device;
    world.left_unconfirmed.clear();
    world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
    world.restore_records(device, records)?;
    world.left_unconfirmed.push((device, GROUP_COPY));
    let mut calls = vec![world.prepare_device(device, start)?];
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

/// What the device asked to write and to delete while its records were given back, by the kinds and the
/// indexes, for a result line.
fn asked_while_loading(world: &World, device: usize, mark: usize) -> String {
    let asked: Vec<String> = world
        .stores_asked_since(Participant::Device(device), mark)
        .into_iter()
        .map(|(name, writes)| format!("{} {:?} [{}]", if writes { "write" } else { "delete" }, name.kind, name.index))
        .collect();
    if asked.is_empty() { "nothing".to_owned() } else { asked.join(", ") }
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
