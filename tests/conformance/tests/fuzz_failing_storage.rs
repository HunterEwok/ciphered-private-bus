// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A fuzzer of schedules in which storage fails: a group of a host and two group members lives through random
//! steps, as in `fuzz_schedules.rs`, while the applications answer every store request, a write or a deletion of
//! any record, as chance has it: most are carried out at once, some fail with `CPB_STATUS_STORAGE_FAILED`, some
//! wait until a later step, and now and then all of a step fail. The power of a device fails at any moment,
//! also while requests wait, each of which is then lost or carried out (api.md 5.2), and after a request that
//! failed and before the core makes it again. Half of the requests that fail are carried out all the same, so that the
//! device starts again from a record of which its core was told that it is not written, or without one that it was
//! told is not deleted. Requests for one record are carried out in the order in which the
//! core made them; those for different records, in any order.
//!
//! The oracle of the bus model checks its properties after every step, and every call returns a status the text
//! gives it (`cpb_conformance::judge::a_group_with_failing_storage_admits`). Above all, a device whose
//! application did all that api.md 5.2 asks starts again from the records it holds: every call of the startup
//! returns `CPB_STATUS_OK`, but for a device that the group owner removed, which starts stopped. A core that makes
//! a request again at once each time it fails, and is never quiet, ends the schedule as well.
//!
//! A second fuzzer adds new devices to such schedules: they are bootstrapped with codes of the host, and the
//! group owner admits or refuses them while the records of their admission requests are written and deleted.
//! One of its steps makes what chance seldom does: the group owner decides on a request, the deletion of its
//! record fails, another new device arrives, and the host loses its power and starts from both records. The run
//! says in how many of its schedules a host did.
//! In both, a device also misses a group state with another name of the group and begins a session: the `HostLine` of
//! the host leaves out the names, so the device stores them when they come, while requests fail and wait. The devices
//! of the second fuzzer may miss the first one that names them, and lack their own name as well.
//! After its steps a request that the host reported holding, and that nobody decided, is still held, none is of
//! a device that the group state names, and the group owner admits all that wait.
//!
//! After the steps storage and the network fail no more and every device starts once more from its records:
//! then the group works as after a schedule of `fuzz_schedules.rs`. While the host changes, storage works on
//! every device, as it does while a new device is made or arrives beside the record of a decided request: what
//! waits is carried out first. The group moves to no more epochs than a host keeps for the members that fell behind (format 13.3).
//!
//! `CPB_FUZZ_INPUTS`, `CPB_FUZZ_SEED` and `CPB_FUZZ_SCHEDULE_SEED` mean what they mean for `fuzz_schedules.rs`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeSet;
use std::time::Instant;

use cpb_conformance::builds::share_out;
use cpb_conformance::fuzz::{self, Watchdog};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, Member, approve_held_devices_in_flight, group_with_members, new_device, settle_network,
    state_of, step, step_ok,
};
use cpb_conformance::judge::a_group_with_failing_storage_admits;
use cpb_conformance::manage::{Change, approve, approve_draft, last_group_copy, owner_goes_back_to, recovery_keys};
use cpb_conformance::observe::supported_suites;
use cpb_conformance::schedules::{
    approve_next_name, devices, epoch_of_copy, make_host, pick, powered, send_a_transfer, starts_beside_a_kept_record,
    suspend_or_cancel, tell_the_run, unlawful_calls, works_again,
};
use cpb_conformance::tally::{Stage, Tally, Weight};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::{Entry, Happening, StorePolicy};
use cpb_simulator::{Faults, NamePackets, Participant, Random, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_record_kind, cpb_role, cpb_status};

/// The seed of the runs of a group, unless `CPB_FUZZ_SEED` gives another; each schedule mixes in its number.
const SEED: u64 = 0x5354_4F52_4147_4531;
/// The same for the runs with new devices.
const SEED_WITH_NEW_DEVICES: u64 = 0x5354_4F52_4147_4532;
/// Steps of one schedule.
const SCHEDULE_STEPS: u64 = 100;
/// This many schedules in a row are of one cipher suite.
const SCHEDULES_OF_A_SUITE: u64 = 2;
/// The signatures of the group owner that one step takes, at most (`fuzz_schedules.rs`).
const OWNER_SIGNATURES_OF_A_STEP: u32 = 4;
/// Group members besides the host.
const MEMBERS: usize = 2;
/// One message in this many is lost.
const DROP_ONE_IN: u64 = 20;
/// One message in this many is delivered twice.
const DUPLICATE_ONE_IN: u64 = 20;
/// One store request in this many fails.
const FAILURE_ONE_IN: u64 = 8;
/// One store request in this many waits for a later step.
const WAIT_ONE_IN: u64 = 8;
/// One in this many of those that fail is carried out all the same.
const CARRIED_OUT_ONE_IN: u64 = 2;
/// In one step in this many every store request that is answered fails.
const STEP_OF_FAILURES_ONE_IN: u64 = 16;
/// `StorePolicy::failure_one_in` under which every request fails.
const EVERY_REQUEST: u64 = 1;
/// The last epoch of a schedule: from there a host still serves the members in the first one.
const LAST_EPOCH: u16 = 4;
/// The most new devices that single steps of a schedule bring.
const MOST_NEW_DEVICES: usize = 6;
/// The most new devices of a schedule: a step in which the record of a request stays has room for its own.
const MOST_NEW_DEVICES_IN_ALL: usize = MOST_NEW_DEVICES + DEVICES_OF_A_KEPT_RECORD;
/// The most new devices of a step in which the record of a request stays: the one decided on and a later one.
const DEVICES_OF_A_KEPT_RECORD: usize = 2;
/// The most messages delivered while a new device arrives without a loss.
const DELIVERIES_OF_AN_ARRIVAL: usize = 200;
/// The most messages delivered while a device does not hear of a group state, and again once it announced itself.
const DELIVERIES_OF_A_MISSED_STATE: usize = 50;
/// The group owner refuses one new device in this many and admits the others.
const REFUSE_ONE_IN: u64 = 2;
/// The display name that the group owner gives the group after a schedule.
const NAME_AFTER_THE_SCHEDULE: &[u8] = b"schedule, storage works";

/// One step of a schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    /// The network delivers, loses or repeats one message.
    Deliver,
    /// The application of a device answers some of the store requests that wait, oldest first.
    AnswerStores,
    /// A device opens a transfer to another and sends its data packets.
    Transfer,
    /// A device begins a new session.
    NewSession,
    /// A device loses its power and starts again.
    PowerFailure,
    /// The time moves to the next deadline of a device.
    NextDeadline,
    /// The host suspends a group member or cancels its suspension.
    Suspension,
    /// The group owner approves a next group state.
    NextGroupState,
    /// The same while one device hears of nobody; then it begins a new session and has time to catch up.
    MissedGroupState,
    /// The group owner moves the group to the recovery key.
    OwnerKeyUpdate,
    /// The group owner makes a group member the host with the group copy saved last.
    NewHost,
    /// The host issues a bootstrapping code, and a new device begins with it.
    NewDevice,
    /// The group owner admits or refuses a new device whose admission request the host holds.
    Decision,
    /// The same while the deletion of the record of a request fails; then another new device arrives, and the
    /// host loses its power and starts from the records of both.
    DecisionWhoseRecordStays,
}

impl Action {
    /// What the step is to the length of a schedule.
    const fn weight(self) -> Weight {
        match self {
            Self::Deliver | Self::AnswerStores => Weight::Delivers,
            _ => Weight::Acts,
        }
    }
}

/// The fuzzers of this file.
#[derive(Clone, Copy, Debug)]
struct Fuzzer {
    /// The name of its test.
    test: &'static str,
    /// The seed of its runs.
    seed: u64,
    /// Its steps, weighted.
    actions: &'static [Action],
}

/// The new devices of a schedule, beside the members of the group.
#[derive(Debug, Default)]
struct NewDevices {
    /// Each with the display name it proposes; none has a line yet.
    arrived: Vec<Member>,
    /// The key references of those that the group owner refused.
    refused: BTreeSet<Vec<u8>>,
    /// Where in the history the host of the group became the host: it holds no request from before.
    host_since: usize,
}

/// The steps with new devices, weighted.
const ACTIONS_WITH_NEW_DEVICES: [Action; 32] = [
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::AnswerStores,
    Action::AnswerStores,
    Action::AnswerStores,
    Action::NewDevice,
    Action::NewDevice,
    Action::NewDevice,
    Action::Decision,
    Action::Decision,
    Action::Decision,
    Action::DecisionWhoseRecordStays,
    Action::DecisionWhoseRecordStays,
    Action::PowerFailure,
    Action::PowerFailure,
    Action::PowerFailure,
    Action::Transfer,
    Action::Transfer,
    Action::NewSession,
    Action::MissedGroupState,
    Action::MissedGroupState,
    Action::NextGroupState,
    Action::OwnerKeyUpdate,
    Action::NewHost,
];

/// The steps of a group alone, weighted.
const ACTIONS: [Action; 25] = [
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::AnswerStores,
    Action::AnswerStores,
    Action::AnswerStores,
    Action::Transfer,
    Action::NewSession,
    Action::NewSession,
    Action::PowerFailure,
    Action::PowerFailure,
    Action::PowerFailure,
    Action::NextDeadline,
    Action::NextDeadline,
    Action::Suspension,
    Action::MissedGroupState,
    Action::MissedGroupState,
    Action::NextGroupState,
    Action::OwnerKeyUpdate,
    Action::NewHost,
];

/// The cipher suite of the schedule of `fuzzer` with the seed `seed`, which alone says it.
fn suite_of(fuzzer: Fuzzer, seed: u64, suites: &[cpb_cipher_suite]) -> Option<cpb_cipher_suite> {
    suites.get(fuzz::turn_of(0, fuzzer.seed ^ seed, SCHEDULES_OF_A_SUITE, suites.len())).copied()
}

/// The devices of the group and the new ones, each with its key reference: the host first.
fn all_devices(group: &Group, new: &NewDevices) -> Vec<(usize, Vec<u8>)> {
    let members = devices(group);
    let is_other = |device: &&Member| members.iter().all(|(member, _)| *member != device.device);
    let arrived = new.arrived.iter().filter(is_other).map(|device| (device.device, device.reference.clone()));
    members.iter().cloned().chain(arrived).collect()
}

/// The power of `device` fails and it starts again from the records it holds. One that had stopped starts stopped,
/// and one that holds the record of its removal by the group owner may: the oracle says whether that is still in
/// force (api.md 3.3, 7.4).
fn starts_again(world: &mut World, device: usize) -> Result<(), String> {
    let had_stopped = powered(world, device) && role_at(world, device)? == cpb_role::CPB_ROLE_STOPPED;
    world.lose_power(device)?;
    world.kept_at_deletion.retain(|(kept_by, _)| *kept_by != device);
    let records = world.devices.get(device).map(|holder| holder.store.names()).unwrap_or_default();
    let call = world.start_device(device, Start::default())?;
    let is_removed = records.iter().any(|name| name.kind == cpb_record_kind::CPB_RECORD_REMOVED.0);
    let is_lawful = match call.status {
        cpb_status::CPB_STATUS_OK => !had_stopped,
        cpb_status::CPB_STATUS_STOPPED => had_stopped || is_removed,
        _ => false,
    };
    if is_lawful {
        return Ok(());
    }
    let named: Vec<String> = records.iter().map(|name| format!("kind {} index {}", name.kind, name.index)).collect();
    Err(format!(
        "device {device} did not start from the records it holds (api.md 3.1, 5.2): {} returned {:?}; the records: {}",
        call.function,
        call.status,
        named.join(", ")
    ))
}

/// The application of `device` answers the oldest of the store requests that wait, at least one.
fn answer_the_oldest(world: &mut World, random: &mut Random, device: usize) -> Result<(), String> {
    let waiting: Vec<u32> = world
        .devices
        .get(device)
        .map(|holder| holder.store.pending().iter().map(|pending| pending.store_id).collect())
        .unwrap_or_default();
    if waiting.is_empty() {
        return Ok(());
    }
    let answered = pick(random, waiting.len()).saturating_add(1);
    let chosen: BTreeSet<u32> = waiting.into_iter().take(answered).collect();
    world.answer_picked_stores(device, |pending| chosen.contains(&pending.store_id))
}

/// The group owner updates the owner key on the host. An update that the host has not taken, or that it
/// dropped, is the same one again: the owner names the keys that follow the epoch the host is in (format 11.4).
fn update_owner_key(world: &mut World, group: &Group) -> Result<(), Failure> {
    let host = group.host.device;
    let epoch = state_of(world, host)?.epoch;
    if epoch >= LAST_EPOCH {
        return Ok(());
    }
    owner_goes_back_to(world, group, epoch)?;
    let (next, after) = recovery_keys(world, group)?;
    world.update_owner_key(host, &next, &after)?;
    Ok(())
}

/// The group owner makes `device` the host with the group copy saved last, going on from the epoch of the copy
/// (format 11.6). What waits in the storage of the devices is carried out first, and it begins a session, so that
/// its random seed is stored. The admission requests of the former host do not pass to it.
fn change_host(
    world: &mut World,
    test: &str,
    (group, new): (&mut Group, &mut NewDevices),
    device: usize,
) -> Result<(), Failure> {
    let policy = storage_works(world)?;
    // What waited may be a later group copy, and the host then takes the update that made it: the copy saved
    // last and its epoch are read only now.
    let copy = last_group_copy(world, group)?;
    let epoch = epoch_of_copy(&copy, group.suite).ok_or("the group copy is shorter than its recovery key proof")?;
    if epoch < LAST_EPOCH {
        owner_goes_back_to(world, group, epoch)?;
        world.start_session(device)?;
        make_host(world, test, group, device)?;
        if group.host.device == device {
            new.host_since = world.mark();
        }
    }
    world.store_policy = policy;
    Ok(())
}

/// The applications of all devices carry out what waits, oldest first, and from then on every request at once;
/// gives how they answered before.
fn storage_works(world: &mut World) -> Result<StorePolicy, String> {
    let policy = std::mem::take(&mut world.store_policy);
    for device in (0..world.devices.len()).filter(|device| powered(world, *device)).collect::<Vec<_>>() {
        world.answer_held_stores(device)?;
    }
    Ok(policy)
}

/// A new device is made, and begins bootstrapping with a code that the host issues, if it does: a host that
/// has no random seed stored, or no place for a code, issues none.
fn begin_with_a_code(world: &mut World, test: &str, group: &Group, new: &mut NewDevices) -> Result<(), Failure> {
    let name = format!("new device {}", new.arrived.len());
    let policy = std::mem::take(&mut world.store_policy);
    let device = new_device(world, test, &name, group.suite)?;
    world.store_policy = policy;
    let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
    new.arrived.push(Member { device, key, reference, line: 0, name: name.clone().into_bytes() });
    let (issued, code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
    if issued.is_ok() {
        world.start_bootstrapping(device, &code.code, name.as_bytes())?;
    }
    Ok(())
}

/// A new device begins with a code of the host and is bootstrapped, while storage works and the network loses
/// nothing: the host then holds its admission request, unless it can hold no more.
fn arrives(world: &mut World, test: &str, group: &Group, new: &mut NewDevices) -> Result<(), Failure> {
    let policy = storage_works(world)?;
    let faults = std::mem::take(&mut world.faults);
    begin_with_a_code(world, test, group, new)?;
    world.run_messages(DELIVERIES_OF_AN_ARRIVAL)?;
    world.store_policy = policy;
    world.faults = faults;
    Ok(())
}

/// The group owner decides on an admission request, that of a new device if the host holds none, and the
/// deletion of its record fails. Then another new device arrives, and the host loses its power and starts from
/// the records it holds, the one of the request decided on among them (api.md 5.2).
fn decide_and_the_record_stays(
    world: &mut World,
    random: &mut Random,
    test: &str,
    (group, new): (&Group, &mut NewDevices),
) -> Result<(), String> {
    let told = |failure: Failure| format!("{failure:?}");
    if new.arrived.len().saturating_add(DEVICES_OF_A_KEPT_RECORD) > MOST_NEW_DEVICES_IN_ALL {
        return Ok(());
    }
    let host = group.host.device;
    let (_, requests) = world.admission_requests(host)?;
    if requests.is_empty() {
        arrives(world, test, group, new).map_err(told)?;
    }
    world.kept_at_deletion.push((host, cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST));
    decide(world, random, group, new)?;
    arrives(world, test, group, new).map_err(told)?;
    starts_again(world, host)
}

/// The group owner refuses or admits one of the new devices whose admission requests the host holds. While what
/// it approved before is not taken, the host refuses the draft, or to drop a device named in it (api.md 8.3).
fn decide(world: &mut World, random: &mut Random, group: &Group, new: &mut NewDevices) -> Result<(), String> {
    let host = group.host.device;
    let (_, requests) = world.admission_requests(host)?;
    let Some(request) = requests.get(pick(random, requests.len().max(1))) else {
        return Ok(());
    };
    let decided = if random.chance(1, REFUSE_ONE_IN) {
        let dropped = world.drop_admission_request(host, &request.code_number)?;
        if dropped.is_ok() {
            new.refused.insert(request.device.clone());
        }
        dropped
    } else {
        let begun = world.draft_begin(host)?;
        if !begun.is_ok() {
            return Ok(());
        }
        let (added, _) = world.draft_add_member(host, Some(&request.code_number), &request.proposed_display_name)?;
        if added.is_ok() {
            approve_draft(world, group, host).map_err(|failure| format!("{failure:?}"))?;
        }
        added
    };
    let may_wait =
        decided.function == "cpb_core_drop_admission_request" && decided.status == cpb_status::CPB_STATUS_WRONG_STATE;
    if decided.is_ok() || may_wait {
        return Ok(());
    }
    Err(format!(
        "the host gives an admission request, and {} with its code number returned {:?} (api.md 8.3, format 8.5)",
        decided.function, decided.status
    ))
}

fn role_at(world: &mut World, device: usize) -> Result<cpb_role, String> {
    Ok(world.devices.get_mut(device).ok_or("no such device")?.state()?.role)
}

/// Whether `device` has power and is a group member or the host.
fn is_in_a_group(world: &mut World, device: usize) -> Result<bool, String> {
    const ROLES: [cpb_role; 2] = [cpb_role::CPB_ROLE_MEMBER, cpb_role::CPB_ROLE_HOST];
    Ok(powered(world, device) && ROLES.contains(&role_at(world, device)?))
}

/// The group owner approves a next group state while `device` hears of nobody; it then begins a new session, and the
/// host brings it that group state with a `HostLine`, without the display names, which follow unless they are lost.
/// Neither it nor the host waits for them to begin a transfer.
fn misses_a_group_state(world: &mut World, group: &Group, device: usize, round: u64) -> Result<(), Failure> {
    let participant = Participant::Device(device);
    world.isolated.push(participant);
    approve_next_name(world, group, group.host.device, round)?;
    world.run_messages(DELIVERIES_OF_A_MISSED_STATE)?;
    world.isolated.retain(|isolated| *isolated != participant);
    world.start_session(device)?;
    world.run_messages(DELIVERIES_OF_A_MISSED_STATE)?;
    let reference = world.key_reference_of(device)?;
    for (sender, receiver) in [(device, &group.host.reference), (group.host.device, &reference)] {
        if is_in_a_group(world, sender)? {
            send_a_transfer(world, sender, receiver)?;
        }
    }
    world.run_messages(DELIVERIES_OF_A_MISSED_STATE)?;
    Ok(())
}

/// Takes one step; the statuses of the calls are judged from the history afterwards.
fn take(
    world: &mut World,
    random: &mut Random,
    test: &str,
    (group, new): (&mut Group, &mut NewDevices),
    (action, round): (Action, u64),
) -> Result<(), String> {
    let told = |failure: Failure| format!("{failure:?}");
    let members = devices(group);
    let host = group.host.device;
    let all = all_devices(group, new);
    let (device, _) = all.get(pick(random, all.len())).cloned().ok_or("no device")?;
    let is_member = members.iter().any(|(member, _)| *member == device);
    let (other, other_reference) = members.get(pick(random, members.len())).cloned().ok_or("no device")?;
    match action {
        Action::Deliver => {
            world.step()?;
        }
        Action::AnswerStores => answer_the_oldest(world, random, device)?,
        // A device that no group state names yet is no sender.
        Action::Transfer if is_in_a_group(world, device)? => {
            let (receiver, reference) = all.get(pick(random, all.len())).cloned().ok_or("no device")?;
            if receiver != device {
                send_a_transfer(world, device, &reference)?;
            }
        }
        Action::NewSession => {
            world.start_session(device)?;
        }
        Action::PowerFailure => starts_again(world, device)?,
        Action::NextDeadline => {
            world.advance_to_next_deadline()?;
        }
        Action::Suspension if other != host => suspend_or_cancel(world, random, host, &other_reference)?,
        Action::NextGroupState => approve_next_name(world, group, host, round).map_err(told)?,
        Action::MissedGroupState if device != host => {
            misses_a_group_state(world, group, device, round).map_err(told)?;
        }
        Action::OwnerKeyUpdate => update_owner_key(world, group).map_err(told)?,
        Action::NewHost if is_member && device != host => {
            change_host(world, test, (group, new), device).map_err(told)?;
        }
        Action::NewDevice if new.arrived.len() < MOST_NEW_DEVICES => {
            begin_with_a_code(world, test, group, new).map_err(told)?;
        }
        Action::Decision => decide(world, random, group, new)?,
        Action::DecisionWhoseRecordStays => decide_and_the_record_stays(world, random, test, (group, new))?,
        _ => {}
    }
    world.observe()
}

/// The key references of the new devices whose admission requests the host reported holding.
fn requests_reported(world: &World, host: usize, since: usize) -> BTreeSet<Vec<u8>> {
    world
        .events_since(Participant::Device(host), since)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD)
        .filter_map(|event| match &event.detail {
            EventDetail::Bootstrapping { device, .. } => Some(device.clone()),
            _ => None,
        })
        .collect()
}

/// Where the host started from its records last.
fn last_start_of(world: &World, host: usize) -> usize {
    let is_a_start = |entry: &Entry| {
        entry.participant == Participant::Device(host) && matches!(entry.happening, Happening::RecordsHeld(_))
    };
    world.history.iter().rposition(is_a_start).unwrap_or(0)
}

/// After every device started again: the host holds an admission request for each record of one that its application
/// has, also of a device that the group owner refused before its record was deleted, and has reported each of them
/// since; it holds none of a device that its group state names, and has lost none that it reported before and nobody
/// decided. The group owner admits all of them. The new devices that the group state names are group members from here
/// on.
fn admits_all_that_wait(world: &mut World, test: &str, group: &mut Group, new: &NewDevices) -> Result<(), Failure> {
    let host = group.host.device;
    let begun = world.draft_begin(host)?;
    step_ok(world, test, "api.md 8.3", begun)?;
    let mut named = Vec::new();
    for device in &new.arrived {
        let (found, line) = world.draft_find_member(host, &device.reference)?;
        if found.is_ok() {
            named.push(Member { line, ..device.clone() });
        }
    }
    let (_, requests) = world.admission_requests(host)?;
    let is_named = |reference: &[u8]| named.iter().any(|member| member.reference == reference);
    let held: Vec<&[u8]> = requests.iter().map(|request| request.device.as_slice()).collect();
    let of_members = held.iter().filter(|reference| is_named(reference)).count();
    let is_lost = |reference: &&Vec<u8>| {
        !new.refused.contains(*reference) && !is_named(reference) && !held.contains(&reference.as_slice())
    };
    let lost = requests_reported(world, host, new.host_since).iter().filter(is_lost).count();
    let told = requests_reported(world, host, last_start_of(world, host));
    let untold = held.iter().filter(|reference| !told.contains(**reference)).count();
    let records = world.devices.get(host).map_or(0, |holder| {
        let is_a_request = |name: &RecordName| name.kind == cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST.0;
        holder.store.records().filter(|(name, _)| is_a_request(name)).count()
    });
    step(
        world,
        test,
        "api.md 5.2, 7.2, 8.3; format 8.5, 11.3",
        "a host that starts from its records holds an admission request for each record of one, and reports each with \
         CPB_EVENT_ADMISSION_REQUEST_HELD; among them is every one it reported before that the group owner has not \
         decided on, and none is of a device that its group state names",
        &format!(
            "{} requests held, {records} records of requests; of devices that the group state names {of_members}; not \
             reported since the start {untold}; reported before, not decided and not held {lost}",
            held.len()
        ),
        (of_members, lost, untold, records) == (0, 0, 0, held.len()),
    )?;
    group.members.extend(named);
    if !requests.is_empty() {
        approve_held_devices_in_flight(world, test, group)?;
        settle_network(world, test)?;
    }
    Ok(())
}

/// Storage and the network fail no more, and every device starts once more from the records it holds: the
/// group works again.
fn recovers(world: &mut World, test: &str, group: &mut Group, new: &NewDevices) -> Result<(), Failure> {
    world.kept_at_deletion.clear();
    world.store_policy = StorePolicy::default();
    world.faults = Faults::default();
    for (device, _) in all_devices(group, new) {
        starts_again(world, device)?;
        settle_network(world, test)?;
    }
    if !new.arrived.is_empty() {
        admits_all_that_wait(world, test, group, new)?;
    }
    approve(world, test, group, &[Change::GroupName(NAME_AFTER_THE_SCHEDULE)])?;
    works_again(world, test, group)
}

/// What one schedule gave.
#[derive(Debug)]
struct Played {
    /// What it found.
    found: Vec<String>,
    /// Whether a host started from the record of a request decided on and that of a later one.
    has_a_kept_record: bool,
}

/// Plays the schedule with the seed `seed`; its account goes into the results if it was asked for alone.
fn play(
    fuzzer: Fuzzer,
    (seed, is_asked): (u64, bool),
    watchdog: &Watchdog,
    tally: &mut Tally,
) -> Result<Played, Failure> {
    const SECTION: &str = "api.md 3.1, 5.2, 9.1; models/bus/bus.pyv";
    let test = fuzzer.test;
    let suite = suite_of(fuzzer, seed, &supported_suites()).ok_or("no cipher suite has the schedule")?;
    let schedule = format!("{}={seed}: schedule in suite 0x{:04X}", fuzz::SCHEDULE_SEED_VARIABLE, suite.0);
    let mut began = Instant::now();
    let mut world = World::new(seed);
    share_out(&mut world, suite)?;
    let mut group = group_with_members(&mut world, test, suite, MEMBERS)?;
    let mut random = Random::new(world.seed);
    let names = NamePackets::chosen(&mut random);
    world.faults = Faults { drop_one_in: DROP_ONE_IN, duplicate_one_in: DUPLICATE_ONE_IN, reorder: true, names };
    world.store_policy.wait_one_in = WAIT_ONE_IN;
    world.store_policy.carried_out_one_in = CARRIED_OUT_ONE_IN;
    let mark = world.mark();
    let mut new = NewDevices { host_since: mark, ..NewDevices::default() };
    let mut steps = Vec::new();
    let mut found = Vec::new();
    tally.life_begins(&mut world);
    tally.spent(Stage::Beginning, &mut began);
    for round in 0..SCHEDULE_STEPS {
        let action = fuzzer.actions.get(pick(&mut random, fuzzer.actions.len())).copied().unwrap_or(Action::Deliver);
        let all_fail = random.chance(1, STEP_OF_FAILURES_ONE_IN);
        world.store_policy.failure_one_in = if all_fail { EVERY_REQUEST } else { FAILURE_ONE_IN };
        let label = format!("{schedule}, step {round} ({action:?})");
        steps.push((world.mark(), label.clone()));
        watchdog.begin(watchdog.too_long(test, SECTION, world.seed, &label));
        let before = tally.before(&world);
        let outcome = take(&mut world, &mut random, test, (&mut group, &mut new), (action, round));
        watchdog.end();
        tally.moved((&format!("{action:?}"), action.weight()), before, &world, |device| group.role_of(device));
        if let Err(error) = outcome {
            found.push(format!("{label}: {error}"));
            break;
        }
    }
    tally.spent(Stage::Moves, &mut began);
    let unlawful = unlawful_calls(&world, mark, a_group_with_failing_storage_admits);
    if !unlawful.is_empty() {
        found.push(format!("{schedule}: calls that returned a status not given to them: {unlawful:?}"));
    }
    steps.push((world.mark(), format!("{schedule}, after its steps")));
    if world.violations().is_empty() && found.is_empty() {
        if let Err(failure) = recovers(&mut world, test, &mut group, &new) {
            found.push(format!("{schedule}, after its steps, with storage that works: {failure:?}"));
        }
    }
    tally.spent(Stage::End, &mut began);
    let answers = (0..world.devices.len()).fold((0_usize, 0_usize), |(made, failed), device| {
        let answers = world.writes_since(Participant::Device(device), mark);
        let carried_out = answers.iter().filter(|written| **written).count();
        (carried_out.saturating_add(made), answers.len().saturating_sub(carried_out).saturating_add(failed))
    });
    let kept = starts_beside_a_kept_record(&world, mark, cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST);
    let claim = Claim {
        test,
        requirements: &[],
        section: SECTION,
        expected: "a group whose applications carry out, fail or delay each write and deletion, and whose devices lose \
                   their power at any moment, keeps the properties of the bus model; every device starts from the \
                   records it holds with CPB_STATUS_OK, every call returns a status the text gives it, no core makes \
                   failed requests again without end, and the group works once storage does",
        strength: Strength::Required,
    };
    let observed = format!(
        "{schedule}: {} steps; new devices {}; starts from the record of a request decided on and that of a later \
         one {kept}; store requests carried out {}, failed {}; findings: {found:?}",
        steps.len(),
        new.arrived.len(),
        answers.0,
        answers.1
    );
    record(&world, claim, &observed, found.is_empty())?;
    if found.is_empty() {
        steps.push((world.mark(), format!("{schedule}, at rest")));
        if let Err(failure) = world.end() {
            found.push(format!("{schedule}, at rest: {failure}"));
        }
    }
    tally.spent(Stage::Checks, &mut began);
    tally.life_ends(None, !found.is_empty());
    if is_asked && !found.is_empty() {
        found.push(tell_the_run(&mut world, test, &all_devices(&group, &new), &steps)?);
    }
    Ok(Played { found, has_a_kept_record: kept > 0 })
}

/// Plays the schedules of a run of `fuzzer`.
fn run(fuzzer: Fuzzer) -> Result<(), Failure> {
    let test = fuzzer.test;
    if supported_suites().is_empty() {
        return Err(Failure::from(format!("{test}: the library supports no cipher suite (format 4.11)")));
    }
    let watchdog = Watchdog::start_for(OWNER_SIGNATURES_OF_A_STEP);
    let run_seed = fuzz::run_seed(fuzzer.seed)?;
    let asked = fuzz::schedule_seed_asked()?;
    let schedules: Vec<u64> = match asked {
        Some(seed) => vec![seed],
        None => (0..fuzz::inputs().div_ceil(SCHEDULE_STEPS).max(1)).map(|schedule| run_seed ^ schedule).collect(),
    };
    let all_steps = u64::try_from(schedules.len()).unwrap_or(u64::MAX).saturating_mul(SCHEDULE_STEPS);
    let count = schedules.len();
    let mut failed = Vec::new();
    let mut with_a_kept_record = 0_usize;
    let mut tally = Tally::begin(test)?;
    for (played, seed) in (1_u64..).zip(schedules) {
        let schedule = play(fuzzer, (seed, asked.is_some()), &watchdog, &mut tally)?;
        failed.extend(schedule.found);
        with_a_kept_record = with_a_kept_record.saturating_add(usize::from(schedule.has_a_kept_record));
        fuzz::progress(test, played.saturating_mul(SCHEDULE_STEPS), all_steps);
    }
    fail_if_any(test, run_seed, &failed).map_err(|failure| {
        Failure::from(format!(
            "{failure:?}\nin {with_a_kept_record} of {count} schedules a host started from the record of an admission \
             request decided on and that of a later one"
        ))
    })
}

/// Random schedules of a group whose storage fails and waits as chance has it: every device starts again from
/// the records it holds, the oracle of the bus model holds after every step, every call returns a status the
/// text gives it, and the group works again once storage and the network do.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_schedules_with_failing_storage() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_failing_storage.rs::fuzz_schedules_with_failing_storage";
    run(Fuzzer { test: TEST, seed: SEED, actions: &ACTIONS })
}

/// The same with new devices that the group owner admits or refuses: what becomes of an admission request, its
/// record written or not, deleted or not, keeps no host from starting again, no request that waits is lost,
/// and every device that the group owner admits gets into the group (api.md 5.2, 8.3; format 8.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_new_devices_with_failing_storage() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_failing_storage.rs::fuzz_new_devices_with_failing_storage";
    run(Fuzzer { test: TEST, seed: SEED_WITH_NEW_DEVICES, actions: &ACTIONS_WITH_NEW_DEVICES })
}
