// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A fuzzer of schedules: a group of a host and two group members lives through random steps
//! (deliveries in any order, lost and repeated messages, transfers, new sessions, power failures,
//! jumps to the next deadline, suspensions, next group states, owner key updates, group copies and
//! new hosts), each chosen by the seed of the schedule. The oracle of the bus model (`cpb_conformance::oracle`) checks its
//! properties after every step; the simulator checks the rules of the interface; every call, those
//! of a restart after a power failure among them, returns a status the text gives it in a running
//! group (`cpb_conformance::judge::a_running_group_admits`); and no step takes longer than the time
//! limit of the run (`CPB_FUZZ_INPUT_SECONDS`, 5 unless set).
//!
//! While messages are lost, the group need not get anywhere. After the steps the network loses
//! nothing, the group owner approves a group state if the epoch has none yet, and every device begins a
//! session: then every group member is ready in the epoch and the group state of the host, and a transfer
//! passes between two of them.
//!
//! No host sends a `HostLine` that brings a group state of an epoch before that of the session it holds of the
//! device the message goes to.
//!
//! A run gives `CPB_FUZZ_INPUTS` steps, 200 unless set, in schedules of `SCHEDULE_STEPS`, and those of
//! `KEPT_SCHEDULES` besides. The schedules go to the cipher suites of the library in turns; a short run without
//! `CPB_FUZZ_SEED`, which gives other schedules, stays in the first. The seed of a schedule says its suite.
//! With `CPB_FUZZ_SCHEDULE_SEED` set to the seed of a result line it plays that schedule alone, and a schedule
//! that fails then adds the account of its run (`cpb_conformance::account`).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::HashMap;

use cpb_conformance::account::account;
use cpb_conformance::fuzz::{self, Watchdog};
use cpb_conformance::group::{
    Group, begin_member_sessions, event_kinds, group_with_members, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::judge::{Lengths, a_running_group_admits, group_state_brought};
use cpb_conformance::manage::{
    Change, FormerHost, GROUP_COPY_PART, approve, approve_on_new_host, last_group_copy, next_owner_keys, owner_moved,
    update_owner_key_on,
};
use cpb_conformance::observe::{announced_epoch, announced_session, suite_lengths, supported_suites};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::world::Happening;
use cpb_simulator::{Envelope, Faults, Participant, Random, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_role, cpb_status};

/// The seed of every run in this file, unless `CPB_FUZZ_SEED` gives another; each schedule mixes in its number.
const SEED: u64 = 0x5343_4845_4455_4C45;
/// Steps of one schedule.
const SCHEDULE_STEPS: u64 = 100;
/// This many schedules in a row are of one cipher suite.
const SCHEDULES_OF_A_SUITE: u64 = 2;
/// The signatures of the group owner that one step takes, at most: two for an owner key update, that of the update
/// and that of the next owner key proof, and one for the group state after it (format 6.5, 6.9, 11.6). Each may
/// take the time limit of a call.
const OWNER_SIGNATURES_OF_A_STEP: u32 = 3;
/// The schedules of `SEED` that every run plays, in the first cipher suite, however few steps it is asked for. In schedule 7 a group member comes
/// into the epoch of the host with a group state of an earlier epoch, whose number is that of the host's.
const KEPT_SCHEDULES: [u64; 1] = [7];
/// Group members besides the host.
const MEMBERS: usize = 2;
/// One message in this many is lost.
const DROP_ONE_IN: u64 = 20;
/// One message in this many is delivered twice.
const DUPLICATE_ONE_IN: u64 = 20;
/// The data packets of a transfer of a schedule.
const TRANSFER_LENGTH: u32 = 2;
/// The application protocol of these transfers.
const TRANSFER_PROTOCOL: u16 = 7;
/// The payload of each data packet.
const PAYLOAD: &[u8] = b"schedule";
/// The number of the first data packet (format 9.5).
const FIRST_DATA_PACKET: u32 = 1;
/// The display names a next group state gives the group, in turn.
const GROUP_NAMES: [&[u8]; 2] = [b"schedule, even state", b"schedule, odd state"];
/// The display name in the group state that the group owner approves after a schedule that left the epoch
/// without one.
const FIRST_NAME_OF_THE_EPOCH: &[u8] = b"schedule, new epoch";
/// A suspension step suspends one time in this many and cancels a suspension otherwise.
const SUSPEND_ONE_IN: u64 = 2;

/// One step of a schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    /// The network delivers, loses or repeats one message.
    Deliver,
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
    /// The group owner moves the group to the next owner key.
    OwnerKeyUpdate,
    /// A group member takes the group copy saved last, and nothing follows on it.
    GroupCopy,
    /// The group owner makes a group member the host with the group copy saved last.
    NewHost,
}

/// The steps, weighted: most steps deliver.
const ACTIONS: [Action; 18] = [
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Deliver,
    Action::Transfer,
    Action::Transfer,
    Action::NewSession,
    Action::PowerFailure,
    Action::NextDeadline,
    Action::Suspension,
    Action::NextGroupState,
    Action::OwnerKeyUpdate,
    Action::GroupCopy,
    Action::NewHost,
];

/// The cipher suite of the schedule with the seed `seed`: the seed alone says it, so that it repeats the
/// schedule. The first schedules of `SEED` and those kept are of the first suite the library supports.
fn suite_of(seed: u64, suites: &[cpb_cipher_suite]) -> Option<cpb_cipher_suite> {
    let schedule = SEED ^ seed;
    let is_kept = KEPT_SCHEDULES.contains(&schedule);
    let place = if is_kept { 0 } else { fuzz::turn_of(0, schedule, SCHEDULES_OF_A_SUITE, suites.len()) };
    suites.get(place).copied()
}

/// One of `count` things, at random.
fn pick(random: &mut Random, count: usize) -> usize {
    usize::try_from(random.below(u64::try_from(count).unwrap_or(1))).unwrap_or(0)
}

/// The devices of the group: the host first.
fn devices(group: &Group) -> Vec<(usize, Vec<u8>)> {
    std::iter::once(&group.host).chain(&group.members).map(|member| (member.device, member.reference.clone())).collect()
}

/// Whether a device has power.
fn powered(world: &World, device: usize) -> bool {
    world.devices.get(device).is_some_and(cpb_simulator::Device::is_powered)
}

/// The group owner gives the group member `device` the group copy saved last with the public next owner
/// key; gives whether the device took it. It does so unless it still holds
/// itself the host: a former host that has not yet learned of the new one (api.md 8.5).
fn give_last_copy(world: &mut World, group: &Group, device: usize) -> Result<bool, Failure> {
    let role = state_of(world, device)?.role;
    let copy = last_group_copy(world, group)?;
    let (next, _) = next_owner_keys(world, group)?;
    let status = world.take_group_copy(device, &copy, GROUP_COPY_PART, &next)?.status;
    let wanted =
        if role == cpb_role::CPB_ROLE_HOST { cpb_status::CPB_STATUS_WRONG_STATE } else { cpb_status::CPB_STATUS_OK };
    if status != wanted {
        let error = format!(
            "the group copy saved last, given to device {device} with the role {role:?}: \
             cpb_core_take_group_copy returned {status:?}, not {wanted:?} (api.md 8.5)"
        );
        return Err(Failure::from(error));
    }
    Ok(status == cpb_status::CPB_STATUS_OK)
}

/// The group owner makes the group member `device` the host with the group copy saved last (format
/// 11.6), if the device takes the copy.
fn make_host(world: &mut World, test: &str, group: &mut Group, device: usize) -> Result<(), Failure> {
    let member = group.members.iter().find(|member| member.device == device).cloned();
    let new_host = member.ok_or("the device is no group member")?;
    if give_last_copy(world, group, device)? {
        update_owner_key_on(world, test, group, device)?;
        approve_on_new_host(world, test, group, &new_host, FormerHost::Stays)?;
    }
    Ok(())
}

/// Takes one step; the statuses of the calls are judged from the history afterwards.
fn take(
    world: &mut World,
    random: &mut Random,
    (test, group): (&str, &mut Group),
    action: Action,
    round: u64,
) -> Result<(), String> {
    let members = devices(group);
    let (device, _) = members.get(pick(random, members.len())).cloned().ok_or("no device")?;
    let (other, other_reference) = members.get(pick(random, members.len())).cloned().ok_or("no device")?;
    match action {
        Action::Deliver => {
            world.step()?;
        }
        Action::Transfer if device != other && powered(world, device) => {
            let (call, transfer) = world.open_transfer(device, &other_reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
            if call.is_ok() {
                for packet in FIRST_DATA_PACKET..=TRANSFER_LENGTH {
                    world.send_data(device, &other_reference, transfer, packet, packet == TRANSFER_LENGTH, PAYLOAD)?;
                }
            }
        }
        Action::NewSession if powered(world, device) => {
            world.start_session(device)?;
        }
        Action::PowerFailure if powered(world, device) => {
            world.lose_power(device)?;
            world.start_device(device, Start::default())?;
        }
        Action::NextDeadline => {
            world.advance_to_next_deadline()?;
            world.observe()?;
        }
        Action::Suspension if powered(world, group.host.device) && other != group.host.device => {
            if random.chance(1, SUSPEND_ONE_IN) {
                world.suspend_member(group.host.device, &other_reference)?;
            } else {
                world.cancel_suspension(group.host.device, &other_reference)?;
            }
        }
        Action::NextGroupState => {
            let turn = round % u64::try_from(GROUP_NAMES.len()).unwrap_or(1);
            let name = GROUP_NAMES.get(usize::try_from(turn).unwrap_or(0)).copied().unwrap_or_default();
            let host = group.host.device;
            world.draft_begin(host)?;
            world.draft_set_group_name(host, name)?;
            world.approve_draft(host)?;
        }
        Action::OwnerKeyUpdate => {
            let (next, after) = next_owner_keys(world, group).map_err(|failure| format!("{failure:?}"))?;
            if world.update_owner_key(group.host.device, &next, &after)?.is_ok() {
                owner_moved(world, group, &after).map_err(|failure| format!("{failure:?}"))?;
            }
        }
        Action::GroupCopy if device != group.host.device => {
            give_last_copy(world, group, device).map_err(|failure| format!("{failure:?}"))?;
        }
        Action::NewHost if device != group.host.device => {
            make_host(world, test, group, device).map_err(|failure| format!("{failure:?}"))?;
        }
        _ => {}
    }
    world.observe()
}

/// The calls since `mark` that returned a status the text does not give them in a running group, by
/// participant and function.
fn unlawful_calls(world: &World, mark: usize) -> Vec<String> {
    let calls = world.history.get(mark..).unwrap_or_default().iter().filter_map(|entry| match &entry.happening {
        Happening::Call(call) | Happening::Delivered { call, .. } => Some((entry.participant, call)),
        _ => None,
    });
    calls
        .filter(|(participant, call)| {
            !matches!(participant, Participant::Attacker | Participant::Captured(_))
                && !a_running_group_admits(call.function, call.status)
        })
        .map(|(participant, call)| format!("{participant:?}: {} returned {:?}", call.function, call.status))
        .collect()
}

/// The `HostLine`s sent since `mark` that bring a group state of an epoch before that of the session their
/// sender holds of the device they go to: that device has left the Group to check them with (format 7.4). A
/// host holds the session of the last announcement it took from a device; one it discarded changes nothing,
/// and it forgets them all when it restarts and when it moves to another epoch (format 7.5). A copy that the
/// network made of an announcement counts as the announcement.
fn host_lines_too_early(world: &World, suite: cpb_cipher_suite, mark: usize) -> Vec<String> {
    let Some(lengths) = suite_lengths(suite) else { return Vec::new() };
    let mut messages: HashMap<u64, &Envelope> = world.seen.iter().map(|envelope| (envelope.id, envelope)).collect();
    for entry in &world.history {
        let Happening::Repeated { id, copied } = &entry.happening else { continue };
        if let Some(message) = messages.get(copied).copied() {
            messages.insert(*id, message);
        }
    }
    let mut announced: HashMap<(Participant, Vec<u8>), u16> = HashMap::new();
    let mut found = Vec::new();
    for entry in world.history.get(mark..).unwrap_or_default() {
        match &entry.happening {
            Happening::PowerLost => announced.retain(|(holder, _), _| *holder != entry.participant),
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_EPOCH_CHANGED => {
                announced.retain(|(holder, _), _| *holder != entry.participant);
            }
            Happening::Delivered { id, call } if call.is_ok() => {
                let Some(message) = messages.get(id) else { continue };
                let session = announced_session(&message.bytes, &lengths);
                if let (Some(session), Some(epoch)) = (session, announced_epoch(&message.bytes)) {
                    announced.insert((entry.participant, session.device), epoch);
                }
            }
            Happening::Sent { id, .. } => {
                let Some(message) = messages.get(id) else { continue };
                let Destination::Device { key_reference, .. } = &message.destination else { continue };
                if message_kind(&message.bytes) != Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE) {
                    continue;
                }
                let brought = Lengths::of(&lengths).and_then(|of_suite| group_state_brought(&message.bytes, of_suite));
                let expected = announced.get(&(entry.participant, key_reference.clone()));
                if let (Some((epoch, number)), Some(expected)) = (brought, expected) {
                    if epoch < *expected {
                        found.push(format!(
                            "{:?} brought group state {number} of epoch {epoch} for an announcement of epoch {expected}",
                            entry.participant
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    found
}

/// The seeds of the schedules of a run with the seed `seed`: the one asked for alone, or the first ones and
/// those of `KEPT_SCHEDULES`.
fn schedules_of_the_run(seed: u64, asked: Option<u64>) -> Vec<u64> {
    if let Some(asked) = asked {
        return vec![asked];
    }
    let first_ones = fuzz::inputs().div_ceil(SCHEDULE_STEPS).max(1);
    let mut schedules: Vec<u64> = (0..first_ones).map(|schedule| seed ^ schedule).collect();
    for kept in KEPT_SCHEDULES.map(|kept| SEED ^ kept) {
        if !schedules.contains(&kept) {
            schedules.push(kept);
        }
    }
    schedules
}

/// Whether the host moved to its epoch by an owner key update and the group owner has approved no group
/// state there yet. No group member is ready then: a group state certificate names a group state of the
/// epoch of the device that takes it (format 6.7, 9.6, 11.4).
fn lacks_a_group_state(world: &World, host: usize) -> bool {
    let of_the_epoch = [cpb_event_kind::CPB_EVENT_EPOCH_CHANGED, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED];
    let events = world.events_since(Participant::Device(host), 0);
    let last = events.iter().map(|event| event.kind).rfind(|kind| of_the_epoch.contains(kind));
    last == Some(cpb_event_kind::CPB_EVENT_EPOCH_CHANGED)
}

/// The group after its schedule, on a network that loses nothing: with a group state in the epoch of the
/// host, no suspension left and a new session of every device, the group members are where the host is, and
/// a transfer passes.
fn works_again(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    const SECTION: &str = "goals 3, 9; format 7.1, 9.5, 9.6, 9.7";
    world.faults = Faults::default();
    settle_network(world, test)?;
    let host = group.host.device;
    let call = world.start_session(host)?;
    step_ok(world, test, "api.md 3.1, 4.3", call)?;
    settle_network(world, test)?;
    if lacks_a_group_state(world, host) {
        approve(world, test, group, &[Change::GroupName(FIRST_NAME_OF_THE_EPOCH)])?;
    }
    begin_member_sessions(world, test, group)?;
    for member in &group.members {
        // The device need not be suspended: what the call returns then is not said (api.md 7.1).
        world.cancel_suspension(host, &member.reference)?;
        settle_network(world, test)?;
    }
    let [sender, receiver, ..] = group.members.as_slice() else {
        return Err(Failure::from("the group has fewer than two members"));
    };
    // A former host is a group member now, and no line permits a transfer between it and another yet.
    let permitted = Change::Permission { sender: &sender.reference, receiver: &receiver.reference, allowed: true };
    approve(world, test, group, &[permitted])?;
    let of_host = state_of(world, host)?;
    for member in &group.members {
        let state = state_of(world, member.device)?;
        let is_with_the_host = (state.epoch, state.group_state_number) == (of_host.epoch, of_host.group_state_number);
        step(
            world,
            test,
            SECTION,
            "after a new session of every device each group member is ready and not suspended, in the epoch and the \
             group state of the host",
            &format!(
                "ready {}, suspended {}, epoch {} and group state {}; the host: {} and {}",
                state.ready,
                state.suspended,
                state.epoch,
                state.group_state_number,
                of_host.epoch,
                of_host.group_state_number
            ),
            state.ready && !state.suspended && is_with_the_host,
        )?;
    }
    let taker = Participant::Device(receiver.device);
    let mark = world.mark();
    let (opened, _) = world.open_transfer(sender.device, &receiver.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    step_ok(world, test, "api.md 6.1", opened)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        SECTION,
        "a transfer between two of them arrives: the receiver reports CPB_EVENT_TRANSFER_OPENED",
        &event_kinds(world, taker, mark),
        reported(world, taker, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED),
    )
}

/// Records the account of a schedule that failed and is played again.
fn tell_the_run(world: &mut World, test: &str, group: &Group, steps: &[(usize, String)]) -> Result<(), Failure> {
    let told = account(world, &devices(group), steps)?;
    let claim = Claim {
        test,
        requirements: &[],
        section: "api.md 5.3, 9.1, 9.2",
        expected: "no finding in this schedule; what follows is the account of its run",
        strength: Strength::Required,
    };
    record(world, claim, &told, false)?;
    Ok(())
}

/// Random schedules of a group: the oracle of the bus model holds after every step, every call
/// returns a status the text gives it, and the group works again once the network does.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_schedules_of_a_group() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_schedules.rs::fuzz_schedules_of_a_group";
    const SECTION: &str = "models/bus/bus.pyv; api.md 9.1";
    let suites = supported_suites();
    if suites.is_empty() {
        return Err(Failure::from(format!("{TEST}: the library supports no cipher suite (format 4.11)")));
    }
    let watchdog = Watchdog::start_for(OWNER_SIGNATURES_OF_A_STEP);
    let run_seed = fuzz::run_seed(SEED)?;
    let asked = fuzz::schedule_seed_asked()?;
    let schedules = schedules_of_the_run(run_seed, asked);
    let all_steps = u64::try_from(schedules.len()).unwrap_or(u64::MAX).saturating_mul(SCHEDULE_STEPS);
    let mut failed = Vec::new();
    for (played, seed) in (0_u64..).zip(schedules) {
        let suite = suite_of(seed, &suites).ok_or("no cipher suite has the schedule")?;
        let schedule = format!("{}={seed}: schedule in suite 0x{:04X}", fuzz::SCHEDULE_SEED_VARIABLE, suite.0);
        let mut world = World::new(seed);
        let mut group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        world.faults = Faults { drop_one_in: DROP_ONE_IN, duplicate_one_in: DUPLICATE_ONE_IN, reorder: true };
        let mut random = Random::new(world.seed);
        let mark = world.mark();
        let mut steps = Vec::new();
        let failed_before = failed.len();
        let mut is_broken = false;
        for round in 0..SCHEDULE_STEPS {
            let action = ACTIONS.get(pick(&mut random, ACTIONS.len())).copied().unwrap_or(Action::Deliver);
            let label = format!("{schedule}, step {round} ({action:?})");
            steps.push((world.mark(), label.clone()));
            watchdog.begin(watchdog.too_long(TEST, SECTION, world.seed, &label));
            let outcome = take(&mut world, &mut random, (TEST, &mut group), action, round);
            watchdog.end();
            fuzz::progress(
                TEST,
                played.saturating_mul(SCHEDULE_STEPS).saturating_add(round).saturating_add(1),
                all_steps,
            );
            if let Err(error) = outcome {
                let claim = Claim {
                    test: TEST,
                    requirements: &[],
                    section: SECTION,
                    expected: "a step of a schedule keeps the rules of the interface and the properties of the bus \
                               model; a schedule that breaks one ends there and the next begins",
                    strength: Strength::Required,
                };
                let observed = format!("{label}: {error}");
                record(&world, claim, &observed, false)?;
                failed.push(observed);
                is_broken = true;
                break;
            }
        }
        let found = unlawful_calls(&world, mark);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: SECTION,
            expected: "every step of a schedule keeps the properties of the bus model, and every call returns a \
                       status the text gives it in a running group: a start, a new session and a step of the \
                       group owner CPB_STATUS_OK, a transfer or a message only what it can wait for",
            strength: Strength::Required,
        };
        let observed = format!(
            "{schedule}: {} steps, each within a limit of {} seconds; calls that returned \
             another status: {found:?}",
            steps.len(),
            watchdog.limit().as_secs()
        );
        if !found.is_empty() {
            failed.push(observed.clone());
        }
        record(&world, claim, &observed, found.is_empty())?;
        steps.push((world.mark(), format!("{schedule}, after its steps")));
        if world.violations().is_empty() && !is_broken {
            if let Err(failure) = works_again(&mut world, TEST, &group) {
                failed.push(format!("{schedule}, after its steps: {failure:?}"));
            }
        }
        let early = host_lines_too_early(&world, suite, mark);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 7.4",
            expected: "a host sends a device whose session it holds a HostLine only with a group state of an epoch \
                       not before that of the session",
            strength: Strength::Required,
        };
        let observed = format!("{schedule}: HostLines before such a group state: {early:?}");
        if !early.is_empty() {
            failed.push(observed.clone());
        }
        record(&world, claim, &observed, early.is_empty())?;
        if asked.is_some() && failed.len() > failed_before {
            tell_the_run(&mut world, TEST, &group, &steps)?;
        }
    }
    fail_if_any(TEST, run_seed, &failed)
}

#[cfg(test)]
mod tests {
    use super::{KEPT_SCHEDULES, SEED, cpb_cipher_suite, schedules_of_the_run, suite_of};
    use cpb_conformance::SUITES;

    const OTHER_SEED: u64 = 20_261_224;

    #[test]
    fn the_seed_of_a_schedule_says_its_suite() {
        let first = SUITES.first().copied();
        for schedule in [0, 1].into_iter().chain(KEPT_SCHEDULES) {
            assert_eq!(suite_of(SEED ^ schedule, &SUITES), first, "schedule {schedule}");
        }
        assert_eq!(suite_of(SEED ^ 2, &SUITES), SUITES.get(1).copied());
        assert_eq!(suite_of(SEED, &[]), None);
        // As many schedules in a row as twice the suites meet every suite, whatever the seed of the run.
        for run_seed in [SEED, OTHER_SEED, 0, u64::MAX] {
            let met: Vec<Option<cpb_cipher_suite>> =
                (0..16).map(|schedule| suite_of(run_seed ^ schedule, &SUITES)).collect();
            assert!(SUITES.iter().all(|suite| met.contains(&Some(*suite))), "seed {run_seed}");
        }
    }

    #[test]
    fn the_schedule_asked_for_is_played_alone() {
        assert_eq!(schedules_of_the_run(SEED, Some(OTHER_SEED)), [OTHER_SEED]);
    }
}
