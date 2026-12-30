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
//! nothing. At rest every two devices that are ready in one group state, and that missed nothing of each other
//! that they need, take transfers of each other in the sessions they are in
//! (`cpb_conformance::full_load::check_common_keys`). Then the group owner approves a group state if the epoch has none yet, and every device begins a
//! session: then every group member is ready in the epoch and the group state of the host, and a transfer
//! passes between two of them.
//!
//! The oracle also holds each device to the packets of transfers that it has to take (`cpb_conformance::owed`).
//! Here the group is seldom at rest long enough for one; `fuzz_lives.rs` gives many.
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

use cpb_conformance::builds::share_out;
use cpb_conformance::full_load::check_common_keys;
use cpb_conformance::fuzz::{self, Watchdog};
use cpb_conformance::group::{Group, group_with_members, settle_network};
use cpb_conformance::judge::{Lengths, a_running_group_admits, group_state_brought};
use cpb_conformance::manage::{owner_moved, recovery_keys};
use cpb_conformance::observe::{announced_epoch, announced_session, suite_lengths, supported_suites};
use cpb_conformance::schedules::{
    approve_next_name, devices, give_last_copy, make_host, pick, powered, send_a_transfer, suspend_or_cancel,
    tell_the_run, unlawful_calls, works_again,
};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::world::Happening;
use cpb_simulator::{Envelope, Faults, NamePackets, Participant, Random, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind};

/// The seed of every run in this file, unless `CPB_FUZZ_SEED` gives another; each schedule mixes in its number.
const SEED: u64 = 0x5343_4845_4455_4C45;
/// Steps of one schedule.
const SCHEDULE_STEPS: u64 = 100;
/// This many schedules in a row are of one cipher suite.
const SCHEDULES_OF_A_SUITE: u64 = 2;
/// The signatures of the group owner that one step takes, at most: two for an owner key update, that of the update
/// and that of the recovery key proof, and two for the first group state after it, that of the owner key
/// confirmation and its own (format 6.5, 6.9, 6.10, 11.3, 11.6). Each may take the time limit of a call.
const OWNER_SIGNATURES_OF_A_STEP: u32 = 4;
/// The schedules of `SEED` that every run plays, in the first cipher suite, however few steps it is asked for.
/// In schedule 7 a group member comes into the epoch of the host with a group state of an earlier epoch, whose number is that of the host's.
const KEPT_SCHEDULES: [u64; 1] = [7];
/// Group members besides the host.
const MEMBERS: usize = 2;
/// One message in this many is lost.
const DROP_ONE_IN: u64 = 20;
/// One message in this many is delivered twice.
const DUPLICATE_ONE_IN: u64 = 20;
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
    /// The group owner moves the group to the recovery key.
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
            send_a_transfer(world, device, &other_reference)?;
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
            suspend_or_cancel(world, random, group.host.device, &other_reference)?;
        }
        Action::NextGroupState => {
            approve_next_name(world, group, group.host.device, round).map_err(|failure| format!("{failure:?}"))?;
        }
        Action::OwnerKeyUpdate => {
            let (next, after) = recovery_keys(world, group).map_err(|failure| format!("{failure:?}"))?;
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

/// Records whether a host sent such a `HostLine` in `schedule`, played in the cipher suite of `run` since its
/// mark; gives the finding.
fn record_early_host_lines(
    world: &World,
    test: &str,
    run: (cpb_cipher_suite, usize),
    schedule: &str,
) -> Result<Option<String>, Failure> {
    let early = host_lines_too_early(world, run.0, run.1);
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 7.4",
        expected: "a host sends a device whose session it holds a HostLine only with a group state of an epoch not \
                   before that of the session",
        strength: Strength::Required,
    };
    let observed = format!("{schedule}: HostLines before such a group state: {early:?}");
    record(world, claim, &observed, early.is_empty())?;
    Ok((!early.is_empty()).then_some(observed))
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

/// The network loses nothing any more: once it is at rest, every two devices that are to have common keys in the
/// sessions the schedule left them in have them; then the group works again in new sessions, which would hide it.
fn ends_working(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    world.faults = Faults::default();
    settle_network(world, test)?;
    check_common_keys(world, test)?;
    works_again(world, test, group)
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
        share_out(&mut world, suite)?;
        let mut group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        let mut random = Random::new(world.seed);
        let names = NamePackets::chosen(&mut random);
        world.faults = Faults { drop_one_in: DROP_ONE_IN, duplicate_one_in: DUPLICATE_ONE_IN, reorder: true, names };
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
        let found = unlawful_calls(&world, mark, a_running_group_admits);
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
            "{schedule}: {} steps, each within a limit of {} seconds; packets of transfers that a device had to \
             take: {}, others by the first condition that did not show: {:?}; calls that returned another status: {found:?}",
            steps.len(),
            watchdog.limit().as_secs(),
            world.observer.as_ref().map_or(0, |observer| observer.packets_owed()),
            world.observer.as_ref().map(|observer| observer.packets_not_owed()).unwrap_or_default()
        );
        if !found.is_empty() {
            failed.push(observed.clone());
        }
        record(&world, claim, &observed, found.is_empty())?;
        steps.push((world.mark(), format!("{schedule}, after its steps")));
        if world.violations().is_empty() && !is_broken {
            if let Err(failure) = ends_working(&mut world, TEST, &group) {
                failed.push(format!("{schedule}, after its steps: {failure:?}"));
            }
        }
        failed.extend(record_early_host_lines(&world, TEST, (suite, mark), &schedule)?);
        if failed.len() == failed_before {
            steps.push((world.mark(), format!("{schedule}, at rest")));
            if let Err(failure) = world.end() {
                failed.push(format!("{schedule}, at rest: {failure}"));
            }
        }
        if asked.is_some() && failed.len() > failed_before {
            failed.push(tell_the_run(&mut world, TEST, &devices(&group), &steps)?);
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
