// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A fuzzer of schedules: a group of a host and two group members lives through random steps
//! (deliveries in any order, lost and repeated messages, transfers, new sessions, power failures,
//! jumps to the next deadline, suspensions, next group states and owner key updates), each chosen
//! by the seed of the schedule. The oracle of the bus model (`cpb_conformance::oracle`) checks its
//! properties after every step; the simulator checks the rules of the interface; no call returns
//! `CPB_STATUS_INTERNAL`; and no step takes longer than the time limit of the run
//! (`CPB_FUZZ_INPUT_SECONDS`, 5 unless set).
//!
//! Whether the group still gets anywhere is not judged: a network that loses messages may stop it.
//! A run gives `CPB_FUZZ_INPUTS` steps in all, 200 unless set, in schedules of `SCHEDULE_STEPS`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::fuzz::{self, Watchdog, too_long};
use cpb_conformance::group::{Group, group_with_members};
use cpb_conformance::observe::supported_suites;
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::world::Happening;
use cpb_simulator::{Faults, Random, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_draft_kind, cpb_status};

/// The seed of every run in this file; each schedule mixes in its number.
const SEED: u64 = 0x5343_4845_4455_4C45;
/// Steps of one schedule.
const SCHEDULE_STEPS: u64 = 100;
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
}

/// The steps, weighted: most steps deliver.
const ACTIONS: [Action; 16] = [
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
];

/// The cipher suite of these runs: the first the library supports.
fn run_suite(test: &str) -> Result<cpb_cipher_suite, Failure> {
    supported_suites()
        .first()
        .copied()
        .ok_or_else(|| Failure::from(format!("{test}: the library supports no cipher suite (format 4.11)")))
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

/// Takes one step; the statuses of the calls are judged from the history afterwards.
fn take(world: &mut World, random: &mut Random, group: &Group, action: Action, round: u64) -> Result<(), String> {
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
            world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
            world.draft_set_group_name(group.tool, name)?;
            world.approve_draft(group.tool)?;
        }
        Action::OwnerKeyUpdate => {
            world.update_owner_key(group.tool)?;
        }
        _ => {}
    }
    world.observe()
}

/// The calls since `mark` that returned `CPB_STATUS_INTERNAL`, by participant and function.
fn defects(world: &World, mark: usize) -> Vec<String> {
    world
        .history
        .get(mark..)
        .unwrap_or_default()
        .iter()
        .filter_map(|entry| match &entry.happening {
            Happening::Call(call) | Happening::Delivered { call, .. }
                if call.status == cpb_status::CPB_STATUS_INTERNAL =>
            {
                Some(format!("{:?}: {}", entry.participant, call.function))
            }
            _ => None,
        })
        .collect()
}

/// Random schedules of a group; the oracle of the bus model holds after every step.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_schedules_of_a_group() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_schedules.rs::fuzz_schedules_of_a_group";
    const SECTION: &str = "models/bus/bus.pyv; api.md 9.1";
    let suite = run_suite(TEST)?;
    let watchdog = Watchdog::start();
    let schedules = fuzz::inputs().div_ceil(SCHEDULE_STEPS).max(1);
    let all_steps = schedules.saturating_mul(SCHEDULE_STEPS);
    let mut failed = Vec::new();
    for schedule in 0..schedules {
        let mut world = World::new(SEED ^ schedule);
        let group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        world.faults = Faults { drop_one_in: DROP_ONE_IN, duplicate_one_in: DUPLICATE_ONE_IN, reorder: true };
        let mut random = Random::new(world.seed);
        let mark = world.mark();
        let mut taken = Vec::new();
        for round in 0..SCHEDULE_STEPS {
            let action = ACTIONS.get(pick(&mut random, ACTIONS.len())).copied().unwrap_or(Action::Deliver);
            taken.push(action);
            let label = format!("schedule {schedule}, step {round} ({action:?})");
            watchdog.begin(too_long(TEST, SECTION, world.seed, &label));
            let outcome = take(&mut world, &mut random, &group, action, round);
            watchdog.end();
            fuzz::progress(
                TEST,
                schedule.saturating_mul(SCHEDULE_STEPS).saturating_add(round).saturating_add(1),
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
                break;
            }
        }
        let found = defects(&world, mark);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: SECTION,
            expected: "every step of a schedule keeps the properties of the bus model, and no call returns \
                       CPB_STATUS_INTERNAL",
            strength: Strength::Required,
        };
        let observed = format!(
            "schedule {schedule}: {} steps, each within a limit of {} seconds; calls that returned \
             CPB_STATUS_INTERNAL: {found:?}",
            taken.len(),
            watchdog.limit().as_secs()
        );
        if !found.is_empty() {
            failed.push(observed.clone());
        }
        record(&world, claim, &observed, found.is_empty())?;
    }
    fail_if_any(TEST, SEED, &failed)
}
