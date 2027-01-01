// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! One pass through the poll functions after every input is enough (api.md 3.2). The simulator holds every core of
//! every test to that: what a core gives once all of them gave `CPB_STATUS_EMPTY` it may give only after its deadline
//! called for it, and a deadline that calls for nothing is none. Here an application leaves its events in the core
//! until they take every place for outputs, and a step of the core waits for room: the application makes that room
//! when it has asked for records already, so the record of that step comes only with the next pass, and the deadline
//! has to ask for that pass.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{CODE_VALID_SECONDS, hosted_group_with, state_of, step, step_ok};
use cpb_conformance::manage::group_closure;
use cpb_conformance::observe::required;
use cpb_conformance::runs::run_suite;
use cpb_conformance::{Failure, check};
use cpb_simulator::world::Happening;
use cpb_simulator::{DeviceConfig, Participant, World};
use cpb_sys::cpb_role;

/// The seed of every run in this file.
const SEED: u64 = 0x4F4E_4550_4153_5331;
/// How many outputs the core of the host holds.
const PLACES: u32 = 6;
/// The transport address the group closure comes from.
const OWNER_ADDRESS: &[u8] = b"group owner";

/// For each time since `mark` that `device` was told the time as soon as it had nothing more to give: whether it then
/// gave more.
fn passes_asked_for(world: &World, device: Participant, mark: usize) -> Vec<bool> {
    let entries = world.history.get(mark..).unwrap_or_default().iter();
    let of_the_device = entries.filter(|entry| entry.participant == device);
    let told = of_the_device.filter_map(|entry| match entry.happening {
        Happening::ToldAtOnce { gives_more, .. } => Some(gives_more),
        _ => None,
    });
    told.collect()
}

/// Events take every place for outputs of a host, and it takes the group closure. Its deadline is the time while they
/// wait. Once the application takes the events, the host closes, and its store request comes after the application
/// asked for those.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_deadline_asks_for_another_pass_when_room_is_made_late() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/one_polling_pass.rs::the_deadline_asks_for_another_pass_when_room_is_made_late";
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(run_suite(TEST)?);
    config.limits.max_queued_outputs = PLACES;
    config.limits.max_bootstrapping_codes = PLACES;
    let group = hosted_group_with(&mut world, TEST, config)?;
    let (host, participant) = (group.host.device, Participant::Device(group.host.device));
    let closure = group_closure(&mut world, TEST, &group)?;
    let mut codes = Vec::new();
    for _ in 0..PLACES {
        let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        codes.push(issued.code_id);
    }
    let before = world.deadlines.get(host).copied().flatten();
    world.devices.get_mut(host).ok_or("no such device")?.leaves_events = true;
    for code in codes {
        let call = world.revoke_bootstrapping_code(host, code)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
    }
    let call = world.inject(participant, OWNER_ADDRESS, closure)?;
    step_ok(&world, TEST, "api.md 4.1, 8.4", call)?;
    let role = state_of(&mut world, host)?.role;
    step(
        &world,
        TEST,
        "format 6.6; api.md 5.3, 7.1",
        "a host with no room for the event of the group closure it took is still the host",
        &format!("role {role:?}"),
        role == cpb_role::CPB_ROLE_HOST,
    )?;
    let waiting = world.deadlines.get(host).copied().flatten();
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 3.2, 4.2",
            "while events wait to be polled, cpb_core_poll_deadline gives the time the application gave last",
        ),
        &format!("deadline {before:?} before the events, {waiting:?} while they wait; the time {} ms", world.now),
        before.is_none_or(|deadline| deadline > world.now) && waiting == Some(world.now),
    )?;

    let mark = world.mark();
    world.devices.get_mut(host).ok_or("no such device")?.leaves_events = false;
    world.settle(participant)?;
    let (passes, role) = (passes_asked_for(&world, participant, mark), state_of(&mut world, host)?.role);
    let deadline = world.deadlines.get(host).copied().flatten();
    let asked = world.stores_asked_since(participant, mark);
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 3.2, 5.2; format 6.6",
            "an application that takes the events makes room after it polled for records: the deadline is the time then, \
             and after cpb_core_handle_timeout the core gives the store request; with nothing left, its deadline is a \
             later time or none",
        ),
        &format!(
            "told the time at once, and whether it then gave more: {passes:?}; role {role:?}, \
             asked to store {asked:?}; the deadline at the end {deadline:?}, the time {} ms",
            world.now
        ),
        passes.contains(&true)
            && role == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE
            && !asked.is_empty()
            && deadline.is_none_or(|deadline| deadline > world.now),
    )
}
