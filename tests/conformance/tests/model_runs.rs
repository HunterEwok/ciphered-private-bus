// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs of the bus model (`models/bus/bus_traces.pyv.part`) that no other test reproduces, played on
//! the core through the interface. `tests/model.toml` names, for every run of the model, the test
//! that reproduces it; the oracle (`cpb_conformance::oracle`) checks the properties of the model
//! after every step of each.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::rename_group;
use cpb_conformance::group::{
    Group, Member, begin_member_sessions, event_kinds, group_with_members, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{devices_named, required};
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, RUN_PAYLOAD, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL, member_at, run_suite, taken_since,
    transfer_goes_through,
};
use cpb_conformance::{Failure, check};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4D4F_4445_4C52_554E;

/// Group members of the runs: one is enough for each.
const ONE_MEMBER: usize = 1;
/// The new display names of the group in the next group states.
const FIRST_NEW_NAME: &[u8] = b"model run, second state";

/// The one group member of a group of these runs.
fn only_member(group: &Group) -> Result<Member, Failure> {
    member_at(group, 0)
}

/// The host sends a transfer to a group member that holds its group state certificate (run
/// `host_sends_data_to_a_member`); the group owner then approves a next group state, and the host sends
/// it another transfer in it (run `transfer_numbers_of_the_host_start_anew_after_a_new_group_state`:
/// the transfer numbers of a group state are its own).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_sends_a_transfer_to_a_member_in_each_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/model_runs.rs::host_sends_a_transfer_to_a_member_in_each_group_state";
    let mut world = World::new(SEED);
    let suite = run_suite(TEST)?;
    let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
    let member = only_member(&group)?;
    transfer_goes_through(
        &mut world,
        TEST,
        "models/bus/bus_traces.pyv.part, run host_sends_data_to_a_member",
        &group.host,
        &member,
    )?;
    rename_group(&mut world, TEST, &group, FIRST_NEW_NAME)?;
    transfer_goes_through(
        &mut world,
        TEST,
        "models/bus/bus_traces.pyv.part, run transfer_numbers_of_the_host_start_anew_after_a_new_group_state",
        &group.host,
        &member,
    )
}

/// A group member begins a new session, takes the host's certificate packet for it and sends the host a
/// transfer again (run `member_sends_again_after_a_restart`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_sends_again_after_a_new_session() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/model_runs.rs::member_sends_again_after_a_new_session";
    let mut world = World::new(SEED);
    let suite = run_suite(TEST)?;
    let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
    let member = only_member(&group)?;
    transfer_goes_through(
        &mut world,
        TEST,
        "models/bus/bus_traces.pyv.part, run member_sends_data_to_the_host",
        &member,
        &group.host,
    )?;
    begin_member_sessions(&mut world, TEST, &group)?;
    transfer_goes_through(
        &mut world,
        TEST,
        "models/bus/bus_traces.pyv.part, run member_sends_again_after_a_restart",
        &member,
        &group.host,
    )
}

/// The host suspends a group member and begins a new session: the member takes the certificate packet
/// of the new session, which still holds the suspension, and cannot open a transfer (run
/// `suspension_survives_a_restart_of_the_host`). The group owner then approves a next group state,
/// which starts with no suspension: the member sends the host a transfer in it (run
/// `suspended_member_sends_again_after_a_new_group_state`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_suspension_outlives_a_new_session_of_the_host_and_ends_with_its_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/model_runs.rs::a_suspension_outlives_a_new_session_of_the_host_and_ends_with_its_group_state";
    let mut world = World::new(SEED);
    let suite = run_suite(TEST)?;
    let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
    let member = only_member(&group)?;
    let host = group.host.device;

    let call = world.suspend_member(host, &member.reference)?;
    step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
    settle_network(&mut world, TEST)?;
    let mark = world.mark();
    let call = world.start_session(host)?;
    step_ok(&world, TEST, "api.md 3.1, format 7.1", call)?;
    settle_network(&mut world, TEST)?;
    let ready = state_of(&mut world, member.device)?.ready;
    let (call, _) =
        world.open_transfer(member.device, &group.host.reference, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL)?;
    let status = call.status;
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_traces.pyv.part, run suspension_survives_a_restart_of_the_host",
            "after the host's new session the group member is ready again and the certificate it takes holds the \
             suspension: cpb_core_open_transfer returns CPB_STATUS_SUSPENDED",
        ),
        &format!(
            "member ready {ready}; open_transfer {status:?}; member: {}",
            event_kinds(&world, Participant::Device(member.device), mark)
        ),
        ready && status == cpb_status::CPB_STATUS_SUSPENDED,
    )?;

    rename_group(&mut world, TEST, &group, FIRST_NEW_NAME)?;
    transfer_goes_through(
        &mut world,
        TEST,
        "models/bus/bus_traces.pyv.part, run suspended_member_sends_again_after_a_new_group_state",
        &member,
        &group.host,
    )
}

/// A group member opens a transfer to the host; the host suspends the member, which takes the
/// certificate that holds the suspension, and then cancels the suspension, which the member takes too:
/// the member sends the data packets of the transfer it opened, and the host accepts each (run
/// `transfer_goes_on_after_a_suspension_is_cancelled`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_transfer_goes_on_after_a_suspension_of_its_sender_is_cancelled() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/model_runs.rs::a_transfer_goes_on_after_a_suspension_of_its_sender_is_cancelled";
    let mut world = World::new(SEED);
    let suite = run_suite(TEST)?;
    let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
    let member = only_member(&group)?;
    let host = group.host.device;

    let mark = world.mark();
    let (call, transfer) =
        world.open_transfer(member.device, &group.host.reference, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL)?;
    step_ok(&world, TEST, "api.md 6.1, format 9.5", call)?;
    settle_network(&mut world, TEST)?;
    let suspension = world.mark();
    let call = world.suspend_member(host, &member.reference)?;
    step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
    settle_network(&mut world, TEST)?;
    let changes = devices_named(&world, member.device, suspension, cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED);
    let suspended = state_of(&mut world, member.device)?.suspended;
    let last = RUN_TRANSFER_LENGTH == FIRST_DATA_PACKET;
    let refused =
        world.send_data(member.device, &group.host.reference, transfer, FIRST_DATA_PACKET, last, RUN_PAYLOAD)?;
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_traces.pyv.part, run transfer_goes_on_after_a_suspension_is_cancelled; format 6.7; api.md \
             5.3, 6.1",
            "the group member holds the certificate that suspends it: one CPB_EVENT_SUSPENSION_CHANGED that names its \
             own key as suspended, cpb_core_get_state shows it suspended, and cpb_core_send_data returns \
             CPB_STATUS_SUSPENDED",
        ),
        &format!("suspensions {changes:02x?}; suspended {suspended}; send_data {:?}", refused.status),
        changes == [(member.reference.clone(), true)]
            && suspended
            && refused.status == cpb_status::CPB_STATUS_SUSPENDED,
    )?;
    let call = world.cancel_suspension(host, &member.reference)?;
    step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
    settle_network(&mut world, TEST)?;
    let mut statuses = Vec::new();
    for packet in FIRST_DATA_PACKET..=RUN_TRANSFER_LENGTH {
        let call = world.send_data(
            member.device,
            &group.host.reference,
            transfer,
            packet,
            packet == RUN_TRANSFER_LENGTH,
            RUN_PAYLOAD,
        )?;
        statuses.push(call.status);
    }
    settle_network(&mut world, TEST)?;
    let (opened, packets) = taken_since(&world, host, mark, &member.reference);
    let expected_packets = usize::try_from(RUN_TRANSFER_LENGTH).unwrap_or(usize::MAX);
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_traces.pyv.part, run transfer_goes_on_after_a_suspension_is_cancelled",
            "after the suspension is cancelled the group member sends the data packets of the transfer it opened \
             before it (CPB_STATUS_OK each), and the host accepts each once",
        ),
        &format!("send_data {statuses:?}; host: {}", event_kinds(&world, Participant::Device(host), mark)),
        statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_OK) && opened && packets == expected_packets,
    )
}
