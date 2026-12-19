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
use cpb_conformance::observe::{required, supported_suites};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4D4F_4445_4C52_554E;

/// The data packets of a transfer in these tests.
const TRANSFER_LENGTH: u32 = 2;
/// The application protocol of these transfers, one without a limit of its own.
const TRANSFER_PROTOCOL: u16 = 7;
/// The payload of each data packet.
const PAYLOAD: &[u8] = b"model run";
/// The number of the first data packet; the setup packet is number 0 (format 9.5).
const FIRST_DATA_PACKET: u32 = 1;
/// Group members of the runs: one is enough for each.
const ONE_MEMBER: usize = 1;
/// The new display names of the group in the next group states.
const FIRST_NEW_NAME: &[u8] = b"model run, second state";

/// The cipher suite of these runs: the first the library supports.
fn run_suite(test: &str) -> Result<cpb_cipher_suite, Failure> {
    supported_suites()
        .first()
        .copied()
        .ok_or_else(|| Failure::from(format!("{test}: the library supports no cipher suite (format 4.11)")))
}

/// The one group member of a group of these runs.
fn only_member(group: &Group) -> Result<Member, Failure> {
    group.members.first().cloned().ok_or_else(|| Failure::from("the group has no member"))
}

/// What a receiver reported of a transfer from `sender` since `mark`: whether it took the setup
/// packet, and how many data packets it accepted.
fn taken_since(world: &World, receiver: usize, mark: usize, sender: &[u8]) -> (bool, usize) {
    let events = world.events_since(Participant::Device(receiver), mark);
    let from_sender =
        |detail: &EventDetail| matches!(detail, EventDetail::Transfer { peer, .. } if peer.as_slice() == sender);
    let opened = events
        .iter()
        .any(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED && from_sender(&event.detail));
    let packets = events
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED && from_sender(&event.detail))
        .count();
    (opened, packets)
}

/// The sender opens a transfer to the receiver and sends its data packets, the last with the end
/// mark; returns the status of `cpb_core_open_transfer`.
fn send_transfer(world: &mut World, test: &str, sender: &Member, receiver: &Member) -> Result<cpb_status, Failure> {
    let (call, transfer) =
        world.open_transfer(sender.device, &receiver.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    let opened = call.status;
    if opened == cpb_status::CPB_STATUS_OK {
        for packet in FIRST_DATA_PACKET..=TRANSFER_LENGTH {
            let call = world.send_data(
                sender.device,
                &receiver.reference,
                transfer,
                packet,
                packet == TRANSFER_LENGTH,
                PAYLOAD,
            )?;
            step_ok(world, test, "api.md 4.4, format 9.5", call)?;
        }
    }
    settle_network(world, test)?;
    Ok(opened)
}

/// One transfer from `sender` to `receiver`, checked whole at the receiver.
fn transfer_goes_through(
    world: &mut World,
    test: &str,
    section: &str,
    sender: &Member,
    receiver: &Member,
) -> Result<(), Failure> {
    let mark = world.mark();
    let status = send_transfer(world, test, sender, receiver)?;
    let (opened, packets) = taken_since(world, receiver.device, mark, &sender.reference);
    let expected_packets = usize::try_from(TRANSFER_LENGTH).unwrap_or(usize::MAX);
    check(
        world,
        required(
            test,
            &[],
            section,
            "the sender opens the transfer (CPB_STATUS_OK) and the receiver reports CPB_EVENT_TRANSFER_OPENED and \
             each data packet once",
        ),
        &format!(
            "open_transfer {status:?}; receiver: {}",
            event_kinds(world, Participant::Device(receiver.device), mark)
        ),
        status == cpb_status::CPB_STATUS_OK && opened && packets == expected_packets,
    )
}

/// The host sends a transfer to a group member that holds its group state certificate (run 2); the
/// group owner then approves a next group state, and the host sends it another transfer in it
/// (run 14: the transfer numbers of a group state are its own).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_sends_a_transfer_to_a_member_in_each_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/model_runs.rs::host_sends_a_transfer_to_a_member_in_each_group_state";
    let mut world = World::new(SEED);
    let suite = run_suite(TEST)?;
    let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
    let member = only_member(&group)?;
    transfer_goes_through(&mut world, TEST, "models/bus/bus_traces.pyv.part, run 2", &group.host, &member)?;
    rename_group(&mut world, TEST, &group, FIRST_NEW_NAME)?;
    transfer_goes_through(&mut world, TEST, "models/bus/bus_traces.pyv.part, run 14", &group.host, &member)
}

/// A group member begins a new session, takes the host's certificate packet for it and sends the
/// host a transfer again (run 4).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_sends_again_after_a_new_session() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/model_runs.rs::member_sends_again_after_a_new_session";
    let mut world = World::new(SEED);
    let suite = run_suite(TEST)?;
    let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
    let member = only_member(&group)?;
    transfer_goes_through(&mut world, TEST, "models/bus/bus_traces.pyv.part, run 1", &member, &group.host)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    transfer_goes_through(&mut world, TEST, "models/bus/bus_traces.pyv.part, run 4", &member, &group.host)
}

/// The host suspends a group member and begins a new session: the member takes the certificate
/// packet of the new session, which still holds the suspension, and cannot open a transfer (run 11).
/// The group owner then approves a next group state, which starts with no suspension: the member
/// sends the host a transfer in it (run 12).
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
    step_ok(&world, TEST, "api.md 4.5, format 6.7", call)?;
    settle_network(&mut world, TEST)?;
    let mark = world.mark();
    let call = world.start_session(host)?;
    step_ok(&world, TEST, "api.md 3.1, format 7.1", call)?;
    settle_network(&mut world, TEST)?;
    let ready = state_of(&mut world, member.device)?.ready;
    let (call, _) = world.open_transfer(member.device, &group.host.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    let status = call.status;
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_traces.pyv.part, run 11",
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
    transfer_goes_through(&mut world, TEST, "models/bus/bus_traces.pyv.part, run 12", &member, &group.host)
}

/// A group member opens a transfer to the host; the host suspends the member, which takes the
/// certificate that holds the suspension, and then cancels the suspension, which the member takes
/// too: the member sends the data packets of the transfer it opened, and the host accepts each
/// (run 16).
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
        world.open_transfer(member.device, &group.host.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    step_ok(&world, TEST, "api.md 4.4, format 9.5", call)?;
    settle_network(&mut world, TEST)?;
    let call = world.suspend_member(host, &member.reference)?;
    step_ok(&world, TEST, "api.md 4.5, format 6.7", call)?;
    settle_network(&mut world, TEST)?;
    let call = world.cancel_suspension(host, &member.reference)?;
    step_ok(&world, TEST, "api.md 4.5, format 6.7", call)?;
    settle_network(&mut world, TEST)?;
    let mut statuses = Vec::new();
    for packet in FIRST_DATA_PACKET..=TRANSFER_LENGTH {
        let call = world.send_data(
            member.device,
            &group.host.reference,
            transfer,
            packet,
            packet == TRANSFER_LENGTH,
            PAYLOAD,
        )?;
        statuses.push(call.status);
    }
    settle_network(&mut world, TEST)?;
    let (opened, packets) = taken_since(&world, host, mark, &member.reference);
    let expected_packets = usize::try_from(TRANSFER_LENGTH).unwrap_or(usize::MAX);
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_traces.pyv.part, run 16",
            "after the suspension is cancelled the group member sends the data packets of the transfer it opened \
             before it (CPB_STATUS_OK each), and the host accepts each once",
        ),
        &format!("send_data {statuses:?}; host: {}", event_kinds(&world, Participant::Device(host), mark)),
        statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_OK) && opened && packets == expected_packets,
    )
}
