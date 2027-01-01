// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the state of a device says of its transfer commands (api.md 3.1, 3.2, 4.3, 9.2). A group member that holds
//! no certificate of its session yet is not ready, whatever transfer it names. A core that is still given its
//! records has no transfers, so the commands on them come too early, while the two settings are taken. Once a data
//! packet is given the core waits to be polled. The log record of a packet refused names the device and the numbers.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::core_commands::SHORTER_SESSION_LIFETIME_SECONDS;
use cpb_conformance::group::{
    Member, begin_member_sessions, group_with_members, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::observe::{milliseconds, required};
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL, member_at, open_run_transfer, run_suite,
    send_run_packet, transfers_taken,
};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::world::RecordOrder;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5452_414E_5354_4154;
/// Two group members: the sender and the receiver, neither of them the host.
const TWO_MEMBERS: usize = 2;
/// The time between the last call and the data packet, in milliseconds.
const LATER_BY: u64 = 1000;
/// The data packets of a transfer one longer than the limit that the receiver sets.
const TWO_PACKETS: u32 = 2;
/// The receive limit that the receiver sets.
const ONE_PACKET: u32 = 1;

/// A group with two members in sessions with each other, and a transfer from the first to the second, whose first
/// data packet was taken.
struct Transferring {
    world: World,
    sender: Member,
    receiver: Member,
    transfer: u32,
}

impl Transferring {
    fn begun(test: &str) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, test, run_suite(test)?, TWO_MEMBERS)?;
        begin_member_sessions(&mut world, test, &group)?;
        let (sender, receiver) = (member_at(&group, 0)?, member_at(&group, 1)?);
        let (opened, transfer) = open_run_transfer(&mut world, &sender, &receiver, RUN_TRANSFER_LENGTH)?;
        let sent = send_run_packet(&mut world, &sender, &receiver, transfer, FIRST_DATA_PACKET, false)?;
        settle_network(&mut world, test)?;
        step(
            &world,
            test,
            "api.md 6.1",
            "a ready group member opens a transfer to another one and sends a data packet",
            &format!("open {opened:?}, send {sent:?}"),
            [opened, sent] == [cpb_status::CPB_STATUS_OK; 2],
        )?;
        Ok(Self { world, sender, receiver, transfer })
    }
}

/// A group member starts a session and is given nothing, so that it holds no certificate of it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_that_is_not_ready_says_so_of_every_transfer() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_commands_by_state.rs::\
                        a_member_that_is_not_ready_says_so_of_every_transfer";
    let Transferring { mut world, sender, receiver, transfer } = Transferring::begun(TEST)?;
    let call = world.start_session(sender.device)?;
    step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
    let is_ready = state_of(&mut world, sender.device)?.ready;
    let sent = send_run_packet(&mut world, &sender, &receiver, transfer, FIRST_DATA_PACKET, false)?;
    let (opened, _) = open_run_transfer(&mut world, &sender, &receiver, RUN_TRANSFER_LENGTH)?;
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 4.3, 6.1",
            "a group member without a certificate of its new session refuses a data packet of a transfer of the session \
             before, and a new transfer, to another group member with CPB_STATUS_NOT_READY",
        ),
        &format!("ready: {is_ready}; cpb_core_send_data {sent:?}; cpb_core_open_transfer {opened:?}"),
        !is_ready && [sent, opened] == [cpb_status::CPB_STATUS_NOT_READY; 2],
    )
}

/// The receiver starts again; the commands come after its first record, or after all of them.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_core_that_is_given_its_records_takes_settings_and_no_transfer_commands() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_commands_by_state.rs::\
                        a_core_that_is_given_its_records_takes_settings_and_no_transfer_commands";
    const ONE_RECORD: usize = 1;
    let wrong = cpb_status::CPB_STATUS_WRONG_STATE;
    let claim = required(
        TEST,
        &[],
        "api.md 3.1, 4.3, 6",
        "between the first cpb_core_load_record and cpb_core_start_session, cpb_core_cancel_transfer, \
         cpb_core_forget_transfers and cpb_core_forget_packets return CPB_STATUS_WRONG_STATE; \
         cpb_core_set_session_lifetime and cpb_core_set_receive_limit return CPB_STATUS_OK and hold in the session that \
         is then started",
    );
    let mut failed = Vec::new();
    for gives_all in [false, true] {
        let Transferring { mut world, sender, receiver, transfer } = Transferring::begun(TEST)?;
        let device = receiver.device;
        world.lose_power(device)?;
        let names = world.devices.get(device).ok_or("no such device")?.store.names();
        let first_records = if gives_all { names.len() } else { ONE_RECORD };
        let start = Start { record_order: RecordOrder::ByName, first_records, ..Start::default() };
        let call = world.prepare_device(device, start)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let refused = [
            world.cancel_transfer(device, &sender.reference, transfer)?.status,
            world.forget_transfers(device, &sender.reference, transfer)?.status,
            world.forget_packets(device, &sender.reference, transfer, FIRST_DATA_PACKET)?.status,
        ];
        let settings = [
            world.set_session_lifetime(device, SHORTER_SESSION_LIFETIME_SECONDS)?.status,
            world.set_receive_limit(device, RUN_TRANSFER_PROTOCOL, ONE_PACKET)?.status,
        ];
        if let Some(others) = names.get(first_records..).filter(|others| !others.is_empty()) {
            let call = world.give_back(device, others)?;
            step_ok(&world, TEST, "api.md 3.1", call)?;
        }
        let began = world.now;
        let call = world.start_session(device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let mark = world.mark();
        let (opened, limited) = open_run_transfer(&mut world, &sender, &receiver, TWO_PACKETS)?;
        for packet in FIRST_DATA_PACKET..=TWO_PACKETS {
            let _ = send_run_packet(&mut world, &sender, &receiver, limited, packet, packet == TWO_PACKETS)?;
        }
        settle_network(&mut world, TEST)?;
        let (_, taken) = transfers_taken(&world, device, mark, &sender.reference);
        let mark = world.mark();
        let end = began.saturating_add(milliseconds(SHORTER_SESSION_LIFETIME_SECONDS));
        let _ = world.tell_time(device, end.max(world.now))?;
        let started = cpb_event_kind::CPB_EVENT_SESSION_STARTED;
        let is_followed = reported(&world, Participant::Device(device), mark, started);
        let observed = format!(
            "every record given: {gives_all}; cancel, forget transfers, forget packets {refused:?}; session lifetime, \
             receive limit {settings:?}; then a transfer of {TWO_PACKETS} packets ({opened:?}), of which the device \
             takes {taken:?}; the next session begins at the end of the lifetime: {is_followed}"
        );
        let is_right = refused == [wrong; 3]
            && settings == [cpb_status::CPB_STATUS_OK; 2]
            && taken == [(limited, u64::from(FIRST_DATA_PACKET))]
            && is_followed;
        record(&world, claim, &observed, is_right)?;
        failed.extend((!is_right).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The application gives a data packet and asks for the deadline before it polls for messages.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_data_packet_that_waits_is_due_at_once() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_commands_by_state.rs::a_data_packet_that_waits_is_due_at_once";
    let Transferring { mut world, sender, receiver, transfer } = Transferring::begun(TEST)?;
    let participant = Participant::Device(sender.device);
    let before = world.deadline_alone(sender.device)?;
    world.now = world.now.saturating_add(LATER_BY);
    world.unpolled.push(participant);
    let sent = send_run_packet(&mut world, &sender, &receiver, transfer, FIRST_DATA_PACKET, false)?;
    let waiting = world.deadline_alone(sender.device)?;
    world.unpolled.retain(|unpolled| *unpolled != participant);
    let mark = world.mark();
    world.settle(participant)?;
    let messages = world.sent_since(participant, mark).len();
    let after = world.deadline_alone(sender.device)?;
    let now = world.now;
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 3.2, A.1",
            "while a data packet waits for cpb_core_poll_transmit, cpb_core_poll_deadline gives the time that \
             cpb_core_send_data was given, and a later one or none once it is polled",
        ),
        &format!(
            "deadline before {before:?}; send {sent:?} at {now}, deadline {waiting:?}; {messages} messages polled, \
             deadline {after:?}"
        ),
        sent == cpb_status::CPB_STATUS_OK
            && waiting == Some(now)
            && messages > 0
            && after.is_none_or(|deadline| deadline > now),
    )
}

/// A data packet beyond the declared length, and one of a transfer never opened.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_log_record_of_a_refused_data_packet_names_what_it_was_for() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_commands_by_state.rs::\
                        the_log_record_of_a_refused_data_packet_names_what_it_was_for";
    let Transferring { mut world, sender, receiver, transfer } = Transferring::begun(TEST)?;
    let beyond = RUN_TRANSFER_LENGTH.saturating_add(1);
    let unopened = transfer.saturating_add(1);
    let mut failed = Vec::new();
    for (number, packet, expected) in [
        (transfer, beyond, cpb_status::CPB_STATUS_TRANSFER_LIMIT),
        (unopened, FIRST_DATA_PACKET, cpb_status::CPB_STATUS_UNKNOWN_TRANSFER),
    ] {
        let status = send_run_packet(&mut world, &sender, &receiver, number, packet, false)?;
        let (_, log) = world.devices.get_mut(sender.device).ok_or("no such device")?.last_error()?;
        let named = log.map(|log| (log.status, log.device, log.transfer_number, log.packet_number));
        let is_right = status == expected && named == Some((status, receiver.reference.clone(), number, packet));
        let observed = format!("packet {packet} of transfer {number}: {status:?}; the log record names {named:?}");
        let claim = required(
            TEST,
            &[],
            "api.md 9.2",
            "the log record of a data packet that cpb_core_send_data refuses holds the status, the receiver, the transfer \
             number and the packet number of the call",
        );
        record(&world, claim, &observed, is_right)?;
        failed.extend((!is_right).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}
