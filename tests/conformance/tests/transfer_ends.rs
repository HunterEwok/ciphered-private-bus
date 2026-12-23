// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Why a transfer ends before its last packet (api.md 6.1, A.2; format 9.5): a new group state, a
//! new session of the device itself or of the other side, a threshold the receiver raises over it,
//! a revocation of the other side's key. Each device that held the transfer reports
//! `CPB_EVENT_TRANSFER_ENDED` once, with the side it was on and the reason, and the sender opens the
//! transfer anew: `cpb_core_send_data` for the ended one returns `CPB_STATUS_UNKNOWN_TRANSFER`.
//! And to whom a transfer cannot be opened: a device whose session the core does not hold.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, bytes_change, captured_host_with_members, supported_suites};
use cpb_conformance::catalog::{rename_group, restart};
use cpb_conformance::group::{
    Group, Member, begin_member_sessions, event_kinds, group_with_members, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::required;
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, send_run_packet, transfers_taken,
};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_status, cpb_transfer_direction, cpb_transfer_end_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x5452_454e_4453;
/// Two group members: each opens a transfer to the other.
const TWO_MEMBERS: usize = 2;
/// The name the group owner gives the group to make its next group state.
const NEW_GROUP_NAME: &[u8] = b"renamed group";

/// A transfer that is open at its sender and at its receiver.
struct OpenTransfer {
    sender: Member,
    receiver: Member,
    number: u32,
}

/// One `CPB_EVENT_TRANSFER_ENDED` as a device reports it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Ended {
    /// The device at the other end.
    peer: Vec<u8>,
    /// Which side the device is on.
    direction: u32,
    /// The transfer number.
    number: u32,
    /// Why the transfer ended.
    reason: u64,
}

/// Opens a transfer from `sender` to `receiver`, which takes its setup packet.
fn opened(world: &mut World, test: &str, sender: &Member, receiver: &Member) -> Result<OpenTransfer, Failure> {
    let mark = world.mark();
    let (status, number) = open_run_transfer(world, sender, receiver, RUN_TRANSFER_LENGTH)?;
    settle_network(world, test)?;
    let (taken, _) = transfers_taken(world, receiver.device, mark, &sender.reference);
    step(
        world,
        test,
        "api.md 6.1, 6.2; format 9.5",
        "the sender opens a transfer (CPB_STATUS_OK) and the receiver reports CPB_EVENT_TRANSFER_OPENED",
        &format!("open_transfer {status:?}, transfer {number}; the receiver took transfers {taken:?}"),
        status == cpb_status::CPB_STATUS_OK && taken == [number],
    )?;
    Ok(OpenTransfer { sender: sender.clone(), receiver: receiver.clone(), number })
}

/// The ended transfers `device` reported since `mark`, in the order of their values.
fn ended_since(world: &World, device: usize, mark: usize) -> Vec<Ended> {
    let mut ended: Vec<Ended> = world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_ENDED)
        .filter_map(|event| match &event.detail {
            EventDetail::Transfer { peer, direction, transfer_number, numbers, .. } => Some(Ended {
                peer: peer.clone(),
                direction: *direction,
                number: *transfer_number,
                reason: numbers.first().copied().unwrap_or(u64::MAX),
            }),
            _ => None,
        })
        .collect();
    ended.sort();
    ended
}

/// What `device` reports when each of `transfers` it holds ends for `reason`.
fn ends_of(device: usize, transfers: &[OpenTransfer], reason: cpb_transfer_end_reason) -> Vec<Ended> {
    let mut ends = Vec::new();
    for transfer in transfers {
        let (peer, direction) = if transfer.sender.device == device {
            (&transfer.receiver, cpb_transfer_direction::CPB_TRANSFER_OUTGOING)
        } else if transfer.receiver.device == device {
            (&transfer.sender, cpb_transfer_direction::CPB_TRANSFER_INCOMING)
        } else {
            continue;
        };
        ends.push(Ended {
            peer: peer.reference.clone(),
            direction: direction.0,
            number: transfer.number,
            reason: u64::from(reason.0),
        });
    }
    ends.sort();
    ends
}

/// A group whose two members and host each hold open transfers in both directions with the first
/// member: gives the group and the transfers.
fn group_with_open_transfers(world: &mut World, test: &str) -> Result<(Group, Vec<OpenTransfer>), Failure> {
    let group = group_with_members(world, test, run_suite(test)?, TWO_MEMBERS)?;
    begin_member_sessions(world, test, &group)?;
    let (first, second) = (member_at(&group, 0)?, member_at(&group, 1)?);
    let mut transfers = Vec::new();
    for (sender, receiver) in [(&first, &second), (&second, &first), (&first, &group.host), (&group.host, &first)] {
        transfers.push(opened(world, test, sender, receiver)?);
    }
    Ok((group, transfers))
}

/// Checks that each of `devices` reported the end of each of the transfers it held once, for its
/// reason, and that the sender's next data packet of each is refused as of no transfer.
fn check_ends(
    world: &mut World,
    test: &str,
    mark: usize,
    transfers: &[OpenTransfer],
    devices: &[(&Member, cpb_transfer_end_reason)],
) -> Result<(), Failure> {
    for (member, reason) in devices {
        let ended = ended_since(world, member.device, mark);
        let expected_ends = ends_of(member.device, transfers, *reason);
        let expected = format!(
            "{} reports CPB_EVENT_TRANSFER_ENDED once for each transfer it held, outgoing and incoming, with {reason:?}",
            String::from_utf8_lossy(&member.name)
        );
        check(
            world,
            required(test, &[], "api.md 6.1, A.2; cpb_transfer_end_reason", &expected),
            &format!("ended {ended:02x?}; expected {expected_ends:02x?}"),
            ended == expected_ends,
        )?;
    }
    let mut statuses = Vec::new();
    for transfer in transfers {
        let (sender, receiver) = (&transfer.sender, &transfer.receiver);
        statuses.push(send_run_packet(world, sender, receiver, transfer.number, FIRST_DATA_PACKET, false)?);
    }
    check(
        world,
        required(
            test,
            &[],
            "api.md 6.1",
            "cpb_core_send_data for a transfer that has ended returns CPB_STATUS_UNKNOWN_TRANSFER",
        ),
        &format!("{statuses:?}"),
        statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_UNKNOWN_TRANSFER),
    )
}

/// The group owner approves the next group state: every transfer ends at both of its sides with
/// `CPB_TRANSFER_END_GROUP_STATE_CHANGED`, on the host that took the group state from the group
/// owner and on the group members that took it from the host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_group_state_ends_every_transfer() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_ends.rs::a_new_group_state_ends_every_transfer";
    let mut world = World::new(SEED);
    let (group, transfers) = group_with_open_transfers(&mut world, TEST)?;
    let (first, second) = (member_at(&group, 0)?, member_at(&group, 1)?);
    let mark = world.mark();
    rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
    settle_network(&mut world, TEST)?;
    let reason = cpb_transfer_end_reason::CPB_TRANSFER_END_GROUP_STATE_CHANGED;
    check_ends(&mut world, TEST, mark, &transfers, &[(&group.host, reason), (&first, reason), (&second, reason)])
}

/// A group member begins a new session without a restart: its own transfers end with
/// `CPB_TRANSFER_END_SESSION_ENDED`, and the devices that take its new announcement end theirs with
/// it with `CPB_TRANSFER_END_PEER_RESTARTED`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_session_ends_the_transfers_of_both_sides() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_ends.rs::a_new_session_ends_the_transfers_of_both_sides";
    let mut world = World::new(SEED);
    let (group, transfers) = group_with_open_transfers(&mut world, TEST)?;
    let (first, second) = (member_at(&group, 0)?, member_at(&group, 1)?);
    let mark = world.mark();
    let call = world.start_session(first.device)?;
    step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
    settle_network(&mut world, TEST)?;
    let (own, other) = (
        cpb_transfer_end_reason::CPB_TRANSFER_END_SESSION_ENDED,
        cpb_transfer_end_reason::CPB_TRANSFER_END_PEER_RESTARTED,
    );
    check_ends(&mut world, TEST, mark, &transfers, &[(&first, own), (&second, other), (&group.host, other)])
}

/// The receiver raises its threshold of transfer numbers over an open transfer: it reports the end
/// with `CPB_TRANSFER_END_FORGOTTEN` and sends nothing. The sender hears nothing of it: its transfer
/// stays open and its next data packet goes out, and the receiver discards that packet with
/// `CPB_CHECK_THRESHOLD`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_threshold_over_an_open_transfer_ends_it_at_the_receiver_alone() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/transfer_ends.rs::a_threshold_over_an_open_transfer_ends_it_at_the_receiver_alone";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let (sender, receiver) = (member_at(&group, 0)?, member_at(&group, 1)?);
    let transfers = [opened(&mut world, TEST, &sender, &receiver)?];
    let number = transfers[0].number;
    let taker = Participant::Device(receiver.device);
    let mark = world.mark();
    let forgotten = world.forget_transfers(receiver.device, &sender.reference, number)?;
    settle_network(&mut world, TEST)?;
    let sent = world.sent_since(taker, mark).len();
    let at_the_receiver = ended_since(&world, receiver.device, mark);
    let at_the_sender = ended_since(&world, sender.device, mark);
    let expected_ends = ends_of(receiver.device, &transfers, cpb_transfer_end_reason::CPB_TRANSFER_END_FORGOTTEN);
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 6.2, A.2; cpb_transfer_end_reason; format 9.5",
            "cpb_core_forget_transfers with a threshold at the number of an open incoming transfer returns \
             CPB_STATUS_OK, the receiver reports CPB_EVENT_TRANSFER_ENDED once with CPB_TRANSFER_END_FORGOTTEN and \
             sends nothing, and the sender reports no end",
        ),
        &format!(
            "forget_transfers {:?}; the receiver ended {at_the_receiver:02x?} and sent {sent} messages; the sender ended \
             {at_the_sender:02x?}",
            forgotten.status
        ),
        forgotten.is_ok() && at_the_receiver == expected_ends && sent == 0 && at_the_sender.is_empty(),
    )?;
    let mark = world.mark();
    let status = send_run_packet(&mut world, &sender, &receiver, number, FIRST_DATA_PACKET, false)?;
    settle_network(&mut world, TEST)?;
    let (_, packets) = transfers_taken(&world, receiver.device, mark, &sender.reference);
    let named = world.logs_since(taker, mark).iter().any(|log| log.check == cpb_check::CPB_CHECK_THRESHOLD);
    check(
        &world,
        required(
            TEST,
            &[],
            "format 9.5; api.md A.5",
            "the sender's next data packet of the transfer goes out (CPB_STATUS_OK), and the receiver discards it: \
             no CPB_EVENT_PACKET_ACCEPTED, the log names CPB_CHECK_THRESHOLD",
        ),
        &format!("send_data {status:?}; the receiver accepted {packets:?}; CPB_CHECK_THRESHOLD logged: {named}"),
        status == cpb_status::CPB_STATUS_OK && packets.is_empty() && named,
    )
}

/// The host certifies a revocation of the key of a group member: another group member that takes
/// the group state certificate ends the transfers it has open with that device, both ways, with
/// `CPB_TRANSFER_END_PEER_KEY_REVOKED`, and opens none to it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_key_revocation_ends_the_transfers_with_that_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_ends.rs::a_key_revocation_ends_the_transfers_with_that_device";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, TWO_MEMBERS)?;
        let (revoked, holder) = (member_at(&group, 0)?, member_at(&group, 1)?);
        let transfers = [opened(&mut world, TEST, &revoked, &holder)?, opened(&mut world, TEST, &holder, &revoked)?];
        let mark = world.mark();
        let devices = json::object([("devices", Value::Array(vec![bytes_change(&revoked.reference)]))]);
        captured.command(&mut world, &host, "certify", [("changes", json::object([("revoked", devices)]))])?;
        settle_network(&mut world, TEST)?;
        let ended = ended_since(&world, holder.device, mark);
        let reason = cpb_transfer_end_reason::CPB_TRANSFER_END_PEER_KEY_REVOKED;
        let expected_ends = ends_of(holder.device, &transfers, reason);
        let (reopened, _) = open_run_transfer(&mut world, &holder, &revoked, RUN_TRANSFER_LENGTH)?;
        let observed = format!(
            "ended {ended:02x?}, expected {expected_ends:02x?}; open_transfer {reopened:?}; events: {}",
            event_kinds(&world, Participant::Device(holder.device), mark)
        );
        let claim = required(
            TEST,
            &[],
            "api.md 5.3, A.2; format 6.7",
            "a group member that takes a group state certificate revoking the key of a device reports \
             CPB_EVENT_TRANSFER_ENDED once for each transfer it held with it, outgoing and incoming, with \
             CPB_TRANSFER_END_PEER_KEY_REVOKED, and cpb_core_open_transfer to it returns \
             CPB_STATUS_PEER_KEY_REVOKED",
        );
        let held = ended == expected_ends && reopened == cpb_status::CPB_STATUS_PEER_KEY_REVOKED;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device that is ready and may send to another, but holds no session of it since its own
/// restart, because nothing of the other reaches it: `cpb_core_open_transfer` returns
/// `CPB_STATUS_NO_PEER_SESSION` and sends nothing, on a group member and on the host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_transfer_to_a_device_whose_session_is_not_held_is_refused() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/transfer_ends.rs::a_transfer_to_a_device_whose_session_is_not_held_is_refused";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let (member, silent) = (member_at(&group, 0)?, member_at(&group, 1)?);
    world.isolated.push(Participant::Device(silent.device));
    for sender in [&group.host, &member] {
        restart(&mut world, TEST, sender.device)?;
        settle_network(&mut world, TEST)?;
        let ready = state_of(&mut world, sender.device)?.ready;
        step(
            &world,
            TEST,
            "api.md A.2; format 6.7, 9.6",
            "the restarted device is ready again without the silent one",
            &format!("ready {ready}"),
            ready,
        )?;
        let mark = world.mark();
        let (status, _) = open_run_transfer(&mut world, sender, &silent, RUN_TRANSFER_LENGTH)?;
        let sent = world.sent_since(Participant::Device(sender.device), mark).len();
        let expected = format!(
            "{} is ready, may send to the device and holds no session of it: cpb_core_open_transfer returns \
             CPB_STATUS_NO_PEER_SESSION and nothing is sent",
            String::from_utf8_lossy(&sender.name)
        );
        check(
            &world,
            required(TEST, &[], "api.md 6.1, A.4", &expected),
            &format!("{status:?}; {sent} messages sent"),
            status == cpb_status::CPB_STATUS_NO_PEER_SESSION && sent == 0,
        )?;
    }
    Ok(())
}
