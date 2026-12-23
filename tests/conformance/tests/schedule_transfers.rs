// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs of the bus model about transfers, played on the core in an order the test chooses: two
//! transfers open at once, packets delivered out of order, a transfer that ends below its declared
//! length, a permission one way only, a suspension that stops only what the member sends, a receiver
//! that restarts during a transfer and a forgotten transfer number taken again after a restart.
//! `tests/model.toml` names the runs each test plays; the oracle checks the model's properties after
//! every step.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::restart;
use cpb_conformance::core_commands::Refusal;
use cpb_conformance::group::{
    Member, begin_member_sessions, event_kinds, group_with_members, settle_network, step, step_ok,
};
use cpb_conformance::manage::{Change, approve};
use cpb_conformance::observe::required;
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, send_run_packet, take_sent_by,
    transfer_goes_through, transfers_taken,
};
use cpb_conformance::{Failure, check};
use cpb_simulator::{Participant, World};
use cpb_sys::cpb_status;

/// The seed of every run in this file.
const SEED: u64 = 0x5452_414e_5346_4552;
/// Two group members: the sender and the receiver, neither of them the host.
const TWO_MEMBERS: usize = 2;
/// One group member.
const ONE_MEMBER: usize = 1;
/// The declared length of a transfer that ends below it.
const LONGER_TRANSFER_LENGTH: u32 = 3;
/// The data packet that a transfer of `RUN_TRANSFER_LENGTH` ends with.
const LAST_DATA_PACKET: u32 = RUN_TRANSFER_LENGTH;

/// The two group members of a run: the sender, then the receiver.
fn sender_and_receiver(group: &cpb_conformance::group::Group) -> Result<(Member, Member), Failure> {
    Ok((member_at(group, 0)?, member_at(group, 1)?))
}

/// A group member takes two transfers of another group member open at the same time (run
/// `receiver_holds_two_transfers_at_once`); the data packets of the first it takes in the order the
/// network gives them, the higher numbered first (run `packets_are_accepted_out_of_order`); the second,
/// declared three packets long, ends with its second packet, marked last, after a first one without the
/// mark (run `transfer_ends_below_its_maximum_length`). A packet numbered above the declared length, or
/// after the packet marked last, the sender refuses with `CPB_STATUS_TRANSFER_LIMIT` (impossible run
/// `sender_sends_nothing_above_the_last_packet`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_takes_two_transfers_at_once_in_any_order_of_their_packets() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_transfers.rs::a_member_takes_two_transfers_at_once_in_any_order_of_their_packets";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let (sender, receiver) = sender_and_receiver(&group)?;
    let mark = world.mark();
    let (first_opened, first) = open_run_transfer(&mut world, &sender, &receiver, RUN_TRANSFER_LENGTH)?;
    let (second_opened, second) = open_run_transfer(&mut world, &sender, &receiver, LONGER_TRANSFER_LENGTH)?;
    settle_network(&mut world, TEST)?;
    let (opened, _) = transfers_taken(&world, receiver.device, mark, &sender.reference);
    step(
        &world,
        TEST,
        "models/bus/bus_traces.pyv.part, run receiver_holds_two_transfers_at_once",
        "a group member opens two transfers to another (CPB_STATUS_OK each), and the receiver takes both setup \
         packets: two transfers open at once",
        &format!("open {first_opened:?} and {second_opened:?}; the receiver took transfers {opened:?}"),
        first_opened == cpb_status::CPB_STATUS_OK
            && second_opened == cpb_status::CPB_STATUS_OK
            && opened.contains(&first)
            && opened.contains(&second),
    )?;
    let mark = world.mark();
    let early = send_run_packet(&mut world, &sender, &receiver, first, FIRST_DATA_PACKET, false)?;
    let late = send_run_packet(&mut world, &sender, &receiver, first, LAST_DATA_PACKET, true)?;
    let mut sent = take_sent_by(&mut world, sender.device);
    sent.reverse();
    for envelope in sent {
        world.deliver_to(&envelope, Participant::Device(receiver.device))?;
    }
    settle_network(&mut world, TEST)?;
    let (_, packets) = transfers_taken(&world, receiver.device, mark, &sender.reference);
    let in_order: Vec<u64> =
        packets.iter().filter(|(transfer, _)| *transfer == first).map(|(_, packet)| *packet).collect();
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_traces.pyv.part, run packets_are_accepted_out_of_order; format 9.5",
            "the receiver accepts the data packets of a transfer in the order the network gives them: packet 2, then \
             packet 1",
        ),
        &format!("sent {early:?} and {late:?}; accepted in order {in_order:?}"),
        in_order == [u64::from(LAST_DATA_PACKET), u64::from(FIRST_DATA_PACKET)],
    )?;
    let mark = world.mark();
    let unmarked = send_run_packet(&mut world, &sender, &receiver, second, FIRST_DATA_PACKET, false)?;
    settle_network(&mut world, TEST)?;
    let marked = send_run_packet(&mut world, &sender, &receiver, second, LAST_DATA_PACKET, true)?;
    settle_network(&mut world, TEST)?;
    let (_, packets) = transfers_taken(&world, receiver.device, mark, &sender.reference);
    let taken: Vec<u64> =
        packets.iter().filter(|(transfer, _)| *transfer == second).map(|(_, packet)| *packet).collect();
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_traces.pyv.part, run transfer_ends_below_its_maximum_length; format 9.5",
            "a transfer declared three packets long ends with its second packet marked last: the receiver accepts \
             packet 1 without the mark, then packet 2 with it",
        ),
        &format!("sent {unmarked:?} and {marked:?}; accepted {taken:?}"),
        taken == [u64::from(FIRST_DATA_PACKET), u64::from(LAST_DATA_PACKET)],
    )?;
    let sender_participant = Participant::Device(sender.device);
    let refused_mark = world.mark();
    let after_last = send_run_packet(&mut world, &sender, &receiver, second, LONGER_TRANSFER_LENGTH, false)?;
    let sent_after_last = world.sent_since(sender_participant, refused_mark).len();
    let (third_opened, third) = open_run_transfer(&mut world, &sender, &receiver, RUN_TRANSFER_LENGTH)?;
    settle_network(&mut world, TEST)?;
    let beyond_mark = world.mark();
    let beyond = send_run_packet(&mut world, &sender, &receiver, third, LONGER_TRANSFER_LENGTH, true)?;
    let sent_beyond = world.sent_since(sender_participant, beyond_mark).len();
    settle_network(&mut world, TEST)?;
    let (_, refused_taken) = transfers_taken(&world, receiver.device, refused_mark, &sender.reference);
    let limit = cpb_status::CPB_STATUS_TRANSFER_LIMIT;
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run sender_sends_nothing_above_the_last_packet; api.md 6.1",
            "the sender refuses a data packet after the one marked last, and one numbered above the declared length: \
             CPB_STATUS_TRANSFER_LIMIT, and sends neither: the receiver accepts no data packet",
        ),
        &format!(
            "after the last {after_last:?}, messages sent {sent_after_last}; open {third_opened:?}; beyond the length \
             {beyond:?}, messages sent {sent_beyond}; data packets the receiver accepted {refused_taken:?}"
        ),
        after_last == limit
            && sent_after_last == 0
            && third_opened == cpb_status::CPB_STATUS_OK
            && beyond == limit
            && sent_beyond == 0
            && refused_taken.is_empty(),
    )
}

/// Once the packet marked last is given, the sender gives no more data packets of that transfer: none of
/// a larger number, none of a smaller one the receiver may have missed, and not the last again. Before
/// it, a packet given already may be given again (format 9.5, api.md 6.1).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_sender_gives_nothing_after_the_packet_marked_last() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_transfers.rs::a_sender_gives_nothing_after_the_packet_marked_last";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let (sender, receiver) = sender_and_receiver(&group)?;
    let (opened, transfer) = open_run_transfer(&mut world, &sender, &receiver, LONGER_TRANSFER_LENGTH)?;
    let mut give = |packet, last| send_run_packet(&mut world, &sender, &receiver, transfer, packet, last);
    let before = [give(FIRST_DATA_PACKET, false)?, give(FIRST_DATA_PACKET, false)?, give(LAST_DATA_PACKET, true)?];
    settle_network(&mut world, TEST)?;
    let mark = world.mark();
    let mut give = |packet, last| send_run_packet(&mut world, &sender, &receiver, transfer, packet, last);
    let refused = [
        give(LONGER_TRANSFER_LENGTH, false)?,
        give(LONGER_TRANSFER_LENGTH, true)?,
        give(FIRST_DATA_PACKET, false)?,
        give(LAST_DATA_PACKET, false)?,
        give(LAST_DATA_PACKET, true)?,
    ];
    let sent = world.sent_since(Participant::Device(sender.device), mark).len();
    let limit = cpb_status::CPB_STATUS_TRANSFER_LIMIT;
    let expected = "the sender gives a data packet again before the one marked last (CPB_STATUS_OK), and after that one \
                    no data packet of the transfer, larger, smaller or the same: CPB_STATUS_TRANSFER_LIMIT, \
                    nothing is sent";
    let observed =
        format!("open {opened:?}; before the last and the last {before:?}; after it {refused:?}, messages sent {sent}");
    let held = before.iter().all(|status| *status == cpb_status::CPB_STATUS_OK)
        && refused.iter().all(|status| *status == limit)
        && sent == 0;
    check(&world, required(TEST, &[], "format 9.5; api.md 6.1", expected), &observed, held)
}

/// The group owner allows one device to send to another but not back: the host to a group member, and
/// one group member to another. The transfer of the one allowed is accepted (run
/// `host_sends_to_a_member_that_may_not_answer`), though the pipe of the two would carry both ways, and
/// `cpb_core_open_transfer` of the other returns `CPB_STATUS_NOT_PERMITTED` (format 6.3, 7.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_permission_one_way_lets_only_one_side_send() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_transfers.rs::a_permission_one_way_lets_only_one_side_send";
    let suite = run_suite(TEST)?;
    for sender_is_host in [true, false] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let forbidden = member_at(&group, 0)?;
        let allowed = if sender_is_host { group.host.clone() } else { member_at(&group, 1)? };
        let one_way = Change::Permission { sender: &forbidden.reference, receiver: &allowed.reference, allowed: false };
        approve(&mut world, TEST, &group, &[one_way])?;
        begin_member_sessions(&mut world, TEST, &group)?;
        transfer_goes_through(
            &mut world,
            TEST,
            "models/bus/bus_traces.pyv.part, run host_sends_to_a_member_that_may_not_answer",
            &allowed,
            &forbidden,
        )?;
        let mark = world.mark();
        let (refused, _) = open_run_transfer(&mut world, &forbidden, &allowed, RUN_TRANSFER_LENGTH)?;
        let sent = world.sent_since(Participant::Device(forbidden.device), mark).len();
        check(
            &world,
            required(
                TEST,
                &[],
                "format 6.3, 7.2; api.md 6.1",
                "a group member that the group state does not allow to send to a device opens no transfer to it, \
                 though that device may send to the group member: CPB_STATUS_NOT_PERMITTED, nothing sent",
            ),
            &format!("allowed sender is the host: {sender_is_host}; {refused:?}; messages sent {sent}"),
            refused == cpb_status::CPB_STATUS_NOT_PERMITTED && sent == 0,
        )?;
    }
    Ok(())
}

/// A group member opens a transfer to the host; the host suspends it. The member sends no data in the
/// transfer it opened before (impossible run `suspended_member_sends_no_data_in_an_open_transfer`:
/// `CPB_STATUS_SUSPENDED`), and still accepts the setup packet of a transfer of the host (run
/// `suspended_member_still_receives_from_the_host`: a suspension stops only what the member sends).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_suspended_member_sends_nothing_and_still_takes_the_host_transfer() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_transfers.rs::a_suspended_member_sends_nothing_and_still_takes_the_host_transfer";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let (opened, transfer) = open_run_transfer(&mut world, &member, &group.host, RUN_TRANSFER_LENGTH)?;
    settle_network(&mut world, TEST)?;
    let call = world.suspend_member(group.host.device, &member.reference)?;
    step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
    settle_network(&mut world, TEST)?;
    let mark = world.mark();
    let held_back = send_run_packet(&mut world, &member, &group.host, transfer, FIRST_DATA_PACKET, false)?;
    settle_network(&mut world, TEST)?;
    let (_, packets) = transfers_taken(&world, group.host.device, mark, &member.reference);
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run suspended_member_sends_no_data_in_an_open_transfer; format 6.7",
            "a suspended group member sends no data in a transfer it opened before the suspension: \
             CPB_STATUS_SUSPENDED, and the host accepts no packet of it",
        ),
        &format!("open {opened:?}; send_data {held_back:?}; the host accepted {packets:?}"),
        opened == cpb_status::CPB_STATUS_OK && held_back == cpb_status::CPB_STATUS_SUSPENDED && packets.is_empty(),
    )?;
    let mark = world.mark();
    let (host_opened, _) = open_run_transfer(&mut world, &group.host, &member, RUN_TRANSFER_LENGTH)?;
    settle_network(&mut world, TEST)?;
    let (taken, _) = transfers_taken(&world, member.device, mark, &group.host.reference);
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_traces.pyv.part, run suspended_member_still_receives_from_the_host; format 6.7",
            "a suspended group member still accepts the setup packet of a transfer of the host: \
             CPB_EVENT_TRANSFER_OPENED",
        ),
        &format!(
            "open {host_opened:?}; the member took transfers {taken:?}; events: {}",
            event_kinds(&world, Participant::Device(member.device), mark)
        ),
        host_opened == cpb_status::CPB_STATUS_OK && !taken.is_empty(),
    )
}

/// A group member opens a transfer to another; the receiver restarts, and the sender takes the
/// announcement of its new session. The sender sends nothing more in the transfer it opened to the
/// older session (impossible run `sender_sends_nothing_to_a_replaced_session`) and opens its next
/// transfer to the new one (impossible run `sender_opens_no_transfer_to_a_replaced_session`), which the
/// receiver accepts (run `sender_follows_the_receiver_to_its_new_session`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_sender_sends_only_to_the_newest_session_of_its_receiver() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_transfers.rs::a_sender_sends_only_to_the_newest_session_of_its_receiver";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let (sender, receiver) = sender_and_receiver(&group)?;
    let (opened, transfer) = open_run_transfer(&mut world, &sender, &receiver, RUN_TRANSFER_LENGTH)?;
    settle_network(&mut world, TEST)?;
    restart(&mut world, TEST, receiver.device)?;
    let mark = world.mark();
    let old = send_run_packet(&mut world, &sender, &receiver, transfer, FIRST_DATA_PACKET, false)?;
    settle_network(&mut world, TEST)?;
    let (_, packets) = transfers_taken(&world, receiver.device, mark, &sender.reference);
    check(
        &world,
        required(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run sender_sends_nothing_to_a_replaced_session; format 7.1, 9.5",
            "once the sender holds the receiver's new session, it sends nothing in the transfer it opened to the \
             older one: cpb_core_send_data does not return CPB_STATUS_OK, and the receiver accepts nothing",
        ),
        &format!("open {opened:?}; send_data in the old transfer {old:?}; the receiver accepted {packets:?}"),
        opened == cpb_status::CPB_STATUS_OK && Refusal::AnyRefusal.admits(old) && packets.is_empty(),
    )?;
    transfer_goes_through(
        &mut world,
        TEST,
        "models/bus/bus_traces.pyv.part, run sender_follows_the_receiver_to_its_new_session; bus_impossible.pyv.part, \
         run sender_opens_no_transfer_to_a_replaced_session",
        &sender,
        &receiver,
    )
}

/// A receiver forgets the transfers of a sender up to the one it took. After the sender restarts, the
/// receiver takes the announcement of its new session and a transfer of it whatever its number (run
/// `threshold_ends_with_the_session_of_the_sender`); after both restart, the same (run
/// `threshold_ends_with_the_session_of_the_receiver`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_forgotten_transfer_number_is_taken_again_after_a_restart() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_transfers.rs::a_forgotten_transfer_number_is_taken_again_after_a_restart";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let (sender, receiver) = sender_and_receiver(&group)?;
    let runs: [(&str, &[usize]); 2] = [
        ("models/bus/bus_traces.pyv.part, run threshold_ends_with_the_session_of_the_sender", &[sender.device]),
        (
            "models/bus/bus_traces.pyv.part, run threshold_ends_with_the_session_of_the_receiver",
            &[receiver.device, sender.device],
        ),
    ];
    for (section, restarted) in runs {
        let mark = world.mark();
        let (opened, transfer) = open_run_transfer(&mut world, &sender, &receiver, RUN_TRANSFER_LENGTH)?;
        settle_network(&mut world, TEST)?;
        let (taken, _) = transfers_taken(&world, receiver.device, mark, &sender.reference);
        step(
            &world,
            TEST,
            "format 9.5",
            "the receiver takes the setup packet of the sender's transfer",
            &format!("open {opened:?}, transfer {transfer}; taken {taken:?}"),
            taken.contains(&transfer),
        )?;
        let call = world.forget_transfers(receiver.device, &sender.reference, transfer)?;
        step_ok(&world, TEST, "api.md 6", call)?;
        for device in restarted {
            restart(&mut world, TEST, *device)?;
        }
        let mark = world.mark();
        let (again, number) = open_run_transfer(&mut world, &sender, &receiver, RUN_TRANSFER_LENGTH)?;
        settle_network(&mut world, TEST)?;
        let (taken, _) = transfers_taken(&world, receiver.device, mark, &sender.reference);
        check(
            &world,
            required(
                TEST,
                &[],
                section,
                "after the restart the receiver takes the sender's next transfer, whatever its number",
            ),
            &format!("forgot up to {transfer}; open {again:?}, transfer {number}; taken {taken:?}"),
            again == cpb_status::CPB_STATUS_OK && taken.contains(&number),
        )?;
    }
    Ok(())
}

/// A transfer the receiver took whole stays remembered, and raises no threshold (format 9.5; goals
/// 3 and 4): the setup packet of an earlier transfer of the same sender, delayed by the network
/// until the later transfer was taken whole, is still taken while there is room; the setup packet
/// of the transfer taken whole, given again in the same sessions and group state, is not.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_transfer_taken_whole_is_remembered_and_an_earlier_one_still_taken() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_transfers.rs::a_transfer_taken_whole_is_remembered_and_an_earlier_one_still_taken";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let (sender, receiver) = sender_and_receiver(&group)?;
    let receiver_participant = Participant::Device(receiver.device);
    let (earlier_opened, earlier) = open_run_transfer(&mut world, &sender, &receiver, RUN_TRANSFER_LENGTH)?;
    let delayed = take_sent_by(&mut world, sender.device);
    let mark = world.mark();
    let (later_opened, later) = open_run_transfer(&mut world, &sender, &receiver, RUN_TRANSFER_LENGTH)?;
    for packet in FIRST_DATA_PACKET..=LAST_DATA_PACKET {
        let status = send_run_packet(&mut world, &sender, &receiver, later, packet, packet == LAST_DATA_PACKET)?;
        step(&world, TEST, "api.md 6.1", "cpb_core_send_data returns CPB_STATUS_OK", &format!("{status:?}"), {
            status == cpb_status::CPB_STATUS_OK
        })?;
    }
    let later_messages = take_sent_by(&mut world, sender.device);
    for envelope in &later_messages {
        world.deliver_to(envelope, receiver_participant)?;
    }
    settle_network(&mut world, TEST)?;
    let (_, packets) = transfers_taken(&world, receiver.device, mark, &sender.reference);
    let whole: Vec<u64> =
        packets.iter().filter(|(transfer, _)| *transfer == later).map(|(_, packet)| *packet).collect();
    step(
        &world,
        TEST,
        "format 9.5",
        "the receiver takes the later transfer whole, both of its data packets",
        &format!("open {earlier_opened:?} and {later_opened:?}; packets of the later transfer taken {whole:?}"),
        earlier_opened == cpb_status::CPB_STATUS_OK
            && later_opened == cpb_status::CPB_STATUS_OK
            && whole.len() == usize::try_from(RUN_TRANSFER_LENGTH).unwrap_or(usize::MAX),
    )?;

    let mark = world.mark();
    for envelope in &delayed {
        world.deliver_to(envelope, receiver_participant)?;
    }
    settle_network(&mut world, TEST)?;
    let (opened, _) = transfers_taken(&world, receiver.device, mark, &sender.reference);
    check(
        &world,
        required(
            TEST,
            &[],
            "goals 3 and 4; format 9.5",
            "the setup packet of the earlier transfer, delivered after the later transfer was taken whole, is taken: \
             a transfer taken whole raises no threshold of transfer numbers while there is room",
        ),
        &format!("earlier transfer {earlier}, later {later}; transfers taken now {opened:?}"),
        opened.contains(&earlier),
    )?;

    let setup = later_messages.first().ok_or("the later transfer sent no setup packet")?;
    let mark = world.mark();
    let call = world.deliver_to(setup, receiver_participant)?;
    settle_network(&mut world, TEST)?;
    let (opened, _) = transfers_taken(&world, receiver.device, mark, &sender.reference);
    check(
        &world,
        required(
            TEST,
            &[],
            "goal 4; format 9.5",
            "the setup packet of the transfer taken whole, given again in the same sessions and group state, is \
             discarded and opens nothing",
        ),
        &format!(
            "{:?}; transfers taken {opened:?}; receiver: {}",
            call.status,
            event_kinds(&world, receiver_participant, mark)
        ),
        call.status == cpb_status::CPB_STATUS_DISCARDED && !opened.contains(&later),
    )
}
