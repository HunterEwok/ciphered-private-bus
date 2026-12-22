// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a receiver with finite memory remembers of incoming transfers and packets (goal 4; format
//! 9.5; `cpb_core_limits`): a transfer taken whole keeps its place among `max_open_transfers` until
//! a new transfer needs the place, and then it is forgotten under a raised threshold; with no
//! transfer taken whole, a new setup packet is discarded with `CPB_CHECK_CAPACITY` and the open
//! transfers go on. Of the packet numbers of a transfer, the receiver keeps `receive_window` above
//! the threshold of the transfer; a number beyond the window moves it and the threshold with it.
//! The receiver is the host, whose limits the test chooses; the sender is a group member.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, event_kinds, hosted_group_with,
    new_device, settle_network, step,
};
use cpb_conformance::observe::required;
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, open_run_transfer, run_suite, send_run_packet, take_sent_by, transfers_taken,
};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4d45_4d4f_5259;
/// The display name the sender proposes.
const SENDER_NAME: &[u8] = b"sender";
/// The places of incoming transfers of the host in the test of a full table.
const TWO_PLACES: u32 = 2;
/// A transfer of one data packet.
const ONE_PACKET: u32 = 1;
/// A transfer of two data packets.
const TWO_PACKETS: u32 = 2;
/// The data packets the host accepts in a transfer of a protocol without its own limit, in the test
/// of the default limit.
const DEFAULT_LIMIT: u32 = 2;
/// The declared length of the transfer of the test of the default limit: more than it accepts.
const BEYOND_THE_DEFAULT_LIMIT: u32 = DEFAULT_LIMIT + 2;
/// Where the limit stands among the numbers of `CPB_EVENT_TRANSFER_OPENED`: after the length.
const LIMIT_AT: usize = 1;
/// The packet numbers the host keeps above the threshold of a transfer in the test of the window.
const WINDOW: u32 = 4;
/// The declared length of the transfer of the test of the window.
const WINDOW_TRANSFER_LENGTH: u32 = 2 * WINDOW;
/// A packet number beyond the first window: the window then ends with it.
const BEYOND_THE_WINDOW: u32 = 2 * WINDOW;
/// The threshold once packet `BEYOND_THE_WINDOW` moved the window to end with it: a packet number
/// never taken that is exactly at it.
const AT_THE_MOVED_THRESHOLD: u32 = BEYOND_THE_WINDOW - WINDOW;
/// A packet number never taken that falls below the threshold once the window moved.
const BELOW_THE_MOVED_WINDOW: u32 = AT_THE_MOVED_THRESHOLD - ONE_PACKET;
/// A packet number inside the moved window, never taken.
const INSIDE_THE_MOVED_WINDOW: u32 = WINDOW + 1;

/// A group whose host has the configuration `limit` sets, and one group member, the sender, both
/// in a session and ready.
fn group_with_a_limited_host(
    world: &mut World,
    test: &str,
    limit: impl FnOnce(&mut DeviceConfig),
) -> Result<(Group, Member), Failure> {
    let suite = run_suite(test)?;
    let mut config = DeviceConfig::new(suite);
    limit(&mut config);
    let mut group = hosted_group_with(world, test, config)?;
    let device = new_device(world, test, "sender", suite)?;
    bootstrap_with_host_code(world, test, &group, device, SENDER_NAME)?;
    admit_held_devices(world, test, &mut group)?;
    begin_member_sessions(world, test, &group)?;
    let sender = group.members.first().cloned().ok_or("the sender was not admitted")?;
    Ok((group, sender))
}

/// The sender opens a transfer of `length` to the host and sends `sent` of its data packets, the
/// last of the transfer with the end mark; the messages stay with the test, in the order sent: the
/// setup packet first, then data packet 1 and on. Gives the transfer number and the messages.
fn held_transfer(
    world: &mut World,
    test: &str,
    sender: &Member,
    host: &Member,
    length: u32,
    sent: u32,
) -> Result<(u32, Vec<Envelope>), Failure> {
    let (opened, transfer) = open_run_transfer(world, sender, host, length)?;
    let mut statuses = vec![opened];
    for packet in FIRST_DATA_PACKET..=sent {
        statuses.push(send_run_packet(world, sender, host, transfer, packet, packet == length)?);
    }
    step(
        world,
        test,
        "api.md 6.1",
        "the sender's cpb_core_open_transfer and cpb_core_send_data return CPB_STATUS_OK",
        &format!("{statuses:?}"),
        statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_OK),
    )?;
    Ok((transfer, take_sent_by(world, sender.device)))
}

/// Gives the host `messages` and lets the network settle; gives the statuses of the calls.
fn deliver(world: &mut World, test: &str, host: usize, messages: &[Envelope]) -> Result<Vec<cpb_status>, Failure> {
    let mut statuses = Vec::new();
    for envelope in messages {
        statuses.push(world.deliver_to(envelope, Participant::Device(host))?.status);
    }
    settle_network(world, test)?;
    Ok(statuses)
}

/// The checks the host's log records name since `mark`.
fn checks_since(world: &World, host: usize, mark: usize) -> Vec<cpb_check> {
    world.logs_since(Participant::Device(host), mark).iter().map(|log| log.check).collect()
}

/// With its table of incoming transfers full, the host forgets a transfer it took whole to take a
/// new one, and the open transfer goes on; once every place holds an open transfer, a new setup
/// packet is discarded with `CPB_CHECK_CAPACITY` and the open transfers go on. The setup packet of
/// the forgotten transfer, given again, is not taken.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_full_table_forgets_a_transfer_taken_whole_and_keeps_open_ones() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/transfer_memory.rs::a_full_table_forgets_a_transfer_taken_whole_and_keeps_open_ones";
    let mut world = World::new(SEED);
    let (group, sender) =
        group_with_a_limited_host(&mut world, TEST, |config| config.limits.max_open_transfers = TWO_PLACES)?;
    let host = group.host.clone();
    let mark = world.mark();
    let (whole, whole_messages) = held_transfer(&mut world, TEST, &sender, &host, ONE_PACKET, ONE_PACKET)?;
    deliver(&mut world, TEST, host.device, &whole_messages)?;
    let (open, open_messages) = held_transfer(&mut world, TEST, &sender, &host, TWO_PACKETS, ONE_PACKET)?;
    deliver(&mut world, TEST, host.device, &open_messages)?;
    let (taken, _) = transfers_taken(&world, host.device, mark, &sender.reference);
    step(
        &world,
        TEST,
        "format 9.5",
        "the host takes a transfer whole and opens a second, which fills its two places",
        &format!("transfers taken {taken:?}"),
        taken.contains(&whole) && taken.contains(&open),
    )?;

    let mark = world.mark();
    let (newer, newer_messages) = held_transfer(&mut world, TEST, &sender, &host, TWO_PACKETS, 0)?;
    deliver(&mut world, TEST, host.device, &newer_messages)?;
    let status = send_run_packet(&mut world, &sender, &host, open, TWO_PACKETS, true)?;
    settle_network(&mut world, TEST)?;
    let (opened, packets) = transfers_taken(&world, host.device, mark, &sender.reference);
    let open_went_on = packets.contains(&(open, u64::from(TWO_PACKETS)));
    check(
        &world,
        required(
            TEST,
            &[],
            "goal 4; format 9.5",
            "with both places taken, one by a transfer taken whole, the host forgets that transfer and takes the \
             new setup packet; the open transfer goes on: its last data packet is accepted",
        ),
        &format!(
            "new transfer {newer} taken: {}; last packet of the open transfer sent {status:?}, accepted: \
             {open_went_on}; host: {}",
            opened.contains(&newer),
            event_kinds(&world, Participant::Device(host.device), mark)
        ),
        opened.contains(&newer) && open_went_on,
    )?;

    let mark = world.mark();
    let setup = whole_messages.first().ok_or("the transfer taken whole sent no setup packet")?;
    let again = deliver(&mut world, TEST, host.device, std::slice::from_ref(setup))?;
    let (opened, _) = transfers_taken(&world, host.device, mark, &sender.reference);
    check(
        &world,
        required(
            TEST,
            &[],
            "goal 4; format 9.5",
            "the setup packet of the forgotten transfer, given again, is discarded and opens nothing",
        ),
        &format!("{again:?}; transfers taken {opened:?}"),
        again == [cpb_status::CPB_STATUS_DISCARDED] && !opened.contains(&whole),
    )?;

    // The newer transfer and the one after it hold both places, open; a third finds no room.
    let (fourth, fourth_messages) = held_transfer(&mut world, TEST, &sender, &host, TWO_PACKETS, 0)?;
    deliver(&mut world, TEST, host.device, &fourth_messages)?;
    let mark = world.mark();
    let (refused, refused_messages) = held_transfer(&mut world, TEST, &sender, &host, TWO_PACKETS, 0)?;
    let statuses = deliver(&mut world, TEST, host.device, &refused_messages)?;
    let checks = checks_since(&world, host.device, mark);
    let mut went_on = Vec::new();
    for transfer in [newer, fourth] {
        went_on.push(send_run_packet(&mut world, &sender, &host, transfer, FIRST_DATA_PACKET, false)?);
    }
    settle_network(&mut world, TEST)?;
    let (opened, packets) = transfers_taken(&world, host.device, mark, &sender.reference);
    let both_went_on =
        [newer, fourth].iter().all(|transfer| packets.contains(&(*transfer, u64::from(FIRST_DATA_PACKET))));
    check(
        &world,
        required(
            TEST,
            &[],
            "goal 4; format 9.5; api.md A.6",
            "with both places held by open transfers, the host discards a new setup packet naming CPB_CHECK_CAPACITY \
             and the open transfers go on: a data packet of each is accepted",
        ),
        &format!(
            "setup {statuses:?}, checks {checks:?}, transfer {refused} taken: {}; data sent {went_on:?}, accepted in \
             both: {both_went_on}",
            opened.contains(&refused)
        ),
        statuses == [cpb_status::CPB_STATUS_DISCARDED]
            && checks.contains(&cpb_check::CPB_CHECK_CAPACITY)
            && !opened.contains(&refused)
            && both_went_on,
    )
}

/// The host forgets a transfer it took whole to make room for a new one while a transfer with a lower
/// number is still open: the threshold for new transfers rises to the forgotten one, and the open
/// one stays above it all the same. Its data packets are still taken; the setup packet of the
/// forgotten transfer, and that of a transfer below it which the host never saw, are discarded with
/// `CPB_CHECK_THRESHOLD`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_open_transfer_outlives_the_threshold_that_passes_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/transfer_memory.rs::an_open_transfer_outlives_the_threshold_that_passes_it";
    let mut world = World::new(SEED);
    let (group, sender) =
        group_with_a_limited_host(&mut world, TEST, |config| config.limits.max_open_transfers = TWO_PLACES)?;
    let host = group.host.clone();
    let mark = world.mark();
    let (open, open_messages) = held_transfer(&mut world, TEST, &sender, &host, TWO_PACKETS, ONE_PACKET)?;
    deliver(&mut world, TEST, host.device, &open_messages)?;
    let (unseen, unseen_messages) = held_transfer(&mut world, TEST, &sender, &host, TWO_PACKETS, 0)?;
    let (whole, whole_messages) = held_transfer(&mut world, TEST, &sender, &host, ONE_PACKET, ONE_PACKET)?;
    deliver(&mut world, TEST, host.device, &whole_messages)?;
    let (newer, newer_messages) = held_transfer(&mut world, TEST, &sender, &host, TWO_PACKETS, 0)?;
    deliver(&mut world, TEST, host.device, &newer_messages)?;
    let (taken, _) = transfers_taken(&world, host.device, mark, &sender.reference);
    step(
        &world,
        TEST,
        "goal 4; format 9.5",
        "the host opens a transfer, takes a later one whole and forgets that one to take a third",
        &format!("transfers in order {open}, {unseen} (held back), {whole}, {newer}; taken {taken:?}"),
        taken == [open, whole, newer] && open < unseen && unseen < whole,
    )?;

    let mark = world.mark();
    let mut outcomes = Vec::new();
    for (transfer, messages) in [(whole, &whole_messages), (unseen, &unseen_messages)] {
        let setup = messages.first().ok_or("a transfer sent no setup packet")?;
        let setup_mark = world.mark();
        let statuses = deliver(&mut world, TEST, host.device, std::slice::from_ref(setup))?;
        outcomes.push((transfer, statuses, checks_since(&world, host.device, setup_mark)));
    }
    let status = send_run_packet(&mut world, &sender, &host, open, TWO_PACKETS, true)?;
    settle_network(&mut world, TEST)?;
    let (opened, packets) = transfers_taken(&world, host.device, mark, &sender.reference);
    let refused = outcomes.iter().all(|(_, statuses, checks)| {
        *statuses == [cpb_status::CPB_STATUS_DISCARDED] && checks.contains(&cpb_check::CPB_CHECK_THRESHOLD)
    });
    check(
        &world,
        required(
            TEST,
            &[],
            "goal 4; format 9.5",
            "after the host forgets a transfer taken whole, it discards the setup packet of that transfer and of a \
             lower one it never saw, naming CPB_CHECK_THRESHOLD, and takes the last data packet of the open transfer \
             with a lower number still",
        ),
        &format!(
            "setup packets {outcomes:?}, transfers opened {opened:?}; last packet of transfer {open} sent {status:?}, \
             packets accepted {packets:?}"
        ),
        refused && opened.is_empty() && packets == [(open, u64::from(TWO_PACKETS))],
    )
}

/// The host keeps `receive_window` packet numbers above the threshold of a transfer. A number
/// beyond the window moves it so that the number is its last, and raises the threshold by as much:
/// a number at or below the new threshold is discarded with `CPB_CHECK_THRESHOLD`, taken or not; a
/// number inside the moved window not taken before is taken; one taken before is discarded with
/// `CPB_CHECK_ONCE`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_number_beyond_the_window_moves_it_and_the_threshold() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/transfer_memory.rs::a_number_beyond_the_window_moves_it_and_the_threshold";
    let mut world = World::new(SEED);
    let (group, sender) = group_with_a_limited_host(&mut world, TEST, |config| config.limits.receive_window = WINDOW)?;
    let host = group.host.clone();
    let (transfer, messages) =
        held_transfer(&mut world, TEST, &sender, &host, WINDOW_TRANSFER_LENGTH, WINDOW_TRANSFER_LENGTH)?;
    let packet = |number: u32| -> Result<Envelope, Failure> {
        let index = usize::try_from(number).map_err(|_| "a packet number beyond the platform")?;
        messages.get(index).cloned().ok_or_else(|| Failure::from(format!("no data packet {number} was sent")))
    };
    let setup = messages.first().cloned().ok_or("the transfer sent no setup packet")?;
    let mark = world.mark();
    deliver(&mut world, TEST, host.device, &[setup, packet(BEYOND_THE_WINDOW)?])?;
    let (_, taken) = transfers_taken(&world, host.device, mark, &sender.reference);
    step(
        &world,
        TEST,
        "format 9.5",
        "the host opens the transfer and takes the packet beyond the first window",
        &format!("packets taken {taken:?}"),
        taken.contains(&(transfer, u64::from(BEYOND_THE_WINDOW))),
    )?;

    let mut outcomes = Vec::new();
    for (number, expected) in [
        (BELOW_THE_MOVED_WINDOW, Some(cpb_check::CPB_CHECK_THRESHOLD)),
        (AT_THE_MOVED_THRESHOLD, Some(cpb_check::CPB_CHECK_THRESHOLD)),
        (INSIDE_THE_MOVED_WINDOW, None),
        (BEYOND_THE_WINDOW, Some(cpb_check::CPB_CHECK_ONCE)),
    ] {
        let mark = world.mark();
        let statuses = deliver(&mut world, TEST, host.device, &[packet(number)?])?;
        let checks = checks_since(&world, host.device, mark);
        let (_, taken) = transfers_taken(&world, host.device, mark, &sender.reference);
        let was_taken = taken.contains(&(transfer, u64::from(number)));
        let held = match expected {
            Some(name) => statuses == [cpb_status::CPB_STATUS_DISCARDED] && checks.contains(&name) && !was_taken,
            None => was_taken,
        };
        outcomes.push((number, statuses, checks, was_taken, held));
    }
    check(
        &world,
        required(
            TEST,
            &[],
            "goal 4; format 9.5; RFC 4303, 3.4.3",
            &format!(
                "after packet {BEYOND_THE_WINDOW} moves a window of {WINDOW} to end with it, packets \
                 {BELOW_THE_MOVED_WINDOW} and {AT_THE_MOVED_THRESHOLD}, below and at the threshold, are discarded \
                 naming CPB_CHECK_THRESHOLD, packet {INSIDE_THE_MOVED_WINDOW} is taken, and packet \
                 {BEYOND_THE_WINDOW} given again is discarded naming CPB_CHECK_ONCE"
            ),
        ),
        &format!("{outcomes:?}"),
        outcomes.iter().all(|(.., held)| *held),
    )
}

/// The receiver's own limit for a transfer is a packet number, not a count of the packets taken: of
/// a transfer longer than the limit, the first data packet to come may be the one numbered as the
/// limit, which the host takes; one numbered above it is discarded with
/// `CPB_CHECK_TRANSFER_LENGTH` though the host took none or fewer than the limit.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_limit_of_a_transfer_is_a_packet_number() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_memory.rs::the_limit_of_a_transfer_is_a_packet_number";
    let mut world = World::new(SEED);
    let (group, sender) =
        group_with_a_limited_host(&mut world, TEST, |config| config.default_receive_limit = DEFAULT_LIMIT)?;
    let host = group.host.clone();
    let mut outcomes = Vec::new();
    for order in [[DEFAULT_LIMIT + 1, DEFAULT_LIMIT], [DEFAULT_LIMIT, DEFAULT_LIMIT + 1]] {
        let (transfer, messages) =
            held_transfer(&mut world, TEST, &sender, &host, BEYOND_THE_DEFAULT_LIMIT, BEYOND_THE_DEFAULT_LIMIT)?;
        let setup = messages.first().ok_or("the transfer sent no setup packet")?;
        deliver(&mut world, TEST, host.device, std::slice::from_ref(setup))?;
        for number in order {
            let index = usize::try_from(number).map_err(|_| "a packet number beyond the platform")?;
            let packet = messages.get(index).ok_or("a data packet was not sent")?;
            let mark = world.mark();
            let statuses = deliver(&mut world, TEST, host.device, std::slice::from_ref(packet))?;
            let checks = checks_since(&world, host.device, mark);
            let (_, taken) = transfers_taken(&world, host.device, mark, &sender.reference);
            let held = if number > DEFAULT_LIMIT {
                statuses == [cpb_status::CPB_STATUS_DISCARDED]
                    && checks.contains(&cpb_check::CPB_CHECK_TRANSFER_LENGTH)
                    && taken.is_empty()
            } else {
                taken == [(transfer, u64::from(number))]
            };
            outcomes.push((number, statuses, checks, taken, held));
        }
    }
    check(
        &world,
        required(
            TEST,
            &[],
            "goal 4; format 9.5; api.md A.6",
            &format!(
                "of a transfer of {BEYOND_THE_DEFAULT_LIMIT} data packets under a limit of {DEFAULT_LIMIT}, the host \
                 takes packet {DEFAULT_LIMIT} as the first one and discards the packet after it, naming \
                 CPB_CHECK_TRANSFER_LENGTH, whichever of the two comes first"
            ),
        ),
        &format!("{outcomes:?}"),
        outcomes.iter().all(|(.., held)| *held),
    )
}

/// A host whose application set no limit of its own for the protocol of a transfer accepts as many
/// data packets of it as `cpb_core_config.default_receive_limit` says, reports that limit when the
/// transfer opens, and accepts no data packet above it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_default_limit_holds_back_packets_of_a_protocol_without_its_own() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_memory.rs::the_default_limit_holds_back_packets_of_a_protocol_without_its_own";
    let mut world = World::new(SEED);
    let (group, sender) =
        group_with_a_limited_host(&mut world, TEST, |config| config.default_receive_limit = DEFAULT_LIMIT)?;
    let host = group.host.clone();
    let (transfer, messages) =
        held_transfer(&mut world, TEST, &sender, &host, BEYOND_THE_DEFAULT_LIMIT, BEYOND_THE_DEFAULT_LIMIT)?;
    let mark = world.mark();
    deliver(&mut world, TEST, host.device, &messages)?;
    let limits: Vec<u64> = world
        .events_since(Participant::Device(host.device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED)
        .filter_map(|event| match &event.detail {
            EventDetail::Transfer { peer, transfer_number, numbers, .. }
                if *peer == sender.reference && *transfer_number == transfer =>
            {
                numbers.get(LIMIT_AT).copied()
            }
            _ => None,
        })
        .collect();
    let (_, taken) = transfers_taken(&world, host.device, mark, &sender.reference);
    let accepted: Vec<u64> =
        taken.iter().filter(|(number, _)| *number == transfer).map(|(_, packet)| *packet).collect();
    let expected: Vec<u64> = (FIRST_DATA_PACKET..=DEFAULT_LIMIT).map(u64::from).collect();
    check(
        &world,
        required(
            TEST,
            &[],
            "goal 4; format 9.5; api.md cpb_core_config, A.2",
            &format!(
                "with cpb_core_config.default_receive_limit {DEFAULT_LIMIT} and no limit of its own for the protocol, \
                 the host reports the limit {DEFAULT_LIMIT} in CPB_EVENT_TRANSFER_OPENED and accepts data packets 1 \
                 to {DEFAULT_LIMIT} of a transfer of {BEYOND_THE_DEFAULT_LIMIT}, none above"
            ),
        ),
        &format!("limits reported {limits:?}; data packets accepted {accepted:?}"),
        limits == [u64::from(DEFAULT_LIMIT)] && accepted == expected,
    )
}
