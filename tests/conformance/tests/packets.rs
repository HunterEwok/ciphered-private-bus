// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose input is a packet that an honest device sends: line
//! packets (format 9.13), setup and data packets to the host and from a group member to one without
//! a group state certificate (9.5), a certificate of a later group state and the state request it
//! brings (9.6, 9.11, 9.7), a group state update that leaves another device out (7.2, 7.6), an update
//! unavailable packet (9.8), an evidence packet (9.14) and the bootstrap acknowledgement (9.9).
//! Packets of kinds that no honest device sends to the receiver are not made here: the test has no
//! session private key under which to seal them.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{remove_member, rename_group, start_from_older_records, update_owner_key};
use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, event_kinds,
    group_with_members, hosted_group, hosted_group_with, new_device, next_group_state, settle_network, state_of,
    step_ok,
};
use cpb_conformance::observe::{
    code_close_reasons, holds_record, reported_kind, require_suites, required, supported_suites,
};
use cpb_conformance::states::{discard_claim, discards, message_kind};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::{DeviceConfig, Envelope, Participant, Start, World};
use cpb_sys::{
    cpb_check, cpb_cipher_suite, cpb_code_close_reason, cpb_core_state, cpb_event_kind, cpb_message_kind,
    cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5041_434B_4554_5321;

const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
const COPIED_KEY_EVIDENCE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE;

/// The data packets of a transfer in these tests.
const TRANSFER_LENGTH: u32 = 3;
/// The application protocol of these transfers, one without a limit of its own.
const TRANSFER_PROTOCOL: u16 = 7;
/// The payload of each data packet.
const PAYLOAD: &[u8] = b"packet";
/// The number of the first data packet; the setup packet is number 0 (format 9.5).
const FIRST_DATA_PACKET: u32 = 1;
/// The owner key updates a host that keeps the fewest keeps (format 13.3).
const FEWEST_KEPT_UPDATES: u32 = 2;
/// An address no device of these tests uses: anyone may deliver a message (format 3.5).
const ANYONE_ADDRESS: &[u8] = b"anyone";
/// Owner key updates a group member misses while it is out of reach: more than the host keeps.
const MISSED_UPDATES: usize = 3;
/// The Groups of earlier epochs a host with little room keeps (format 13.3).
const FEWEST_HOSTED_EPOCHS: u32 = 1;
/// Owner key updates a group member misses until such a host holds neither the Group of its epoch nor the update.
const MISSED_UNTIL_FORGOTTEN: usize = 5;
/// Group members of the evidence test: the receiver of the evidence and the device whose key is
/// copied.
const MEMBERS_FOR_EVIDENCE: usize = 2;
/// The packets a host sends a group member unasked when it certifies its group state again: the certificate, and
/// after it the display names of the group and of the member (format 9.6, 9.15).
const ONE_CERTIFICATE_PACKET: usize = 1;
const NAMES_AFTER_A_CERTIFICATE: usize = 2;
/// The new display name of the group in a next group state.
const NEW_GROUP_NAME: &[u8] = b"renamed group";

/// The key references whose display names a device reported since `mark`.
fn names_reported(world: &World, device: usize, mark: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PEER_DISPLAY_NAME)
        .filter_map(|event| match &event.detail {
            EventDetail::Device { device, display_name, .. } => Some((device.clone(), display_name.clone())),
            _ => None,
        })
        .collect()
}

/// Whether `device` reported the display name of `peer` since `mark`, the one whose hash is in its line.
fn knows_name(world: &World, device: usize, mark: usize, peer: &Member) -> bool {
    names_reported(world, device, mark)
        .iter()
        .any(|(reference, name)| *reference == peer.reference && *name == peer.name)
}

/// The line packets of one group state one group member sends to another in one pipe when the first
/// came too early (format 9.13: at most two).
const LINE_PACKETS_OF_ONE_GROUP_STATE: usize = 2;

/// The packets `sender` sent since `mark` to the device with `reference`.
fn packets_to(world: &World, sender: usize, mark: usize, reference: &[u8]) -> Vec<Envelope> {
    world
        .sent_since(Participant::Device(sender), mark)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(PACKET))
        .filter(|envelope| match &envelope.destination {
            Destination::Device { key_reference, .. } => key_reference == reference,
            Destination::AllDevices | Destination::Reply { .. } => true,
            Destination::Application => false,
        })
        .cloned()
        .collect()
}

/// Whether `device` reported, since `mark`, a transfer opened by the device with `peer`.
fn opened_from(world: &World, device: usize, mark: usize, peer: &[u8]) -> bool {
    world.events_since(Participant::Device(device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED
            && matches!(&event.detail, EventDetail::Transfer { peer: from, .. } if from == peer)
    })
}

/// How many data packets from `peer` `device` reported accepted since `mark`.
fn accepted_from(world: &World, device: usize, mark: usize, peer: &[u8]) -> usize {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED)
        .filter(|event| matches!(&event.detail, EventDetail::Transfer { peer: from, .. } if from == peer))
        .count()
}

/// `sender` opens a transfer to `receiver` and sends all its data packets; the network settles.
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
            step_ok(world, test, "api.md 6.1, format 9.5", call)?;
        }
    }
    settle_network(world, test)?;
    Ok(opened)
}

/// A bootstrapped device takes the host's line, and then its display name; group members take each other's lines
/// once they hold a group state certificate, and the host takes the line of each group member, each with the name
/// that follows it. A name is taken only with the line that holds its hash, so the event with it shows both.
///
/// Requirement: T-055
/// Requirement: T-066
/// Requirement: T-071
/// Requirement: T-144
/// Requirement: T-145
/// Requirement: T-146
/// Requirement: R-059
/// Requirement: R-107
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_take_the_lines_of_the_devices_they_deal_with() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/packets.rs::devices_take_the_lines_of_the_devices_they_deal_with";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "bootstrapped device", suite)?;
        let mark = world.mark();
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"bootstrapped device")?;
        check(
            &world,
            required(
                TEST,
                &["T-055", "T-144"],
                "format C.3, 9.13, 9.15",
                "a bootstrapped device takes the line packet of the host and the display name packet after it: it \
                 reports CPB_EVENT_PEER_DISPLAY_NAME with the host's display name",
            ),
            &format!("names reported: {:?}", names_reported(&world, device, mark)),
            knows_name(&world, device, mark, &group.host),
        )?;
        let mut world = World::new(SEED);
        let mark = world.mark();
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(first), Some(second)) = (group.members.first(), group.members.get(1)) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        check(
            &world,
            required(
                TEST,
                &["T-066", "T-145"],
                "format C.3, 9.13, 9.15",
                "two group members in their sessions take each other's line packets and the display name packets after \
                 them: each reports CPB_EVENT_PEER_DISPLAY_NAME with the other's display name",
            ),
            &format!(
                "first: {:?}; second: {:?}",
                names_reported(&world, first.device, mark),
                names_reported(&world, second.device, mark)
            ),
            knows_name(&world, first.device, mark, second) && knows_name(&world, second.device, mark, first),
        )?;
        check(
            &world,
            required(
                TEST,
                &["T-071", "T-146"],
                "format C.3, 9.13, 9.15",
                "the host takes the line packet of each group member and the display name packet after it: it reports \
                 CPB_EVENT_PEER_DISPLAY_NAME with each group member's display name",
            ),
            &format!("host: {:?}", names_reported(&world, group.host.device, mark)),
            group.members.iter().all(|member| knows_name(&world, group.host.device, mark, member)),
        )?;
    }
    Ok(())
}

/// The host takes a transfer of a group member whose line permits it, each data packet once: a
/// copy of any packet of the transfer given again is discarded.
///
/// Requirement: T-059
/// Requirement: T-060
/// Requirement: R-049
/// Requirement: R-061
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_takes_a_transfer_of_a_member_once() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/packets.rs::host_takes_a_transfer_of_a_member_once";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let host = group.host.device;
        let mark = world.mark();
        let opened = send_transfer(&mut world, TEST, &member, &group.host)?;
        let accepted = accepted_from(&world, host, mark, &member.reference);
        check(
            &world,
            required(
                TEST,
                &["T-059", "T-060"],
                "format C.3, 9.5",
                "the host takes the setup packet of a group member whose permissions contain its line index \
                 (CPB_EVENT_TRANSFER_OPENED) and each data packet of the transfer (CPB_EVENT_PACKET_ACCEPTED)",
            ),
            &format!(
                "open_transfer {opened:?}; host: {}; accepted {accepted} of {TRANSFER_LENGTH}",
                event_kinds(&world, Participant::Device(host), mark)
            ),
            opened_from(&world, host, mark, &member.reference)
                && u32::try_from(accepted).is_ok_and(|count| count == TRANSFER_LENGTH),
        )?;
        for packet in packets_to(&world, member.device, mark, &group.host.reference) {
            let claim = discard_claim(
                TEST,
                &["T-059", "T-060"],
                "format C.3, 9.5",
                "the host discards a copy of a setup or data packet it has taken: at most once for each packet",
            );
            if !discards(&mut world, claim, host, &packet.from_address, packet.bytes)? {
                return Err(Failure::from(format!("{TEST}: T-060 the host took a copy of a packet again")));
            }
        }
    }
    Ok(())
}

/// The host is out of reach and a group member begins a new session, in which it holds no group
/// state certificate: it still takes the line packet of another group member, but discards that
/// member's setup packet, which only the host may send it now.
///
/// Requirement: T-056
/// Requirement: T-066
/// Requirement: F-025
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_without_certificate_takes_no_transfer_of_another_member() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/packets.rs::member_without_certificate_takes_no_transfer_of_another_member";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(sender), Some(receiver)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        world.isolated.push(Participant::Device(group.host.device));
        let session_mark = world.mark();
        let mark = session_mark;
        let call = world.start_session(receiver.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let ready = state_of(&mut world, receiver.device)?.ready;
        check(
            &world,
            required(
                TEST,
                &["T-066"],
                "format C.3, 9.5, 9.13, 9.15",
                "a group member that holds no group state certificate in its new session takes the line packet of \
                 another group member and the display name packet after it: it reports CPB_EVENT_PEER_DISPLAY_NAME",
            ),
            &format!("ready {ready}; names reported: {:?}", names_reported(&world, receiver.device, mark)),
            !ready && knows_name(&world, receiver.device, mark, &sender),
        )?;
        let mark = world.mark();
        let opened = send_transfer(&mut world, TEST, &sender, &receiver)?;
        let packets = packets_to(&world, sender.device, mark, &receiver.reference).len();
        let checks: Vec<cpb_check> =
            world.logs_since(Participant::Device(receiver.device), mark).iter().map(|log| log.check).collect();
        check(
            &world,
            required(
                TEST,
                &["T-056"],
                "format C.3, 9.5",
                "a group member without a group state certificate discards a setup packet of a device other than \
                 the host, naming CPB_CHECK_CERTIFICATE_FIRST, and so takes none of its data packets, though the other \
                 group member, which is ready and holds its line, opens the transfer and sends it",
            ),
            &format!(
                "open_transfer {opened:?}, packets sent {packets}; checks logged by the receiver {checks:?}; receiver: \
                 {}",
                event_kinds(&world, Participant::Device(receiver.device), mark)
            ),
            opened == cpb_status::CPB_STATUS_OK
                && packets > 0
                && checks.contains(&cpb_check::CPB_CHECK_CERTIFICATE_FIRST)
                && !opened_from(&world, receiver.device, mark, &sender.reference)
                && accepted_from(&world, receiver.device, mark, &sender.reference) == 0,
        )?;
        let sent = packets_to(&world, receiver.device, session_mark, &sender.reference).len();
        check(
            &world,
            required(
                TEST,
                &["F-025"],
                "format 9.5",
                "a group member that holds no group state certificate in its session sends no packet to a device \
                 other than the host",
            ),
            &format!("packets sent to the other group member: {sent}"),
            sent == 0,
        )?;
    }
    Ok(())
}

/// A group member misses a next group state while it is out of reach; the host then certifies its
/// group state again: the member, given a certificate of a later group state, asks the host for it,
/// and the host's answer brings it to that group state with its certificate.
///
/// Requirement: T-061
/// Requirement: T-069
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_certificate_of_a_later_group_state_brings_the_member_forward() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/packets.rs::a_certificate_of_a_later_group_state_brings_the_member_forward";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let behind = state_of(&mut world, member.device)?;
        let host = state_of(&mut world, group.host.device)?;
        let mark = world.mark();
        let call = world.certify_group_state(group.host.device)?;
        step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, member.device)?;
        let order = [cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, cpb_event_kind::CPB_EVENT_READY];
        let taken: Vec<cpb_event_kind> = world
            .events_since(participant, mark)
            .iter()
            .map(|event| event.kind)
            .filter(|kind| order.contains(kind))
            .collect();
        let asked =
            world.logs_since(participant, mark).iter().any(|log| log.check == cpb_check::CPB_CHECK_GROUP_STATE_NUMBER);
        let request = packets_to(&world, member.device, mark, &group.host.reference).first().map(|packet| packet.id);
        let answers = packets_to(&world, group.host.device, mark, &member.reference);
        let (names, unasked): (Vec<&Envelope>, Vec<&Envelope>) = answers
            .iter()
            .filter(|packet| request.is_none_or(|request| packet.id < request))
            .partition(|packet| world.brings_a_name(packet));
        let (names, unasked) = (names.len(), unasked.len());
        check(
            &world,
            required(
                TEST,
                &["T-061", "T-069"],
                "format C.3, 9.6, 9.7, 9.11",
                "a group member given a group state certificate of a later group state, the one packet the host sends \
                 unasked beside the display names of the group and of the member, discards it naming CPB_CHECK_GROUP_STATE_NUMBER and sends the host a state request; the \
                 host answers with a group state update packet, which brings the member to the host's group state \
                 with its group state certificate: CPB_EVENT_GROUP_STATE_ACCEPTED, then CPB_EVENT_READY",
            ),
            &format!(
                "packets of the host before the member's first {unasked} and {names} with display names, in all {}; check named: {asked}; member held group state {} while the host held {}; after: group state {}, ready {}; events: {}",
                answers.len(),
                behind.group_state_number,
                host.group_state_number,
                after.group_state_number,
                after.ready,
                event_kinds(&world, participant, mark)
            ),
            behind.group_state_number < host.group_state_number
                && request.is_some()
                && unasked == ONE_CERTIFICATE_PACKET
                && names == NAMES_AFTER_A_CERTIFICATE
                && answers.len() > unasked.saturating_add(names)
                && asked
                && taken == order
                && after.group_state_number == host.group_state_number
                && after.ready,
        )?;
    }
    Ok(())
}

/// The group owner removes a group member in its session: the host's group state update packet brings
/// the other group member to the new group state with its certificate. The removed one gets no packet
/// from either, since a pipe ends with the group state that leaves one of its devices out (format
/// 7.2); it is still a group member until its next session, in which the host shows it its key
/// absent, and it keeps that it was removed and stops.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_removed_member_gets_no_packet_and_learns_it_in_its_next_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/packets.rs::a_removed_member_gets_no_packet_and_learns_it_in_its_next_session";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(kept), Some(removed)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let before = state_of(&mut world, kept.device)?;
        let mark = world.mark();
        remove_member(&mut world, TEST, &mut group, &removed)?;
        let unaware = state_of(&mut world, removed.device)?;
        let to_the_removed = packets_to(&world, group.host.device, mark, &removed.reference).len()
            + packets_to(&world, kept.device, mark, &removed.reference).len();
        check(
            &world,
            required(
                TEST,
                &["T-062"],
                "format 7.2, 7.6, 9.7",
                "the host and the other group member end their pipes with the removed one when they take the group \
                 state without it: neither sends it a packet, and it stays a group member",
            ),
            &format!("packets to the removed group member {to_the_removed}; its role {:?}", unaware.role),
            to_the_removed == 0 && unaware.role == cpb_role::CPB_ROLE_MEMBER,
        )?;
        let after = state_of(&mut world, kept.device)?;
        check(
            &world,
            required(
                TEST,
                &["T-062"],
                "format C.3, 6.7, 9.7",
                "a group member given a group state update packet of a later group state with own_line takes it \
                 (CPB_EVENT_GROUP_STATE_ACCEPTED) and its group state certificate as the first of that group state: \
                 ready",
            ),
            &format!(
                "group state {} then {}; ready {}; events: {}",
                before.group_state_number,
                after.group_state_number,
                after.ready,
                event_kinds(&world, Participant::Device(kept.device), mark)
            ),
            after.group_state_number > before.group_state_number
                && after.ready
                && reported_kind(&world, kept.device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
        )?;
        let session = world.mark();
        let call = world.start_session(removed.device)?;
        step_ok(&world, TEST, "api.md 3.1, format 7.6", call)?;
        settle_network(&mut world, TEST)?;
        let gone = state_of(&mut world, removed.device)?;
        check(
            &world,
            required(
                TEST,
                &["T-062"],
                "format C.3, 7.4, 7.6",
                "a removed group member that begins a session gets from the host the proof that its key is absent: it \
                 keeps in nonvolatile memory that it was removed (CPB_RECORD_REMOVED), reports CPB_EVENT_STOPPED and \
                 stops with CPB_STOP_REMOVED",
            ),
            &format!(
                "role {:?}, stop reason {:?}; removal kept: {}; events: {}",
                gone.role,
                gone.stop_reason,
                holds_record(&world, removed.device, cpb_record_kind::CPB_RECORD_REMOVED),
                event_kinds(&world, Participant::Device(removed.device), session)
            ),
            gone.role == cpb_role::CPB_ROLE_STOPPED
                && gone.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
                && holds_record(&world, removed.device, cpb_record_kind::CPB_RECORD_REMOVED)
                && reported_kind(&world, removed.device, session, cpb_event_kind::CPB_EVENT_STOPPED),
        )?;
    }
    Ok(())
}

/// A host that keeps two owner key updates; a group member misses three while it is out of reach and
/// then announces a new session in its old epoch: the host answers with an update unavailable
/// packet, and the member waits in its epoch. A further session gives no further event, one after a
/// restart does. The first missing owner key update, whoever gives it, ends the wait, and from there the
/// host brings the member to the current epoch.
///
/// Requirement: T-063
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_the_host_cannot_bring_forward_waits() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/packets.rs::a_member_the_host_cannot_bring_forward_waits";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let mut config = DeviceConfig::new(suite);
        config.limits.kept_owner_key_updates = FEWEST_KEPT_UPDATES;
        let (group, device, missed) = with_a_member_left_behind(&mut world, TEST, (suite, config), MISSED_UPDATES)?;
        let participant = Participant::Device(device);
        let before = state_of(&mut world, device)?;
        for (begun, reports) in [("a new session", true), ("a further session", false), ("a restart", true)] {
            let mark = world.mark();
            if begun == "a restart" {
                world.lose_power(device)?;
                let call = world.start_device(device, Start::default())?;
                step_ok(&world, TEST, "api.md 3.1", call)?;
            } else {
                let call = world.start_session(device)?;
                step_ok(&world, TEST, "api.md 3.1", call)?;
            }
            settle_network(&mut world, TEST)?;
            waits_in_its_epoch(&mut world, TEST, (device, mark), before, (begun, reports))?;
        }
        let update = missed.first().cloned().ok_or("the host sent no owner key update")?;
        let current = state_of(&mut world, group.host.device)?;
        let mark = world.mark();
        world.inject(participant, ANYONE_ADDRESS, update)?;
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, device)?;
        check(
            &world,
            required(
                TEST,
                &["T-063"],
                "format 6.5, 9.7, 9.8, 13.3",
                "the first missing owner key update, given from any address, ends the wait: the group member moves \
                 into the next epoch, and its host, which keeps the updates from there on, brings it to the current \
                 epoch and group state, where it is ready",
            ),
            &format!(
                "waits {}; role {:?}, epoch {} then {} (host {}), group state {} (host {}), ready {}; events: {}",
                after.waits_for_owner_key_updates,
                after.role,
                before.epoch,
                after.epoch,
                current.epoch,
                after.group_state_number,
                current.group_state_number,
                after.ready,
                event_kinds(&world, participant, mark)
            ),
            !after.waits_for_owner_key_updates
                && after.role == cpb_role::CPB_ROLE_MEMBER
                && (after.epoch, after.group_state_number) == (current.epoch, current.group_state_number)
                && after.ready,
        )?;
    }
    Ok(())
}

/// A group with a host of the limits of `config` and one group member, which missed `count` owner key updates while
/// it was out of reach and can be reached again; gives the group, the member and the updates, the earliest first.
fn with_a_member_left_behind(
    world: &mut World,
    test: &str,
    (suite, config): (cpb_cipher_suite, DeviceConfig),
    count: usize,
) -> Result<(Group, usize, Vec<Vec<u8>>), Failure> {
    let mut group = hosted_group_with(world, test, config)?;
    let device = new_device(world, test, "member", suite)?;
    bootstrap_with_host_code(world, test, &group, device, b"member")?;
    admit_held_devices(world, test, &mut group)?;
    begin_member_sessions(world, test, &group)?;
    let participant = Participant::Device(device);
    world.isolated.push(participant);
    let before_the_updates = world.mark();
    // The host makes no other before the group owner has approved a group state of the epoch reached.
    for _ in 0..count {
        update_owner_key(world, test, &group)?;
        next_group_state(world, test, &group)?;
    }
    let missed = owner_key_updates_sent(world, group.host.device, before_the_updates);
    world.isolated.retain(|isolated| *isolated != participant);
    Ok((group, device, missed))
}

/// A host with room for one Group of an earlier epoch and two owner key updates; a group member misses five and
/// then announces a new session in its old epoch, whose Group the host no longer holds: the host sends it nothing,
/// and the member stays in its epoch and is told nothing. The owner key updates the host no longer keeps, given by
/// anyone, take the member to an epoch the host serves, and the host brings it to the current one.
///
/// Requirement: R-104
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_of_an_epoch_the_host_forgot_gets_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/packets.rs::a_member_of_an_epoch_the_host_forgot_gets_nothing";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let mut config = DeviceConfig::new(suite);
        config.limits.kept_owner_key_updates = FEWEST_KEPT_UPDATES;
        config.limits.max_hosted_epochs = FEWEST_HOSTED_EPOCHS;
        let (group, device, missed) =
            with_a_member_left_behind(&mut world, TEST, (suite, config), MISSED_UNTIL_FORGOTTEN)?;
        let (host, participant) = (Participant::Device(group.host.device), Participant::Device(device));
        let before = state_of(&mut world, device)?;
        let mark = world.mark();
        let call = world.start_session(device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, device)?;
        let answers = world.sent_since(host, mark).len();
        let is_told = reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_UPDATE_UNAVAILABLE);
        check(
            &world,
            required(
                TEST,
                &["R-104"],
                "format 7.1, 9.8, 13.3; cpb_core_limits.max_hosted_epochs",
                "a host that holds neither the Group nor the owner key update of the epoch of a group member discards \
                 its session announcement and sends it nothing, no update unavailable packet either; the member stays \
                 in its epoch and does not report CPB_EVENT_UPDATE_UNAVAILABLE",
            ),
            &format!(
                "the host sent {answers} messages; the member: role {:?}, epoch {} then {}, waits {}; events: {}",
                after.role,
                before.epoch,
                after.epoch,
                after.waits_for_owner_key_updates,
                event_kinds(&world, participant, mark)
            ),
            answers == 0
                && !is_told
                && !after.waits_for_owner_key_updates
                && after.role == cpb_role::CPB_ROLE_MEMBER
                && (after.epoch, after.group_state_number) == (before.epoch, before.group_state_number),
        )?;
        comes_forward_with_the_missed(&mut world, TEST, (&group, device), missed)?;
    }
    Ok(())
}

/// The group member `device` is given the `missed` owner key updates that its host no longer keeps, the earliest
/// first, and its host then brings it to the current epoch and group state.
fn comes_forward_with_the_missed(
    world: &mut World,
    test: &str,
    (group, device): (&Group, usize),
    missed: Vec<Vec<u8>>,
) -> Result<(), Failure> {
    let forgotten = MISSED_UNTIL_FORGOTTEN.saturating_sub(usize::try_from(FEWEST_KEPT_UPDATES).unwrap_or(0));
    let participant = Participant::Device(device);
    let mark = world.mark();
    for update in missed.into_iter().take(forgotten) {
        world.inject(participant, ANYONE_ADDRESS, update)?;
        settle_network(world, test)?;
    }
    let current = state_of(world, group.host.device)?;
    let after = state_of(world, device)?;
    check(
        world,
        required(
            test,
            &[],
            "format 6.5, 9.7, 13.3",
            "a group member given the owner key updates that its host no longer keeps, one after another from any \
             address, reaches an epoch the host serves, and the host brings it to the current epoch and group state, \
             where it is ready",
        ),
        &format!(
            "role {:?}, epoch {} (host {}), group state {} (host {}), ready {}; events: {}",
            after.role,
            after.epoch,
            current.epoch,
            after.group_state_number,
            current.group_state_number,
            after.ready,
            event_kinds(world, participant, mark)
        ),
        after.role == cpb_role::CPB_ROLE_MEMBER
            && (after.epoch, after.group_state_number) == (current.epoch, current.group_state_number)
            && after.ready,
    )
}

/// The owner key updates `device` sent since `mark`, each once, in the order it sent them first.
fn owner_key_updates_sent(world: &World, device: usize, mark: usize) -> Vec<Vec<u8>> {
    let mut updates: Vec<Vec<u8>> = Vec::new();
    for envelope in world.sent_since(Participant::Device(device), mark) {
        if message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE)
            && !updates.contains(&envelope.bytes)
        {
            updates.push(envelope.bytes.clone());
        }
    }
    updates
}

/// A group member whose host lacks the owner key updates from its epoch on waits for them in that
/// epoch, still a group member with the group state of `before`, and reports the wait after `begun`
/// if `reports`.
fn waits_in_its_epoch(
    world: &mut World,
    test: &str,
    (device, mark): (usize, usize),
    before: cpb_core_state,
    (begun, reports): (&str, bool),
) -> Result<(), Failure> {
    let after = state_of(world, device)?;
    let events = world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_UPDATE_UNAVAILABLE)
        .count();
    check(
        world,
        required(
            test,
            &["T-063"],
            "format C.3, 9.8, 13.3; api.md 3.3",
            &format!(
                "a group member whose epoch is older than the oldest owner key update the host keeps takes the host's \
                 update unavailable packet after {begun}: it waits in its epoch (waits_for_owner_key_updates), stays \
                 a group member with the group state it holds, and {}",
                if reports { "reports CPB_EVENT_UPDATE_UNAVAILABLE once" } else { "does not report it again" }
            ),
        ),
        &format!(
            "waits {}; role {:?}, stop reason {:?}, epoch {} then {}, group state {} then {}; events: {}",
            after.waits_for_owner_key_updates,
            after.role,
            after.stop_reason,
            before.epoch,
            after.epoch,
            before.group_state_number,
            after.group_state_number,
            event_kinds(world, Participant::Device(device), mark)
        ),
        after.waits_for_owner_key_updates
            && after.role == cpb_role::CPB_ROLE_MEMBER
            && (after.epoch, after.group_state_number) == (before.epoch, before.group_state_number)
            && events == usize::from(reports),
    )
}

/// The host takes the first bootstrap acknowledgement of a bootstrapping exchange of its own: it
/// holds the admission request and closes the code; a copy of any packet of the exchange given
/// again is discarded.
///
/// Requirement: T-075
/// Requirement: F-031
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_takes_the_first_bootstrap_acknowledgement() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/packets.rs::host_takes_the_first_bootstrap_acknowledgement";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let host = group.host.device;
        let mark = world.mark();
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"new device")?;
        let count = |kind| {
            world.events_since(Participant::Device(host), mark).iter().filter(|event| event.kind == kind).count()
        };
        let held = count(cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
        let closed = code_close_reasons(&world, host, mark);
        check(
            &world,
            required(
                TEST,
                &["T-075"],
                "format C.3, 8.5, 9.9",
                "the host takes the bootstrap acknowledgement of its own exchange once: it keeps the admission request \
                 (CPB_RECORD_ADMISSION_REQUEST) and reports CPB_EVENT_ADMISSION_REQUEST_HELD and \
                 CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED once each, the code closed as used (CPB_CODE_USED)",
            ),
            &format!("held {held}, closed {closed:?}; host: {}", event_kinds(&world, Participant::Device(host), mark)),
            held == 1
                && closed == [cpb_code_close_reason::CPB_CODE_USED]
                && holds_record(&world, host, cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST),
        )?;
        for packet in packets_to(&world, device, mark, &group.host.reference) {
            let claim = discard_claim(
                TEST,
                &["T-075"],
                "format C.3, 9.9",
                "the host discards a copy of a packet of the bootstrapping exchange it has taken, the bootstrap \
                 acknowledgement included: only the first is taken",
            );
            if !discards(&mut world, claim, host, &packet.from_address, packet.bytes)? {
                return Err(Failure::from(format!("{TEST}: T-075 the host took a copy of a packet again")));
            }
        }
    }
    Ok(())
}

/// A group member is out of reach while another group member starts again from an older copy of
/// its records; the host revokes the copied key. Once reachable, the group member is given the
/// host's certificate and evidence packets: it takes the evidence as format 7.3 says, keeping the
/// key reference, and sends nothing of it back to the host.
///
/// Requirement: T-067
/// Requirement: R-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_takes_evidence_from_the_host_without_sending_it_back() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/packets.rs::a_member_takes_evidence_from_the_host_without_sending_it_back";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, MEMBERS_FOR_EVIDENCE)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(receiver), Some(copied)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let participant = Participant::Device(receiver.device);
        world.isolated.push(participant);
        start_from_older_records(&mut world, TEST, copied.device)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let mark = world.mark();
        let call = world.certify_group_state(group.host.device)?;
        step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
        settle_network(&mut world, TEST)?;
        let sent_back = world
            .sent_since(participant, mark)
            .iter()
            .any(|envelope| message_kind(&envelope.bytes) == Some(COPIED_KEY_EVIDENCE));
        check(
            &world,
            required(
                TEST,
                &["T-067"],
                "format C.3, 7.3, 9.14",
                "a group member given an evidence packet from the host about a device whose session it holds takes the \
                 evidence: it reports CPB_EVENT_COPIED_KEY_EVIDENCE and keeps the key reference \
                 (CPB_RECORD_COPIED_KEY_REFERENCE); it sends no copied key evidence back",
            ),
            &format!(
                "events: {}; key reference kept: {}; sent evidence back: {sent_back}",
                event_kinds(&world, participant, mark),
                holds_record(&world, receiver.device, cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE)
            ),
            reported_kind(&world, receiver.device, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE)
                && holds_record(&world, receiver.device, cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE)
                && !sent_back,
        )?;
    }
    Ok(())
}

/// Gives `device`, in order, the packets `sender` sent it since `mark` that the network did not
/// deliver, as an isolated device's are kept.
fn hand_packets(world: &mut World, sender: usize, mark: usize, device: &Member) -> Result<(), Failure> {
    for envelope in packets_to(world, sender, mark, &device.reference) {
        let _ = world.inject(Participant::Device(device.device), &envelope.from_address, envelope.bytes)?;
    }
    Ok(())
}

/// A group member is out of reach while the group takes a next group state. The other group member
/// sends it nothing over their pipe, for it does not know its line in the new group state. Once the
/// late one takes the group state it announces its session again with its new line: the other sends
/// it its line packet, takes the first line packet of the late one in that group state, and sends its
/// own once more, and no more than that: two line packets of one group state in one pipe (format
/// 9.13). A transfer between them then goes through.
///
/// Requirement: R-060
/// Requirement: R-101
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_line_packet_waits_for_the_line_of_its_receiver_and_is_sent_once_more() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/packets.rs::a_line_packet_waits_for_the_line_of_its_receiver_and_is_sent_once_more";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(sender), Some(late)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let late_participant = Participant::Device(late.device);
        world.isolated.push(late_participant);
        let mark = world.mark();
        rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
        world.isolated.retain(|isolated| *isolated != late_participant);
        let too_early = packets_to(&world, sender.device, mark, &late.reference).len();
        hand_packets(&mut world, group.host.device, mark, &late)?;
        settle_network(&mut world, TEST)?;
        let after = world.mark();
        let (names, line_packets): (Vec<Envelope>, Vec<Envelope>) =
            packets_to(&world, sender.device, mark, &late.reference)
                .into_iter()
                .partition(|packet| world.brings_a_name(packet));
        let (names, line_packets) = (names.len(), line_packets.len());
        let opened = send_transfer(&mut world, TEST, &sender, &late)?;
        let accepted = accepted_from(&world, late.device, after, &sender.reference);
        check(
            &world,
            required(
                TEST,
                &["R-060"],
                "format 9.5, 9.13, 9.15",
                "a group member sends another no packet in a next group state before it holds the other's line in \
                 it; then it sends its line packet, and once more when it takes the other's first line packet of \
                 that group state, two line packets in all, each with its display name in a packet after it: the other \
                 then opens its transfer and accepts every data packet",
            ),
            &format!(
                "packets before the late group member took the group state {too_early}, line packets before the \
                 transfer {line_packets}, display names {names}; open returned {opened:?}; \
                 transfer opened: {}; data packets accepted {accepted} of {TRANSFER_LENGTH}",
                opened_from(&world, late.device, after, &sender.reference)
            ),
            too_early == 0
                && line_packets == LINE_PACKETS_OF_ONE_GROUP_STATE
                && names == line_packets
                && opened == cpb_status::CPB_STATUS_OK
                && opened_from(&world, late.device, after, &sender.reference)
                && u32::try_from(accepted).ok() == Some(TRANSFER_LENGTH),
        )?;
    }
    Ok(())
}
