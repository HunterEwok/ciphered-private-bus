// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How the devices of a group come together in a new group state (format 7.4, 7.5, 9.13, 11.6). A
//! group member that takes a later group state of its epoch announces its session again with its new
//! line, and so learns the new lines of the others whatever order they take the group state in. A
//! device that becomes the host tells each group member with a `HostLine`, and a host answers the
//! announcement of a group member that fell behind with one, which carries the owner key updates that
//! group member missed. Which group state is the later one its epoch says before its number.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::cmp::Ordering;

use cpb_conformance::captured::{
    Captured, CapturedDevice, bytes_of, device_with_held_key, join, owner_held_group, steps_since, took_step,
};
use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, approve_held_devices_in_flight, begin_member_sessions, bootstrap_with_host_code,
    epochs_changed_to, event_kinds, group_with_members, hosted_group, new_device, new_device_with, next_group_state,
    next_group_state_in_flight, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{Change, FormerHost, approve, last_group_copy, move_host};
use cpb_conformance::observe::{
    announced_epoch, confirm_all_but_the_certificate, deliver_holding, reported_kind, require_suites, required,
    sent_kinds, sent_to, session_announcement, supported_suites,
};
use cpb_conformance::runs::{member_at, transfer_goes_through};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{CPB_FIRST_GROUP_STATE_NUMBER, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4E45_5753_5441_5445;

const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;
const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
const ANNOUNCEMENT_WITH_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE;
const ADDRESSED_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;

/// The group members of a group in which one is named as host and two learn of it.
const THREE_MEMBERS: usize = 3;
/// The group members of a group in which one is named as host and one learns of it.
const TWO_MEMBERS: usize = 2;
/// The owner key updates a device that becomes the host missed.
const TWO_UPDATES: usize = 2;
/// The packets of the host to an admitted device with a group state certificate: the certificate packet, and
/// the group state update packet too while the host has taken no packet from the device.
const ONE_PACKET: usize = 1;
const TWO_PACKETS: usize = 2;
/// The sessions a late group member begins while the host awaits its certificate.
const ONE_SESSION: usize = 1;
const TWO_SESSIONS: usize = 2;
/// The transport address of whoever brings a `HostLine`: it is of no device of the group.
const ANYONE_ADDRESS: &[u8] = b"anyone";
/// The display name of the device the group owner adds.
const NEW_NAME: &[u8] = b"added member";
/// How often a host sends its addressed announcement to a group member it brings forward: in answer
/// to its announcement, and once more when the group member announces its new line (format 7.4).
const ADDRESSED_TWICE: usize = 2;

/// The session announcement `device` sent last before `mark`, alone or with its line.
fn announcement_before(world: &World, device: usize, mark: usize) -> Option<Vec<u8>> {
    let later: Vec<u64> =
        world.sent_since(Participant::Device(device), mark).iter().map(|envelope| envelope.id).collect();
    world
        .seen
        .iter()
        .rev()
        .filter(|envelope| envelope.from == Participant::Device(device) && !later.contains(&envelope.id))
        .find_map(|envelope| session_announcement(&envelope.bytes).map(<[u8]>::to_vec))
}

/// The session announcements that `device` sent with its line since `mark`.
fn announced_again(world: &World, device: usize, mark: usize) -> Vec<Vec<u8>> {
    world
        .sent_since(Participant::Device(device), mark)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(ANNOUNCEMENT_WITH_LINE))
        .filter_map(|envelope| session_announcement(&envelope.bytes).map(<[u8]>::to_vec))
        .collect()
}

/// Whether `device` reported the display name `name` of the device with `reference` since `mark`.
fn learned_name(world: &World, device: usize, mark: usize, reference: &[u8], name: &[u8]) -> bool {
    world.events_since(Participant::Device(device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_PEER_DISPLAY_NAME
            && matches!(&event.detail, EventDetail::Device { device, display_name, .. }
                if device == reference && display_name == name)
    })
}

/// Three group members with pipes between them; a next group state adds a fourth. Each of the four in
/// turn takes the group state last: the packets the host sends it come after the others have done with
/// theirs. Every former group member announces its session again once, byte for byte, with its new
/// line, and each learns the name of the added one; transfers then go through both ways.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn members_learn_the_new_names_in_any_order() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_group_states.rs::members_learn_the_new_names_in_any_order";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for late in 0..=THREE_MEMBERS {
            added_with_one_late(TEST, suite, late)?;
        }
    }
    Ok(())
}

fn added_with_one_late(test: &str, suite: cpb_cipher_suite, late: usize) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, test, suite, THREE_MEMBERS)?;
    begin_member_sessions(&mut world, test, &group)?;
    let former = group.members.clone();
    let device = new_device_with(&mut world, test, "added member", DeviceConfig::new(suite))?;
    bootstrap_with_host_code(&mut world, test, &group, device, NEW_NAME)?;
    let host = Participant::Device(group.host.device);
    let mark = world.mark();
    let before: Vec<Option<Vec<u8>>> =
        former.iter().map(|member| announcement_before(&world, member.device, mark)).collect();
    let added = approve_held_devices_in_flight(&mut world, test, &mut group)?;
    let added = added.first().cloned().ok_or("the group owner added no device")?;
    let late = former.get(late).unwrap_or(&added).clone();
    let held = deliver_holding(&mut world, |envelope| {
        envelope.from == host
            && message_kind(&envelope.bytes) == Some(PACKET)
            && matches!(&envelope.destination, Destination::Device { key_reference, .. }
                if *key_reference == late.reference)
    })?;
    for envelope in held {
        let _ = world.inject(Participant::Device(late.device), &envelope.from_address, envelope.bytes)?;
    }
    settle_network(&mut world, test)?;
    let again: Vec<Vec<Vec<u8>>> = former.iter().map(|member| announced_again(&world, member.device, mark)).collect();
    let same_bytes = before
        .iter()
        .zip(&again)
        .all(|(before, again)| matches!((before, again.as_slice()), (Some(before), [once]) if before == once));
    let learned: Vec<bool> =
        former.iter().map(|member| learned_name(&world, member.device, mark, &added.reference, NEW_NAME)).collect();
    check(
        &world,
        required(
            test,
            &[],
            "format 7.5, 9.13, 9.15",
            "each group member that takes a later group state of its epoch announces its session again exactly once, \
             the same announcement byte for byte with its new line, and each learns the display name of the added \
             device (CPB_EVENT_PEER_DISPLAY_NAME), whichever of them takes the group state last",
        ),
        &format!(
            "{suite:?}, {} last: announcements with a line {:?}, as before {same_bytes}; the new name learned {learned:?}",
            String::from_utf8_lossy(&late.name),
            again.iter().map(Vec::len).collect::<Vec<_>>()
        ),
        same_bytes && learned.iter().all(|learned| *learned),
    )?;
    for sender in &group.members {
        for receiver in group.members.iter().filter(|receiver| receiver.reference != sender.reference) {
            transfer_goes_through(&mut world, test, "format 7.5, 9.5, 9.13", sender, receiver)?;
        }
    }
    Ok(())
}

/// A new device takes the first group state that names it: with the group member, or last, when the
/// packets the host sends it come after the group member has done with its own. Until then it had
/// announced its session to the host alone. It announces that session once with its line to every
/// device and begins no other, and transfers go through both ways between it and the group member.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_announces_its_session_with_its_first_line() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_new_device_announces_its_session_with_its_first_line";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for last in [false, true] {
            admitted_beside_a_member(TEST, suite, last)?;
        }
    }
    Ok(())
}

fn admitted_beside_a_member(test: &str, suite: cpb_cipher_suite, last: bool) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, test, suite, 1)?;
    begin_member_sessions(&mut world, test, &group)?;
    let member = member_at(&group, 0)?;
    let device = new_device_with(&mut world, test, "new device", DeviceConfig::new(suite))?;
    bootstrap_with_host_code(&mut world, test, &group, device, b"new device")?;
    let boot_count = state_of(&mut world, device)?.boot_count;
    let mark = world.mark();
    let added = approve_held_devices_in_flight(&mut world, test, &mut group)?;
    let newcomer = added.first().ok_or("the group owner added no device")?;
    let host = Participant::Device(group.host.device);
    let held = deliver_holding(&mut world, |envelope| {
        last && envelope.from == host
            && message_kind(&envelope.bytes) == Some(PACKET)
            && matches!(&envelope.destination, Destination::Device { key_reference, .. }
                if *key_reference == newcomer.reference)
    })?;
    for envelope in held {
        let _ = world.inject(Participant::Device(device), &envelope.from_address, envelope.bytes)?;
    }
    settle_network(&mut world, test)?;
    let again = announced_again(&world, device, mark);
    let before = announcement_before(&world, device, mark);
    let same_bytes = before.as_ref().is_none_or(|before| again.first() == Some(before));
    let session_kept = state_of(&mut world, device)?.boot_count == boot_count
        && !reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED);
    check(
        &world,
        required(
            test,
            &[],
            "format 7.5, 9.7",
            "a new device that takes the first group state that names it announces the session it has, exactly once, \
             to all devices with its line, and begins no other session",
        ),
        &format!(
            "{suite:?}, last {last}: announcements with a line {}, the bytes announced before {same_bytes}, the \
             session kept {session_kept}",
            again.len()
        ),
        again.len() == 1 && same_bytes && session_kept,
    )?;
    transfer_goes_through(&mut world, test, "format 7.5, 9.5, 9.13", newcomer, &member)?;
    transfer_goes_through(&mut world, test, "format 7.5, 9.5, 9.13", &member, newcomer)
}

/// The first packets of the host to a device the group owner has admitted are lost. The host, which has
/// taken no packet from that device, sends the group state update packet again beside its next certificate
/// packet: the device takes the group state from the one and discards the other, in whatever order they
/// come, and asks for nothing. Once the host has taken a packet from the device it sends the certificate
/// packet alone (format 9.9).
///
/// Requirement: R-089
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_lost_first_group_state_comes_again_with_each_certificate() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_lost_first_group_state_comes_again_with_each_certificate";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for certificate_first in [false, true] {
            admitted_after_a_loss(TEST, suite, certificate_first)?;
        }
    }
    Ok(())
}

/// The packets the host sends the device of `reference` with its next group state certificate, taken out of
/// the network, the shortest first: the certificate packet before the group state update packet.
fn packets_of_a_certificate(
    world: &mut World,
    test: &str,
    host: usize,
    reference: &[u8],
) -> Result<Vec<Envelope>, Failure> {
    let call = world.certify_group_state(host)?;
    step_ok(world, test, "api.md 7.1, format 6.7", call)?;
    let mut packets = packets_to(world, host, reference)?;
    packets.sort_by_key(|packet| packet.bytes.len());
    Ok(packets)
}

/// The packets in flight, and those that follow, from the host to the device of `reference`, undelivered, but for the
/// display names, which are lost.
fn packets_to(world: &mut World, host: usize, reference: &[u8]) -> Result<Vec<Envelope>, Failure> {
    let mut packets = deliver_holding(world, |envelope| {
        envelope.from == Participant::Device(host)
            && message_kind(&envelope.bytes) == Some(PACKET)
            && matches!(&envelope.destination, Destination::Device { key_reference, .. } if key_reference == reference)
    })?;
    packets.retain(|packet| !world.brings_a_name(packet));
    Ok(packets)
}

fn admitted_after_a_loss(test: &str, suite: cpb_cipher_suite, certificate_first: bool) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let mut group = hosted_group(&mut world, test, suite)?;
    let host = group.host.device;
    let device = new_device(&mut world, test, "new device", suite)?;
    bootstrap_with_host_code(&mut world, test, &group, device, NEW_NAME)?;
    let reference = world.key_reference_of(device)?;
    approve_held_devices_in_flight(&mut world, test, &mut group)?;
    let lost = packets_to(&mut world, host, &reference)?.len();
    let mut packets = packets_of_a_certificate(&mut world, test, host, &reference)?;
    let again = packets.len();
    if !certificate_first {
        packets.reverse();
    }
    let participant = Participant::Device(device);
    let mark = world.mark();
    let mut statuses = Vec::new();
    for packet in packets {
        statuses.push(world.inject(participant, &packet.from_address, packet.bytes)?.status);
    }
    let taken = statuses.iter().filter(|status| **status == cpb_status::CPB_STATUS_OK).count();
    let discarded = statuses.iter().filter(|status| **status == cpb_status::CPB_STATUS_DISCARDED).count();
    settle_network(&mut world, test)?;
    let accepted = [cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, cpb_event_kind::CPB_EVENT_READY]
        .map(|kind| world.events_since(participant, mark).iter().filter(|event| event.kind == kind).count());
    let is_ready = state_of(&mut world, device)?.ready;
    check(
        &world,
        required(
            test,
            &["R-089"],
            "format 9.9",
            "the host that has taken no packet from a device since the group owner admitted it sends the group state \
             update packet again beside its next certificate packet, two packets; the device takes one of them, \
             reporting CPB_EVENT_GROUP_STATE_ACCEPTED and CPB_EVENT_READY once each, and discards the other",
        ),
        &format!(
            "{suite:?}, certificate packet first {certificate_first}: packets lost {lost}, sent with the next \
             certificate {again}, {statuses:?}; accepted and ready {accepted:?}, ready at the end {is_ready}"
        ),
        lost > 0
            && again == TWO_PACKETS
            && (taken, discarded) == (ONE_PACKET, ONE_PACKET)
            && accepted == [ONE_PACKET, ONE_PACKET]
            && is_ready,
    )?;
    let alone = packets_of_a_certificate(&mut world, test, host, &reference)?.len();
    check(
        &world,
        required(
            test,
            &["R-089"],
            "format 6.7, 9.6, 9.9",
            "the host that has taken a packet from the device sends it the certificate packet alone",
        ),
        &format!("{suite:?}: packets with a certificate {alone}"),
        alone == ONE_PACKET,
    )
}

/// Whether `device` shows the device with `reference` as its host (api.md 5.3).
fn shows_as_host(world: &mut World, device: usize, reference: &[u8]) -> Result<bool, Failure> {
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    Ok(holder.peer_named(reference)?.is_some_and(|peer| peer.is_host))
}

/// Checks that `member` follows `new_host`: it holds the group state of the new host, its
/// certificate and it as host; a transfer goes through from the new host, which sends to every group
/// member.
fn follows(world: &mut World, test: &str, what: &str, member: &Member, new_host: &Member) -> Result<(), Failure> {
    let host = state_of(world, new_host.device)?;
    let state = state_of(world, member.device)?;
    let shown = shows_as_host(world, member.device, &new_host.reference)?;
    check(
        world,
        required(
            test,
            &[],
            "format 7.4, 7.5, 9.7, 11.6",
            &format!(
                "{what} holds the group state of the new host and its group state certificate and shows it as its \
                 host: role CPB_ROLE_MEMBER, ready, the epoch and group state number of the host, is_host"
            ),
        ),
        &format!(
            "new host: role {:?}, epoch {}, group state {}; {}: role {:?}, ready {}, epoch {}, group state {}, new \
             host shown as host {shown}",
            host.role,
            host.epoch,
            host.group_state_number,
            String::from_utf8_lossy(&member.name),
            state.role,
            state.ready,
            state.epoch,
            state.group_state_number
        ),
        host.role == cpb_role::CPB_ROLE_HOST
            && state.role == cpb_role::CPB_ROLE_MEMBER
            && state.ready
            && (state.epoch, state.group_state_number) == (host.epoch, host.group_state_number)
            && shown,
    )?;
    transfer_goes_through(world, test, "format 7.2, 9.5", new_host, member)
}

/// Checks that `host` sent the device with `reference` exactly `expected` `HostLine`s since `mark`.
fn host_lines(
    world: &World,
    test: &str,
    host: usize,
    mark: usize,
    (whom, reference): (&str, &[u8]),
    expected: usize,
) -> Result<(), Failure> {
    let sent = sent_to(world, host, mark, HOST_LINE, reference).len();
    check(
        world,
        required(test, &[], "format 7.4, 11.6", &format!("the host sends {whom} {expected} HostLine messages")),
        &format!("HostLine messages {sent}"),
        sent == expected,
    )
}

/// Checks that the former host began a session in the new epoch since `mark` and announced it with its
/// line, and the new host announced none with a line; a group member then sends it a transfer.
fn former_host_shows_its_line(
    world: &mut World,
    test: &str,
    (group, former, member): (&Group, &Member, &Member),
    mark: usize,
) -> Result<(), Failure> {
    let epoch = state_of(world, group.host.device)?.epoch;
    let moved = state_of(world, former.device)?.epoch;
    let started = reported(world, Participant::Device(former.device), mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED);
    let announced = announced_again(world, former.device, mark);
    let one_session = announced.iter().all(|again| Some(again) == announced.first());
    let by_the_new_host = announced_again(world, group.host.device, mark).len();
    check(
        world,
        required(
            test,
            &[],
            "format 6.5, 7.4, 7.5, 11.6",
            "the former host, a group member of the new group state, moves into its epoch, begins a session there and \
             announces it with its line; the new host sends no announcement with a line",
        ),
        &format!(
            "epoch of the new host {epoch}; epoch of the former host {moved}, session started {started}, \
             announcements with a line {}, all of one session {one_session}; by the new host {by_the_new_host}",
            announced.len()
        ),
        moved == epoch && started && !announced.is_empty() && one_session && by_the_new_host == 0,
    )?;
    transfer_goes_through(world, test, "format 7.5, 9.5, 9.13", member, former)
}

/// The group owner moves the host to a group member. The new host sends each other group member one
/// `HostLine` after its first group state certificate is written, none to itself, and the two other
/// group members follow it: with the former host in reach as well as with it lost, when the group owner
/// removes it. The former host in reach, now a group member, begins a session in the new epoch and
/// announces it with its line; the new host does not.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_host_tells_each_member_of_its_group_state_once() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_new_host_tells_each_member_of_its_group_state_once";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for former_host in [FormerHost::Stays, FormerHost::Removed] {
            let mut world = World::new(SEED);
            let mut group = group_with_members(&mut world, TEST, suite, THREE_MEMBERS)?;
            begin_member_sessions(&mut world, TEST, &group)?;
            let (former, new_host) = (group.host.clone(), member_at(&group, 0)?);
            let others = [member_at(&group, 1)?, member_at(&group, TWO_MEMBERS)?];
            if former_host == FormerHost::Removed {
                world.isolated.push(Participant::Device(former.device));
            }
            let mark = world.mark();
            move_host(&mut world, TEST, &mut group, &new_host, former_host)?;
            host_lines(&world, TEST, new_host.device, mark, ("itself", &new_host.reference), 0)?;
            let of_the_former = usize::from(former_host == FormerHost::Stays);
            host_lines(&world, TEST, new_host.device, mark, ("the former host", &former.reference), of_the_former)?;
            for member in &others {
                host_lines(&world, TEST, new_host.device, mark, ("another group member", &member.reference), 1)?;
                follows(&mut world, TEST, "a group member told by the new host", member, &new_host)?;
            }
            if former_host == FormerHost::Stays {
                former_host_shows_its_line(&mut world, TEST, (&group, &former, &others[0]), mark)?;
            }
        }
    }
    Ok(())
}

/// Two group members whose lines permit no packets between them, and so hold no pipe with each
/// other; the group owner then moves the host to one of them. The other learns of it from the `HostLine`
/// of the new host, which sends to every group member, and follows it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_without_a_pipe_with_the_new_host_follows_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_member_without_a_pipe_with_the_new_host_follows_it";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        let (new_host, member) = (member_at(&group, 0)?, member_at(&group, 1)?);
        let forbidden = [(&new_host, &member), (&member, &new_host)].map(|(sender, receiver)| Change::Permission {
            sender: &sender.reference,
            receiver: &receiver.reference,
            allowed: false,
        });
        approve(&mut world, TEST, &group, &forbidden)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let holder = world.devices.get_mut(member.device).ok_or("no such device")?;
        let linked = holder.peer_named(&new_host.reference)?.is_some();
        step(
            &world,
            TEST,
            "format 7.2, 7.5",
            "two group members with no permission between them hold no session of each other",
            &format!("session held: {linked}"),
            !linked,
        )?;
        let mark = world.mark();
        move_host(&mut world, TEST, &mut group, &new_host, FormerHost::Stays)?;
        host_lines(&world, TEST, new_host.device, mark, ("the other group member", &member.reference), 1)?;
        follows(&mut world, TEST, "a group member that held no pipe with the new host", &member, &new_host)?;
    }
    Ok(())
}

/// What a group member that is out of reach misses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Missed {
    /// A group state of its epoch and its host.
    GroupState,
    /// The change of the host, with its owner key update.
    ChangeOfHost,
}

/// A group member is out of reach while the group owner approves a group state on its host or moves the
/// host. In its next session it announces its line of the earlier group state: the host sends it one
/// `HostLine`, before anything else. A group member of the same epoch then gets the addressed
/// announcement of the host, and that same announcement, byte for byte, once more when it announces its
/// session with its new line; one of the epoch before begins a session in the new epoch. A later session
/// of that group member, with its line of the group state, gets no `HostLine`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_that_missed_a_group_state_is_told_in_its_next_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_member_that_missed_a_group_state_is_told_in_its_next_session";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for missed in [Missed::GroupState, Missed::ChangeOfHost] {
            told_in_its_next_session(TEST, suite, missed)?;
        }
    }
    Ok(())
}

/// One run of `a_member_that_missed_a_group_state_is_told_in_its_next_session`.
fn told_in_its_next_session(test: &str, suite: cpb_cipher_suite, missed: Missed) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, test, suite, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, test, &group)?;
    let (other, member) = (member_at(&group, 0)?, member_at(&group, 1)?);
    let participant = Participant::Device(member.device);
    world.isolated.push(participant);
    match missed {
        Missed::GroupState => next_group_state(&mut world, test, &group)?,
        Missed::ChangeOfHost => move_host(&mut world, test, &mut group, &other, FormerHost::Stays)?,
    }
    world.isolated.retain(|isolated| *isolated != participant);
    let host = group.host.clone();
    let mark = world.mark();
    let call = world.start_session(member.device)?;
    step_ok(&world, test, "api.md 3.1", call)?;
    settle_network(&mut world, test)?;
    host_lines(&world, test, host.device, mark, ("a group member that fell behind", &member.reference), 1)?;
    let answers: Vec<Envelope> = world
        .sent_since(Participant::Device(host.device), mark)
        .into_iter()
        .filter(|envelope| {
            matches!(&envelope.destination, Destination::Device { key_reference, .. }
                if *key_reference == member.reference)
        })
        .cloned()
        .collect();
    let told_first = answers.first().is_some_and(|first| message_kind(&first.bytes) == Some(HOST_LINE));
    let addressed = sent_to(&world, host.device, mark, ADDRESSED_ANNOUNCEMENT, &member.reference);
    let same = addressed.iter().all(|again| addressed.first().is_some_and(|first| first.bytes == again.bytes));
    let answered = match missed {
        Missed::GroupState => addressed.len() == ADDRESSED_TWICE && same,
        Missed::ChangeOfHost => !addressed.is_empty(),
    };
    check(
        &world,
        required(
            test,
            &[],
            "format 7.2, 7.4, 7.5",
            "a host answers the announcement of a group member with a line of an earlier group state with its HostLine \
             first and then its addressed announcement; to a group member of its epoch, it sends that announcement \
             again, byte for byte, once the group member announces the same session with its new line",
        ),
        &format!(
            "{missed:?}: kinds sent to it {:?}; addressed announcements {}, all the same {same}",
            answers.iter().map(|envelope| message_kind(&envelope.bytes)).collect::<Vec<_>>(),
            addressed.len()
        ),
        told_first && answered,
    )?;
    follows(&mut world, test, "a group member told in its next session", &member, &host)?;
    let mark = world.mark();
    let call = world.start_session(member.device)?;
    step_ok(&world, test, "api.md 3.1", call)?;
    settle_network(&mut world, test)?;
    host_lines(&world, test, host.device, mark, ("a group member of its group state", &member.reference), 0)
}

/// The key of a captured group member is copied: the core group members hold the evidence when
/// the group owner moves the host to one of them with a group state that still names it. The new host tells the other core group
/// member, and neither then nor in a new session of the captured one, with its line of the earlier
/// group state, does it send that one a `HostLine`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_host_tells_no_device_whose_key_is_copied() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_group_states.rs::a_new_host_tells_no_device_whose_key_is_copied";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        let copied = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        begin_member_sessions(&mut world, TEST, &group)?;
        captured.command(&mut world, &copied, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let (new_host, member) = (member_at(&group, 0)?, member_at(&group, 1)?);
        let evidence = bytes_of(&captured.command(&mut world, &copied, "evidence", [])?, "bytes")?;
        let mark = world.mark();
        for device in [group.host.device, new_host.device, member.device] {
            let _ = world.inject(Participant::Device(device), &copied.address, evidence.clone())?;
        }
        settle_network(&mut world, TEST)?;
        let holder = Participant::Device(new_host.device);
        step(
            &world,
            TEST,
            "format 7.3",
            "a group member takes evidence that the key of a device whose session it holds is copied: \
             CPB_EVENT_COPIED_KEY_EVIDENCE",
            &event_kinds(&world, holder, mark),
            reported(&world, holder, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE),
        )?;
        let mark = world.mark();
        move_host(&mut world, TEST, &mut group, &new_host, FormerHost::Stays)?;
        host_lines(&world, TEST, new_host.device, mark, ("the other core group member", &member.reference), 1)?;
        follows(&mut world, TEST, "a group member told by the new host", &member, &new_host)?;
        captured.command(&mut world, &copied, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        host_lines(&world, TEST, new_host.device, mark, ("a device whose key is copied", &copied.reference), 0)?;
    }
    Ok(())
}

/// Runs `change` while `member` is out of reach and the host's certificate of the group state it makes
/// waits for its signature: the device is the host, not ready, and sends nobody a `HostLine`. The member
/// then begins `sessions` sessions with its line of the earlier
/// group state. The host answers each and tells it nothing yet. Once the certificate is signed and
/// stored, the host sends the member one `HostLine`, and the member follows it; a further session of
/// the member, with its line of the group state, gets none.
fn told_once_the_certificate_is_stored(
    world: &mut World,
    test: &str,
    captured: &Captured,
    (host, member): (&Member, &Member),
    sessions: usize,
    change: impl FnOnce(&mut World) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let participant = Participant::Device(member.device);
    captured.sign_all_but(world, cpb_message_kind::CPB_MESSAGE_GROUP_STATE_CERTIFICATE);
    world.isolated.push(participant);
    let before = world.mark();
    change(world)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let mark = world.mark();
    for _ in 0..sessions {
        let call = world.start_session(member.device)?;
        step_ok(world, test, "api.md 3.1", call)?;
        settle_network(world, test)?;
    }
    let answered = sent_to(world, host.device, mark, ADDRESSED_ANNOUNCEMENT, &member.reference).len();
    let told = sent_kinds(world, host.device, before).into_iter().filter(|kind| *kind == HOST_LINE).count();
    let state = state_of(world, host.device)?;
    check(
        world,
        required(
            test,
            &[],
            "format 6.7, 7.2, 7.4",
            "a host whose certificate of its group state is not yet signed answers the announcement of a group \
             member with a line of an earlier group state with its addressed announcement, as ever, is not ready and \
             sends nobody a HostLine yet",
        ),
        &format!(
            "sessions {sessions}; role {:?}, ready {}; addressed announcements {answered}, HostLine messages {told}",
            state.role, state.ready
        ),
        answered >= sessions && told == 0 && state.role == cpb_role::CPB_ROLE_HOST && !state.ready,
    )?;
    let mark = world.mark();
    let signed = captured.sign_held(world)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "api.md 5.4, format 6.7",
        "the host asked for the signature of its certificate and takes it",
        &format!("signatures supplied {signed}"),
        signed > 0,
    )?;
    let whom = ("a group member that fell behind while its certificate was missing", member.reference.as_slice());
    host_lines(world, test, host.device, mark, whom, 1)?;
    follows(world, test, "a group member told once the certificate is stored", member, host)?;
    let mark = world.mark();
    let call = world.start_session(member.device)?;
    step_ok(world, test, "api.md 3.1", call)?;
    settle_network(world, test)?;
    host_lines(world, test, host.device, mark, ("a group member of its group state", &member.reference), 0)
}

/// A group member begins a session while the host of the new group state has no certificate of it
/// yet, since its signature, made outside the library, is still awaited: once as the group owner
/// moves the host to it, when the `HostLine` it sends every group member would come
/// anyway, and once as the host stays the same, with two sessions one after the other. Either way the
/// host owes the member one `HostLine`, which it sends after the certificate is stored (format 7.4).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_that_awaits_its_certificate_tells_a_late_member_afterwards() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_group_states.rs::a_host_that_awaits_its_certificate_tells_a_late_member_afterwards";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let (named, _) = device_with_held_key(&mut world, TEST, &captured, "new host", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, named, b"new host")?;
        let late = new_device(&mut world, TEST, "late member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, late, b"late member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member_of = |device| group.members.iter().find(|member| member.device == device).cloned();
        let (host, member) = (
            member_of(named).ok_or("the group has no new host")?,
            member_of(late).ok_or("the group has no late member")?,
        );
        let pair = (&host, &member);
        told_once_the_certificate_is_stored(&mut world, TEST, &captured, pair, ONE_SESSION, |world| {
            move_host(world, TEST, &mut group, &host, FormerHost::Stays)
        })?;
        told_once_the_certificate_is_stored(&mut world, TEST, &captured, pair, TWO_SESSIONS, |world| {
            next_group_state(world, TEST, &group)
        })?;
    }
    Ok(())
}

/// A group member takes an owner key update and then misses the group states of the new epoch: it stands in
/// the epoch of the host with a group state of the epoch before, whose number is above that of the host's
/// group state, equal to it or below it, since the numbers begin again in each epoch. Its group state is the
/// earlier one each time: when it announces a session with its line in it, the host sends it one `HostLine`,
/// and it is ready in the group state of the host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_state_of_an_earlier_epoch_is_earlier_whatever_its_number() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_group_state_of_an_earlier_epoch_is_earlier_whatever_its_number";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for number_of_the_host in [Ordering::Less, Ordering::Equal, Ordering::Greater] {
            told_in_the_epoch_of_the_host(TEST, suite, number_of_the_host)?;
        }
    }
    Ok(())
}

/// One run of `a_group_state_of_an_earlier_epoch_is_earlier_whatever_its_number`: the number of the host's
/// group state is to that of the group member's as `number_of_the_host` says.
fn told_in_the_epoch_of_the_host(
    test: &str,
    suite: cpb_cipher_suite,
    number_of_the_host: Ordering,
) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, test, suite, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, test, &group)?;
    let member = member_at(&group, 1)?;
    let participant = Participant::Device(member.device);
    let left = state_of(&mut world, member.device)?;
    update_owner_key(&mut world, test, &group)?;
    world.isolated.push(participant);
    let wanted = match number_of_the_host {
        Ordering::Less => CPB_FIRST_GROUP_STATE_NUMBER,
        Ordering::Equal => left.group_state_number,
        Ordering::Greater => left.group_state_number.saturating_add(1),
    };
    for _ in CPB_FIRST_GROUP_STATE_NUMBER..=wanted {
        next_group_state(&mut world, test, &group)?;
    }
    world.isolated.retain(|isolated| *isolated != participant);
    let (of_member, of_host) = (state_of(&mut world, member.device)?, state_of(&mut world, group.host.device)?);
    step(
        &world,
        test,
        "format 6.1, 6.5",
        "a group member that took the owner key update alone is in the epoch of the host with the group state of the \
         epoch before; the first group state of the new epoch has the number CPB_FIRST_GROUP_STATE_NUMBER",
        &format!(
            "group member: epoch {} then {}, group state {} then {}; host: epoch {}, group state {}, wanted {wanted}",
            left.epoch,
            of_member.epoch,
            left.group_state_number,
            of_member.group_state_number,
            of_host.epoch,
            of_host.group_state_number
        ),
        of_member.epoch > left.epoch
            && of_member.epoch == of_host.epoch
            && of_member.group_state_number == left.group_state_number
            && of_host.group_state_number.cmp(&of_member.group_state_number) == number_of_the_host,
    )?;
    let mark = world.mark();
    let call = world.start_session(member.device)?;
    step_ok(&world, test, "api.md 3.1", call)?;
    settle_network(&mut world, test)?;
    let whom = ("a group member of its epoch with a group state of the epoch before", member.reference.as_slice());
    host_lines(&world, test, group.host.device, mark, whom, 1)?;
    follows(&mut world, test, "a group member told in the epoch of the host", &member, &group.host)
}

/// The host moves to a new epoch by an owner key update that a group member misses, and holds the group
/// state of the epoch it left, as the group member does. The group member announces a session with its line
/// in it: the host has no later group state to bring, so it sends no `HostLine` and answers with an announcement
/// of the group member's epoch. Once the group owner approves a group state of the new epoch, packets bring
/// the group member there.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_with_the_group_state_of_the_host_gets_no_host_line() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_member_with_the_group_state_of_the_host_gets_no_host_line";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (host, member) = (group.host.clone(), member_at(&group, 1)?);
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        update_owner_key(&mut world, TEST, &group)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let (of_member, of_host) = (state_of(&mut world, member.device)?, state_of(&mut world, host.device)?);
        let mark = world.mark();
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let answers: Vec<Option<u16>> = sent_to(&world, host.device, mark, ADDRESSED_ANNOUNCEMENT, &member.reference)
            .iter()
            .map(|envelope| announced_epoch(&envelope.bytes))
            .collect();
        check(
            &world,
            required(
                TEST,
                &[],
                "format 7.1, 7.4",
                "a host in a later epoch than its group state answers a group member that holds that group state with an \
                 addressed announcement of the group member's epoch",
            ),
            &format!(
                "group member: epoch {}, group state {}; host: epoch {}, group state {}; epochs of the answers \
                 {answers:?}",
                of_member.epoch, of_member.group_state_number, of_host.epoch, of_host.group_state_number
            ),
            of_host.epoch > of_member.epoch
                && of_host.group_state_number == of_member.group_state_number
                && answers.first() == Some(&Some(of_member.epoch)),
        )?;
        let whom = ("a group member that holds its group state", member.reference.as_slice());
        host_lines(&world, TEST, host.device, mark, whom, 0)?;
        next_group_state(&mut world, TEST, &group)?;
        follows(&mut world, TEST, "a group member brought by packets", &member, &host)?;
    }
    Ok(())
}

/// A group member misses a group state and then takes the owner key update after it: it is in the epoch of
/// the host with an earlier group state of the epoch before, and holds no Group to check the host's with. The
/// host owes it a `HostLine` for its announcement and sends none, until the group owner approves a group state
/// of their epoch: then it sends one, and the group member is ready there.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_line_waits_for_a_group_state_the_member_can_check() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_host_line_waits_for_a_group_state_the_member_can_check";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (host, member) = (group.host.clone(), member_at(&group, 1)?);
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        next_group_state(&mut world, TEST, &group)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let mark = world.mark();
        update_owner_key(&mut world, TEST, &group)?;
        let (of_member, of_host) = (state_of(&mut world, member.device)?, state_of(&mut world, host.device)?);
        step(
            &world,
            TEST,
            "format 6.5",
            "a group member that missed a group state takes the owner key update after it and keeps its own group state",
            &format!(
                "group member: epoch {}, group state {}; host: epoch {}, group state {}",
                of_member.epoch, of_member.group_state_number, of_host.epoch, of_host.group_state_number
            ),
            of_member.epoch == of_host.epoch && of_member.group_state_number < of_host.group_state_number,
        )?;
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let whom = ("a group member that could not check its group state", member.reference.as_slice());
        host_lines(&world, TEST, host.device, mark, whom, 0)?;
        next_group_state(&mut world, TEST, &group)?;
        let whom = ("a group member once it holds a group state of the epoch", member.reference.as_slice());
        host_lines(&world, TEST, host.device, mark, whom, 1)?;
        follows(&mut world, TEST, "a group member told once the epoch has a group state", &member, &host)?;
    }
    Ok(())
}

/// What happens to a group member whose `HostLine` waits for the certificate of the host.
#[derive(Clone, Copy, Debug)]
enum WhileItWaits {
    /// Nothing.
    Nothing,
    /// The group member takes the group state from another `HostLine` and announces its new line.
    ShowsItsNewLine,
    /// The host takes evidence that the key of the group member is copied.
    KeyIsCopied,
}

/// A captured group member with its line of the earlier group state begins a session while the host's
/// first certificate of a next group state is not written yet, so the host owes it a `HostLine`. When
/// the group member shows its line of that group state before the certificate is written, or the host
/// takes evidence that its key is copied and so revokes it, the host owes it nothing any more and
/// sends none; when nothing happens, it sends one.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_line_owed_is_dropped_when_its_reason_is_gone() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_host_line_owed_is_dropped_when_its_reason_is_gone";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for happening in [WhileItWaits::Nothing, WhileItWaits::ShowsItsNewLine, WhileItWaits::KeyIsCopied] {
            let mut world = World::new(SEED);
            let captured = Captured::attach(&mut world)?;
            let (mut group, _) = owner_held_group(&mut world, TEST, &captured, suite)?;
            let member = join(&mut world, TEST, &captured, &mut group, "captured member")?;
            owed_host_line(&mut world, TEST, &captured, &group, &member, happening)?;
        }
    }
    Ok(())
}

/// One run of `a_host_line_owed_is_dropped_when_its_reason_is_gone`.
fn owed_host_line(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &Group,
    member: &CapturedDevice,
    happening: WhileItWaits,
) -> Result<(), Failure> {
    let host = group.host.device;
    world.store_policy.hold = true;
    next_group_state_in_flight(world, test, group)?;
    let asked = confirm_all_but_the_certificate(world, host)?;
    let mark = world.mark();
    captured.command(world, member, "start_session", [])?;
    let asked = confirm_all_but_the_certificate(world, host)? && asked;
    let answered = sent_to(world, host, mark, ADDRESSED_ANNOUNCEMENT, &member.reference).len();
    match happening {
        WhileItWaits::Nothing => {}
        WhileItWaits::ShowsItsNewLine => {
            let copy = last_group_copy(world, group)?;
            let line = captured.host_line_of_copy(world, member, &copy, &member.reference)?;
            world.inject(Participant::Captured(member.position), ANYONE_ADDRESS, line)?;
        }
        WhileItWaits::KeyIsCopied => {
            let evidence = bytes_of(&captured.command(world, member, "evidence", [])?, "bytes")?;
            world.inject(Participant::Device(host), &member.address, evidence)?;
        }
    }
    let asked = confirm_all_but_the_certificate(world, host)? && asked;
    let happened = match happening {
        WhileItWaits::Nothing => true,
        WhileItWaits::ShowsItsNewLine => took_step(world, member, mark, "group_state_taken"),
        WhileItWaits::KeyIsCopied => reported_kind(world, host, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE),
    };
    let early = sent_to(world, host, mark, HOST_LINE, &member.reference).len();
    step(
        world,
        test,
        "format 6.7, 7.2, 7.3, 7.4",
        "while the write of its certificate waits, the host answers the announcement of a group member with a line of \
         the earlier group state with its addressed announcement and no HostLine",
        &format!(
            "{happening:?}: asked to write {asked}; addressed announcements {answered}; HostLine messages {early}; \
             happened {happened}; captured member: {}",
            steps_since(world, member, mark)
        ),
        asked && answered > 0 && early == 0 && happened,
    )?;
    let mark = world.mark();
    world.store_policy.hold = false;
    for device in 0..world.devices.len() {
        world.answer_held_stores(device)?;
    }
    settle_network(world, test)?;
    let (whom, expected) = match happening {
        WhileItWaits::Nothing => ("a group member that fell behind while its certificate waited", 1),
        WhileItWaits::ShowsItsNewLine => ("a group member that showed its line of the group state meanwhile", 0),
        WhileItWaits::KeyIsCopied => ("a group member whose key it learned is copied meanwhile", 0),
    };
    host_lines(world, test, host, mark, (whom, &member.reference), expected)
}

/// The group owner updates the owner key twice on the host while two group members are out of reach,
/// and then approves a group state there or does not. The host is moved to one of the two with the group
/// copy saved last: it takes both owner key updates in it in order, passes both epochs, takes the owner
/// key update made on it and is the host in the epoch after them. The other, in its next session in its
/// old epoch, gets every owner key update it missed from the new host with its `HostLine` and follows it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_of_an_earlier_epoch_becomes_the_host() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_group_states.rs::a_member_of_an_earlier_epoch_becomes_the_host";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for state_after_the_updates in [false, true] {
            host_from_an_earlier_epoch(TEST, suite, state_after_the_updates)?;
        }
    }
    Ok(())
}

/// One run of `a_member_of_an_earlier_epoch_becomes_the_host`.
fn host_from_an_earlier_epoch(
    test: &str,
    suite: cpb_cipher_suite,
    state_after_the_updates: bool,
) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, test, suite, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, test, &group)?;
    let (new_host, member) = (member_at(&group, 0)?, member_at(&group, 1)?);
    let behind = [Participant::Device(new_host.device), Participant::Device(member.device)];
    let first_epoch = state_of(&mut world, new_host.device)?.epoch;
    world.isolated.extend(behind);
    for _ in 0..TWO_UPDATES {
        update_owner_key(&mut world, test, &group)?;
    }
    if state_after_the_updates {
        next_group_state(&mut world, test, &group)?;
    }
    world.isolated.retain(|isolated| *isolated != behind[0]);
    let mark = world.mark();
    move_host(&mut world, test, &mut group, &new_host, FormerHost::Stays)?;
    let passed = epochs_changed_to(&world, behind[0], mark);
    let expected: Vec<u16> = (first_epoch..).skip(1).take(TWO_UPDATES).collect();
    let state = state_of(&mut world, new_host.device)?;
    let reached = expected.last().and_then(|epoch| epoch.checked_add(1));
    check(
        &world,
        required(
            test,
            &[],
            "format 6.5, 11.5, 11.6",
            "a group member two epochs behind that takes the group copy takes both owner key updates in it in order \
             (CPB_EVENT_EPOCH_CHANGED for each), and is the host, ready, in the epoch after them once the owner key \
             is updated and a group state approved on it",
        ),
        &format!(
            "group state after the updates {state_after_the_updates}: epoch {first_epoch}, changed to {passed:?}, now \
             {}; role {:?}, ready {}; events: {}",
            state.epoch,
            state.role,
            state.ready,
            event_kinds(&world, behind[0], mark)
        ),
        passed.starts_with(&expected)
            && Some(state.epoch) == reached
            && state.role == cpb_role::CPB_ROLE_HOST
            && state.ready,
    )?;
    world.isolated.retain(|isolated| *isolated != behind[1]);
    let mark = world.mark();
    let call = world.start_session(member.device)?;
    step_ok(&world, test, "api.md 3.1", call)?;
    settle_network(&mut world, test)?;
    host_lines(&world, test, new_host.device, mark, ("a member three epochs behind", &member.reference), 1)?;
    let changed = epochs_changed_to(&world, behind[1], mark);
    let expected = "a group member that a HostLine brings to a later epoch reports it with \
                    CPB_EVENT_GROUP_STATE_ACCEPTED alone, without CPB_EVENT_EPOCH_CHANGED";
    let observed = format!("epochs changed to {changed:?}; {}", event_kinds(&world, behind[1], mark));
    check(&world, required(test, &[], "format 7.4; api.md A.2", expected), &observed, changed.is_empty())?;
    follows(&mut world, test, "a group member three epochs behind", &member, &new_host)
}
