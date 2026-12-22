// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a device takes of the announcements, packets and `HostLine` messages of other devices by the group
//! state it holds (format 7.4, 7.5, 9.5, 9.7): an announcement of another group state is
//! discarded, a later one bringing a state request; an announcement needs a permission and a
//! signature that verifies; a setup packet of another group state is discarded; a group state that
//! does not name a bootstrapped device does not remove it; a `HostLine` is taken only if it is later
//! and does not name the receiver as host.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{remove_member, rename_group};
use cpb_conformance::group::{
    Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, event_kinds, group_with_members,
    hosted_group, new_device, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{
    deliver_holding, holds_record, reported_kind, require_suites, required, sent_by_device, sent_kinds,
    supported_suites,
};
use cpb_conformance::states::{discard_claim, discards, message_kind};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_draft_kind, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x0047_524F_5550_5354;

const ANNOUNCEMENT_WITH_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE;
const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;

/// The display names the group takes in the next group states.
const FIRST_NEW_NAME: &[u8] = b"renamed once";
const SECOND_NEW_NAME: &[u8] = b"renamed twice";
/// A transfer of these tests: one data packet, of a protocol without its own limit.
const TRANSFER_LENGTH: u32 = 1;
const TRANSFER_PROTOCOL: u16 = 17;
/// The bit flipped in the last byte of an announcement, part of its signature.
const SIGNATURE_BIT: u8 = 1;
/// The one line a permission is forbidden to.
const ONE_LINE: u16 = 1;

/// Whether `device` reported, since `mark`, that it holds a session of `peer`.
fn session_held(world: &World, device: usize, mark: usize, peer: &[u8]) -> bool {
    world.events_since(Participant::Device(device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED
            && matches!(&event.detail, EventDetail::Device { device, .. } if device == peer)
    })
}

/// The checks `device` logged since `mark`.
fn checks_logged(world: &World, device: usize, mark: usize) -> Vec<cpb_check> {
    world.logs_since(Participant::Device(device), mark).iter().map(|log| log.check).collect()
}

/// Gives every recipient but those in `except` the messages `held`, and settles.
fn release(world: &mut World, test: &str, held: Vec<Envelope>, except: &[Participant]) -> Result<(), Failure> {
    for envelope in held {
        let recipients: Vec<Participant> =
            world.recipients(&envelope).into_iter().filter(|recipient| !except.contains(recipient)).collect();
        for recipient in recipients {
            let _ = world.deliver_to(&envelope, recipient)?;
        }
    }
    settle_network(world, test)
}

/// Two group members; the second misses a next group state. It sends the first, which holds the later
/// group state, a setup packet of its own, which the first discards; then the first announces a new
/// session, which the second discards and answers by asking the host for the group state, which it
/// then takes. Next the first misses a group state and announces a session in its earlier one: the
/// second discards it.
///
/// Requirement: R-036
/// Requirement: R-046
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_take_announcements_and_packets_of_their_own_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_states.rs::devices_take_announcements_and_packets_of_their_own_group_state";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(ahead), Some(behind)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let behind_participant = Participant::Device(behind.device);
        world.isolated.push(behind_participant);
        rename_group(&mut world, TEST, &group, FIRST_NEW_NAME)?;
        world.isolated.retain(|isolated| *isolated != behind_participant);
        let mark = world.mark();
        let (call, _) = world.open_transfer(behind.device, &ahead.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
        let setup_sent = sent_kinds(&world, behind.device, mark).contains(&cpb_message_kind::CPB_MESSAGE_PACKET);
        settle_network(&mut world, TEST)?;
        let setup_checks = checks_logged(&world, ahead.device, mark);
        check(
            &world,
            required(
                TEST,
                &["R-046"],
                "format 9.5, 9.13",
                "a group member discards a setup packet whose group_state_number is not that of the group state it \
                 holds: a member of an earlier group state sends it one, it reports no CPB_EVENT_TRANSFER_OPENED, and \
                 its log names CPB_CHECK_GROUP_STATE_NUMBER, or CPB_CHECK_LINE_NOT_HELD since it holds no line of \
                 the sender in its own group state either",
            ),
            &format!(
                "open_transfer {:?}, setup packet sent: {setup_sent}; receiver: {}; checks logged {setup_checks:?}",
                call.status,
                event_kinds(&world, Participant::Device(ahead.device), mark)
            ),
            call.is_ok()
                && setup_sent
                && (setup_checks.contains(&cpb_check::CPB_CHECK_GROUP_STATE_NUMBER)
                    || setup_checks.contains(&cpb_check::CPB_CHECK_LINE_NOT_HELD))
                && !reported_kind(&world, ahead.device, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED),
        )?;
        let host = state_of(&mut world, group.host.device)?;
        let mark = world.mark();
        let call = world.start_session(ahead.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let caught_up = state_of(&mut world, behind.device)?;
        let checks = checks_logged(&world, behind.device, mark);
        check(
            &world,
            required(
                TEST,
                &["R-036"],
                "format 7.5, 9.11, 9.7",
                "a group member given an announcement with a later group_state_number discards it \
                 (CPB_CHECK_GROUP_STATE_NUMBER) and asks the host for that group state, which it then takes: \
                 CPB_EVENT_GROUP_STATE_ACCEPTED, the host's group state number",
            ),
            &format!(
                "checks logged {checks:?}; group state {} (host {}); events: {}",
                caught_up.group_state_number,
                host.group_state_number,
                event_kinds(&world, behind_participant, mark)
            ),
            checks.contains(&cpb_check::CPB_CHECK_GROUP_STATE_NUMBER)
                && caught_up.group_state_number == host.group_state_number
                && reported_kind(&world, behind.device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
        )?;
        earlier_announcement_discarded(&mut world, TEST, &group, &ahead, &behind)?;
    }
    Ok(())
}

fn earlier_announcement_discarded(
    world: &mut World,
    test: &str,
    group: &cpb_conformance::group::Group,
    stale: &Member,
    current: &Member,
) -> Result<(), Failure> {
    let stale_participant = Participant::Device(stale.device);
    world.isolated.push(stale_participant);
    rename_group(world, test, group, SECOND_NEW_NAME)?;
    world.isolated.retain(|isolated| *isolated != stale_participant);
    let call = world.start_session(stale.device)?;
    step_ok(world, test, "api.md 3.1", call)?;
    let held = deliver_holding(world, |envelope| {
        envelope.from == stale_participant && message_kind(&envelope.bytes) == Some(ANNOUNCEMENT_WITH_LINE)
    })?;
    let announcement = held.first().cloned().ok_or("the group member announced no session with its line")?;
    let claim = discard_claim(
        test,
        &["R-036"],
        "format 7.5",
        "a group member discards an announcement whose group_state_number is earlier than that of the group state \
         it holds",
    );
    if !discards(world, claim, current.device, &announcement.from_address, announcement.bytes)? {
        return Err(Failure::from(format!("{test}: R-036 a member took an announcement of an earlier group state")));
    }
    release(world, test, held, &[Participant::Device(current.device)])
}

/// Three group members; the group owner forbids the first and the third to send to each other.
/// The first announces a new session: the second takes it, the third discards it for want of a
/// permission; a copy whose signature is changed is discarded by the second before the
/// announcement itself is taken.
///
/// Requirement: R-035
/// Requirement: R-037
/// Requirement: R-038
/// Requirement: R-040
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn announcements_need_a_permission_and_a_signature() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_states.rs::announcements_need_a_permission_and_a_signature";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 3)?;
        let (Some(sender), Some(linked), Some(unlinked)) =
            (group.members.first().cloned(), group.members.get(1).cloned(), group.members.get(2).cloned())
        else {
            return Err(Failure::from("the group has fewer than three group members"));
        };
        let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        for (from, to) in [(&sender, &unlinked), (&unlinked, &sender)] {
            let call = world.draft_set_permissions(group.tool, from.line, to.line, ONE_LINE, false)?;
            step_ok(&world, TEST, "api.md 8", call)?;
        }
        let call = world.approve_draft(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.1", call)?;
        settle_network(&mut world, TEST)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let sender_participant = Participant::Device(sender.device);
        let mark = world.mark();
        let call = world.start_session(sender.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let held = deliver_holding(&mut world, |envelope| {
            envelope.from == sender_participant && message_kind(&envelope.bytes) == Some(ANNOUNCEMENT_WITH_LINE)
        })?;
        let announcement = held.first().cloned().ok_or("the group member announced no session with its line")?;
        let mut forged = announcement.bytes.clone();
        if let Some(last) = forged.last_mut() {
            *last ^= SIGNATURE_BIT;
        }
        let forged_mark = world.mark();
        let call = world.inject(Participant::Device(linked.device), &announcement.from_address, forged)?;
        let checks = checks_logged(&world, linked.device, forged_mark);
        check(
            &world,
            required(
                TEST,
                &["R-040"],
                "format 7.5, 3.4",
                "a group member discards an announcement of another group member whose signature does not verify \
                 with the member_key of its line: CPB_STATUS_DISCARDED, the log names CPB_CHECK_SIGNATURE",
            ),
            &format!("{:?}; checks logged {checks:?}", call.status),
            call.status == cpb_status::CPB_STATUS_DISCARDED && checks.contains(&cpb_check::CPB_CHECK_SIGNATURE),
        )?;
        release(&mut world, TEST, held, &[])?;
        check(
            &world,
            required(
                TEST,
                &["R-035", "R-037", "R-038"],
                "format 7.2, 7.5",
                "the announcement is taken by a group member a permission links the sender with \
                 (CPB_EVENT_PEER_SESSION_STARTED) and discarded by one no permission links it with, naming \
                 CPB_CHECK_PERMISSION",
            ),
            &format!(
                "linked: {}; unlinked: {}, checks logged {:?}",
                event_kinds(&world, Participant::Device(linked.device), mark),
                event_kinds(&world, Participant::Device(unlinked.device), mark),
                checks_logged(&world, unlinked.device, mark)
            ),
            session_held(&world, linked.device, mark, &sender.reference)
                && !session_held(&world, unlinked.device, mark, &sender.reference)
                && checks_logged(&world, unlinked.device, mark).contains(&cpb_check::CPB_CHECK_PERMISSION),
        )?;
    }
    Ok(())
}

/// A bootstrapped device whose admission the group owner has not approved yet gets a next group
/// state that does not name it: it is not removed, and the group owner admits it after.
///
/// Requirement: R-052
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_state_without_a_bootstrapped_device_does_not_remove_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_states.rs::a_state_without_a_bootstrapped_device_does_not_remove_it";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "bootstrapped device", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"bootstrapped device")?;
        let mark = world.mark();
        rename_group(&mut world, TEST, &group, FIRST_NEW_NAME)?;
        let after = state_of(&mut world, device)?;
        check(
            &world,
            required(
                TEST,
                &["R-052"],
                "format 9.7, 9.9",
                "a bootstrapped device that no group state has named is not removed by a group state that does not \
                 name it: it does not stop, keeps no removal and stays bootstrapped",
            ),
            &format!(
                "role {:?}; removal kept: {}; events: {}",
                after.role,
                holds_record(&world, device, cpb_record_kind::CPB_RECORD_REMOVED),
                event_kinds(&world, Participant::Device(device), mark)
            ),
            after.role == cpb_role::CPB_ROLE_NEW_DEVICE
                && !holds_record(&world, device, cpb_record_kind::CPB_RECORD_REMOVED)
                && !reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_STOPPED),
        )?;
        let admitted = admit_held_devices(&mut world, TEST, &mut group)?;
        check(
            &world,
            required(
                TEST,
                &["R-052"],
                "format 9.7",
                "the device then takes the group state that names it: it is a group member",
            ),
            &format!("admitted {}", admitted.len()),
            admitted.iter().any(|member| member.device == device),
        )?;
    }
    Ok(())
}

/// A group member removed while out of reach learns its removal from the host's `HostLine`. That
/// `HostLine`, given to the host, is discarded, since it names the host as host; given to the other
/// group member, which holds that group state already, it is discarded as not later.
///
/// Requirement: R-029
/// Requirement: R-032
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_line_is_taken_only_when_later_and_not_by_its_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_states.rs::a_host_line_is_taken_only_when_later_and_not_by_its_host";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(kept), Some(removed)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let removed_participant = Participant::Device(removed.device);
        world.isolated.push(removed_participant);
        remove_member(&mut world, TEST, &mut group, &removed)?;
        world.isolated.retain(|isolated| *isolated != removed_participant);
        let call = world.start_session(removed.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let host_line = sent_by_device(&world, group.host.device, HOST_LINE)
            .pop()
            .ok_or("the host sent the removed group member no HostLine")?;
        let claim = discard_claim(
            TEST,
            &["R-032"],
            "format 7.4",
            "the host discards a HostLine whose group state names it as host: it takes that group state only from \
             the group owner's tool",
        );
        if !discards(&mut world, claim, group.host.device, &host_line.from_address, host_line.bytes.clone())? {
            return Err(Failure::from(format!("{TEST}: R-032 the host took a HostLine that names it as host")));
        }
        let claim = discard_claim(
            TEST,
            &["R-029"],
            "format 7.4",
            "a group member discards a HostLine whose group state is not later than the one it holds",
        );
        if !discards(&mut world, claim, kept.device, &host_line.from_address, host_line.bytes)? {
            return Err(Failure::from(format!("{TEST}: R-029 a member took a HostLine that is not later")));
        }
    }
    Ok(())
}

/// The lines the next host may hold (api.md 8, `cpb_tool_draft_set_host`).
const NEW_HOST_MAX_MEMBERS: u32 = 8;

/// What one device shows of another through `cpb_core_get_peer`: whether it holds its session,
/// and then whether it is the host.
fn shown_as_host(world: &mut World, device: usize, peer: &[u8]) -> Result<Option<bool>, Failure> {
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    Ok(holder.peer_named(peer)?.map(|state| state.is_host))
}

/// The group owner names a group member as the next host. A group member takes the host of the new
/// group state from the host line of that group state, not from the channel it held: the new host
/// shows as host, the former host, which the new group state makes an ordinary group member, does
/// not; a transfer to the new host opens (format 7.2, 7.5, 9.13). The new host reports
/// `CPB_EVENT_READY` once its certificate is written, and again in its next session.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_host_of_a_new_group_state_is_its_host_line() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_states.rs::the_host_of_a_new_group_state_is_its_host_line";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(new_host), Some(member)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let call = world.draft_set_host(group.tool, new_host.line, NEW_HOST_MAX_MEMBERS)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let named = world.mark();
        let call = world.approve_draft(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.1", call)?;
        settle_network(&mut world, TEST)?;
        let became_ready = reported_kind(&world, new_host.device, named, cpb_event_kind::CPB_EVENT_READY);
        let roles = (state_of(&mut world, new_host.device)?.role, state_of(&mut world, group.host.device)?.role);
        let new_host_shown = shown_as_host(&mut world, member.device, &new_host.reference)?;
        let former_host_shown = shown_as_host(&mut world, member.device, &group.host.reference)?;
        let mark = world.mark();
        let (opened, _) =
            world.open_transfer(member.device, &new_host.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
        settle_network(&mut world, TEST)?;
        let taken = reported_kind(&world, new_host.device, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
        check(
            &world,
            required(
                TEST,
                &[],
                "format 6.1, 7.2, 7.5, 9.13; api.md 5.3",
                "after a group state that names a group member as host, the new host shows CPB_ROLE_HOST and the \
                 former host CPB_ROLE_MEMBER; another group member's cpb_core_get_peer gives the new host with \
                 is_host and the former host, if it holds its session, without it; a transfer from that group \
                 member to the new host opens",
            ),
            &format!(
                "roles (new host, former host) {roles:?}; is_host of the new host {new_host_shown:?}, of the former \
                 host {former_host_shown:?}; open_transfer {:?}, taken {taken}",
                opened.status
            ),
            roles == (cpb_role::CPB_ROLE_HOST, cpb_role::CPB_ROLE_MEMBER)
                && new_host_shown == Some(true)
                && former_host_shown != Some(true)
                && opened.is_ok()
                && taken,
        )?;
        let mark = world.mark();
        let call = world.start_session(new_host.device)?;
        step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
        settle_network(&mut world, TEST)?;
        let ready_again = reported_kind(&world, new_host.device, mark, cpb_event_kind::CPB_EVENT_READY);
        let ready_now = state_of(&mut world, new_host.device)?.ready;
        check(
            &world,
            required(
                TEST,
                &[],
                "format 6.7, C.1; api.md 5.3, A.2",
                "the new host reports CPB_EVENT_READY once the record of the certificate it issued is written, and \
                 again in its next session, where it is ready",
            ),
            &format!("READY when named {became_ready}; READY in its next session {ready_again}, ready {ready_now}"),
            became_ready && ready_again && ready_now,
        )?;
    }
    Ok(())
}
