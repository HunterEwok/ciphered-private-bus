// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How the devices of a group come together in a new group state (format 7.4, 7.5, 9.13, 11). A
//! group member that takes a later group state of its epoch announces its session again with its new
//! line, and so learns the new lines of the others whatever order they take the group state in. A
//! device that becomes the host tells each group member with a `HostLine`, and a host answers the
//! announcement of a group member that fell behind with one. The tool sends a device it names as host
//! the owner key updates that device missed before the group state.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, OwnerKeys, bytes_of, device_with_held_key, join, latest_announcement, owner_held_group,
    steps_since, took_step,
};
use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, approve_held_devices_in_flight, begin_member_sessions, bootstrap_with_host_code,
    event_kinds, group_with_members, hosted_group, new_device, new_device_with, next_group_state, reported,
    settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{
    confirm_all_but_the_certificate, deliver_holding, reported_kind, require_suites, required, session_announcement,
    supported_suites,
};
use cpb_conformance::runs::{member_at, transfer_goes_through};
use cpb_conformance::states::{TOO_FEW_HOSTED_MEMBERS, message_kind};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_draft_kind, cpb_event_kind, cpb_message_kind, cpb_role};

/// The seed of every run in this file.
const SEED: u64 = 0x4E45_5753_5441_5445;

const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;
const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
const ANNOUNCEMENT_WITH_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE;
const ADDRESSED_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
const HOST_RESPONSE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_RESPONSE;

/// The group members of a group in which one is named as host and two learn of it.
const THREE_MEMBERS: usize = 3;
/// The group members of a group in which one is named as host and one learns of it.
const TWO_MEMBERS: usize = 2;
/// The `max_hosted_members` of a device named as host, when the application does not know it
/// (`cpb_tool_draft_set_host`).
const HOST_MEMORY_UNKNOWN: u32 = 0;
/// The lines of one permission.
const ONE_LINE: u16 = 1;
/// The owner key updates a device named as host missed.
const TWO_UPDATES: usize = 2;
/// The sessions a late group member begins while the host awaits its certificate.
const ONE_SESSION: usize = 1;
const TWO_SESSIONS: usize = 2;
/// The transport address the owner requests of a key store come from.
const OWNER_ADDRESS: &[u8] = b"owner";
/// The new display name of the renamed group member.
const NEW_NAME: &[u8] = b"renamed member";
/// How often a host sends its addressed announcement to a group member it brings forward: in answer
/// to its announcement, and once more when the group member announces its new line (format 7.4).
const ADDRESSED_TWICE: usize = 2;

/// The messages of `kind` that `sender` sent since `mark` to the device with `reference`.
fn sent_to(world: &World, sender: usize, mark: usize, kind: cpb_message_kind, reference: &[u8]) -> Vec<Envelope> {
    world
        .sent_since(Participant::Device(sender), mark)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(kind))
        .filter(|envelope| {
            matches!(&envelope.destination, Destination::Device { key_reference, .. } if key_reference == reference)
        })
        .cloned()
        .collect()
}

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

/// The tool approves a next group state that gives the last group member a new display name: it
/// removes its line and adds one with the same key, at the same place, linked with every other line
/// as before (api.md 8). The messages stay in flight.
fn rename_last_member(world: &mut World, test: &str, group: &Group, last: &Member) -> Result<(), Failure> {
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_remove_member(group.tool, &last.reference)?;
    step_ok(world, test, "api.md 8", call)?;
    let (call, line) = world.draft_add_member(group.tool, &last.key, NEW_NAME)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_set_permissions(group.tool, line, 0, line, true)?;
    step_ok(world, test, "api.md 8", call)?;
    for other in group.members.iter().filter(|member| member.reference != last.reference) {
        let call = world.draft_set_permissions(group.tool, other.line, line, ONE_LINE, true)?;
        step_ok(world, test, "api.md 8", call)?;
    }
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)
}

/// Three group members with pipes between them; a next group state gives one of them a new display
/// name. Each of the three in turn takes the group state last: the packets the host sends it come
/// after the others have done with theirs. Every group member announces its session again once, byte
/// for byte, with its new line, and each learns the new name; transfers then go through both ways.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn members_learn_the_new_names_in_any_order() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_group_states.rs::members_learn_the_new_names_in_any_order";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for late in 0..THREE_MEMBERS {
            renamed_with_one_late(TEST, suite, late)?;
        }
    }
    Ok(())
}

fn renamed_with_one_late(test: &str, suite: cpb_cipher_suite, late: usize) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, test, suite, THREE_MEMBERS)?;
    begin_member_sessions(&mut world, test, &group)?;
    let last = group.members.last().cloned().ok_or("the group has no member")?;
    let late = member_at(&group, late)?;
    let host = Participant::Device(group.host.device);
    let mark = world.mark();
    let before: Vec<Option<Vec<u8>>> =
        group.members.iter().map(|member| announcement_before(&world, member.device, mark)).collect();
    rename_last_member(&mut world, test, &group, &last)?;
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
    let again: Vec<Vec<Vec<u8>>> =
        group.members.iter().map(|member| announced_again(&world, member.device, mark)).collect();
    let same_bytes = before
        .iter()
        .zip(&again)
        .all(|(before, again)| matches!((before, again.as_slice()), (Some(before), [once]) if before == once));
    let learned: Vec<bool> = group
        .members
        .iter()
        .filter(|member| member.reference != last.reference)
        .map(|member| learned_name(&world, member.device, mark, &last.reference, NEW_NAME))
        .collect();
    check(
        &world,
        required(
            test,
            &[],
            "format 7.5, 9.13",
            "each group member that takes a later group state of its epoch announces its session again exactly once, \
             the same announcement byte for byte with its new line, and each learns the new display name \
             (CPB_EVENT_PEER_DISPLAY_NAME), whichever of them takes the group state last",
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
    let newcomer = added.first().ok_or("the tool added no device")?;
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

/// Which group state names the new host.
#[derive(Clone, Copy, Debug)]
enum NamedIn {
    /// The next one, which the former host takes from the tool too.
    Next,
    /// An alternate one, which the group owner releases once the former host is lost: nothing
    /// reaches that host any more.
    Alternate,
}

/// The tool names the device of `line` as host, and the network settles.
fn name_host(world: &mut World, test: &str, group: &Group, line: u16, named_in: NamedIn) -> Result<(), Failure> {
    let kind = match named_in {
        NamedIn::Next => cpb_draft_kind::CPB_DRAFT_NEXT,
        NamedIn::Alternate => cpb_draft_kind::CPB_DRAFT_ALTERNATE,
    };
    let call = world.draft_begin(group.tool, kind)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_set_host(group.tool, line, HOST_MEMORY_UNKNOWN)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)?;
    settle_network(world, test)?;
    if matches!(named_in, NamedIn::Alternate) {
        world.isolated.push(Participant::Device(group.host.device));
        let call = world.release_alternate_group_state(group.tool)?;
        step_ok(world, test, "api.md 8, format 6.1", call)?;
        settle_network(world, test)?;
    }
    Ok(())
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
            "format 7.4, 7.5, 9.7, 11",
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
        required(test, &[], "format 7.4, 11", &format!("the host sends {whom} {expected} HostLine messages")),
        &format!("HostLine messages {sent}"),
        sent == expected,
    )
}

/// Checks that the former host announced its session once since `mark`, as `before`, with its line,
/// and the new host not at all; a group member then sends it a transfer in that session.
fn former_host_shows_its_line(
    world: &mut World,
    test: &str,
    group: &Group,
    new_host: &Member,
    before: Option<&[u8]>,
    mark: usize,
) -> Result<(), Failure> {
    let again = announced_again(world, group.host.device, mark);
    let same_bytes = before.is_some() && again.first().map(Vec::as_slice) == before;
    let by_the_new_host = announced_again(world, new_host.device, mark).len();
    check(
        world,
        required(
            test,
            &[],
            "format 7.5, 11",
            "the former host, a group member of the new group state, announces its session again exactly once, the \
             same announcement byte for byte, now with its line; the new host sends no announcement with a line",
        ),
        &format!(
            "announcements with a line: former host {}, as before {same_bytes}; new host {by_the_new_host}",
            again.len()
        ),
        again.len() == 1 && same_bytes && by_the_new_host == 0,
    )?;
    let member = member_at(group, 1)?;
    transfer_goes_through(world, test, "format 7.5, 9.5, 9.13", &member, &group.host)
}

/// A group state names a group member as host. The new host sends each other device of the group
/// state one `HostLine` after its first group state certificate is written, none to itself, and the
/// two other group members follow it: with the former host in reach as well as with it lost. The
/// former host, now a group member, announces its session again once, byte for byte, with its line,
/// which it had announced without one; the new host does not.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_host_tells_each_member_of_its_group_state_once() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_new_host_tells_each_member_of_its_group_state_once";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for named_in in [NamedIn::Next, NamedIn::Alternate] {
            let mut world = World::new(SEED);
            let group = group_with_members(&mut world, TEST, suite, THREE_MEMBERS)?;
            begin_member_sessions(&mut world, TEST, &group)?;
            let new_host = member_at(&group, 0)?;
            let mark = world.mark();
            let before = announcement_before(&world, group.host.device, mark);
            name_host(&mut world, TEST, &group, new_host.line, named_in)?;
            host_lines(&world, TEST, new_host.device, mark, ("itself", &new_host.reference), 0)?;
            host_lines(&world, TEST, new_host.device, mark, ("the former host", &group.host.reference), 1)?;
            for member in group.members.iter().skip(1) {
                host_lines(&world, TEST, new_host.device, mark, ("another group member", &member.reference), 1)?;
                follows(&mut world, TEST, "a group member told by the new host", member, &new_host)?;
            }
            if matches!(named_in, NamedIn::Next) {
                former_host_shows_its_line(&mut world, TEST, &group, &new_host, before.as_deref(), mark)?;
            }
        }
    }
    Ok(())
}

/// Two group members whose lines permit no packets between them, and so hold no pipe with each
/// other; a group state then names one of them as host. The other learns of it from the `HostLine` of
/// the new host, which sends to every group member, and follows it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_without_a_pipe_with_the_new_host_follows_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_member_without_a_pipe_with_the_new_host_follows_it";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        let (new_host, member) = (member_at(&group, 0)?, member_at(&group, 1)?);
        let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        for (from, to) in [(&new_host, &member), (&member, &new_host)] {
            let call = world.draft_set_permissions(group.tool, from.line, to.line, ONE_LINE, false)?;
            step_ok(&world, TEST, "api.md 8", call)?;
        }
        let call = world.approve_draft(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.1", call)?;
        settle_network(&mut world, TEST)?;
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
        name_host(&mut world, TEST, &group, new_host.line, NamedIn::Next)?;
        host_lines(&world, TEST, new_host.device, mark, ("the other group member", &member.reference), 1)?;
        follows(&mut world, TEST, "a group member that held no pipe with the new host", &member, &new_host)?;
    }
    Ok(())
}

/// A group member is out of reach while a group state names a new host, and so misses its
/// `HostLine`. In its next session it announces its line of the earlier group state: the new host
/// sends it one `HostLine`, then its addressed announcement, and that same announcement, byte for
/// byte, once more when the group member announces its session with its new line. A later session of
/// that group member, with its line of the group state, gets no `HostLine`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_that_missed_the_new_host_is_told_in_its_next_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::a_member_that_missed_the_new_host_is_told_in_its_next_session";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (new_host, member) = (member_at(&group, 0)?, member_at(&group, 1)?);
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        name_host(&mut world, TEST, &group, new_host.line, NamedIn::Next)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let mark = world.mark();
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        host_lines(&world, TEST, new_host.device, mark, ("a group member that fell behind", &member.reference), 1)?;
        let answers: Vec<Envelope> = world
            .sent_since(Participant::Device(new_host.device), mark)
            .into_iter()
            .filter(|envelope| {
                matches!(&envelope.destination, Destination::Device { key_reference, .. }
                    if *key_reference == member.reference)
            })
            .cloned()
            .collect();
        let told_first = answers.first().is_some_and(|first| message_kind(&first.bytes) == Some(HOST_LINE));
        let addressed = sent_to(&world, new_host.device, mark, ADDRESSED_ANNOUNCEMENT, &member.reference);
        let same = addressed.iter().all(|again| addressed.first().is_some_and(|first| first.bytes == again.bytes));
        check(
            &world,
            required(
                TEST,
                &[],
                "format 7.2, 7.4, 7.5",
                "a host answers the announcement of a group member with a line of an earlier group state with its \
                 HostLine first and then its addressed announcement, and sends that announcement again, byte for \
                 byte, once the group member announces the same session with its new line",
            ),
            &format!(
                "kinds sent to it {:?}; addressed announcements {}, all the same {same}",
                answers.iter().map(|envelope| message_kind(&envelope.bytes)).collect::<Vec<_>>(),
                addressed.len()
            ),
            told_first && addressed.len() == ADDRESSED_TWICE && same,
        )?;
        follows(&mut world, TEST, "a group member told in its next session", &member, &new_host)?;
        let mark = world.mark();
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        host_lines(&world, TEST, new_host.device, mark, ("a group member of its group state", &member.reference), 0)?;
    }
    Ok(())
}

/// The key of a captured group member is copied: the core group members hold the evidence when a
/// group state that still names it names one of them as host. The new host tells the other core group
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
        name_host(&mut world, TEST, &group, new_host.line, NamedIn::Next)?;
        host_lines(&world, TEST, new_host.device, mark, ("the other core group member", &member.reference), 1)?;
        follows(&mut world, TEST, "a group member told by the new host", &member, &new_host)?;
        captured.command(&mut world, &copied, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        host_lines(&world, TEST, new_host.device, mark, ("a device whose key is copied", &copied.reference), 0)?;
    }
    Ok(())
}

/// A group state names as host a device whose limits cannot hold the group: it reports
/// `CPB_EVENT_HOST_NEEDS_MEMORY`, issues no group state certificate and sends no `HostLine`, neither
/// on its own nor in answer to a group member that begins a session (format 6.7, 7.4).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_host_without_a_certificate_tells_nobody() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_group_states.rs::a_new_host_without_a_certificate_tells_nobody";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let mut small = DeviceConfig::new(suite);
        small.limits.max_hosted_members = TOO_FEW_HOSTED_MEMBERS;
        for (name, config) in [("small member", small), ("member", DeviceConfig::new(suite))] {
            let device = new_device_with(&mut world, TEST, name, config)?;
            bootstrap_with_host_code(&mut world, TEST, &group, device, name.as_bytes())?;
        }
        admit_held_devices(&mut world, TEST, &mut group)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let find = |name: &[u8]| {
            group.members.iter().find(|member| member.name == name).cloned().ok_or("a group member is missing")
        };
        let (new_host, member) = (find(b"small member")?, find(b"member")?);
        let mark = world.mark();
        name_host(&mut world, TEST, &group, new_host.line, NamedIn::Next)?;
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let state = state_of(&mut world, new_host.device)?;
        let needs_memory = reported_kind(&world, new_host.device, mark, cpb_event_kind::CPB_EVENT_HOST_NEEDS_MEMORY);
        let told = world
            .sent_since(Participant::Device(new_host.device), mark)
            .iter()
            .filter(|envelope| message_kind(&envelope.bytes) == Some(HOST_LINE))
            .count();
        check(
            &world,
            required(
                TEST,
                &[],
                "format 6.7, 7.4; api.md 7.1",
                "a device named as host whose limits cannot hold the group reports CPB_EVENT_HOST_NEEDS_MEMORY, is \
                 the host without a group state certificate and sends no HostLine",
            ),
            &format!(
                "role {:?}, ready {}; needs memory {needs_memory}; HostLine messages {told}",
                state.role, state.ready
            ),
            state.role == cpb_role::CPB_ROLE_HOST && !state.ready && needs_memory && told == 0,
        )?;
    }
    Ok(())
}

/// Runs `change` while `member` is out of reach and the host's certificate of the group state it makes
/// waits for its signature; the member then begins `sessions` sessions with its line of the earlier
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
    change(world)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let mark = world.mark();
    for _ in 0..sessions {
        let call = world.start_session(member.device)?;
        step_ok(world, test, "api.md 3.1", call)?;
        settle_network(world, test)?;
    }
    let answered = sent_to(world, host.device, mark, ADDRESSED_ANNOUNCEMENT, &member.reference).len();
    let told = sent_to(world, host.device, mark, HOST_LINE, &member.reference).len();
    check(
        world,
        required(
            test,
            &[],
            "format 6.7, 7.2, 7.4",
            "a host whose certificate of its group state is not yet signed answers the announcement of a group \
             member with a line of an earlier group state with its addressed announcement, as ever, and sends it no \
             HostLine yet",
        ),
        &format!("sessions {sessions}; addressed announcements {answered}, HostLine messages {told}"),
        answered >= sessions && told == 0,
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
/// yet, since its signature, made outside the library, is still awaited: once as the group state
/// names that host for the first time, when the `HostLine` it sends every group member would come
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
        let (named, _) = device_with_held_key(&mut world, TEST, &captured, "named host", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, named, b"named host")?;
        let late = new_device(&mut world, TEST, "late member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, late, b"late member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member_of = |device| group.members.iter().find(|member| member.device == device).cloned();
        let (host, member) = (
            member_of(named).ok_or("the group has no named host")?,
            member_of(late).ok_or("the group has no late member")?,
        );
        let pair = (&host, &member);
        told_once_the_certificate_is_stored(&mut world, TEST, &captured, pair, ONE_SESSION, |world| {
            name_host(world, TEST, &group, host.line, NamedIn::Next)
        })?;
        told_once_the_certificate_is_stored(&mut world, TEST, &captured, pair, TWO_SESSIONS, |world| {
            next_group_state(world, TEST, &group)
        })?;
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
            let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
            let member = join(&mut world, TEST, &captured, &mut group, "captured member")?;
            owed_host_line(&mut world, TEST, &captured, (&owner, &group), &member, happening)?;
        }
    }
    Ok(())
}

/// One run of `a_host_line_owed_is_dropped_when_its_reason_is_gone`.
fn owed_host_line(
    world: &mut World,
    test: &str,
    captured: &Captured,
    (owner, group): (&OwnerKeys, &Group),
    member: &CapturedDevice,
    happening: WhileItWaits,
) -> Result<(), Failure> {
    let host = group.host.device;
    let bytes = give_next_group_state(world, captured, (owner, group), member)?;
    let asked = confirm_all_but_the_certificate(world, host)?;
    let mark = world.mark();
    captured.command(world, member, "start_session", [])?;
    let asked = confirm_all_but_the_certificate(world, host)? && asked;
    let answered = sent_to(world, host, mark, ADDRESSED_ANNOUNCEMENT, &member.reference).len();
    match happening {
        WhileItWaits::Nothing => {}
        WhileItWaits::ShowsItsNewLine => {
            let request = [("full_group_state", json::hex(&bytes)), ("peer", json::hex(&member.reference))];
            let line = bytes_of(&captured.command(world, member, "host_line_of", request)?, "bytes")?;
            world.inject(Participant::Captured(member.position), OWNER_ADDRESS, line)?;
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

/// The key store `owner` gives the host the next group state of the host and `member`, and from then
/// on the writes of every device wait; gives the full group state.
fn give_next_group_state(
    world: &mut World,
    captured: &Captured,
    (owner, group): (&OwnerKeys, &Group),
    member: &CapturedDevice,
) -> Result<Vec<u8>, Failure> {
    let host = group.host.device;
    let number = state_of(world, host)?.group_state_number.saturating_add(1);
    let line = |key: &[u8], name: &[u8]| json::object([("key", json::hex(key)), ("name", json::hex(name))]);
    let members = Value::Array(vec![line(&group.host.key, &group.host.name), line(&member.key, NEW_NAME)]);
    world.owner_signed_group_state(number);
    let fields = [("members", members), ("number", Value::Number(i128::from(number)))];
    let state = captured.owner_message(owner, "owner_full_group_state", fields)?;
    let announcement = latest_announcement(world, host).ok_or("the host announced no session")?;
    let fields = [
        ("announcement", json::hex(&announcement)),
        ("host_key", json::hex(&group.host.key)),
        ("messages", Value::Array(vec![json::hex(&state)])),
    ];
    let request = captured.owner_message(owner, "owner_request", fields)?;
    world.store_policy.hold = true;
    world.inject(Participant::Device(host), OWNER_ADDRESS, request)?;
    Ok(state)
}

/// Whether `device` took `updates` owner key updates one after another from `first_epoch`, then a
/// group state, answered the request and only then announced a session of the new epoch.
fn moved_in_order(world: &World, device: usize, mark: usize, first_epoch: u16, updates: usize) -> bool {
    let participant = Participant::Device(device);
    let events = world.events_since(participant, mark);
    let steps: Vec<cpb_event_kind> = events
        .iter()
        .map(|event| event.kind)
        .filter(|kind| {
            [
                cpb_event_kind::CPB_EVENT_EPOCH_CHANGED,
                cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED,
                cpb_event_kind::CPB_EVENT_SESSION_STARTED,
            ]
            .contains(kind)
        })
        .collect();
    let mut expected = vec![cpb_event_kind::CPB_EVENT_EPOCH_CHANGED; updates];
    expected.push(cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
    expected.push(cpb_event_kind::CPB_EVENT_SESSION_STARTED);
    let epochs = cpb_conformance::group::epochs_changed_to(world, participant, mark);
    let one_by_one =
        epochs.iter().zip(1u16..).all(|(epoch, distance)| Some(*epoch) == first_epoch.checked_add(distance));
    let sent = world.sent_since(participant, mark);
    let answered = sent.iter().position(|envelope| message_kind(&envelope.bytes) == Some(HOST_RESPONSE));
    let announced = sent.iter().position(|envelope| session_announcement(&envelope.bytes).is_some());
    steps == expected
        && one_by_one
        && matches!((answered, announced), (Some(answered), Some(announced)) if answered < announced)
}

/// Two group members are out of reach while the tool moves the group to the next owner key twice. A
/// group state, the next one or an alternate one, then names one of them as host: the owner request
/// it gets carries both owner key updates in order and then the group state, so it passes both epochs
/// one after another, takes the group state, answers, and only then begins its session in the new
/// epoch. The other, in its next session in its old epoch, gets those owner key updates from the new
/// host with its `HostLine` and follows it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_of_an_earlier_epoch_named_as_host_is_brought_to_the_epoch() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_group_states.rs::a_member_of_an_earlier_epoch_named_as_host_is_brought_to_the_epoch";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for named_in in [NamedIn::Next, NamedIn::Alternate] {
            let mut world = World::new(SEED);
            let group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
            begin_member_sessions(&mut world, TEST, &group)?;
            let (new_host, member) = (member_at(&group, 0)?, member_at(&group, 1)?);
            let behind = [Participant::Device(new_host.device), Participant::Device(member.device)];
            let first_epoch = state_of(&mut world, new_host.device)?.epoch;
            world.isolated.extend(behind);
            for _ in 0..TWO_UPDATES {
                update_owner_key(&mut world, TEST, &group)?;
            }
            world.isolated.retain(|isolated| *isolated != behind[0]);
            let mark = world.mark();
            name_host(&mut world, TEST, &group, new_host.line, named_in)?;
            let in_order = moved_in_order(&world, new_host.device, mark, first_epoch, TWO_UPDATES);
            let state = state_of(&mut world, new_host.device)?;
            check(
                &world,
                required(
                    TEST,
                    &[],
                    "format 6.5, 11, 11.3; api.md 8",
                    "a group member two epochs behind that a group state names as host takes from one owner request \
                     both owner key updates in order (CPB_EVENT_EPOCH_CHANGED for each) and then the group state \
                     (CPB_EVENT_GROUP_STATE_ACCEPTED), answers with a HostResponse and only then begins and \
                     announces its session in the new epoch; it is the host, ready",
                ),
                &format!(
                    "{named_in:?}: epoch {first_epoch} then {}, role {:?}, ready {}; in order {in_order}; events: {}",
                    state.epoch,
                    state.role,
                    state.ready,
                    event_kinds(&world, behind[0], mark)
                ),
                in_order && state.role == cpb_role::CPB_ROLE_HOST && state.ready,
            )?;
            world.isolated.retain(|isolated| *isolated != behind[1]);
            let mark = world.mark();
            let call = world.start_session(member.device)?;
            step_ok(&world, TEST, "api.md 3.1", call)?;
            settle_network(&mut world, TEST)?;
            host_lines(&world, TEST, new_host.device, mark, ("a member two epochs behind", &member.reference), 1)?;
            follows(&mut world, TEST, "a group member two epochs behind", &member, &new_host)?;
        }
    }
    Ok(())
}

/// The kinds of the messages the captured device read in the owner requests it opened since `mark`.
fn owner_messages(world: &World, position: usize, mark: usize) -> Vec<i128> {
    const EVENT: &str = "owner_message";
    world
        .captured_events_since(position, mark)
        .iter()
        .filter_map(|step| json::parse(step).ok())
        .filter(|step| step.get("event").and_then(Value::as_text) == Some(EVENT))
        .filter_map(|step| step.get("kind").and_then(Value::as_number))
        .collect()
}

/// The owner request the core tool seals to a captured group member that a group state names as host
/// holds only the `FullGroupState` when that member is in the epoch of the group state, and each
/// owner key update it missed, before the `FullGroupState`, when it is not (format 11).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_tool_sends_a_named_host_only_the_updates_it_missed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_group_states.rs::the_tool_sends_a_named_host_only_the_updates_it_missed";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for (named_in, missed) in [
            (NamedIn::Next, 0),
            (NamedIn::Alternate, 0),
            (NamedIn::Next, TWO_UPDATES),
            (NamedIn::Alternate, TWO_UPDATES),
        ] {
            let mut world = World::new(SEED);
            let captured = Captured::attach(&mut world)?;
            let mut group = hosted_group(&mut world, TEST, suite)?;
            let named = join(&mut world, TEST, &captured, &mut group, "named host")?;
            captured.command(&mut world, &named, "start_session", [])?;
            settle_network(&mut world, TEST)?;
            let line = group.captured.first().ok_or("the captured member has no line")?.line;
            let participant = Participant::Captured(named.position);
            world.isolated.push(participant);
            for _ in 0..missed {
                update_owner_key(&mut world, TEST, &group)?;
            }
            world.isolated.retain(|isolated| *isolated != participant);
            let mark = world.mark();
            name_host(&mut world, TEST, &group, line, named_in)?;
            let mut expected = vec![i128::from(cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE.0); missed];
            expected.push(i128::from(cpb_message_kind::CPB_MESSAGE_FULL_GROUP_STATE.0));
            let read = owner_messages(&world, named.position, mark);
            check(
                &world,
                required(
                    TEST,
                    &[],
                    "format 11, 11.3; api.md 8",
                    "the owner request to a device a group state names as host holds the owner key updates from the \
                     epoch in which the device announced its session, in order, then the FullGroupState, and no \
                     update when the device is in the epoch of the group state",
                ),
                &format!("{suite:?}, {named_in:?}, updates missed {missed}: kinds of the messages {read:?}"),
                read == expected,
            )?;
        }
    }
    Ok(())
}
