// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs of the bus model about hosts, removals and evidence, played on the core in an order the
//! test chooses: a host that holds evidence that the key of a group member is copied, a new device
//! given a group state earlier than the one it was shown, a host the group owner replaces with or
//! without a line of its own, and a removed member that takes its removal from anyone.
//! `tests/model.toml` names the runs each test plays; the oracle checks the model's properties after
//! every step.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, bootstrap_with_captured_code, bytes_change, bytes_of, captured_host_group, join,
    sealed, steps_since, supported_suites, took_step,
};
use cpb_conformance::catalog::{remove_member, rename_group};
use cpb_conformance::core_commands::Refusal;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, approve_held_devices, bootstrap_with_host_code, event_kinds, group_with_members,
    hosted_group, new_device, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{deliver_holding, holds_record, required};
use cpb_conformance::runs::{
    RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, transfer_goes_through, transfers_taken,
};
use cpb_conformance::states::{discard_claim, discards, message_kind, takes_nothing};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{
    cpb_draft_kind, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x484f_5354_5330_3031;
/// One group member.
const ONE_MEMBER: usize = 1;
/// The receivers of the one permission given to a former host.
const ONE_RECEIVER: u16 = 1;
/// The `max_hosted_members` of a device named as host, when the application does not know it
/// (`cpb_tool_draft_set_host`).
const HOST_MEMORY_UNKNOWN: u32 = 0;
/// The transport address a message comes from when anyone delivers it.
const ANYONE_ADDRESS: &[u8] = b"anyone";
/// The display name of the group in the group state approved before the new device bootstraps.
const LATER_GROUP_NAME: &[u8] = b"later group";
/// The transfer the captured member opens in its earlier session.
const FIRST_TRANSFER: i128 = 1;
/// The display name the new device proposes.
const NEW_DEVICE_NAME: &[u8] = b"new device";

/// Whether a message is a packet (format 9.4).
fn is_packet(envelope: &Envelope) -> bool {
    message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
}

/// The messages `sender` sent since `mark` to the device whose key reference is `reference`.
fn sent_to(world: &World, sender: Participant, mark: usize, reference: &[u8]) -> Vec<Envelope> {
    world
        .sent_since(sender, mark)
        .into_iter()
        .filter(|envelope| {
            matches!(&envelope.destination, Destination::Device { key_reference, .. } if key_reference == reference)
        })
        .cloned()
        .collect()
}

/// The host of a group with a captured group member is asked to suspend a bootstrapped device no
/// group state names (impossible run 5). The tool then admits that device: it takes, as its first, a
/// group state that names the captured member, and in it the session the captured member announces.
/// The host takes evidence that the member's key is copied, certifies that group state again with
/// the key as revoked, and the new group member holds the evidence too: it takes evidence only about
/// the key of a line it holds (format 7.3; run 38). Neither it nor the host opens a transfer to the captured
/// member (impossible run 54); the host answers the captured member's new session with no
/// certificate packet (impossible run 55) and sends evidence neither to that member nor to itself
/// (impossible run 79).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_that_holds_evidence_sends_nothing_to_the_copied_member() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_hosts.rs::a_host_that_holds_evidence_sends_nothing_to_the_copied_member";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let copied = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let evidence = bytes_of(&captured.command(&mut world, &copied, "evidence", [])?, "bytes")?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, NEW_DEVICE_NAME)?;
        let host = group.host.device;
        let reference = world.key_reference_of(device)?;
        let call = world.suspend_member(host, &reference)?;
        let claim = required(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run 5; format 6.7",
            "the host suspends no device that its group state does not name: cpb_core_suspend_member does not \
             return CPB_STATUS_OK",
        );
        let observed = format!("suspend_member {:?}", call.status);
        if record(&world, claim, &observed, Refusal::AnyRefusal.admits(call.status))? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        first_state_and_the_copied_member(&mut world, TEST, &captured, &mut group, device, &copied)?;
        let admitted = world.mark();
        let mark = world.mark();
        world.inject(Participant::Device(host), &copied.address, evidence.clone())?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 7.3; api.md A.2",
            "the host takes the honest evidence about the captured group member: CPB_EVENT_COPIED_KEY_EVIDENCE",
            &event_kinds(&world, Participant::Device(host), mark),
            reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE),
        )?;
        holds_the_evidence_too(&mut world, TEST, device, &evidence, admitted, &mut failed)?;
        nothing_to_the_copied_member(&mut world, TEST, &captured, &group, &copied, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The tool admits the bootstrapped device: it takes its first group state, which names the
/// captured member; the captured member then begins a session, and the new group member takes it with
/// the line of the captured member (format 7.5).
fn first_state_and_the_copied_member(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &mut Group,
    device: usize,
    copied: &CapturedDevice,
) -> Result<(), Failure> {
    admit_held_devices(world, test, group)?;
    captured.command(world, copied, "start_session", [])?;
    settle_network(world, test)?;
    let holder = world.devices.get_mut(device).ok_or("the new device is not in the world")?;
    let shown = holder.peer_named(&copied.reference)?;
    step(
        world,
        test,
        "format 7.2, 7.5; api.md 5.3",
        "the new group member takes the session the captured member announces with its line of the group state: \
         cpb_core_get_peer shows the captured member",
        &format!("shown {}", shown.is_some()),
        shown.is_some(),
    )
}

/// The new group member, whose first group state names the captured member and which holds that
/// member's session, holds the evidence, from its host or, apart, from anyone (run 38).
fn holds_the_evidence_too(
    world: &mut World,
    test: &str,
    device: usize,
    evidence: &[u8],
    mark: usize,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let participant = Participant::Device(device);
    if !reported(world, participant, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE) {
        world.inject(participant, ANYONE_ADDRESS, evidence.to_vec())?;
        settle_network(world, test)?;
    }
    let state = state_of(world, device)?;
    let claim = required(
        test,
        &[],
        "models/bus/bus_traces.pyv.part, run 38; format 7.3, 9.14",
        "a device whose first group state names a group member, and which holds the session of that group member, \
         holds the evidence that its key is copied, which travels apart from the group state: \
         CPB_EVENT_COPIED_KEY_EVIDENCE",
    );
    let observed = format!("ready {}; events: {}", state.ready, event_kinds(world, participant, mark));
    let held = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
    if record(world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    Ok(())
}

/// The captured member begins a new session; the host and the new group member hold evidence that
/// its key is copied. Neither opens a transfer to it (impossible run 54), and the host sends it no
/// packet, a certificate packet or evidence (impossible runs 55, 79), nor any message to itself.
fn nothing_to_the_copied_member(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &Group,
    copied: &CapturedDevice,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let host = group.host.device;
    let mark = world.mark();
    captured.command(world, copied, "start_session", [])?;
    settle_network(world, test)?;
    let packets =
        sent_to(world, Participant::Device(host), mark, &copied.reference).into_iter().filter(is_packet).count();
    let to_itself = sent_to(world, Participant::Device(host), mark, &group.host.reference).len();
    let claim = required(
        test,
        &[],
        "models/bus/bus_impossible.pyv.part, runs 55 and 79; format 7.3, 9.6, 9.14",
        "a host that holds evidence that the key of a group member is copied answers its new session with no \
         certificate packet and sends it no packet, evidence included, and sends nothing to itself",
    );
    let observed = format!(
        "packets to the captured member {packets}; messages to itself {to_itself}; its steps: {}",
        steps_since(world, copied, mark)
    );
    let quiet = packets == 0 && to_itself == 0 && !took_step(world, copied, mark, "certificate_taken");
    if record(world, claim, &observed, quiet)? == Outcome::Failed {
        failed.push(observed);
    }
    let target = Member {
        device: copied.position,
        key: copied.key.clone(),
        reference: copied.reference.clone(),
        line: 0,
        name: Vec::new(),
    };
    let senders = [group.host.clone(), member_at(group, 0)?];
    for sender in senders {
        let mark = world.mark();
        let (status, _) = open_run_transfer(world, &sender, &target, RUN_TRANSFER_LENGTH)?;
        settle_network(world, test)?;
        let sent = sent_to(world, Participant::Device(sender.device), mark, &copied.reference)
            .into_iter()
            .filter(is_packet)
            .count();
        let claim = required(
            test,
            &[],
            "models/bus/bus_impossible.pyv.part, run 54; format 7.3",
            "a device that holds evidence that the key of a device is copied opens no transfer to it: \
             cpb_core_open_transfer does not return CPB_STATUS_OK and no packet is sent",
        );
        let observed = format!("open_transfer {status:?}; packets sent {sent}");
        if record(world, claim, &observed, Refusal::AnyRefusal.admits(status) && sent == 0)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    Ok(())
}

/// A captured host hosts two group states; a core device bootstraps with it and is shown the later
/// one. Given a group state update packet of the earlier one, the new device takes nothing from it
/// (impossible run 51); admitted, it takes the group state that names it, and given the earlier one
/// again, which does not name it, it takes nothing either and is not removed (impossible run 75).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_takes_no_group_state_earlier_than_the_one_it_was_shown() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_hosts.rs::a_new_device_takes_no_group_state_earlier_than_the_one_it_was_shown";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let state = captured.command(&mut world, &host, "state", [])?;
        let first = state
            .get("group_state_number")
            .and_then(Value::as_number)
            .ok_or("the captured host holds no group state")?;
        rename_group(&mut world, TEST, &group, LATER_GROUP_NAME)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, NEW_DEVICE_NAME)?;
        let reference = world.key_reference_of(device)?;
        let earlier = earlier_update(&mut world, &captured, &host, &reference, first)?;
        let claim = discard_claim(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run 51; format 9.7, 9.9",
            "a new device takes nothing from a group state update packet of a group state earlier than the one it \
             was shown when it bootstrapped: nothing sent, stored or reported",
        );
        if !takes_nothing(&mut world, claim, device, &host.address, earlier.clone())? {
            failed.push(format!("{suite:?}: the new device took the earlier group state before its admission"));
        }
        let mark = world.mark();
        approve_held_devices(&mut world, TEST, &mut group)?;
        step(
            &world,
            TEST,
            "format 9.7; api.md A.2",
            "the new device takes the group state that names it: CPB_EVENT_GROUP_STATE_ACCEPTED",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
        )?;
        let earlier = earlier_update(&mut world, &captured, &host, &reference, first)?;
        let claim = discard_claim(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run 75; format 9.7",
            "a device admitted into a group state takes nothing from a group state update packet of a group state \
             earlier than the one it was shown, which does not name it: it is not removed, nothing is sent, stored \
             or reported",
        );
        if !takes_nothing(&mut world, claim, device, &host.address, earlier)? {
            failed.push(format!("{suite:?}: the device took the earlier group state after its admission"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The captured host's group state update packet of its group state `number` for the device of
/// `reference` (`earlier_update_to` of `tools/cpb_device/server.py`).
fn earlier_update(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    reference: &[u8],
    number: i128,
) -> Result<Vec<u8>, Failure> {
    let (result, _) = captured.quietly(
        world,
        host,
        "earlier_update_to",
        [("peer", json::hex(reference)), ("number", Value::Number(number))],
    )?;
    Ok(bytes_of(&result, "packet")?)
}

/// The tool approves a group state that names the group member `member` as host; the network settles.
/// When `keep_former` is true the former host stays as a group member that may send to the new host:
/// its line had no permissions while it was the host's (format 6.2), so the group owner gives it one.
/// Otherwise the group state leaves the former host out.
fn name_another_host(
    world: &mut World,
    test: &str,
    group: &Group,
    member: &Member,
    keep_former: bool,
) -> Result<(), Failure> {
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(world, test, "api.md 8", call)?;
    let (call, line) = world.draft_find_member(group.tool, &member.reference)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_set_host(group.tool, line, HOST_MEMORY_UNKNOWN)?;
    step_ok(world, test, "api.md 8", call)?;
    if keep_former {
        let call = world.draft_set_permissions(group.tool, group.host.line, line, ONE_RECEIVER, true)?;
        step_ok(world, test, "api.md 8, format 6.2", call)?;
    } else {
        let call = world.draft_remove_member(group.tool, &group.host.reference)?;
        step_ok(world, test, "api.md 8", call)?;
    }
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1, 11", call)?;
    settle_network(world, test)
}

/// The group owner names a group member the host of a group state that leaves out the former host:
/// the member becomes the host and the former host stops as a removed device (run 76); after a
/// restart it still certifies nothing and is still removed (impossible run 73).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_former_host_left_out_of_the_new_group_state_stops_as_removed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_hosts.rs::the_former_host_left_out_of_the_new_group_state_stops_as_removed";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let former = group.host.device;
    let mark = world.mark();
    name_another_host(&mut world, TEST, &group, &member, false)?;
    let new_host = state_of(&mut world, member.device)?;
    let after = state_of(&mut world, former)?;
    let removed = holds_record(&world, former, cpb_record_kind::CPB_RECORD_REMOVED);
    let mut failed = Vec::new();
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run 76; format 11, 7.6; api.md 7.1",
        "the group member named as host becomes the host; the former host, which the group state does not name, \
         stops as a removed device: CPB_EVENT_HOST_LOST, CPB_RECORD_REMOVED, CPB_STOP_REMOVED",
    );
    let observed = format!(
        "new host role {:?}; former host role {:?}, stop reason {:?}, removal kept {removed}; events: {}",
        new_host.role,
        after.role,
        after.stop_reason,
        event_kinds(&world, Participant::Device(former), mark)
    );
    let host_lost = reported(&world, Participant::Device(former), mark, cpb_event_kind::CPB_EVENT_HOST_LOST);
    let held = new_host.role == cpb_role::CPB_ROLE_HOST
        && after.role == cpb_role::CPB_ROLE_STOPPED
        && after.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
        && removed
        && host_lost;
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    world.lose_power(former)?;
    let start = world.start_device(former, Start::default())?;
    settle_network(&mut world, TEST)?;
    let certify = world.certify_group_state(former)?;
    let restarted = state_of(&mut world, former)?;
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_impossible.pyv.part, run 73; format 7.6, 11",
        "the former host that holds itself removed does not go on as the host after a restart: it is still stopped \
         with CPB_STOP_REMOVED and cpb_core_certify_group_state does not return CPB_STATUS_OK",
    );
    let observed = format!(
        "start {:?}; certify {:?}; role {:?}, stop reason {:?}",
        start.status, certify.status, restarted.role, restarted.stop_reason
    );
    let held = Refusal::AnyRefusal.admits(certify.status)
        && restarted.role == cpb_role::CPB_ROLE_STOPPED
        && restarted.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED;
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host opens a transfer to a group member; the group owner then names that member the host and
/// keeps a line for the former host, which goes on as a group member. A transfer it opens as a group
/// member, whatever number the core gives it, goes through to the new host (run 77).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_former_host_named_as_a_member_sends_as_one() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_hosts.rs::the_former_host_named_as_a_member_sends_as_one";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let mark = world.mark();
    let (status, as_host) = open_run_transfer(&mut world, &group.host, &member, RUN_TRANSFER_LENGTH)?;
    step_ok_status(&world, TEST, status)?;
    settle_network(&mut world, TEST)?;
    let (taken, _) = transfers_taken(&world, member.device, mark, &group.host.reference);
    step(
        &world,
        TEST,
        "format 9.5",
        "the group member takes the setup packet of the host's transfer",
        &format!("transfer {as_host}; taken {taken:?}"),
        taken.contains(&as_host),
    )?;
    name_another_host(&mut world, TEST, &group, &member, true)?;
    let former = state_of(&mut world, group.host.device)?;
    let new_host = state_of(&mut world, member.device)?;
    step(
        &world,
        TEST,
        "format 11; api.md 7.1",
        "the member named as host becomes the host and the former host goes on as a group member, ready",
        &format!("new host role {:?}; former host role {:?}, ready {}", new_host.role, former.role, former.ready),
        new_host.role == cpb_role::CPB_ROLE_HOST && former.role == cpb_role::CPB_ROLE_MEMBER && former.ready,
    )?;
    let section =
        format!("models/bus/bus_traces.pyv.part, run 77; format 9.5 (the transfer as the host was number {as_host})");
    transfer_goes_through(&mut world, TEST, &section, &group.host, &member)
}

/// The status of an open transfer that the test needs to be `CPB_STATUS_OK`.
fn step_ok_status(world: &World, test: &str, status: cpb_status) -> Result<(), Failure> {
    step(
        world,
        test,
        "api.md 4.4",
        "cpb_core_open_transfer returns CPB_STATUS_OK",
        &format!("{status:?}"),
        status == cpb_status::CPB_STATUS_OK,
    )
}

/// A group member out of reach while the tool approves a group state that leaves it out begins a
/// session; the host answers it with a `HostLine` that shows its key absent, which the test holds and
/// gives the member from another address, as anyone may: the member stops as removed (run 68).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_takes_its_removal_from_anyone() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_hosts.rs::a_member_takes_its_removal_from_anyone";
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let participant = Participant::Device(member.device);
    world.isolated.push(participant);
    remove_member(&mut world, TEST, &mut group, &member)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let mark = world.mark();
    let call = world.start_session(member.device)?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let held = deliver_holding(&mut world, |envelope| {
        message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE)
    })?;
    step(
        &world,
        TEST,
        "format 7.6",
        "the host answers the removed member's session through the removal notice exchange with a HostLine",
        &format!("host lines held {}; the member's events: {}", held.len(), event_kinds(&world, participant, mark)),
        !held.is_empty(),
    )?;
    for host_line in held {
        world.inject(participant, ANYONE_ADDRESS, host_line.bytes)?;
    }
    settle_network(&mut world, TEST)?;
    let after = state_of(&mut world, member.device)?;
    let removed = holds_record(&world, member.device, cpb_record_kind::CPB_RECORD_REMOVED);
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run 68; format 7.4, 7.6",
        "a group member takes the HostLine that shows its key absent from whoever delivers it and stops as removed: \
         CPB_RECORD_REMOVED, CPB_STOP_REMOVED",
    );
    let observed = format!(
        "role {:?}, stop reason {:?}; removal kept {removed}; events: {}",
        after.role,
        after.stop_reason,
        event_kinds(&world, participant, mark)
    );
    let held =
        after.role == cpb_role::CPB_ROLE_STOPPED && after.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED && removed;
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &if held { Vec::new() } else { vec![observed] })
}

/// The tool admits the captured member `member` again, at a new line, with permission for every
/// line but the host's to send to every other line (api.md 8, format 6.2); the network settles.
fn admit_again(world: &mut World, test: &str, group: &mut Group, member: &Member) -> Result<(), Failure> {
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(world, test, "api.md 8", call)?;
    let (call, host_line) = world.draft_find_member(group.tool, &group.host.reference)?;
    step_ok(world, test, "api.md 8", call)?;
    let mut senders = Vec::new();
    for kept in &mut group.members {
        let (call, line) = world.draft_find_member(group.tool, &kept.reference)?;
        step_ok(world, test, "api.md 8", call)?;
        kept.line = line;
        senders.push(line);
    }
    let (call, line) = world.draft_add_member(group.tool, &member.key, &member.name)?;
    step_ok(world, test, "api.md 8", call)?;
    group.captured.retain(|kept| kept.reference != member.reference);
    group.captured.push(Member { line, ..member.clone() });
    senders.push(line);
    let lines = senders.iter().copied().chain([host_line]).max().unwrap_or_default().saturating_add(1);
    for sender in senders {
        let after_sender = sender.saturating_add(1);
        for (first, count) in [(0, sender), (after_sender, lines.saturating_sub(after_sender))] {
            if count > 0 {
                let call = world.draft_set_permissions(group.tool, sender, first, count, true)?;
                step_ok(world, test, "api.md 8", call)?;
            }
        }
    }
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)?;
    settle_network(world, test)
}

/// The session announcements, as bytes, inside every announcement with a line the captured device
/// sent since `mark`, in the order it sent them: the one it sent to all, then the addressed ones.
fn announcements_sent(
    world: &mut World,
    captured: &Captured,
    device: &CapturedDevice,
    mark: usize,
) -> Result<Vec<Vec<u8>>, Failure> {
    let sent: Vec<Vec<u8>> = world
        .sent_since(Participant::Captured(device.position), mark)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE))
        .map(|envelope| envelope.bytes.clone())
        .collect();
    let mut announcements = Vec::new();
    for bytes in sent {
        let outer = captured.read(world, device, &bytes)?;
        announcements.push(bytes_of(&outer.value, "announcement")?);
    }
    Ok(announcements)
}

/// The session announcement, as read, inside the last announcement with a line the captured device
/// sent since `mark`.
fn announcement_sent(
    world: &mut World,
    captured: &Captured,
    device: &CapturedDevice,
    mark: usize,
) -> Result<Value, Failure> {
    let last = announcements_sent(world, captured, device, mark)?
        .pop()
        .ok_or("the captured member sent no announcement with its line")?;
    Ok(captured.read(world, device, &last)?.value)
}

/// A group member takes the announcement of a captured member's session, then of a later one; the
/// group owner leaves the captured member out of a group state and names it again in the next. Given
/// the captured member's earlier session again under the group state it holds, the group member
/// takes no announcement of it and sends the captured member, as it is, the announcement of the
/// later session it took in its own session (run 82, where the format is stricter than the model:
/// format 7.3, 7.5), and accepts no setup packet made in that earlier session (impossible run 90).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_accepts_nothing_of_an_earlier_session_after_the_sender_is_named_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_hosts.rs::a_member_accepts_nothing_of_an_earlier_session_after_the_sender_is_named_again";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
        let receiver = member_at(&group, 0)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let sender_member = group.captured.first().cloned().ok_or("the group has no captured member")?;
        let mark = world.mark();
        captured.command(&mut world, &sender, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let earlier = announcement_sent(&mut world, &captured, &sender, mark)?;
        let changes = json::object([("transfer_number", Value::Number(FIRST_TRANSFER))]);
        let setup = sealed(
            &mut world,
            &captured,
            &sender,
            &receiver.reference,
            Content::honest("SetupPacketContent", changes),
        )?;
        let mark = world.mark();
        captured.command(&mut world, &sender, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let later = announcements_sent(&mut world, &captured, &sender, mark)?;
        remove_member(&mut world, TEST, &mut group, &sender_member)?;
        admit_again(&mut world, TEST, &mut group, &sender_member)?;
        let participant = Participant::Device(receiver.device);
        world.isolated.push(participant);
        captured.command(&mut world, &sender, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let session_key = bytes_of(&earlier, "session_key")?;
        let boot_count = earlier.get("boot_count").cloned().ok_or("the announcement has no boot count")?;
        let fields = json::object([("session_key", bytes_change(&session_key)), ("boot_count", boot_count)]);
        let again = bytes_of(&captured.command(&mut world, &sender, "announcement", [("changes", fields)])?, "bytes")?;
        let mark = world.mark();
        world.inject(participant, &sender.address, again)?;
        settle_network(&mut world, TEST)?;
        let answers = sent_to(&world, participant, mark, &sender.reference);
        let sent_back = answers.iter().any(|envelope| later.contains(&envelope.bytes));
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "models/bus/bus_traces.pyv.part, run 82; format 7.3, 7.5",
            expected: "a group member keeps the session of a device it took in its own session across group states \
                       that left the device out and named it again: given the announcement of an earlier session \
                       of that device it takes none and sends the device, as it is, the announcement it holds",
            strength: Strength::Required,
        };
        let observed = format!(
            "sent back the announcement of the later session: {sent_back}; messages to the captured member {}; \
             events: {}",
            answers.len(),
            event_kinds(&world, participant, mark)
        );
        if record(&world, claim, &observed, sent_back)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        let expected = "a group member accepts no setup packet made in an earlier session of a device than one it \
                        took in its own session, after group states that left that device out and named it again: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "models/bus/bus_impossible.pyv.part, run 90; format 7.5, 9.5", expected);
        if !discards(&mut world, claim, receiver.device, &sender.address, setup)? {
            failed.push(format!("{suite:?}: a setup packet of the earlier session was accepted"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
