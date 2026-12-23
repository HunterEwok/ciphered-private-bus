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
    Captured, CapturedDevice, Content, bootstrap_captured_device, bootstrap_with_captured_code, bytes_change, bytes_of,
    captured_host_group, join, sealed, steps_since, supported_suites, took_step,
};
use cpb_conformance::catalog::{remove_member, rename_group};
use cpb_conformance::core_commands::Refusal;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, approve_held_devices, begin_member_sessions, bootstrap_with_host_code,
    event_kinds, group_with_members, hosted_group, new_device, next_group_state, reported, settle_network, state_of,
    step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{
    Change, FormerHost, admission_changes, approve, approve_on_captured_host, last_group_copy, move_host,
};
use cpb_conformance::observe::{CERTIFICATE, deliver_holding, holds_record, required};
use cpb_conformance::runs::{
    RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, transfer_goes_through, transfers_taken,
};
use cpb_conformance::states::{
    DeviceState, discard_claim, discards, expect_state, message_kind, sends_back, stays_stopped, stop_reasons,
    takes_nothing,
};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x484f_5354_5330_3031;
/// One group member.
const ONE_MEMBER: usize = 1;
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

/// The host of a group with a captured group member is asked to suspend a bootstrapped device no group
/// state names (impossible run `host_does_not_suspend_a_device_outside_the_group`). The group owner
/// then admits that device: it takes, as its first, a group state that names the captured member, and
/// in it the session the captured member announces. The host takes evidence that the member's key is
/// copied, certifies that group state again with the key as revoked, and the new group member holds the
/// evidence too: it takes evidence only about the key of a line it holds (format 7.3; run
/// `new_member_learns_of_a_copied_key_from_its_first_certificate`). Neither it nor the host opens a
/// transfer to the captured member (impossible run
/// `no_transfer_is_opened_to_a_device_with_a_copied_key`); the host answers the captured member's new
/// session with no certificate packet (impossible run
/// `host_sends_no_certificate_to_a_device_with_a_copied_key`) and sends evidence neither to that member
/// nor to itself (impossible run `host_sends_no_evidence_to_itself_or_to_a_copied_key`).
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
            "models/bus/bus_impossible.pyv.part, run host_does_not_suspend_a_device_outside_the_group; format 6.7",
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

/// The group owner admits the bootstrapped device: it takes its first group state, which names the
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
/// member's session, holds the evidence, from its host or, apart, from anyone (run
/// `new_member_learns_of_a_copied_key_from_its_first_certificate`).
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
        "models/bus/bus_traces.pyv.part, run new_member_learns_of_a_copied_key_from_its_first_certificate; format 7.3, \
         9.14",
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

/// The captured member begins a new session; the host and the new group member hold evidence that its
/// key is copied. Neither opens a transfer to it (impossible run
/// `no_transfer_is_opened_to_a_device_with_a_copied_key`), and the host sends it no packet, a
/// certificate packet or evidence (impossible runs
/// `host_sends_no_certificate_to_a_device_with_a_copied_key` and
/// `host_sends_no_evidence_to_itself_or_to_a_copied_key`), nor any message to itself.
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
        "models/bus/bus_impossible.pyv.part, runs host_sends_no_certificate_to_a_device_with_a_copied_key and \
         host_sends_no_evidence_to_itself_or_to_a_copied_key; format 7.3, 9.6, 9.14",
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
            "models/bus/bus_impossible.pyv.part, run no_transfer_is_opened_to_a_device_with_a_copied_key; format 7.3",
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

/// A captured host hosts two group states; a core device bootstraps with it and is shown the later one.
/// Given a group state update packet of the earlier one, the new device takes nothing from it
/// (impossible run `new_device_takes_no_state_earlier_than_the_one_shown`); admitted, it takes the
/// group state that names it, and given the earlier one again, which does not name it, it takes nothing
/// either and is not removed (impossible run
/// `new_device_is_not_removed_by_a_state_earlier_than_the_one_shown`).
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
            "models/bus/bus_impossible.pyv.part, run new_device_takes_no_state_earlier_than_the_one_shown; format 9.7, \
             9.9",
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
            "models/bus/bus_impossible.pyv.part, run new_device_is_not_removed_by_a_state_earlier_than_the_one_shown; \
             format 9.7",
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

/// The group owner makes a group member the host with a group state that leaves out the former host.
/// Once the former host announces a session it learns of it from the new host and stops as a removed
/// device (run `former_host_is_removed`); after a restart it still certifies nothing and is still
/// removed (impossible run `removed_host_certifies_nothing`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_former_host_left_out_of_the_new_group_state_stops_as_removed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_hosts.rs::the_former_host_left_out_of_the_new_group_state_stops_as_removed";
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let former = group.host.device;
    let mark = world.mark();
    move_host(&mut world, TEST, &mut group, &member, FormerHost::Removed)?;
    let call = world.start_session(former)?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    settle_network(&mut world, TEST)?;
    let new_host = state_of(&mut world, member.device)?;
    let after = state_of(&mut world, former)?;
    let removed = holds_record(&world, former, cpb_record_kind::CPB_RECORD_REMOVED);
    let mut failed = Vec::new();
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run former_host_is_removed; format 11.6, 7.6; api.md 7.1",
        "the group member named as host becomes the host; the former host, which the group state does not name, \
         stops as a removed device once it announces a session: CPB_EVENT_HOST_LOST, one CPB_EVENT_STOPPED with CPB_STOP_REMOVED, \
         CPB_RECORD_REMOVED",
    );
    let reasons = stop_reasons(&world, former, mark);
    let observed = format!(
        "new host role {:?}; former host role {:?}, stop reason {:?}, removal kept {removed}, reasons of the events \
         {reasons:?}; events: {}",
        new_host.role,
        after.role,
        after.stop_reason,
        event_kinds(&world, Participant::Device(former), mark)
    );
    let host_lost = reported(&world, Participant::Device(former), mark, cpb_event_kind::CPB_EVENT_HOST_LOST);
    let held = new_host.role == cpb_role::CPB_ROLE_HOST
        && after.role == cpb_role::CPB_ROLE_STOPPED
        && after.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
        && reasons == [cpb_stop_reason::CPB_STOP_REMOVED.0]
        && removed
        && host_lost;
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    stays_stopped(&mut world, TEST, former, cpb_stop_reason::CPB_STOP_REMOVED)?;
    let certify = world.certify_group_state(former)?;
    let restarted = state_of(&mut world, former)?;
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_impossible.pyv.part, run removed_host_certifies_nothing; format 7.6, 11.6; api.md 3.3, A.4",
        "the former host that holds itself removed does not go on as the host after a restart: it is still stopped \
         with CPB_STOP_REMOVED and cpb_core_certify_group_state returns CPB_STATUS_STOPPED",
    );
    let observed =
        format!("certify {:?}; role {:?}, stop reason {:?}", certify.status, restarted.role, restarted.stop_reason);
    let held = certify.status == cpb_status::CPB_STATUS_STOPPED
        && restarted.role == cpb_role::CPB_ROLE_STOPPED
        && restarted.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED;
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host opens a transfer to a group member; the group owner then makes that member the host and
/// keeps the line of the former host, which goes on as a group member and gets the permission to send
/// that its line had not while it was the host's (format 6.2). A transfer it opens as a group member,
/// whatever number the core gives it, goes through to the new host (run
/// `transfer_numbers_of_the_former_host_start_anew`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_former_host_named_as_a_member_sends_as_one() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_hosts.rs::the_former_host_named_as_a_member_sends_as_one";
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let former_host = group.host.clone();
    let mark = world.mark();
    let (status, as_host) = open_run_transfer(&mut world, &former_host, &member, RUN_TRANSFER_LENGTH)?;
    step_ok_status(&world, TEST, status)?;
    settle_network(&mut world, TEST)?;
    let (taken, _) = transfers_taken(&world, member.device, mark, &former_host.reference);
    step(
        &world,
        TEST,
        "format 9.5",
        "the group member takes the setup packet of the host's transfer",
        &format!("transfer {as_host}; taken {taken:?}"),
        taken.contains(&as_host),
    )?;
    move_host(&mut world, TEST, &mut group, &member, FormerHost::Stays)?;
    let permitted = Change::Permission { sender: &former_host.reference, receiver: &member.reference, allowed: true };
    approve(&mut world, TEST, &group, &[permitted])?;
    let former = state_of(&mut world, former_host.device)?;
    let new_host = state_of(&mut world, member.device)?;
    step(
        &world,
        TEST,
        "format 11.6; api.md 7.1",
        "the member named as host becomes the host and the former host goes on as a group member, ready",
        &format!("new host role {:?}; former host role {:?}, ready {}", new_host.role, former.role, former.ready),
        new_host.role == cpb_role::CPB_ROLE_HOST && former.role == cpb_role::CPB_ROLE_MEMBER && former.ready,
    )?;
    let section = format!(
        "models/bus/bus_traces.pyv.part, run transfer_numbers_of_the_former_host_start_anew; format 9.5 (the transfer \
         as the host was number {as_host})"
    );
    transfer_goes_through(&mut world, TEST, &section, &former_host, &member)
}

/// The status of an open transfer that the test needs to be `CPB_STATUS_OK`.
fn step_ok_status(world: &World, test: &str, status: cpb_status) -> Result<(), Failure> {
    step(
        world,
        test,
        "api.md 6.1",
        "cpb_core_open_transfer returns CPB_STATUS_OK",
        &format!("{status:?}"),
        status == cpb_status::CPB_STATUS_OK,
    )
}

/// A group member out of reach while the group owner approves a group state that leaves it out begins a
/// session; the host answers it with a `HostLine` that shows its key absent, which the test holds and
/// gives the member from another address, as anyone may: the member stops as removed (run
/// `member_learns_of_its_removal_without_the_host`).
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
        "models/bus/bus_traces.pyv.part, run member_learns_of_its_removal_without_the_host; format 7.4, 7.6",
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

/// A group member takes the announcement of a captured member's session, then of a later one; the group
/// owner leaves the captured member out of a group state and, bootstrapped again with the same key,
/// names it again in the next. Given the captured member's earlier session again under the group state
/// it holds, the group member takes no announcement of it and sends the captured member, as it is, the
/// announcement of the later session it took in its own session (run
/// `session_taken_once_is_remembered_across_group_states`, where the format is stricter than the model:
/// format 7.3, 7.5), and accepts no setup packet made in that earlier session (impossible run
/// `no_transfer_of_an_old_session_after_the_sender_is_named_again`).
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
        remove_member(&mut world, TEST, &mut group, &sender_member)?;
        bootstrap_captured_device(&mut world, TEST, &captured, &group, &sender, "captured member")?;
        approve_held_devices(&mut world, TEST, &mut group)?;
        let later = announcements_sent(&mut world, &captured, &sender, mark)?;
        let participant = Participant::Device(receiver.device);
        world.isolated.push(participant);
        captured.command(&mut world, &sender, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let session_key = bytes_of(&earlier, "session_key")?;
        let boot_count = earlier.get("boot_count").cloned().ok_or("the announcement has no boot count")?;
        let fields = json::object([("session_key", bytes_change(&session_key)), ("boot_count", boot_count)]);
        let again = bytes_of(&captured.command(&mut world, &sender, "announcement", [("changes", fields)])?, "bytes")?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "models/bus/bus_traces.pyv.part, run session_taken_once_is_remembered_across_group_states; format 7.3, 7.5",
            expected: "a group member that holds a session of a device which group states left out and named again, \
                       all in its own session, takes no announcement of an earlier session of that device and sends \
                       the device, as it is, the announcement it holds, one message, with no event, no write and no \
                       other change",
            strength: Strength::Required,
        };
        if !sends_back(&mut world, claim, receiver.device, &sender.address, again, &later)? {
            failed.push(format!("{suite:?}: the announcement of the later session was not sent back alone"));
        }
        settle_network(&mut world, TEST)?;
        let expected = "a group member accepts no setup packet made in an earlier session of a device than one it \
                        took in its own session, after group states that left that device out and named it again: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run no_transfer_of_an_old_session_after_the_sender_is_named_again; \
             format 7.5, 9.5",
            expected,
        );
        if !discards(&mut world, claim, receiver.device, &sender.address, setup)? {
            failed.push(format!("{suite:?}: a setup packet of the earlier session was accepted"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group state a captured host shows a new device already names its key. Given the `HostLine` of that
/// group state with its own line, the device takes nothing: it is not later than the one it was shown
/// (impossible run `new_device_takes_no_state_it_was_shown`). Once the group owner approves a later one,
/// the device takes its `HostLine` and is a group member (format 7.4, 9.9, C.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_takes_no_group_state_it_was_shown() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_hosts.rs::a_new_device_takes_no_group_state_it_was_shown";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let participant = Participant::Device(device);
        let line = (world.device_key(device)?, NEW_DEVICE_NAME.to_vec());
        approve_on_captured_host(&mut world, &group, admission_changes(&[line]))?;
        settle_network(&mut world, TEST)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, NEW_DEVICE_NAME)?;
        let shown = state_of(&mut world, device)?;
        let shown_line = host_line_for(&mut world, &captured, &host, device)?;
        let claim = discard_claim(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run new_device_takes_no_state_it_was_shown; format 7.4, C.3",
            "a new device takes nothing from a HostLine of the group state it was shown when it bootstrapped, though \
             that one names it: nothing sent, stored or reported",
        );
        if !takes_nothing(&mut world, claim, device, ANYONE_ADDRESS, shown_line)? {
            failed.push(format!("{suite:?}: the new device took the group state it was shown"));
        }
        world.isolated.push(participant);
        rename_group(&mut world, TEST, &group, LATER_GROUP_NAME)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let later_line = host_line_for(&mut world, &captured, &host, device)?;
        let _ = world.inject(participant, ANYONE_ADDRESS, later_line)?;
        let taken = state_of(&mut world, device)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 7.4, C.3",
            expected: "the new device takes the HostLine of the next group state, which names it too, and is a group \
                       member",
            strength: Strength::Required,
        };
        let observed = format!(
            "role {:?} with group state {}, then {:?} with {}",
            shown.role, shown.group_state_number, taken.role, taken.group_state_number
        );
        let held = shown.role == cpb_role::CPB_ROLE_NEW_DEVICE
            && taken.role == cpb_role::CPB_ROLE_MEMBER
            && taken.group_state_number > shown.group_state_number;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The captured host's `HostLine` of the group state it holds for `device`, with the line of `device`.
fn host_line_for(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    device: usize,
) -> Result<Vec<u8>, Failure> {
    let peer = json::hex(&world.key_reference_of(device)?);
    let (result, _) = captured.quietly(world, host, "host_line", [("peer", peer)])?;
    Ok(bytes_of(&result, "bytes")?)
}

/// The host took a group state and its first group state certificate is not stored yet; a group member
/// holds that group state too, brought by anyone. The member opens a transfer to the host, and the host
/// takes it, still without a group state certificate (run
/// `host_accepts_a_transfer_before_its_first_certificate`; format 6.7, 9.5, C.3).
///
/// Requirement: T-059
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_takes_a_transfer_before_its_first_certificate() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_hosts.rs::a_host_takes_a_transfer_before_its_first_certificate";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = member_at(&group, 0)?;
        let host = group.host.device;
        world.left_unconfirmed.push((host, CERTIFICATE));
        next_group_state(&mut world, TEST, &group)?;
        let bearer = captured.add_detached(&mut world, "bearer", suite)?;
        let copy = last_group_copy(&world, &group)?;
        let line = captured.host_line_of_copy(&mut world, &bearer, &copy, &member.reference)?;
        let _ = world.inject(Participant::Device(member.device), &bearer.address, line)?;
        settle_network(&mut world, TEST)?;
        expect_state(&mut world, TEST, host, DeviceState::HostWithoutCertificate)?;
        let numbers = [host, member.device].map(|device| state_of(&mut world, device).map(|s| s.group_state_number));
        let [of_host, of_member] = numbers;
        let (of_host, of_member) = (of_host?, of_member?);
        step(
            &world,
            TEST,
            "format 7.4, 11.3",
            "the host and the group member hold the same group state, which the host has not certified yet",
            &format!("the host holds {of_host}, the group member {of_member}"),
            of_host == of_member,
        )?;
        let section = "models/bus/bus_traces.pyv.part, run host_accepts_a_transfer_before_its_first_certificate; format \
                       9.5, C.3";
        transfer_goes_through(&mut world, TEST, section, &member, &group.host)?;
        expect_state(&mut world, TEST, host, DeviceState::HostWithoutCertificate)?;
        world.left_unconfirmed.clear();
        world.answer_held_stores(host)?;
        settle_network(&mut world, TEST)?;
        expect_state(&mut world, TEST, host, DeviceState::Host)?;
        expect_state(&mut world, TEST, member.device, DeviceState::Member)?;
    }
    fail_if_any(TEST, SEED, &failed)
}
