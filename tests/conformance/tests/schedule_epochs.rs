// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs of the bus model about epochs and the group closure, played on the core in an order the
//! test chooses: a group member that passes an epoch by the owner key update alone before its host,
//! a member that passes two epochs at once, a host after the group closure that cannot bring a member
//! forward, a host that moved and what it sends and bootstraps, a group closure made public before a
//! later group state, and a group closure of an epoch that some devices have left.
//! `tests/model.toml` names the runs each test plays; the oracle checks the model's properties after
//! every step.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, Content, OwnerKeys, bytes_of, captured_host_with_members, holds_pipe_with, join, latest_announcement,
    owner_held_group, sealed, supported_suites,
};
use cpb_conformance::catalog::{remove_member, rename_group, update_owner_key};
use cpb_conformance::core_commands::Refusal;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, bootstrap_with_host_code, epochs_changed_to, event_kinds, group_with_members,
    hosted_group_with, new_device, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{deliver_holding, holds_record, required, sent_by_device};
use cpb_conformance::runs::{
    RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, transfer_goes_through, transfers_taken,
};
use cpb_conformance::states::{answers_and_takes_nothing, discard_claim, discards, message_kind, takes_nothing};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Envelope, Participant, Start, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x4550_4f43_4853_3031;
/// One group member.
const ONE_MEMBER: usize = 1;
/// The owner key updates a member misses when it passes two epochs at once.
const TWO_UPDATES: usize = 2;
/// The owner key updates the host keeps when it is to drop the one a member needs (format 13.3).
const ONE_KEPT_UPDATE: u32 = 1;
/// The admission requests a host gives in answer to an owner request without an authorization.
const NO_ADMISSION_REQUESTS: i128 = 0;
/// How far above the group state the host holds the key store numbers the next one it signs.
const LATER_GROUP_STATE: u32 = 2;
/// The transport address the owner messages come from: anyone may deliver them.
const OWNER_ADDRESS: &[u8] = b"owner";
/// The display name of the group in the group state approved after the group closure was made.
const LATER_GROUP_NAME: &[u8] = b"later group";

/// What the tool sent while the devices given were cut off: at the owner key update, the messages
/// sealed to the host; then the owner key updates it sends for all devices with the group closure.
struct Missed {
    to_host: Vec<Envelope>,
    updates: Vec<Envelope>,
}

/// The tool moves the group to the next owner key and then closes it, while `cut` are cut off; gives
/// what it sent (api.md 8, format 6.5, 6.6, 11). The group closure itself the test gives to nobody.
fn missed_update_and_closure(
    world: &mut World,
    test: &str,
    group: &Group,
    cut: &[Participant],
) -> Result<Missed, Failure> {
    world.isolated.extend(cut.iter().copied());
    let result = update_then_close(world, test, group);
    world.isolated.retain(|participant| !cut.contains(participant));
    result
}

fn update_then_close(world: &mut World, test: &str, group: &Group) -> Result<Missed, Failure> {
    let tool = Participant::Tool(group.tool);
    let before_update = world.mark();
    let call = world.update_owner_key(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.5", call)?;
    settle_network(world, test)?;
    let before_closure = world.mark();
    let call = world.close_group(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.6", call)?;
    settle_network(world, test)?;
    let at_closure: Vec<u64> = world.sent_since(tool, before_closure).iter().map(|envelope| envelope.id).collect();
    let to_host: Vec<Envelope> = world
        .sent_since(tool, before_update)
        .into_iter()
        .filter(|envelope| !at_closure.contains(&envelope.id))
        .filter(|envelope| matches!(envelope.destination, Destination::Device { .. }))
        .cloned()
        .collect();
    let updates: Vec<Envelope> = world
        .sent_since(tool, before_closure)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE))
        .cloned()
        .collect();
    step(
        world,
        test,
        "api.md 8, format 11",
        "the tool seals the owner key update to the host and queues the owner key updates for all devices with the \
         group closure",
        &format!("sealed to the host {}; updates for all devices {}", to_host.len(), updates.len()),
        !to_host.is_empty() && !updates.is_empty(),
    )?;
    Ok(Missed { to_host, updates })
}

/// Gives `device` each of `envelopes` as it was sent, and lets the network settle.
fn give(world: &mut World, test: &str, device: usize, envelopes: &[Envelope]) -> Result<(), Failure> {
    for envelope in envelopes {
        world.inject(Participant::Device(device), &envelope.from_address, envelope.bytes.clone())?;
    }
    settle_network(world, test)
}

/// How many packets a device sent since `mark`.
fn packets_sent(world: &World, device: usize, mark: usize) -> usize {
    world.sent_since(Participant::Device(device), mark).into_iter().filter(|envelope| is_packet(envelope)).count()
}

/// Whether a message is a packet (format 9.4).
fn is_packet(envelope: &Envelope) -> bool {
    message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
}

/// A group member and its host are cut off while the tool moves the group to the next owner key and
/// closes it. The member then takes the owner key update alone, which the tool sent for all devices:
/// it moves to the next epoch with the group state it holds and begins a new session there (run 83).
/// Until it holds a group state of that epoch it opens no transfer (impossible run 92), takes no
/// setup packet of its host, still in the epoch the member left (impossible run 93), and takes no
/// group state certificate of that host (impossible run 91). The host then takes the update the
/// tool sealed to it, with the first group state of the new epoch; the member takes that group
/// state from it and then its group state certificate, and a transfer goes through (run 83).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_that_passed_by_the_update_alone_waits_for_a_group_state_of_its_epoch() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_epochs.rs::a_member_that_passed_by_the_update_alone_waits_for_a_group_state_of_its_epoch";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let host = group.host.device;
    let missed = missed_update_and_closure(
        &mut world,
        TEST,
        &group,
        &[Participant::Device(host), Participant::Device(member.device)],
    )?;
    let before = state_of(&mut world, member.device)?;
    let mark = world.mark();
    give(&mut world, TEST, member.device, &missed.updates)?;
    let passed = state_of(&mut world, member.device)?;
    let participant = Participant::Device(member.device);
    step(
        &world,
        TEST,
        "models/bus/bus_traces.pyv.part, run 83; format 6.5, 7.1",
        "the group member takes the owner key update alone: CPB_EVENT_EPOCH_CHANGED naming the next epoch, the next \
         epoch, a new session, and no group state certificate in it",
        &format!(
            "epoch {} then {}; epochs changed to {:?}; boot count {} then {}; ready {}; events: {}",
            before.epoch,
            passed.epoch,
            epochs_changed_to(&world, participant, mark),
            before.boot_count,
            passed.boot_count,
            passed.ready,
            event_kinds(&world, participant, mark)
        ),
        epochs_changed_to(&world, participant, mark) == [before.epoch.saturating_add(1)]
            && passed.epoch == before.epoch.saturating_add(1)
            && passed.boot_count > before.boot_count
            && !passed.ready,
    )?;
    let mut failed = Vec::new();
    nothing_before_a_group_state_of_its_epoch(&mut world, TEST, &group, &member, &mut failed)?;
    let mark = world.mark();
    give(&mut world, TEST, host, &missed.to_host)?;
    let host_epoch = state_of(&mut world, host)?.epoch;
    let after = state_of(&mut world, member.device)?;
    let observed = format!(
        "host epoch {host_epoch}; member epoch {}, ready {}; events: {}",
        after.epoch,
        after.ready,
        event_kinds(&world, participant, mark)
    );
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run 83; format 9.7, 6.7",
        "once its host has taken the owner key update the tool sealed to it, the group member takes from the host \
         the group state of its epoch and then the host's group state certificate: CPB_EVENT_GROUP_STATE_ACCEPTED \
         and CPB_EVENT_READY, in the host's epoch",
    );
    let held = host_epoch == passed.epoch
        && after.epoch == passed.epoch
        && after.ready
        && reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED)
        && reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_READY);
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    } else {
        transfer_goes_through(
            &mut world,
            TEST,
            "models/bus/bus_traces.pyv.part, run 83; format 9.5",
            &member,
            &group.host,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group member passed into the next epoch by the owner key update alone; its host is still in
/// the epoch the member left. The member opens no transfer, takes no setup packet of the host and no
/// group state certificate of it (impossible runs 92, 93, 91).
fn nothing_before_a_group_state_of_its_epoch(
    world: &mut World,
    test: &str,
    group: &Group,
    member: &Member,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let participant = Participant::Device(member.device);
    let mark = world.mark();
    let (status, _) = open_run_transfer(world, member, &group.host, RUN_TRANSFER_LENGTH)?;
    settle_network(world, test)?;
    let packets = packets_sent(world, member.device, mark);
    let claim = required(
        test,
        &[],
        "models/bus/bus_impossible.pyv.part, run 92; format 9.5",
        "a group member that holds no group state of its epoch opens no transfer: cpb_core_open_transfer does not \
         return CPB_STATUS_OK and no packet is sent",
    );
    let observed = format!("open_transfer {status:?}; packets sent {packets}");
    if record(world, claim, &observed, Refusal::AnyRefusal.admits(status) && packets == 0)? == Outcome::Failed {
        failed.push(observed);
    }
    let mark = world.mark();
    let (status, transfer) = open_run_transfer(world, &group.host, member, RUN_TRANSFER_LENGTH)?;
    settle_network(world, test)?;
    let (taken, _) = transfers_taken(world, member.device, mark, &group.host.reference);
    let packets = packets_sent(world, group.host.device, mark);
    let claim = required(
        test,
        &[],
        "models/bus/bus_impossible.pyv.part, run 93; format 7.1, 9.5",
        "a group member that holds no group state of its epoch takes no setup packet of its host, which is still in \
         the epoch the member left and sends it one under the keys of the session the member ended: no \
         CPB_EVENT_TRANSFER_OPENED",
    );
    let observed =
        format!("host open_transfer {status:?}, transfer {transfer}, packets sent {packets}; taken {taken:?}");
    let sent = status == cpb_status::CPB_STATUS_OK && packets > 0;
    if record(world, claim, &observed, sent && !taken.contains(&transfer))? == Outcome::Failed {
        failed.push(observed);
    }
    let host = group.host.device;
    let before = state_of(world, member.device)?;
    let mark = world.mark();
    let call = world.suspend_member(host, &member.reference)?;
    step_ok(world, test, "api.md 4.5, format 6.7", call)?;
    settle_network(world, test)?;
    let call = world.cancel_suspension(host, &member.reference)?;
    step_ok(world, test, "api.md 4.5, format 6.7", call)?;
    settle_network(world, test)?;
    let after = state_of(world, member.device)?;
    let packets = packets_sent(world, host, mark);
    let claim = required(
        test,
        &[],
        "models/bus/bus_impossible.pyv.part, run 91; format 6.7, 9.6",
        "a group member that holds no group state of its epoch takes no group state certificate of its host, which \
         is still in the epoch the member left and certifies twice: its host number stays, it is not ready, it \
         reports nothing",
    );
    let observed = format!(
        "packets the host sent {packets}; host number {} then {}; ready {}; events: {}",
        before.host_number,
        after.host_number,
        after.ready,
        event_kinds(world, participant, mark)
    );
    let held = packets > 0
        && after.host_number == before.host_number
        && !after.ready
        && world.events_since(participant, mark).is_empty();
    if record(world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    Ok(())
}

/// A group member and its captured host take the owner key update alone, both cut off from the tool:
/// they hold a pipe in the next epoch, and both still hold the group state of the epoch they left.
/// Though every key is right, the member opens no transfer to that host (impossible run 92), takes no
/// setup packet of it (impossible run 93) and no group state certificate of the group state both hold
/// (impossible run 91): it holds no group state of its epoch (format C.1, property `own_epoch`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_pipe_of_the_next_epoch_carries_nothing_before_its_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_epochs.rs::a_pipe_of_the_next_epoch_carries_nothing_before_its_group_state";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, ONE_MEMBER)?;
        let member = member_at(&group, 0)?;
        let participant = Participant::Device(member.device);
        captured.set(&mut world, &host, "send_certificates", Value::Bool(false))?;
        let cut = [Participant::Captured(host.position), participant];
        let missed = missed_update_and_closure(&mut world, TEST, &group, &cut)?;
        let left = state_of(&mut world, member.device)?;
        let update = missed.updates.first().ok_or("the tool sent no owner key update")?;
        captured.command(&mut world, &host, "pass_epoch", [("update", json::hex(&update.bytes))])?;
        give(&mut world, TEST, member.device, &missed.updates)?;
        let passed = state_of(&mut world, member.device)?;
        let paired = holds_pipe_with(&mut world, &captured, &host, &member.reference)?;
        step(
            &world,
            TEST,
            "format 6.5, 7.2, 7.5",
            "a group member and its host that both took the owner key update alone hold a pipe in the next epoch and \
             the group state of the epoch they left; the member is not ready",
            &format!(
                "epoch {} then {}; group state {} then {}; ready {}; pipe {paired}",
                left.epoch, passed.epoch, left.group_state_number, passed.group_state_number, passed.ready
            ),
            passed.epoch == left.epoch.saturating_add(1)
                && passed.group_state_number == left.group_state_number
                && !passed.ready
                && paired,
        )?;
        let mark = world.mark();
        let (status, _) = open_run_transfer(&mut world, &member, &group.host, RUN_TRANSFER_LENGTH)?;
        settle_network(&mut world, TEST)?;
        let packets = packets_sent(&world, member.device, mark);
        let claim = required(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run 92; format C.1 (own_epoch)",
            "a group member that holds no group state of its epoch opens no transfer to its host, though the two hold \
             a pipe in that epoch: cpb_core_open_transfer refuses and no packet is sent",
        );
        let observed = format!("open_transfer {status:?}; packets sent {packets}");
        if record(&world, claim, &observed, Refusal::AnyRefusal.admits(status) && packets == 0)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        let setup = Content::honest("SetupPacketContent", json::object([]));
        let setup = sealed(&mut world, &captured, &host, &member.reference, setup)?;
        let expected = "a group member that holds no group state of its epoch discards a setup packet its host seals \
                        in that epoch under the number of the group state both hold: CPB_STATUS_DISCARDED, nothing \
                        sent, stored or reported, and the packet opens, so no check named is CPB_CHECK_PACKET_KEY";
        let section = "models/bus/bus_impossible.pyv.part, run 93; format 9.5, C.1 (own_epoch)";
        let claim = discard_claim(TEST, &[], section, expected);
        let mark = world.mark();
        let discarded = discards(&mut world, claim, member.device, &host.address, setup)?;
        let opened =
            !world.logs_since(participant, mark).iter().any(|log| log.check == cpb_check::CPB_CHECK_PACKET_KEY);
        if !(discarded && opened) {
            failed.push(format!("{suite:?}: the setup packet was discarded {discarded}, opened {opened}"));
        }
        let (result, _) =
            captured.quietly(&mut world, &host, "certificate_to", [("peer", json::hex(&member.reference))])?;
        let expected = "a group member that holds no group state of its epoch takes nothing from a certificate packet \
                        its host seals in that epoch with a certificate of the group state both hold: it is not \
                        ready, and nothing is sent, stored or reported";
        let section = "models/bus/bus_impossible.pyv.part, run 91; format C.1 (own_epoch)";
        let claim = discard_claim(TEST, &[], section, expected);
        if !takes_nothing(&mut world, claim, member.device, &host.address, bytes_of(&result, "packet")?)? {
            failed.push(format!("{suite:?}: a certificate of the group state of the epoch left was taken"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member is cut off while the tool moves the group to the next owner key twice; it then
/// begins a new session in its old epoch. The host answers with a `HostLine`, which the network loses
/// here, and with one group state update packet that carries both owner key updates and brings the
/// member two epochs on (run 33).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_passes_two_epochs_by_one_group_state_update() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_epochs.rs::a_member_passes_two_epochs_by_one_group_state_update";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let participant = Participant::Device(member.device);
    let before = state_of(&mut world, member.device)?;
    world.isolated.push(participant);
    for _ in 0..TWO_UPDATES {
        update_owner_key(&mut world, TEST, &group)?;
    }
    world.isolated.retain(|isolated| *isolated != participant);
    let host_epoch = state_of(&mut world, group.host.device)?.epoch;
    let mark = world.mark();
    let call = world.start_session(member.device)?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let _ = deliver_holding(&mut world, |envelope| {
        message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE)
    })?;
    settle_network(&mut world, TEST)?;
    let after = state_of(&mut world, member.device)?;
    let observed = format!(
        "epoch {} then {}; host epoch {host_epoch}; ready {}; events: {}",
        before.epoch,
        after.epoch,
        after.ready,
        event_kinds(&world, participant, mark)
    );
    let two_epochs = u16::try_from(TWO_UPDATES).unwrap_or(u16::MAX);
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run 33; format 9.5, 9.7, 13.3",
        "a group member two epochs behind takes, in one group state update packet, both owner key updates and the \
         group state two epochs above its own: the epoch changes, CPB_EVENT_GROUP_STATE_ACCEPTED and then \
         CPB_EVENT_READY are reported once each, all on the same message, and the member is ready in the host's epoch",
    );
    let held = host_epoch == before.epoch.saturating_add(two_epochs)
        && after.epoch == host_epoch
        && after.ready
        && accepted_then_ready_from_one_message(&world, participant, mark);
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &if held { Vec::new() } else { vec![observed] })
}

/// Whether `CPB_EVENT_GROUP_STATE_ACCEPTED` and then `CPB_EVENT_READY` were reported once each since
/// `mark`, in that order, and every epoch change, the new group state and the readiness came from one
/// message given to the device: the group state update packet carries the owner key updates, the group
/// state and its certificate together (format 9.5, 9.7).
fn accepted_then_ready_from_one_message(world: &World, participant: Participant, mark: usize) -> bool {
    let moving = [
        cpb_event_kind::CPB_EVENT_EPOCH_CHANGED,
        cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED,
        cpb_event_kind::CPB_EVENT_READY,
    ];
    let events: Vec<(usize, cpb_event_kind)> = world
        .events_by_delivery(participant, mark)
        .into_iter()
        .filter(|(_, event)| moving.contains(&event.kind))
        .map(|(delivery, event)| (delivery, event.kind))
        .collect();
    let position = |kind| events.iter().position(|(_, event_kind)| *event_kind == kind);
    let once = |kind| events.iter().filter(|(_, event_kind)| *event_kind == kind).count() == 1;
    let one_message = events.first().is_some_and(|(first, _)| events.iter().all(|(delivery, _)| delivery == first));
    let in_order = matches!(
        (position(cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED), position(cpb_event_kind::CPB_EVENT_READY)),
        (Some(accepted), Some(ready)) if accepted < ready
    );
    one_message
        && in_order
        && once(cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED)
        && once(cpb_event_kind::CPB_EVENT_READY)
}

/// A host that keeps one owner key update; a group member is cut off while the tool moves the group
/// on twice and closes it. The host takes the group closure and goes on, restarts, and answers the
/// member's session in the old epoch with an update unavailable packet; the member takes it from its
/// host and stops (run 81).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_after_the_closure_tells_a_member_it_cannot_bring_forward() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_epochs.rs::a_host_after_the_closure_tells_a_member_it_cannot_bring_forward";
    let suite = run_suite(TEST)?;
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(suite);
    config.limits.kept_owner_key_updates = ONE_KEPT_UPDATE;
    let mut group = hosted_group_with(&mut world, TEST, config)?;
    let device = new_device(&mut world, TEST, "member", suite)?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
    admit_held_devices(&mut world, TEST, &mut group)?;
    let participant = Participant::Device(device);
    let host = group.host.device;
    world.isolated.push(participant);
    for _ in 0..TWO_UPDATES {
        update_owner_key(&mut world, TEST, &group)?;
    }
    let mark = world.mark();
    let call = world.close_group(group.tool)?;
    step_ok(&world, TEST, "api.md 8, format 6.6", call)?;
    settle_network(&mut world, TEST)?;
    let closed = state_of(&mut world, host)?;
    step(
        &world,
        TEST,
        "models/bus/bus_traces.pyv.part, run 81; format 6.6; api.md 7.1",
        "the host takes the group closure and does not stop: CPB_EVENT_GROUP_CLOSED, CPB_ROLE_HOST_AFTER_CLOSURE",
        &format!("role {:?}; events: {}", closed.role, event_kinds(&world, Participant::Device(host), mark)),
        closed.role == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE
            && reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_GROUP_CLOSED),
    )?;
    world.lose_power(host)?;
    let call = world.start_device(host, Start::default())?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    settle_network(&mut world, TEST)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let mark = world.mark();
    let call = world.start_session(device)?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    settle_network(&mut world, TEST)?;
    let after = state_of(&mut world, device)?;
    let kept = holds_record(&world, device, cpb_record_kind::CPB_RECORD_UPDATE_UNAVAILABLE);
    let observed = format!(
        "role {:?}, stop reason {:?}; kept: {kept}; events: {}",
        after.role,
        after.stop_reason,
        event_kinds(&world, participant, mark)
    );
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run 81; format 9.8, 13.3",
        "the host after the group closure, which no longer keeps the owner key update of the member's epoch, answers \
         its session with an update unavailable packet; the member takes it from its host and stops: \
         CPB_RECORD_UPDATE_UNAVAILABLE, CPB_EVENT_STOPPED, CPB_STOP_UPDATE_UNAVAILABLE",
    );
    let held = after.role == cpb_role::CPB_ROLE_STOPPED
        && after.stop_reason == cpb_stop_reason::CPB_STOP_UPDATE_UNAVAILABLE
        && kept
        && reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_STOPPED);
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &if held { Vec::new() } else { vec![observed] })
}

/// A group member is cut off while the host takes an owner key update. The host has ended its
/// session with the member, which is still in the epoch the host left: it opens no transfer to it and
/// sends it no packet (impossible runs 41 and 42). A device the host bootstraps now is bootstrapped
/// into the host's new epoch (impossible run 50). The tool then removes the member; the member
/// begins a session in its old epoch and takes, across the epoch, the group state that does not
/// name it, and stops as removed (run 74).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_that_moved_acts_only_in_its_new_epoch() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_epochs.rs::a_host_that_moved_acts_only_in_its_new_epoch";
    let suite = run_suite(TEST)?;
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let participant = Participant::Device(member.device);
    let host = group.host.device;
    world.isolated.push(participant);
    update_owner_key(&mut world, TEST, &group)?;
    let host_epoch = state_of(&mut world, host)?.epoch;
    let mark = world.mark();
    let (status, _) = open_run_transfer(&mut world, &group.host, &member, RUN_TRANSFER_LENGTH)?;
    settle_network(&mut world, TEST)?;
    let packets = packets_sent(&world, host, mark);
    let mut failed = Vec::new();
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_impossible.pyv.part, runs 41 and 42; format 6.5, 7.1",
        "a host that moved to the next epoch ended the session of the epoch it left, with the pipes in it, and sends \
         nothing in it: until the group member still in that epoch answers its new session, cpb_core_open_transfer \
         to that member refuses and no packet is sent",
    );
    let observed = format!("open_transfer {status:?}; packets sent {packets}");
    if record(&world, claim, &observed, Refusal::AnyRefusal.admits(status) && packets == 0)? == Outcome::Failed {
        failed.push(observed);
    }
    let device = new_device(&mut world, TEST, "new device", suite)?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, b"new device")?;
    let bootstrapped = state_of(&mut world, device)?.epoch;
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_impossible.pyv.part, run 50; format 6.5, 8.3",
        "a host that moved to the next epoch bootstraps a new device into that epoch, not the one it left",
    );
    let observed = format!("host epoch {host_epoch}; the new device's epoch {bootstrapped}");
    if record(&world, claim, &observed, bootstrapped == host_epoch)? == Outcome::Failed {
        failed.push(observed);
    }
    remove_member(&mut world, TEST, &mut group, &member)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let mark = world.mark();
    let call = world.start_session(member.device)?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    settle_network(&mut world, TEST)?;
    let after = state_of(&mut world, member.device)?;
    let kept = holds_record(&world, member.device, cpb_record_kind::CPB_RECORD_REMOVED);
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run 74; format 7.4, 7.6, 9.7",
        "a group member of the epoch the host left takes, across the epoch, the group state that does not name it, \
         and stops as removed: CPB_RECORD_REMOVED, CPB_STOP_REMOVED",
    );
    let observed = format!(
        "role {:?}, stop reason {:?}; kept: {kept}; events: {}",
        after.role,
        after.stop_reason,
        event_kinds(&world, participant, mark)
    );
    let held =
        after.role == cpb_role::CPB_ROLE_STOPPED && after.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED && kept;
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The members of a full group state the key store signs, the host first (`owner_full_group_state`
/// of `tools/cpb_device/server.py`).
fn members_value(members: &[&Member]) -> Value {
    Value::Array(
        members
            .iter()
            .map(|member| json::object([("key", json::hex(&member.key)), ("name", json::hex(&member.name))]))
            .collect(),
    )
}

/// A full group state the key store `owner` signs under `number` with `members`; the oracle learns
/// that the group owner approved it.
fn full_group_state(
    world: &mut World,
    captured: &Captured,
    owner: &OwnerKeys,
    members: Value,
    number: u32,
) -> Result<Vec<u8>, Failure> {
    world.owner_signed_group_state(number);
    captured.owner_message(
        owner,
        "owner_full_group_state",
        [("members", members), ("number", Value::Number(i128::from(number)))],
    )
}

/// An owner request of the key store `owner` to the session the host announced last, with
/// `messages` and no authorization.
fn owner_request(
    world: &World,
    captured: &Captured,
    owner: &OwnerKeys,
    group: &Group,
    messages: &[&[u8]],
) -> Result<Vec<u8>, Failure> {
    let announcement = latest_announcement(world, group.host.device).ok_or("the host announced no session")?;
    let messages = messages.iter().map(|message| json::hex(message)).collect();
    captured.owner_message(
        owner,
        "owner_request",
        [
            ("announcement", json::hex(&announcement)),
            ("host_key", json::hex(&group.host.key)),
            ("messages", Value::Array(messages)),
        ],
    )
}

/// The key store's owner key update of the epoch it holds, after which it holds the next epoch.
fn advancing_update(captured: &Captured, owner: &OwnerKeys) -> Result<Vec<u8>, Failure> {
    captured.owner_message(owner, "owner_key_update", [("advance", Value::Bool(true))])
}

/// The group owner's key store makes the group closure of the first epoch public before the tool
/// approves one more group state; the host takes that group state and then the closure, and goes on
/// as the host after the closure (run 27). After a restart it takes neither evidence that the key of
/// a group member is copied (impossible run 89) nor an owner key update or a group state of a later
/// epoch (impossible run 36).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_closure_made_public_early_ends_the_group_after_the_later_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_epochs.rs::a_closure_made_public_early_ends_the_group_after_the_later_group_state";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let first_epoch = world.group_of_tool(group.tool)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let evidence = bytes_of(&captured.command(&mut world, &sender, "evidence", [])?, "bytes")?;
        let closure = captured.owner_message(&owner, "owner_closure", [])?;
        let host = group.host.device;
        let participant = Participant::Device(host);
        let held = state_of(&mut world, host)?.group_state_number;
        let mark = world.mark();
        rename_group(&mut world, TEST, &group, LATER_GROUP_NAME)?;
        world.inject(participant, OWNER_ADDRESS, closure)?;
        settle_network(&mut world, TEST)?;
        let closed = state_of(&mut world, host)?;
        let claim = required(
            TEST,
            &[],
            "models/bus/bus_traces.pyv.part, run 27; format 6.1, 6.6",
            "the host takes the group state the group owner approved after the group closure was made public, and \
             then the closure: CPB_EVENT_GROUP_STATE_ACCEPTED, then CPB_EVENT_GROUP_CLOSED and \
             CPB_ROLE_HOST_AFTER_CLOSURE",
        );
        let observed = format!(
            "group state {held} then {}; role {:?}; events: {}",
            closed.group_state_number,
            closed.role,
            event_kinds(&world, participant, mark)
        );
        let took = closed.group_state_number > held
            && closed.role == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE
            && reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED)
            && reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_CLOSED);
        if record(&world, claim, &observed, took)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
            continue;
        }
        world.lose_power(host)?;
        let call = world.start_device(host, Start::default())?;
        step_ok(&world, TEST, "api.md 3.1, 7.1", call)?;
        settle_network(&mut world, TEST)?;
        let expected = "the host after the group closure, also after a restart, discards copied key evidence about a \
                        group member: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "models/bus/bus_impossible.pyv.part, run 89; format 6.6, 7.3", expected);
        if !discards(&mut world, claim, host, &sender.address, evidence)? {
            failed.push(format!("{suite:?}: the host after the closure took evidence"));
        }
        let number = closed.group_state_number.saturating_add(LATER_GROUP_STATE);
        let update = advancing_update(&captured, &owner)?;
        let later = full_group_state(&mut world, &captured, &owner, members_value(&[&group.host]), number)?;
        captured.bind_owner_group(&owner, &first_epoch)?;
        let request = owner_request(&world, &captured, &owner, &group, &[&update, &later])?;
        let expected = "the host after the group closure, also after a restart, discards an owner key update given \
                        alone: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "models/bus/bus_impossible.pyv.part, run 36; format 6.6", expected);
        if !discards(&mut world, claim, host, OWNER_ADDRESS, update)? {
            failed.push(format!("{suite:?}: the host after the closure took an owner key update"));
        }
        let expected = "the host after the group closure, also after a restart, discards an owner request with an \
                        owner key update and a group state of a later epoch: CPB_STATUS_DISCARDED, no HostResponse, \
                        nothing stored or reported";
        let claim = discard_claim(TEST, &[], "models/bus/bus_impossible.pyv.part, run 36; format 6.6", expected);
        if !discards(&mut world, claim, host, OWNER_ADDRESS, request)? {
            failed.push(format!("{suite:?}: the host after the closure took a group state of a later epoch"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner's key store makes the group closure of the first epoch, then the owner key
/// update, which the host takes alone while a core group member is cut off. The host discards the
/// closure of the epoch it left (impossible run 95) and a later group state of that epoch
/// (impossible run 94); the member, which has not learned of the update, takes the closure and stops
/// (run 34). Then, the member restarted, the host takes a group state of the new epoch that does not
/// name the member and is given the member's last session announcement: the member, stopped by the
/// closure, takes nothing of a later epoch and sends nothing (impossible run 77).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_closure_of_an_epoch_reaches_only_the_devices_still_in_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_epochs.rs::a_closure_of_an_epoch_reaches_only_the_devices_still_in_it";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let member = member_at(&group, 0)?;
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let host = group.host.device;
        let number = state_of(&mut world, host)?.group_state_number.saturating_add(LATER_GROUP_STATE);
        let earlier = full_group_state(&mut world, &captured, &owner, members_value(&[&group.host, &member]), number)?;
        let closure = captured.owner_message(&owner, "owner_closure", [])?;
        let update = advancing_update(&captured, &owner)?;
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        let mark = world.mark();
        world.inject(Participant::Device(host), OWNER_ADDRESS, update)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 6.5; api.md A.2",
            "the host takes the owner key update alone: CPB_EVENT_EPOCH_CHANGED",
            &event_kinds(&world, Participant::Device(host), mark),
            reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED),
        )?;
        let expected = "a device that passed into the next epoch by the owner key update alone discards the group \
                        closure of the epoch it left, approved before it passed: CPB_STATUS_DISCARDED, nothing sent, \
                        stored or reported";
        let claim = discard_claim(TEST, &[], "models/bus/bus_impossible.pyv.part, run 95; format 6.6", expected);
        if !discards(&mut world, claim, host, OWNER_ADDRESS, closure.clone())? {
            failed.push(format!("{suite:?}: the host took the closure of the epoch it left"));
        }
        let request = owner_request(&world, &captured, &owner, &group, &[&earlier])?;
        let expected = "a host that passed into the next epoch by the owner key update alone answers an owner request \
                        with a later group state of the epoch it left with exactly one HostResponse and takes nothing \
                        from it: no event of a new group state, its epoch and group state stay";
        let claim =
            discard_claim(TEST, &[], "models/bus/bus_impossible.pyv.part, run 94; format 6.5, 11.4, C.3", expected);
        match answers_and_takes_nothing(&mut world, claim, host, OWNER_ADDRESS, request)? {
            None => failed.push(format!("{suite:?}: the host took a later group state of the epoch it left")),
            Some(response) => {
                let requests = captured.owner_admission_count(&owner, &response)?;
                let claim = required(
                    TEST,
                    &[],
                    "format 11.4",
                    "the HostResponse to an owner request without an authorization carries no admission request",
                );
                let observed = format!("admission requests in the HostResponse: {requests}");
                if record(&world, claim, &observed, requests == NO_ADMISSION_REQUESTS)? == Outcome::Failed {
                    failed.push(format!("{suite:?}: {observed}"));
                }
            }
        }
        world.isolated.retain(|isolated| *isolated != participant);
        stopped_by_the_closure(&mut world, TEST, member.device, closure, &mut failed)?;
        takes_nothing_of_a_later_epoch(&mut world, TEST, &captured, &owner, &group, &member, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group member that has not learned of the owner key update takes the group closure of its
/// epoch and stops (run 34).
fn stopped_by_the_closure(
    world: &mut World,
    test: &str,
    device: usize,
    closure: Vec<u8>,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let participant = Participant::Device(device);
    let mark = world.mark();
    world.inject(participant, OWNER_ADDRESS, closure)?;
    settle_network(world, test)?;
    let after = state_of(world, device)?;
    let claim = required(
        test,
        &[],
        "models/bus/bus_traces.pyv.part, run 34; format 6.6",
        "a group member that has not learned of the owner key update takes the group closure of its epoch, which the \
         device that moved discarded: CPB_RECORD_GROUP_CLOSURE, CPB_STOP_GROUP_CLOSED",
    );
    let observed = format!(
        "role {:?}, stop reason {:?}; events: {}",
        after.role,
        after.stop_reason,
        event_kinds(world, participant, mark)
    );
    let held = after.role == cpb_role::CPB_ROLE_STOPPED
        && after.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED
        && holds_record(world, device, cpb_record_kind::CPB_RECORD_GROUP_CLOSURE);
    if record(world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    Ok(())
}

/// The member stopped by the group closure restarts; the host takes a group state of the new epoch
/// that does not name it, and is given the member's last session announcement. The member takes
/// nothing of the later epoch: it sends nothing, stays stopped by the closure and keeps no removal
/// (impossible run 77).
fn takes_nothing_of_a_later_epoch(
    world: &mut World,
    test: &str,
    captured: &Captured,
    owner: &OwnerKeys,
    group: &Group,
    member: &Member,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let host = group.host.device;
    // A group member announces its session with its line (format 7.5).
    let announcement = sent_by_device(world, member.device, cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE)
        .pop()
        .ok_or("the group member announced no session")?;
    world.lose_power(member.device)?;
    let start = world.start_device(member.device, Start::default())?;
    let number = state_of(world, host)?.group_state_number.saturating_add(LATER_GROUP_STATE);
    let later = full_group_state(world, captured, owner, members_value(&[&group.host]), number)?;
    let request = owner_request(world, captured, owner, group, &[&later])?;
    let mark = world.mark();
    world.inject(Participant::Device(host), OWNER_ADDRESS, request)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "format 6.4, 11",
        "the host that moved takes a group state of its new epoch that does not name the group member: \
         CPB_EVENT_GROUP_STATE_ACCEPTED",
        &event_kinds(world, Participant::Device(host), mark),
        reported(world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
    )?;
    let participant = Participant::Device(member.device);
    let mark = world.mark();
    world.inject(Participant::Device(host), &announcement.from_address, announcement.bytes)?;
    settle_network(world, test)?;
    let after = state_of(world, member.device)?;
    let sent = world.sent_since(participant, mark).len();
    let removed = holds_record(world, member.device, cpb_record_kind::CPB_RECORD_REMOVED);
    let claim = required(
        test,
        &[],
        "models/bus/bus_impossible.pyv.part, run 77; format 6.6, 7.6",
        "a group member that took the group closure of its epoch takes, after a restart, nothing of a later epoch: \
         given what the host answers to its last session announcement, it sends nothing, keeps no removal and stays \
         stopped with CPB_STOP_GROUP_CLOSED",
    );
    let observed = format!(
        "start {:?}; role {:?}, stop reason {:?}; sent {sent}; removal kept: {removed}; events: {}",
        start.status,
        after.role,
        after.stop_reason,
        event_kinds(world, participant, mark)
    );
    let held = after.role == cpb_role::CPB_ROLE_STOPPED
        && after.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED
        && sent == 0
        && !removed;
    if record(world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    Ok(())
}
