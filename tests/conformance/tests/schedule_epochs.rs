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
    Captured, Content, OwnerKeys, bytes_of, captured_host_with_members, holds_pipe_with, join, owner_held_group,
    sealed, supported_suites,
};
use cpb_conformance::catalog::{remove_member, rename_group, update_owner_key};
use cpb_conformance::core_commands::Refusal;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, Member, admit_held_devices, bootstrap_with_host_code, epochs_changed_to, event_kinds,
    group_with_members, hosted_group_with, new_device, next_group_state, reported, settle_network, state_of, step,
    step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{close_group, owner_moved, recovery_keys};
use cpb_conformance::observe::{deliver_holding, holds_record, required, sent_by_device};
use cpb_conformance::runs::{
    RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, transfer_goes_through, transfers_taken,
};
use cpb_conformance::states::{discard_claim, discards, discards_naming, message_kind, takes_nothing};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Envelope, Participant, Start, World};
use cpb_sys::{
    CPB_FIRST_GROUP_STATE_NUMBER, cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind,
    cpb_role, cpb_status, cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4550_4f43_4853_3031;
/// One group member.
const ONE_MEMBER: usize = 1;
/// The display name of the group in the first group state of an epoch.
const NAME_IN_THE_NEW_EPOCH: &[u8] = b"group of the new epoch";
/// The owner key updates a member misses when it passes two epochs at once.
const TWO_UPDATES: usize = 2;
/// The owner key updates the host keeps when it is to drop the one a member needs (format 13.3).
const FEWEST_KEPT_UPDATES: u32 = 2;
/// How far above the group state the host holds the key store numbers the next one it signs.
const LATER_GROUP_STATE: u32 = 2;
/// The host number a group member shows until it has taken a group state certificate in the epoch it is in
/// (api.md 5.3).
const NO_CERTIFICATE_OF_THE_EPOCH: u32 = 0;
/// The transport address the messages of the group owner come from: anyone may deliver them.
const OWNER_ADDRESS: &[u8] = b"owner";
/// The display name of the group in the group state approved after the group closure was made.
const LATER_GROUP_NAME: &[u8] = b"later group";

/// Gives `device` an owner key update alone, which anyone may deliver, and lets the network settle.
fn give_update(world: &mut World, test: &str, device: usize, update: &[u8]) -> Result<(), Failure> {
    world.inject(Participant::Device(device), OWNER_ADDRESS, update.to_vec())?;
    settle_network(world, test)
}

/// A group whose owner keys stand in a key store, with a core host and one ready core group member.
fn owner_held_group_with_a_member(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
) -> Result<(Group, OwnerKeys, Member), Failure> {
    let (mut group, owner) = owner_held_group(world, test, captured, suite)?;
    let device = new_device(world, test, "member", suite)?;
    bootstrap_with_host_code(world, test, &group, device, b"member")?;
    admit_held_devices(world, test, &mut group)?;
    let member = member_at(&group, 0)?;
    let call = world.start_session(member.device)?;
    step_ok(world, test, "api.md 3.1", call)?;
    settle_network(world, test)?;
    Ok((group, owner, member))
}

/// How many packets a device sent since `mark`.
fn packets_sent(world: &World, device: usize, mark: usize) -> usize {
    world.sent_since(Participant::Device(device), mark).into_iter().filter(|envelope| is_packet(envelope)).count()
}

/// Whether a message is a packet (format 9.4).
fn is_packet(envelope: &Envelope) -> bool {
    message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
}

/// The group owner signs an owner key update; a group member takes it alone while its host has not made
/// it yet: it moves to the next epoch with the group state it holds and begins a new session there (run
/// `member_passes_into_the_next_epoch_before_the_host`). Until it holds a group state of that epoch it
/// opens no transfer (impossible run `no_transfer_is_opened_before_a_state_of_the_new_epoch`), takes no
/// setup packet of its host, still in the epoch the member left (impossible run
/// `no_transfer_is_accepted_before_a_state_of_the_new_epoch`), and takes no group state certificate of
/// that host (impossible run `no_certificate_of_the_left_epoch_is_taken`). The group owner then makes
/// the same update on the host, with the same new recovery key, and approves the first group state of
/// the new epoch; the member takes that group state from the host and then its group state certificate,
/// and a transfer goes through (run `member_passes_into_the_next_epoch_before_the_host`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_that_passed_by_the_update_alone_waits_for_a_group_state_of_its_epoch() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_epochs.rs::a_member_that_passed_by_the_update_alone_waits_for_a_group_state_of_its_epoch";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        member_passes_before_its_host(TEST, suite, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

fn member_passes_before_its_host(test: &str, suite: cpb_cipher_suite, failed: &mut Vec<String>) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, owner, member) = owner_held_group_with_a_member(&mut world, test, &captured, suite)?;
    let host = group.host.device;
    let (next, after) = recovery_keys(&mut world, &group)?;
    let update = captured.owner_message(&owner, "owner_key_update", [("after", json::hex(&after))])?;
    let before = state_of(&mut world, member.device)?;
    let mark = world.mark();
    give_update(&mut world, test, member.device, &update)?;
    let passed = state_of(&mut world, member.device)?;
    let participant = Participant::Device(member.device);
    step(
        &world,
        test,
        "models/bus/bus_traces.pyv.part, run member_passes_into_the_next_epoch_before_the_host; format 6.5, 7.1",
        "the group member takes the owner key update alone: CPB_EVENT_EPOCH_CHANGED naming the next epoch, the next \
         epoch, a new session, and no group state certificate in it, so its host number is 0",
        &format!(
            "epoch {} then {}; epochs changed to {:?}; boot count {} then {}; ready {}, host number {}; events: {}",
            before.epoch,
            passed.epoch,
            epochs_changed_to(&world, participant, mark),
            before.boot_count,
            passed.boot_count,
            passed.ready,
            passed.host_number,
            event_kinds(&world, participant, mark)
        ),
        epochs_changed_to(&world, participant, mark) == [before.epoch.saturating_add(1)]
            && passed.epoch == before.epoch.saturating_add(1)
            && passed.boot_count > before.boot_count
            && !passed.ready
            && passed.host_number == NO_CERTIFICATE_OF_THE_EPOCH,
    )?;
    nothing_before_a_group_state_of_its_epoch(&mut world, test, &group, &member, failed)?;
    let mark = world.mark();
    let call = world.update_owner_key(host, &next, &after)?;
    step_ok(&world, test, "api.md 8.4, format 11.4, 11.6", call)?;
    owner_moved(&mut world, &group, &after)?;
    rename_group(&mut world, test, &group, LATER_GROUP_NAME)?;
    let host_epoch = state_of(&mut world, host)?.epoch;
    let after = state_of(&mut world, member.device)?;
    let observed = format!(
        "host epoch {host_epoch}; member epoch {}, ready {}; events: {}",
        after.epoch,
        after.ready,
        event_kinds(&world, participant, mark)
    );
    let claim = required(
        test,
        &[],
        "models/bus/bus_traces.pyv.part, run member_passes_into_the_next_epoch_before_the_host; format 9.7, 6.7",
        "once the group owner has made the same owner key update on the host and approved a group state there, the \
         group member takes from the host the group state of its epoch and then the host's group state certificate: CPB_EVENT_GROUP_STATE_ACCEPTED \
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
            test,
            "models/bus/bus_traces.pyv.part, run member_passes_into_the_next_epoch_before_the_host; format 9.5",
            &member,
            &group.host,
        )?;
    }
    Ok(())
}

/// The group member passed into the next epoch by the owner key update alone; its host is still in the
/// epoch the member left. The member opens no transfer, takes no setup packet of the host and no group
/// state certificate of it (impossible runs `no_transfer_is_opened_before_a_state_of_the_new_epoch`,
/// `no_transfer_is_accepted_before_a_state_of_the_new_epoch` and
/// `no_certificate_of_the_left_epoch_is_taken`).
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
        "models/bus/bus_impossible.pyv.part, run no_transfer_is_opened_before_a_state_of_the_new_epoch; format 9.5",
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
        "models/bus/bus_impossible.pyv.part, run no_transfer_is_accepted_before_a_state_of_the_new_epoch; format 7.1, \
         9.5",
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
    step_ok(world, test, "api.md 7.1, format 6.7", call)?;
    settle_network(world, test)?;
    let call = world.cancel_suspension(host, &member.reference)?;
    step_ok(world, test, "api.md 7.1, format 6.7", call)?;
    settle_network(world, test)?;
    let after = state_of(world, member.device)?;
    let packets = packets_sent(world, host, mark);
    let claim = required(
        test,
        &[],
        "models/bus/bus_impossible.pyv.part, run no_certificate_of_the_left_epoch_is_taken; format 6.7, 9.6",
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

/// A group member and its captured host each take the owner key update alone, before any group state of
/// the epoch it leads to: they hold a pipe in the next epoch, and both still hold the group state of
/// the epoch they left. Though every key is right, the member opens no transfer to that host
/// (impossible run `no_transfer_is_opened_before_a_state_of_the_new_epoch`), takes no setup packet of
/// it (impossible run `no_transfer_is_accepted_before_a_state_of_the_new_epoch`) and no group state
/// certificate of the group state both hold (impossible run
/// `no_certificate_of_the_left_epoch_is_taken`): it holds no group state of its epoch (format C.1,
/// property `no_transfer_until_the_group_state_is_of_the_current_epoch`).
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
        let owner = &group.store.as_ref().ok_or("the group has no key store")?.keys;
        let update = advancing_update(&captured, owner)?;
        let left = state_of(&mut world, member.device)?;
        captured.command(&mut world, &host, "pass_epoch", [("update", json::hex(&update))])?;
        give_update(&mut world, TEST, member.device, &update)?;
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
            "models/bus/bus_impossible.pyv.part, run no_transfer_is_opened_before_a_state_of_the_new_epoch; format C.1 \
             (the group state is of an earlier epoch)",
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
        let section = "models/bus/bus_impossible.pyv.part, run \
                       no_transfer_is_accepted_before_a_state_of_the_new_epoch; format 9.5, C.1 (the group state is of \
                       an earlier epoch)";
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
        let section = "models/bus/bus_impossible.pyv.part, run no_certificate_of_the_left_epoch_is_taken; format C.1 \
                       (the group state is of an earlier epoch)";
        let claim = discard_claim(TEST, &[], section, expected);
        if !takes_nothing(&mut world, claim, member.device, &host.address, bytes_of(&result, "packet")?)? {
            failed.push(format!("{suite:?}: a certificate of the group state of the epoch left was taken"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member is cut off while the group owner updates the owner key twice; it then begins a new
/// session in its old epoch. The host answers with a `HostLine`, which the network loses here, and with
/// one group state update packet that carries both owner key updates and brings the member two epochs
/// on (run `absent_member_passes_two_epochs_at_once`).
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
    next_group_state(&mut world, TEST, &group)?;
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
        "models/bus/bus_traces.pyv.part, run absent_member_passes_two_epochs_at_once; format 9.5, 9.7, 13.3",
        "a group member two epochs behind takes, in one group state update packet, both owner key updates and the \
         group state two epochs above its own: CPB_EVENT_GROUP_STATE_ACCEPTED and then, in the session it begins \
         there, CPB_EVENT_READY are reported once each, and the member is ready in the host's epoch; it reports no \
         CPB_EVENT_EPOCH_CHANGED, which is for an owner key update that comes on its own",
    );
    let held = host_epoch == before.epoch.saturating_add(two_epochs)
        && after.epoch == host_epoch
        && after.ready
        && epochs_changed_to(&world, participant, mark).is_empty()
        && accepted_once_then_ready(&world, participant, mark);
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &if held { Vec::new() } else { vec![observed] })
}

/// Whether `CPB_EVENT_GROUP_STATE_ACCEPTED` and then `CPB_EVENT_READY` were reported once each since
/// `mark`, in that order. The group state update packet carries the owner key updates and the group state
/// together, so one acceptance takes the group member through both epochs; it is ready once its host has
/// certified the group state to the session it begins there (format 7.1, 9.7; api.md A.2).
fn accepted_once_then_ready(world: &World, participant: Participant, mark: usize) -> bool {
    let moving = [cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, cpb_event_kind::CPB_EVENT_READY];
    let reported: Vec<cpb_event_kind> = world
        .events_since(participant, mark)
        .iter()
        .map(|event| event.kind)
        .filter(|kind| moving.contains(kind))
        .collect();
    reported == moving
}

/// A host that keeps two owner key updates; a group member is cut off while the group owner updates the
/// owner key three times, with a group state between, and closes the group. The host takes the group closure and goes on, restarts, and
/// answers the member's session in the old epoch with an update unavailable packet; the member takes it
/// from its host, reports it and waits in its epoch (run
/// `host_after_group_closure_answers_a_member_that_fell_behind`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_after_the_closure_tells_a_member_it_cannot_bring_forward() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_epochs.rs::a_host_after_the_closure_tells_a_member_it_cannot_bring_forward";
    let suite = run_suite(TEST)?;
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(suite);
    config.limits.kept_owner_key_updates = FEWEST_KEPT_UPDATES;
    let mut group = hosted_group_with(&mut world, TEST, config)?;
    let device = new_device(&mut world, TEST, "member", suite)?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
    admit_held_devices(&mut world, TEST, &mut group)?;
    let participant = Participant::Device(device);
    let host = group.host.device;
    world.isolated.push(participant);
    // The host makes no other update before the group owner has approved a group state of the epoch reached.
    for _ in 0..FEWEST_KEPT_UPDATES {
        update_owner_key(&mut world, TEST, &group)?;
        next_group_state(&mut world, TEST, &group)?;
    }
    update_owner_key(&mut world, TEST, &group)?;
    let mark = world.mark();
    close_group(&mut world, TEST, &group)?;
    let closed = state_of(&mut world, host)?;
    step(
        &world,
        TEST,
        "models/bus/bus_traces.pyv.part, run host_after_group_closure_answers_a_member_that_fell_behind; format 6.6; \
         api.md 7.1",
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
    let before = state_of(&mut world, device)?;
    let mark = world.mark();
    let call = world.start_session(device)?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    settle_network(&mut world, TEST)?;
    let after = state_of(&mut world, device)?;
    let observed = format!(
        "role {:?}, stop reason {:?}, waits {}, epoch {} then {}; events: {}",
        after.role,
        after.stop_reason,
        after.waits_for_owner_key_updates,
        before.epoch,
        after.epoch,
        event_kinds(&world, participant, mark)
    );
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run host_after_group_closure_answers_a_member_that_fell_behind; format 9.8, \
         13.3",
        "the host after the group closure, which no longer keeps the owner key update of the member's epoch, answers \
         its session with an update unavailable packet; the member takes it from its host and waits in its epoch, \
         still a group member: CPB_EVENT_UPDATE_UNAVAILABLE, waits_for_owner_key_updates",
    );
    let held = after.role == cpb_role::CPB_ROLE_MEMBER
        && after.waits_for_owner_key_updates
        && (after.epoch, after.group_state_number) == (before.epoch, before.group_state_number)
        && reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_UPDATE_UNAVAILABLE);
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &if held { Vec::new() } else { vec![observed] })
}

/// The host, which has taken an owner key update and no group state of its new epoch yet, is given the
/// new device announcement of `device` made with a code of its own: it discards it, naming
/// `CPB_CHECK_EPOCH`. The group owner approves the first group state of the epoch, and the same
/// announcement then bootstraps the device. Gives whether the host discarded it before.
fn bootstraps_once_it_has_a_group_state(
    world: &mut World,
    test: &str,
    group: &Group,
    device: usize,
) -> Result<bool, Failure> {
    let host = group.host.device;
    let (call, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    step_ok(world, test, "api.md 7.2, format 8.1", call)?;
    let call = world.start_bootstrapping(device, &code.code, b"new device")?;
    step_ok(world, test, "api.md 7.2, format 8.2", call)?;
    let announcement = world.take_in_flight().into_iter().next().ok_or("the new device announced nothing")?;
    let expected = "a host that has taken no group state of its epoch yet answers no new device: it discards the new \
                    device announcement, CPB_STATUS_DISCARDED, the log names CPB_CHECK_EPOCH, nothing sent, stored \
                    or reported";
    let claim = discard_claim(test, &[], "format 6.5, 8.3, 9.9; api.md A.5", expected);
    let address = &announcement.from_address;
    let check = cpb_check::CPB_CHECK_EPOCH;
    let discarded = discards_naming(world, claim, host, address, announcement.bytes.clone(), check)?;
    rename_group(world, test, group, NAME_IN_THE_NEW_EPOCH)?;
    let mark = world.mark();
    world.inject(Participant::Device(host), address, announcement.bytes)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "format 8.2 to 8.4, 9.9",
        "the host that took the first group state of its epoch answers the same new device announcement, and the \
         new device reports CPB_EVENT_BOOTSTRAPPED",
        &event_kinds(world, Participant::Device(device), mark),
        reported(world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
    )?;
    Ok(discarded)
}

/// A group member is cut off while the host takes an owner key update. The host has ended its session
/// with the member, which is still in the epoch the host left: it opens no transfer to it and sends it
/// no packet (impossible runs `session_of_an_earlier_epoch_opens_no_transfer` and
/// `device_sends_nothing_before_its_session_in_the_new_epoch`). While the host holds no group state of
/// its new epoch it answers no new device; once the group owner has approved the first one it answers
/// the same new device announcement, whose code is still open, and the device is bootstrapped into the
/// host's new epoch (impossible run `nobody_is_bootstrapped_into_an_epoch_the_host_left`). The group
/// owner then removes the member; the member begins a session in its old epoch and takes, across the
/// epoch, the group state that does not name it, and stops as removed (run
/// `member_is_removed_across_an_epoch`).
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
        "models/bus/bus_impossible.pyv.part, runs session_of_an_earlier_epoch_opens_no_transfer and \
         device_sends_nothing_before_its_session_in_the_new_epoch; format 6.5, 7.1",
        "a host that moved to the next epoch ended the session of the epoch it left, with the pipes in it, and sends \
         nothing in it: until the group member still in that epoch answers its new session, cpb_core_open_transfer \
         to that member refuses and no packet is sent",
    );
    let observed = format!("open_transfer {status:?}; packets sent {packets}");
    if record(&world, claim, &observed, Refusal::AnyRefusal.admits(status) && packets == 0)? == Outcome::Failed {
        failed.push(observed);
    }
    let device = new_device(&mut world, TEST, "new device", suite)?;
    if !bootstraps_once_it_has_a_group_state(&mut world, TEST, &group, device)? {
        failed.push(String::from("the host without a group state of its epoch did not leave the announcement"));
    }
    let bootstrapped = state_of(&mut world, device)?.epoch;
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_impossible.pyv.part, run nobody_is_bootstrapped_into_an_epoch_the_host_left; format 6.5, 8.3",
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
        "models/bus/bus_traces.pyv.part, run member_is_removed_across_an_epoch; format 7.4, 7.6, 9.7",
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

/// The key store's owner key update of the epoch it holds, after which it holds the next epoch.
fn advancing_update(captured: &Captured, owner: &OwnerKeys) -> Result<Vec<u8>, Failure> {
    captured.owner_message(owner, "owner_key_update", [("advance", Value::Bool(true))])
}

/// The group closure of the first epoch is made public before the group owner approves one more group
/// state; the host takes that group state and then the closure, and goes on as the host after the
/// closure (run `device_takes_one_more_group_state_before_group_closure`). After a restart it takes
/// neither evidence that the key of a group member is copied (impossible run
/// `host_after_group_closure_takes_no_evidence_about_others`) nor an owner key update or a group state
/// of a later epoch (impossible run `no_group_state_is_taken_after_group_closure`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_closure_made_public_early_ends_the_group_after_the_later_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_epochs.rs::a_closure_made_public_early_ends_the_group_after_the_later_group_state";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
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
            "models/bus/bus_traces.pyv.part, run device_takes_one_more_group_state_before_group_closure; format 6.1, \
             6.6",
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
        let claim = discard_claim(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run host_after_group_closure_takes_no_evidence_about_others; format \
             6.6, 7.3",
            expected,
        );
        if !discards(&mut world, claim, host, &sender.address, evidence)? {
            failed.push(format!("{suite:?}: the host after the closure took evidence"));
        }
        let update = advancing_update(&captured, &owner)?;
        let new_host = group.captured.first().ok_or("the group has no captured member")?;
        let first_number = CPB_FIRST_GROUP_STATE_NUMBER;
        let later = captured.full_group_state(&mut world, &owner, &[new_host, &group.host], first_number)?;
        let host_line = captured.host_line_of(&mut world, &sender, &later, &group.host.reference, &[&update])?;
        for (what, bytes) in [
            ("an owner key update given alone", update),
            ("a HostLine with an owner key update and the first group state of the epoch it leads to", host_line),
        ] {
            let expected = format!(
                "the host after the group closure, also after a restart, discards {what}: CPB_STATUS_DISCARDED, nothing \
                 sent, stored or reported"
            );
            let claim = discard_claim(
                TEST,
                &[],
                "models/bus/bus_impossible.pyv.part, run no_group_state_is_taken_after_group_closure; format 6.6",
                &expected,
            );
            if !discards(&mut world, claim, host, OWNER_ADDRESS, bytes)? {
                failed.push(format!("{suite:?}: the host after the closure took {what}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner signs the group closure of the first epoch in advance and then updates the owner key
/// on the host while a core group member is cut off. The host, which holds no group state of the new
/// epoch yet, discards the closure of the epoch it left (impossible run
/// `no_group_closure_of_the_left_epoch_is_taken`) and a later group state of that epoch (impossible run
/// `no_group_state_of_the_left_epoch_is_taken`); the member, which has not learned of the update, takes
/// the closure and stops (run `closure_of_an_old_epoch_stops_only_a_member_left_in_it`). Then, the
/// member restarted, the group owner approves a group state of the new epoch that does not name the
/// member, and the host is given the member's last session announcement: the member, stopped by the
/// closure, takes nothing of a later epoch and sends nothing (impossible run
/// `no_removal_after_group_closure`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_closure_of_an_epoch_reaches_only_the_devices_still_in_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_epochs.rs::a_closure_of_an_epoch_reaches_only_the_devices_still_in_it";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner, member) = owner_held_group_with_a_member(&mut world, TEST, &captured, suite)?;
        let bearer = captured.add_detached(&mut world, "bearer", suite)?;
        let host = group.host.device;
        let number = state_of(&mut world, host)?.group_state_number.saturating_add(LATER_GROUP_STATE);
        let earlier = captured.full_group_state(&mut world, &owner, &[&member, &group.host], number)?;
        let earlier = captured.host_line_of(&mut world, &bearer, &earlier, &group.host.reference, &[])?;
        let closure = captured.owner_message(&owner, "owner_closure", [])?;
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        let mark = world.mark();
        update_owner_key(&mut world, TEST, &group)?;
        step(
            &world,
            TEST,
            "format 6.5, 11.4; api.md A.2",
            "the host takes the owner key update made on it: CPB_EVENT_EPOCH_CHANGED",
            &event_kinds(&world, Participant::Device(host), mark),
            reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED),
        )?;
        let expected = "a device that passed into the next epoch by the owner key update alone discards the group \
                        closure of the epoch it left, approved before it passed: CPB_STATUS_DISCARDED, nothing sent, \
                        stored or reported";
        let claim = discard_claim(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run no_group_closure_of_the_left_epoch_is_taken; format 6.6",
            expected,
        );
        if !discards(&mut world, claim, host, OWNER_ADDRESS, closure.clone())? {
            failed.push(format!("{suite:?}: the host took the closure of the epoch it left"));
        }
        let expected = "a host that passed into the next epoch by the owner key update alone discards a HostLine with a \
                        later group state of the epoch it left: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(
            TEST,
            &[],
            "models/bus/bus_impossible.pyv.part, run no_group_state_of_the_left_epoch_is_taken; format 6.5, 7.4, C.3",
            expected,
        );
        if !discards(&mut world, claim, host, OWNER_ADDRESS, earlier)? {
            failed.push(format!("{suite:?}: the host took a later group state of the epoch it left"));
        }
        world.isolated.retain(|isolated| *isolated != participant);
        stopped_by_the_closure(&mut world, TEST, member.device, closure, &mut failed)?;
        takes_nothing_of_a_later_epoch(&mut world, TEST, &mut group, &member, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group member that has not learned of the owner key update takes the group closure of its epoch
/// and stops (run `closure_of_an_old_epoch_stops_only_a_member_left_in_it`).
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
        "models/bus/bus_traces.pyv.part, run closure_of_an_old_epoch_stops_only_a_member_left_in_it; format 6.6",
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

/// The member stopped by the group closure restarts; the group owner approves a group state of the new
/// epoch that does not name it, and the host is given the member's last session announcement. The
/// member takes nothing of the later epoch: it sends nothing, stays stopped by the closure and keeps no
/// removal (impossible run `no_removal_after_group_closure`).
fn takes_nothing_of_a_later_epoch(
    world: &mut World,
    test: &str,
    group: &mut Group,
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
    let mark = world.mark();
    remove_member(world, test, group, member)?;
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
        "models/bus/bus_impossible.pyv.part, run no_removal_after_group_closure; format 6.6, 7.6",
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
