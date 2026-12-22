// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose input is a group closure or an owner key update: a device
//! in each state that takes them moves as its row says, and discards one that is not of its Group
//! or not of its epoch (format 6.5, 6.6).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    Group, begin_member_sessions, event_kinds, group_with_members, hosted_group, settle_network, state_of, step,
    step_ok,
};
use cpb_conformance::observe::{holds_record, reported_kind, require_suites, required, supported_suites};
use cpb_conformance::states::{DeviceState, Subject, discard_claim, discards, reach, seen_of_kind};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{
    cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_stop_reason, cpb_tool_event_kind,
};

use DeviceState::{
    Bootstrapped, FirstHostWithoutGroupState, Host, HostWithoutCertificate, Member, MemberWithoutCertificate,
};

/// The seed of every run in this file.
const SEED: u64 = 0x0043_4C4F_5355_5245;
/// The application protocol of the transfer a member opens to a host that took the group closure.
const CLOSED_PROTOCOL: u16 = 7;
/// The data packets of that transfer.
const ONE_PACKET: u32 = 1;

/// The states whose rows take a group closure of their epoch.
const CLOSING_STATES: [DeviceState; 6] =
    [FirstHostWithoutGroupState, Bootstrapped, MemberWithoutCertificate, Member, HostWithoutCertificate, Host];

/// The row of C.3 for a group closure in a state.
const fn closure_row(state: DeviceState) -> &'static str {
    match state {
        FirstHostWithoutGroupState => "T-002",
        Bootstrapped => "T-003",
        MemberWithoutCertificate | Member => "T-004",
        _ => "T-005",
    }
}

/// The messages of `kind` that `tool` sent, oldest first.
fn sent_by_tool(world: &World, tool: usize, kind: cpb_message_kind) -> Vec<Envelope> {
    seen_of_kind(world, kind).into_iter().filter(|envelope| envelope.from == Participant::Tool(tool)).collect()
}

/// Cuts `device` off while `act` runs, then joins it again; what `act` sent stays undelivered to it.
fn while_cut_off<T>(
    world: &mut World,
    device: usize,
    act: impl FnOnce(&mut World) -> Result<T, Failure>,
) -> Result<T, Failure> {
    world.isolated.push(Participant::Device(device));
    let result = act(world);
    world.isolated.retain(|participant| *participant != Participant::Device(device));
    result
}

/// The group closure of another group of `suite`, made while `subject` is cut off.
fn foreign_closure(world: &mut World, test: &str, subject: &Subject) -> Result<Envelope, Failure> {
    while_cut_off(world, subject.device, |world| {
        let other: Group = hosted_group(world, test, subject.group.suite)?;
        let call = world.close_group(other.tool)?;
        step_ok(world, test, "api.md 8, format 6.6", call)?;
        settle_network(world, test)?;
        sent_by_tool(world, other.tool, cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE)
            .pop()
            .ok_or_else(|| Failure::from("the other group's tool sent no group closure"))
    })
}

fn closure_in_state(
    test: &str,
    suite: cpb_cipher_suite,
    state: DeviceState,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let row = closure_row(state);
    let mut world = World::new(SEED);
    let subject = reach(&mut world, test, state, suite)?;
    let device = subject.device;
    let foreign = foreign_closure(&mut world, test, &subject)?;
    let expected = format!(
        "in the state {} the device discards the group closure of another group: it does not hold that Group",
        state.name()
    );
    let claim = discard_claim(test, std::slice::from_ref(&row), "format C.3, 6.6", &expected);
    if !discards(&mut world, claim, device, &foreign.from_address, foreign.bytes)? {
        failed.push(format!("{row} {}: took the closure of another group", state.name()));
    }
    let mark = world.mark();
    let call = world.close_group(subject.group.tool)?;
    step_ok(&world, test, "api.md 8, format 6.6", call)?;
    settle_network(&mut world, test)?;
    let after = state_of(&mut world, device)?;
    let kept = holds_record(&world, device, cpb_record_kind::CPB_RECORD_GROUP_CLOSURE);
    let host = matches!(state, HostWithoutCertificate | Host);
    let stopped_for_closure = world.events_since(Participant::Device(device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_STOPPED
            && matches!(event.detail, EventDetail::Stopped { reason } if reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED.0)
    });
    let held = kept
        && if host {
            reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_GROUP_CLOSED)
                && after.role == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE
        } else {
            stopped_for_closure
                && after.role == cpb_role::CPB_ROLE_STOPPED
                && after.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED
        };
    let expected = format!(
        "in the state {} the device takes the group closure of its epoch that its tool sends, keeps \
         CPB_RECORD_GROUP_CLOSURE and {}",
        state.name(),
        if host {
            "reports CPB_EVENT_GROUP_CLOSED, its role becoming CPB_ROLE_HOST_AFTER_CLOSURE"
        } else {
            "reports CPB_EVENT_STOPPED with CPB_STOP_GROUP_CLOSED, its role becoming CPB_ROLE_STOPPED"
        }
    );
    let observed = format!(
        "record kept: {kept}; events: {}; role {:?}, stop reason {:?}",
        event_kinds(&world, Participant::Device(device), mark),
        after.role,
        after.stop_reason
    );
    record(&world, required(test, &[row], "format C.3, 6.6; api.md 7.1", &expected), &observed, held)?;
    if !held {
        failed.push(format!("{row} {}: {observed}", state.name()));
    }
    Ok(())
}

/// A device in each state that takes a group closure takes the one of its own epoch and stops, or,
/// as the host, goes on as the host after the group closure; the closure of another group it
/// discards.
///
/// Requirement: T-002
/// Requirement: T-003
/// Requirement: T-004
/// Requirement: T-005
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_take_the_group_closure_of_their_epoch() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/closure_and_epochs.rs::devices_take_the_group_closure_of_their_epoch";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for state in CLOSING_STATES {
            closure_in_state(TEST, suite, state, &mut failed)?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The tool reported `kind` since `mark`, after `what` (api.md 8, A.3).
fn tool_reports(
    world: &World,
    test: &str,
    group: &Group,
    mark: usize,
    kind: cpb_tool_event_kind,
    what: &str,
) -> Result<(), Failure> {
    let kinds: Vec<u32> =
        world.tool_events_since(Participant::Tool(group.tool), mark).iter().map(|event| event.kind).collect();
    step(
        world,
        test,
        "api.md 8, A.3",
        &format!("the tool reports {kind:?} once {what} is approved and its records are confirmed"),
        &format!("tool events {kinds:?}"),
        kinds.contains(&kind.0),
    )
}

/// The owner key updates and the group closure the tool sent for all devices after one owner key
/// update and the closure, made while `device` is cut off.
fn later_epoch_messages(
    world: &mut World,
    test: &str,
    group: &Group,
    device: usize,
) -> Result<(Vec<Envelope>, Envelope), Failure> {
    while_cut_off(world, device, |world| {
        let mark = world.mark();
        let call = world.update_owner_key(group.tool)?;
        step_ok(world, test, "api.md 8, format 6.5", call)?;
        settle_network(world, test)?;
        tool_reports(
            world,
            test,
            group,
            mark,
            cpb_tool_event_kind::CPB_TOOL_EVENT_EPOCH_STARTED,
            "the owner key update",
        )?;
        let mark = world.mark();
        let call = world.close_group(group.tool)?;
        step_ok(world, test, "api.md 8, format 6.6", call)?;
        settle_network(world, test)?;
        tool_reports(
            world,
            test,
            group,
            mark,
            cpb_tool_event_kind::CPB_TOOL_EVENT_GROUP_CLOSURE_READY,
            "the group closure",
        )?;
        let updates = sent_by_tool(world, group.tool, cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE);
        let closure = sent_by_tool(world, group.tool, cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE)
            .pop()
            .ok_or_else(|| Failure::from("the tool sent no group closure"))?;
        Ok((updates, closure))
    })
}

/// A group member of an earlier epoch discards the group closure of a later one, then takes the
/// owner key update that leads to it, reporting `CPB_EVENT_EPOCH_CHANGED`, and then the closure.
///
/// Requirement: T-004
/// Requirement: T-009
/// Requirement: R-017
/// Requirement: R-027
/// Requirement: R-028
/// Requirement: R-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_passes_the_epochs_it_missed_before_the_closure() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/closure_and_epochs.rs::member_passes_the_epochs_it_missed_before_the_closure";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let (updates, closure) = later_epoch_messages(&mut world, TEST, &group, member.device)?;
        let claim = discard_claim(
            TEST,
            &["T-004"],
            "format C.3, 6.6",
            "a group member discards a group closure of a later epoch until it has passed the epochs it missed",
        );
        if !discards(&mut world, claim, member.device, &closure.from_address, closure.bytes.clone())? {
            return Err(Failure::from(format!("{TEST}: T-004 a closure of a later epoch was not discarded")));
        }
        let before = state_of(&mut world, member.device)?;
        let mark = world.mark();
        for update in &updates {
            let _ = world.inject(Participant::Device(member.device), &update.from_address, update.bytes.clone())?;
        }
        let after = state_of(&mut world, member.device)?;
        check(
            &world,
            required(
                TEST,
                &["T-009"],
                "format C.3, 6.5, 7.1",
                "the group member takes the owner key update of its epoch as a link: it reports \
                 CPB_EVENT_EPOCH_CHANGED, moves to the next epoch and begins a new session there",
            ),
            &format!(
                "events: {}; epoch {} then {}; boot count {} then {}",
                event_kinds(&world, Participant::Device(member.device), mark),
                before.epoch,
                after.epoch,
                before.boot_count,
                after.boot_count
            ),
            reported_kind(&world, member.device, mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED)
                && after.epoch == before.epoch.saturating_add(1)
                && after.boot_count == before.boot_count.saturating_add(1),
        )?;
        let mark = world.mark();
        let _ = world.inject(Participant::Device(member.device), &closure.from_address, closure.bytes)?;
        let after = state_of(&mut world, member.device)?;
        check(
            &world,
            required(
                TEST,
                &["T-004"],
                "format C.3, 6.6",
                "once in the epoch of the closure the group member takes it and stops with CPB_STOP_GROUP_CLOSED",
            ),
            &format!(
                "events: {}; role {:?}, stop reason {:?}",
                event_kinds(&world, Participant::Device(member.device), mark),
                after.role,
                after.stop_reason
            ),
            after.role == cpb_role::CPB_ROLE_STOPPED && after.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED,
        )?;
    }
    Ok(())
}

/// The row of C.3 for an owner key update in a state.
const fn update_row(state: DeviceState) -> &'static str {
    match state {
        FirstHostWithoutGroupState | Bootstrapped => "T-008",
        MemberWithoutCertificate | Member => "T-009",
        _ => "T-010",
    }
}

/// An owner key update reaches the device: a host as the tool sends it; a group member without a
/// certificate from its host, which answers the announcement of the member's session, held until the
/// host has moved (format 9.7); the first host, a bootstrapped device and a ready group member as the
/// bare update that the tool sends for all devices.
fn give_owner_key_update(world: &mut World, test: &str, subject: &Subject) -> Result<(), Failure> {
    if matches!(subject.state, FirstHostWithoutGroupState | Bootstrapped | Member) {
        let (updates, _) = later_epoch_messages(world, test, &subject.group, subject.device)?;
        for update in updates {
            let _ = world.inject(Participant::Device(subject.device), &update.from_address, update.bytes)?;
        }
        return Ok(());
    }
    let call = world.update_owner_key(subject.group.tool)?;
    step_ok(world, test, "api.md 8, format 6.5", call)?;
    settle_network(world, test)?;
    let host = Participant::Device(subject.group.host.device);
    for envelope in &subject.held {
        if envelope.from == Participant::Device(subject.device) {
            world.deliver_to(envelope, host)?;
        }
    }
    settle_network(world, test)
}

fn update_in_state(
    test: &str,
    suite: cpb_cipher_suite,
    state: DeviceState,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let row = update_row(state);
    let mut world = World::new(SEED);
    let subject = reach(&mut world, test, state, suite)?;
    let device = subject.device;
    let before = state_of(&mut world, device)?;
    let mark = world.mark();
    give_owner_key_update(&mut world, test, &subject)?;
    let after = state_of(&mut world, device)?;
    let moved = after.epoch == before.epoch.saturating_add(1) && after.boot_count > before.boot_count;
    let host = row == "T-010";
    let reported =
        state == Bootstrapped || reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
    let kept = !host || holds_record(&world, device, cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE);
    let held = moved && reported && kept && after.role == before.role;
    let expected = format!(
        "in the state {} the device takes the owner key update of its epoch as a link, holds the Group of the next \
         epoch and begins a new session in it, in the same role{}{}",
        state.name(),
        if state == Bootstrapped { "" } else { ", reporting CPB_EVENT_EPOCH_CHANGED" },
        if host { ", keeping the update as CPB_RECORD_OWNER_KEY_UPDATE" } else { "" }
    );
    let observed = format!(
        "epoch {} then {}; boot count {} then {}; role {:?} then {:?}; events: {}; update kept: {kept}",
        before.epoch,
        after.epoch,
        before.boot_count,
        after.boot_count,
        before.role,
        after.role,
        event_kinds(&world, Participant::Device(device), mark)
    );
    record(&world, required(test, &[row], "format C.3, 6.5, 7.1, 13.3", &expected), &observed, held)?;
    if !held {
        failed.push(format!("{row} {}: {observed}", state.name()));
    }
    Ok(())
}

/// An owner key update moves a device in each state that takes it to the next epoch, with a new
/// session there.
///
/// Requirement: T-008
/// Requirement: T-009
/// Requirement: T-010
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn owner_key_update_moves_devices_to_the_next_epoch() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/closure_and_epochs.rs::owner_key_update_moves_devices_to_the_next_epoch";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for state in CLOSING_STATES {
            update_in_state(TEST, suite, state, &mut failed)?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// After an owner key update the group members, each in its next session, obtain the update and the
/// group state of the new epoch from the host and are ready again.
///
/// Requirement: T-009
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn members_are_ready_again_in_the_next_epoch() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/closure_and_epochs.rs::members_are_ready_again_in_the_next_epoch";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let call = world.update_owner_key(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.5", call)?;
        settle_network(&mut world, TEST)?;
        for member in &group.members {
            let call = world.start_session(member.device)?;
            step_ok(&world, TEST, "api.md 3.1", call)?;
        }
        settle_network(&mut world, TEST)?;
        let host_epoch = state_of(&mut world, group.host.device)?.epoch;
        let mut observed = Vec::new();
        let mut held = true;
        for member in &group.members {
            let state = state_of(&mut world, member.device)?;
            held &= state.epoch == host_epoch && state.ready;
            observed.push(format!("epoch {} ready {}", state.epoch, state.ready));
        }
        check(
            &world,
            required(
                TEST,
                &["T-009"],
                "format C.3, 6.5, 9.6, 9.11",
                "each group member reaches the host's epoch and, with the group state of that epoch from the host, \
                 is ready again",
            ),
            &format!("host epoch {host_epoch}; members: {}", observed.join(", ")),
            held,
        )?;
    }
    Ok(())
}

/// A host that took the group closure takes no packet (api.md 7.1, format 6.6): the setup packet of
/// a group member that was out of reach of the closure is discarded naming `CPB_CHECK_GROUP_CLOSED`,
/// and the host opens no transfer.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_closing_host_takes_no_packet() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/closure_and_epochs.rs::a_closing_host_takes_no_packet";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let cut_off = Participant::Device(member.device);
        world.isolated.push(cut_off);
        let call = world.close_group(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.6", call)?;
        settle_network(&mut world, TEST)?;
        let role = state_of(&mut world, group.host.device)?.role;
        let mark = world.mark();
        let (opened, _) = world.open_transfer(member.device, &group.host.reference, ONE_PACKET, CLOSED_PROTOCOL)?;
        settle_network(&mut world, TEST)?;
        world.isolated.retain(|isolated| *isolated != cut_off);
        let host = Participant::Device(group.host.device);
        let checks: Vec<_> = world.logs_since(host, mark).iter().map(|record| record.check).collect();
        let took = reported_kind(&world, group.host.device, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
        check(
            &world,
            required(
                TEST,
                &[],
                "api.md 7.1, A.6; format 6.6",
                "a host that took the group closure (CPB_ROLE_HOST_AFTER_CLOSURE) discards the setup packet of a \
                 group member that missed the closure naming CPB_CHECK_GROUP_CLOSED, and opens no transfer",
            ),
            &format!("{suite:?}: host role {role:?}; member open {opened:?}; host checks {checks:?}; opened {took}"),
            role == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE
                && checks.contains(&cpb_sys::cpb_check::CPB_CHECK_GROUP_CLOSED)
                && !took,
        )?;
    }
    Ok(())
}
