// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `cpb_core_get_permissions` shows who may send transfers to whom in a group state (api.md A.1; format 6.2): in the
//! draft what the group owner set, and, once it is approved, the same on the host, in a group copy and to the
//! group members themselves. Each answer holds for a run of lines, so that the whole set is read with few calls. The
//! maximum session lifetime is shown beside it.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::restart;
use cpb_conformance::group::{
    GROUP_SESSION_LIFETIME_SECONDS, Group, Member, begin_member_sessions, group_with_members, settle_network, step_ok,
};
use cpb_conformance::manage::{approve_draft, give_group_copy, last_group_copy};
use cpb_conformance::observe::required;
use cpb_conformance::runs::run_suite;
use cpb_conformance::{Claim, Failure, fail_if_any, record};
use cpb_simulator::World;
use cpb_sys::{cpb_group_state_source, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5045_524D_5F52_554E;
/// Enough for runs of more than one line on both sides of a sender.
const MEMBERS: usize = 5;
/// The maximum session lifetime of the next group state, in seconds.
const NEXT_LIFETIME: u32 = GROUP_SESSION_LIFETIME_SECONDS / 2;

const HOSTED: cpb_group_state_source = cpb_group_state_source::CPB_GROUP_STATE_SOURCE_HOSTED;
const COPY: cpb_group_state_source = cpb_group_state_source::CPB_GROUP_STATE_SOURCE_COPY;
const DRAFT: cpb_group_state_source = cpb_group_state_source::CPB_GROUP_STATE_SOURCE_DRAFT;

/// Which lines may send to which, by sender and receiver; that of a sender to itself says nothing.
type Permitted = Vec<Vec<bool>>;

/// What one answer of the core says: whether the sender may, and for how many lines.
type Run = (bool, u16);

fn line(index: usize) -> Result<u16, Failure> {
    u16::try_from(index).map_err(|_| Failure::from("more lines than line indexes"))
}

/// The run of `receivers` from `first` on: the line of the sender itself counts to those beside it, alone it is
/// not permitted.
fn run_of(receivers: &[bool], sender: usize, first: usize) -> Result<Run, Failure> {
    let others = || receivers.iter().enumerate().skip(first).filter(|(receiver, _)| *receiver != sender);
    let allowed = others().next().is_some_and(|(_, allowed)| *allowed);
    let end = others().find(|(_, other)| **other != allowed).map_or(receivers.len(), |(receiver, _)| receiver);
    Ok((allowed, line(end.saturating_sub(first))?))
}

/// What `device` shows of the group state `source` otherwise than `permitted`: every run that begins at any line of
/// any sender, and the end after the last line.
fn differences(
    world: &mut World,
    (device, source): (usize, cpb_group_state_source),
    permitted: &Permitted,
) -> Result<Vec<String>, Failure> {
    let mut found = Vec::new();
    for (sender, receivers) in permitted.iter().enumerate() {
        for first in 0..receivers.len() {
            let expected = run_of(receivers, sender, first)?;
            let (call, run) = world.shown_permissions(device, source, (line(sender)?, line(first)?))?;
            if run != Some(expected) {
                found.push(format!("{sender} to {first}: {:?} {run:?}, expected {expected:?}", call.status));
            }
        }
        let (past, run) = world.shown_permissions(device, source, (line(sender)?, line(receivers.len())?))?;
        if past.status != cpb_status::CPB_STATUS_EMPTY || run.is_some() {
            found.push(format!("{sender} past the last line: {:?} {run:?}", past.status));
        }
    }
    Ok(found)
}

/// Records whether `device` shows `permitted` and `lifetime` in the group state `source`; gives the text of a failure.
fn shows(
    world: &mut World,
    test: &str,
    of: (usize, cpb_group_state_source),
    (permitted, lifetime): (&Permitted, u32),
    place: &str,
) -> Result<Option<String>, Failure> {
    let claim: Claim<'_> = required(
        test,
        &[],
        "api.md 8.3, A.1; cpb_core_get_permissions, cpb_group_state",
        "the group state shows its maximum session lifetime, and for each sender and each first receiver whether it \
         may send and how many lines from there on have the same answer, CPB_STATUS_EMPTY past the last line",
    );
    let (_, state) = world.shown_group_state(of.0, of.1)?;
    let shown = state.map(|state| state.max_session_lifetime);
    let found = differences(world, of, permitted)?;
    let is_right = shown == Some(lifetime) && found.is_empty();
    let first: Vec<&String> = found.iter().take(3).collect();
    let observed =
        format!("{place}: maximum session lifetime {shown:?}, {} answers differ, the first: {first:?}", found.len());
    record(world, claim, &observed, is_right)?;
    Ok((!is_right).then_some(observed))
}

/// Every group member may send to every other device of the group; the host needs no permission.
fn all_permitted(group: &Group) -> Result<Permitted, Failure> {
    let lines = group.members.len().saturating_add(1);
    let host = usize::from(group.host.line);
    if host >= lines || group.members.iter().any(|member| usize::from(member.line) >= lines) {
        return Err(Failure::from("a line beyond those of the group"));
    }
    Ok((0..lines).map(|sender| vec![sender != host; lines]).collect())
}

/// The group owner gives the draft of the host other permissions: a mixture of runs of one line and of more.
fn changes_the_draft(world: &mut World, test: &str, group: &Group, permitted: &mut Permitted) -> Result<(), Failure> {
    /// Each sender is forbidden the receivers whose place from it on has this remainder or the next.
    const PATTERN: usize = 4;
    let host = usize::from(group.host.line);
    for (sender, receivers) in permitted.iter_mut().enumerate().filter(|(sender, _)| *sender != host) {
        for (receiver, permission) in receivers.iter_mut().enumerate().filter(|(receiver, _)| *receiver != sender) {
            let place = receiver.saturating_mul(sender.saturating_add(1)).saturating_add(sender);
            *permission = place.checked_rem(PATTERN).is_some_and(|rest| rest > 1);
            let call =
                world.draft_set_permissions(group.host.device, line(sender)?, line(receiver)?, 1, *permission)?;
            step_ok(world, test, "api.md 8.3", call)?;
        }
    }
    Ok(())
}

/// What the peers of each group member say of the permissions, where it holds a session of the other.
fn told_to_the_members(world: &mut World, group: &Group, permitted: &Permitted) -> Result<Vec<String>, Failure> {
    let mut found = Vec::new();
    for sender in &group.members {
        for receiver in group.members.iter().filter(|receiver| receiver.reference != sender.reference) {
            let may = |from: &Member, to: &Member| {
                let receivers = permitted.get(usize::from(from.line));
                receivers.and_then(|receivers| receivers.get(usize::from(to.line))).copied().unwrap_or_default()
            };
            let (there, back) = (may(sender, receiver), may(receiver, sender));
            let device = world.devices.get_mut(sender.device).ok_or("no such device")?;
            let Some(peer) = device.peer_named(&receiver.reference)? else { continue };
            if (peer.may_send_to, peer.may_receive_from) != (there, back) {
                found.push(format!(
                    "line {} of line {}: may send {}, may receive {}; expected {there}, {back}",
                    sender.line, receiver.line, peer.may_send_to, peer.may_receive_from
                ));
            }
        }
    }
    Ok(found)
}

/// The group owner changes the permissions and the maximum session lifetime in a draft and approves it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_permissions_of_a_group_state_are_shown_as_they_were_set() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/shown_permissions.rs::\
                        the_permissions_of_a_group_state_are_shown_as_they_were_set";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, MEMBERS)?;
    let host = group.host.device;
    let before = all_permitted(&group)?;
    let was = (&before, GROUP_SESSION_LIFETIME_SECONDS);
    let mut failed = Vec::new();
    failed.extend(shows(&mut world, TEST, (host, HOSTED), was, "the host")?);

    let call = world.draft_begin(host)?;
    step_ok(&world, TEST, "api.md 8.3", call)?;
    failed.extend(shows(&mut world, TEST, (host, DRAFT), was, "the draft as it begins")?);
    let mut permitted = before.clone();
    changes_the_draft(&mut world, TEST, &group, &mut permitted)?;
    let call = world.draft_set_session_lifetime(host, NEXT_LIFETIME)?;
    step_ok(&world, TEST, "api.md 8.3", call)?;
    let now = (&permitted, NEXT_LIFETIME);
    failed.extend(shows(&mut world, TEST, (host, DRAFT), now, "the draft as it was set")?);
    failed.extend(shows(&mut world, TEST, (host, HOSTED), was, "the host beside the draft")?);

    let call = approve_draft(&mut world, &group, host)?;
    step_ok(&world, TEST, "api.md 8.3", call)?;
    settle_network(&mut world, TEST)?;
    failed.extend(shows(&mut world, TEST, (host, HOSTED), now, "the host, the draft approved")?);
    restart(&mut world, TEST, host)?;
    failed.extend(shows(&mut world, TEST, (host, HOSTED), now, "the host after a restart")?);

    begin_member_sessions(&mut world, TEST, &group)?;
    let told = told_to_the_members(&mut world, &group, &permitted)?;
    let claim = required(
        TEST,
        &[],
        "format 6.2, 7.4; api.md 5.3",
        "cpb_core_get_peer of each group member gives the permissions that the group owner approved",
    );
    let observed = format!("{} pairs differ, the first: {:?}", told.len(), told.first());
    record(&world, claim, &observed, told.is_empty())?;
    failed.extend((!told.is_empty()).then_some(observed));

    let taker = group.members.first().ok_or("no group member")?.device;
    let copy = last_group_copy(&world, &group)?;
    give_group_copy(&mut world, TEST, &group, taker, &copy)?;
    failed.extend(shows(&mut world, TEST, (taker, COPY), now, "the group copy")?);
    fail_if_any(TEST, SEED, &failed)
}

/// A device that shows no group state of a source shows no permissions of it either.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_permissions_are_shown_without_a_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/shown_permissions.rs::no_permissions_are_shown_without_a_group_state";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, 1)?;
    let member = group.members.first().ok_or("no group member")?.device;
    let mut failed = Vec::new();
    for (device, sources) in [(group.host.device, [COPY, DRAFT].as_slice()), (member, &[HOSTED, COPY, DRAFT])] {
        for source in sources {
            let (call, run) = world.shown_permissions(device, *source, (0, 0))?;
            let (state, _) = world.shown_group_state(device, *source)?;
            let observed =
                format!("device {device}, {source:?}: {:?} {run:?}, the state {:?}", call.status, state.status);
            let is_right = call.status == cpb_status::CPB_STATUS_WRONG_STATE && state.status == call.status;
            let claim = required(
                TEST,
                &[],
                "api.md 8.3, A.1",
                "cpb_core_get_permissions gives CPB_STATUS_WRONG_STATE where cpb_core_get_group_state does",
            );
            record(&world, claim, &observed, is_right)?;
            failed.extend((!is_right).then_some(observed));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
