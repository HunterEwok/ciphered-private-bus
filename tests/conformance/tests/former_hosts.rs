// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! One host in an epoch, and how a device that was the host, or was removed, learns what became of the
//! group (format 6.1, 7.4, 7.6, 11.6): a group state of the same epoch with another host is discarded, a
//! host found later learns of the one made in its place, a host serves group members of the epoch
//! before with announcements of that epoch, and evidence of a copied key reaches the host there is.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, bootstrap_captured, bytes_of, captured_host_with_members, holds_pipe_with, join,
    join_captured_host, owner_held_group, sealed, supported_suites,
};
use cpb_conformance::catalog::{
    remove_member, rename_group, restart, short_code_digits, short_code_suites, update_owner_key,
};
use cpb_conformance::core_commands::short_code_of;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, Member, admit_held_devices, approve_held_devices, begin_member_sessions,
    bootstrap_with_host_code, event_kinds, group_with_members, new_device, reported, settle_network, state_of, step,
    step_ok, tell_of_the_removal_again,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{
    Change, FormerHost, approve, approve_draft, last_group_copy, move_host, move_host_to_captured_in_flight,
    move_host_with_copy, recovery_keys,
};
use cpb_conformance::observe::{
    announced_epoch, asked_to_write, confirm_first, confirm_the_others, deliver_holding, epoch_of_group_state,
    group_states_taken, holds_record, required, sent_kinds, sent_to, session_announcement,
};
use cpb_conformance::runs::member_at;
use cpb_conformance::states::{discard_claim, discards, discards_naming, message_kind, stays_stopped};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    CPB_FIRST_GROUP_STATE_NUMBER, cpb_check, cpb_core_state, cpb_event_kind, cpb_message_kind, cpb_record_kind,
    cpb_role, cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x464f_524d_4552_4853;
/// The group members beside the host: the one that becomes the host and another.
const TWO_MEMBERS: usize = 2;
/// One group member beside the host.
const ONE_MEMBER: usize = 1;
/// The display name of the group in a later group state.
const NEW_GROUP_NAME: &[u8] = b"renamed group";
/// An epoch no test reaches: its owner key stands in an owner key update as the key after the revealed one,
/// so that the update differs from the one the group owner makes on another device.
const FAR_EPOCH: u16 = 9;

const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
const HOSTED_GROUP: cpb_record_kind = cpb_record_kind::CPB_RECORD_HOSTED_GROUP;
const EVIDENCE_RECORD: cpb_record_kind = cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE;
const REFERENCE_RECORD: cpb_record_kind = cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE;
const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;
const EVIDENCE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE;
const SESSION_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT;
const ADDRESSED_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
const HOST_LOST: cpb_event_kind = cpb_event_kind::CPB_EVENT_HOST_LOST;
/// The records of a host that a device named host no longer keeps (format 11.6; api.md A.3).
const RECORDS_OF_A_HOST: [cpb_record_kind; 7] = [
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_OLDEST_KEPT_EPOCH,
    cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF,
    HOSTED_GROUP,
    APPROVED_CHANGE,
];
/// More writes and deletions than a former host asks for until it has stopped.
const MOST_WRITES: usize = 32;

/// How many events of `kind` `device` reported since `mark`.
fn times_reported(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> usize {
    world.events_since(Participant::Device(device), mark).iter().filter(|event| event.kind == kind).count()
}

/// `device` begins a session, and the network settles.
fn begin_session(world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
    let call = world.start_session(device)?;
    step_ok(world, test, "api.md 3.1, 4.3", call)?;
    settle_network(world, test)
}

/// The host and a group member hold a group state of their epoch. Anyone brings each a `HostLine` of a
/// later group state of the same epoch, signed by the group owner and right in every part, that names
/// another device as host: each discards it, naming `CPB_CHECK_OTHER_HOST_IN_EPOCH`, and the host stays
/// the host. The group member takes the `HostLine` of a group state of that number that names its host
/// (format 7.4, check 4; 11.6).
///
/// Requirement: R-071
/// Requirement: R-084
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_state_of_the_same_epoch_with_another_host_is_discarded() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_group_state_of_the_same_epoch_with_another_host_is_discarded";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        for name in ["member", "other member"] {
            let device = new_device(&mut world, TEST, name, suite)?;
            bootstrap_with_host_code(&mut world, TEST, &group, device, name.as_bytes())?;
        }
        admit_held_devices(&mut world, TEST, &mut group)?;
        let bearer = captured.add_detached(&mut world, "bearer", suite)?;
        let (member, other) = (member_at(&group, 0)?, member_at(&group, 1)?);
        let later = state_of(&mut world, member.device)?.group_state_number.saturating_add(1);
        let of_another_host = captured.full_group_state(&mut world, &owner, &[&other, &group.host, &member], later)?;
        for (who, receiver) in [("a group member", &member), ("the host", &group.host)] {
            let line = captured.host_line_of(&mut world, &bearer, &of_another_host, &receiver.reference, &[])?;
            let expected = format!(
                "{who} that holds a group state of its epoch discards a HostLine of a later one of that epoch with \
                 another host: CPB_STATUS_DISCARDED, the log names CPB_CHECK_OTHER_HOST_IN_EPOCH, nothing sent, \
                 stored or reported"
            );
            let claim = discard_claim(TEST, &["R-071", "R-084"], "format 6.1, 7.4, 11.6; api.md A.5", &expected);
            let check = cpb_check::CPB_CHECK_OTHER_HOST_IN_EPOCH;
            if !discards_naming(&mut world, claim, receiver.device, &bearer.address, line, check)? {
                failed.push(format!("{suite:?}: {who} took another host in its epoch"));
            }
        }
        let of_its_host = captured.full_group_state(&mut world, &owner, &[&group.host, &member, &other], later)?;
        let line = captured.host_line_of(&mut world, &bearer, &of_its_host, &member.reference, &[])?;
        let participant = Participant::Device(member.device);
        let mark = world.mark();
        let _ = world.inject(participant, &bearer.address, line)?;
        step(
            &world,
            TEST,
            "format 7.4",
            "the group member takes the HostLine of a group state of that number with the host it has: \
             CPB_EVENT_GROUP_STATE_ACCEPTED",
            &event_kinds(&world, participant, mark),
            reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What the group owner did last on the host that is lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lost {
    /// Nothing: it is the host of the epoch before.
    InTheEpochBefore,
    /// It took the owner key update that the group owner made on the new host too, but the group copy with
    /// it was lost: it holds no group state of the new epoch.
    AfterTheSameUpdate,
}

/// What the group owner approved on the lost host that it had not taken, its group copy not being saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Approved {
    Nothing,
    GroupState,
    OwnerKeyUpdate,
}

/// Leaves the host of `group` out of reach, with what `lost` and `approved` say; nothing it sends reaches
/// anyone.
fn lose_the_host(
    world: &mut World,
    test: &str,
    group: &Group,
    (lost, approved): (Lost, Approved),
) -> Result<(), Failure> {
    let host = group.host.device;
    world.isolated.push(Participant::Device(host));
    let (mut next, after_next) = recovery_keys(world, group)?;
    if lost == Lost::AfterTheSameUpdate {
        let call = world.update_owner_key(host, &next, &after_next)?;
        step_ok(world, test, "api.md 8.4", call)?;
        next = after_next;
    }
    world.left_unconfirmed.push((host, GROUP_COPY));
    let far = world.confirming_key(group.owner, FAR_EPOCH)?;
    let approval = match approved {
        Approved::Nothing => None,
        Approved::GroupState => {
            let call = world.draft_begin(host)?;
            step_ok(world, test, "api.md 8.3", call)?;
            let call = world.draft_set_group_name(host, NEW_GROUP_NAME)?;
            step_ok(world, test, "api.md 8.3", call)?;
            Some(approve_draft(world, group, host)?)
        }
        Approved::OwnerKeyUpdate => Some(world.update_owner_key(host, &next, &far)?),
    };
    if let Some(call) = approval {
        step_ok(world, test, "api.md 8.3, 8.4", call)?;
        let waits = asked_to_write(world, host, GROUP_COPY).is_some();
        let expected = "the host asks to store the group copy of what the group owner approved";
        step(world, test, "format 11.3, 11.4", expected, &format!("asked {waits}"), waits)?;
    }
    let _ = world.take_in_flight();
    Ok(())
}

/// The former host after it learned of the new one: a group member ready in the new host's group state, or
/// stopped as removed.
fn learned(former: &cpb_core_state, new_host: &cpb_core_state, place: FormerHost) -> bool {
    match place {
        FormerHost::Stays => {
            former.role == cpb_role::CPB_ROLE_MEMBER
                && former.ready
                && (former.epoch, former.group_state_number) == (new_host.epoch, new_host.group_state_number)
        }
        FormerHost::Removed => {
            former.role == cpb_role::CPB_ROLE_STOPPED && former.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
        }
    }
}

/// The host is lost, in the epoch before or after the same owner key update that is then made on another
/// device, and the group owner makes a group member the host with the group copy saved before. Found
/// later, the former host announces a session and learns of the new host: it stops being the host at once
/// (`CPB_EVENT_HOST_LOST`), drops a group state or an owner key update approved on it whose group copy was
/// not saved, and is a group member of the new group state, or stopped as removed if that does not name
/// it. After a restart it is the same and asks for no group copy (format 7.4, 7.6, 11.6).
///
/// Requirement: R-084
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_found_later_learns_of_the_host_made_in_its_place() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_host_found_later_learns_of_the_host_made_in_its_place";
    const APPROVALS: [Approved; 3] = [Approved::Nothing, Approved::GroupState, Approved::OwnerKeyUpdate];
    let mut failed = Vec::new();
    let cases = [Lost::InTheEpochBefore, Lost::AfterTheSameUpdate].into_iter().flat_map(|lost| {
        APPROVALS
            .into_iter()
            .flat_map(move |approved| [FormerHost::Stays, FormerHost::Removed].map(|place| (lost, approved, place)))
    });
    for (lost, approved, place) in cases {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, life_cycle_suite(), TWO_MEMBERS)?;
        let (former, new_host) = (group.host.device, member_at(&group, 0)?);
        let copy = last_group_copy(&world, &group)?;
        lose_the_host(&mut world, TEST, &group, (lost, approved))?;
        move_host_with_copy(&mut world, TEST, &mut group, &new_host, place, &copy)?;
        settle_network(&mut world, TEST)?;
        world.isolated.clear();
        let mark = world.mark();
        begin_session(&mut world, TEST, former)?;
        let (seen, host) = (state_of(&mut world, former)?, state_of(&mut world, new_host.device)?);
        let lost_events = times_reported(&world, former, mark, HOST_LOST);
        let as_host = [HOSTED_GROUP, APPROVED_CHANGE].into_iter().any(|kind| holds_record(&world, former, kind));
        let known = learned(&seen, &host, place);
        if place == FormerHost::Removed {
            stays_stopped(&mut world, TEST, former, cpb_stop_reason::CPB_STOP_REMOVED)?;
        } else {
            restart(&mut world, TEST, former)?;
        }
        let after = state_of(&mut world, former)?;
        let asks_again = asked_to_write(&world, former, GROUP_COPY).is_some();
        let expected = "the former host, once it announces a session, learns of the host made in its place: \
                        CPB_EVENT_HOST_LOST once, no record of a host or of what was approved on it; it is a group \
                        member ready in the new host's group state, or stopped with CPB_STOP_REMOVED if that does not \
                        name it; after a restart it is the same and asks for no group copy";
        let observed = format!(
            "{lost:?}, approved {approved:?}, former host {place:?}: role {:?}, stop reason {:?}, epoch {}, group state \
             {}, ready {} (new host: epoch {}, group state {}); CPB_EVENT_HOST_LOST {lost_events} times; records of a \
             host {as_host}; after a restart role {:?}, group copy asked for {asks_again}",
            seen.role,
            seen.stop_reason,
            seen.epoch,
            seen.group_state_number,
            seen.ready,
            host.epoch,
            host.group_state_number,
            after.role
        );
        let held = known && lost_events == 1 && !as_host && learned(&after, &host, place) && !asks_again;
        let claim = required(TEST, &["R-084"], "format 7.4, 7.6, 11.3, 11.4, 11.6, C.3; api.md 8.3", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The records of a host that `device` keeps.
fn records_of_a_host(world: &World, device: usize) -> Vec<cpb_record_kind> {
    RECORDS_OF_A_HOST.into_iter().filter(|kind| holds_record(world, device, *kind)).collect()
}

/// What `former`, whose writes are held, sends when the new host announces a new session, if it has
/// reported `CPB_EVENT_HOST_LOST` since `begun` and has not stopped; nothing otherwise.
fn answers_once_it_lost_the_host(
    world: &mut World,
    test: &str,
    (former, new_host): (usize, usize),
    begun: usize,
) -> Result<Vec<cpb_message_kind>, Failure> {
    let stopped = times_reported(world, former, begun, cpb_event_kind::CPB_EVENT_STOPPED);
    if times_reported(world, former, begun, HOST_LOST) == 0 || stopped > 0 {
        return Ok(Vec::new());
    }
    let mark = world.mark();
    let call = world.start_session(new_host)?;
    step_ok(world, test, "api.md 3.1, 4.3", call)?;
    let _ = confirm_first(world, former, 0)?;
    Ok(sent_kinds(world, former, mark))
}

/// The former host, whom the group state of the new host does not name, learns that it is no longer the
/// host and deletes the records it kept as host; the power fails at each write and deletion in turn, those
/// left being lost or done with the core never told. Started again in the middle of the deletion, it sends
/// nothing, deletes the records that are left and stops as removed; before it, it learns the same again,
/// in the next session of the new host at the latest (format 7.6).
/// Nothing of a host stays with it, and nothing shows it as a host without a group state, whose application would
/// start no session (api.md 5.3). Between `CPB_EVENT_HOST_LOST` and `CPB_EVENT_STOPPED` it answers no
/// announcement either (format 11.6, C.3; api.md 5.2, 7.4).
///
/// Requirement: R-084
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_former_host_ends_the_deletion_of_its_records_after_a_power_loss() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_former_host_ends_the_deletion_of_its_records_after_a_power_loss";
    let mut failed = Vec::new();
    let mut in_the_middle: usize = 0;
    for left in [AfterPowerLoss::Old, AfterPowerLoss::New] {
        for count in 0..MOST_WRITES {
            let mut world = World::new(SEED);
            let mut group = group_with_members(&mut world, TEST, life_cycle_suite(), TWO_MEMBERS)?;
            let (former, new_host) = (group.host.device, member_at(&group, 0)?);
            let copy = last_group_copy(&world, &group)?;
            lose_the_host(&mut world, TEST, &group, (Lost::InTheEpochBefore, Approved::Nothing))?;
            move_host_with_copy(&mut world, TEST, &mut group, &new_host, FormerHost::Removed, &copy)?;
            settle_network(&mut world, TEST)?;
            world.isolated.clear();
            let kept_as_host = records_of_a_host(&world, former);
            let begun = world.mark();
            world.store_policy.hold = true;
            let call = world.start_session(former)?;
            step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
            if !confirm_first(&mut world, former, count)? {
                break;
            }
            let answered = answers_once_it_lost_the_host(&mut world, TEST, (former, new_host.device), begun)?;
            world.lose_power_choosing(former, |_| left)?;
            world.store_policy.hold = false;
            let remaining = records_of_a_host(&world, former);
            let is_deleting = remaining.len() < kept_as_host.len();
            in_the_middle = in_the_middle.saturating_add(usize::from(is_deleting && !remaining.is_empty()));
            let mark = world.mark();
            confirm_the_others(&mut world, former)?;
            // An application starts no session where the snapshot shows a host without a group state (api.md 3.1).
            let _ = world.prepare_device(former, Start::default())?;
            let shown = state_of(&mut world, former)?.role;
            let _ = world.start_session(former)?;
            settle_network(&mut world, TEST)?;
            let sent = sent_kinds(&world, former, mark);
            if !is_deleting && state_of(&mut world, former)?.role != cpb_role::CPB_ROLE_STOPPED {
                tell_of_the_removal_again(&mut world, TEST, former)?;
            }
            let after = state_of(&mut world, former)?;
            let still_kept = records_of_a_host(&world, former);
            let expected = "a former host the new group state does not name, whose power failed while it deleted the \
                            records of a host, is started again: before its session the snapshot is that of a device \
                            outside a group; it sends nothing if the deletion had begun, and ends stopped with CPB_STOP_REMOVED, without a record of a host; before the power loss it sent \
                            nothing more once it reported CPB_EVENT_HOST_LOST";
            let observed = format!(
                "{count} writes confirmed, the rest {left:?}: records of a host {kept_as_host:?}, at the power loss \
                 {remaining:?}, in the end {still_kept:?}; role before the session {shown:?}; sent once it lost the host {answered:?}, after the start \
                 {sent:?}; role {:?}, stop reason {:?}; CPB_EVENT_HOST_LOST {} times",
                after.role,
                after.stop_reason,
                times_reported(&world, former, begun, HOST_LOST)
            );
            let held = answered.is_empty()
                && shown == cpb_role::CPB_ROLE_OUTSIDE
                && (!is_deleting || sent.is_empty())
                && still_kept.is_empty()
                && after.role == cpb_role::CPB_ROLE_STOPPED
                && after.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED;
            let claim = required(TEST, &["R-084"], "format 11.6, C.3; api.md 3.1, 5.2, 5.3, 7.4", expected);
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    if in_the_middle == 0 {
        failed.push(String::from("the power never failed between two deletions"));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The former host is out of reach when another device becomes the host; its announcement, which comes
/// without a line, reaches the new host three times in one session: the new host sends it one
/// `HostLine`, before its addressed announcement, and one more in its next session (format 7.4).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_announcement_without_a_line_gets_one_host_line_a_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::an_announcement_without_a_line_gets_one_host_line_a_session";
    const REPEATED: usize = 2;
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
    let (former, new_host) = (group.host.clone(), member_at(&group, 0)?);
    // What reaches the new host still does: only the former host hears nothing.
    world.isolated.push(Participant::Device(former.device));
    move_host(&mut world, TEST, &mut group, &new_host, FormerHost::Stays)?;
    let mut told = Vec::new();
    let mut in_order = true;
    for _ in 0..REPEATED {
        let mark = world.mark();
        begin_session(&mut world, TEST, former.device)?;
        let announcement = world
            .sent_since(Participant::Device(former.device), mark)
            .into_iter()
            .find(|envelope| message_kind(&envelope.bytes) == Some(SESSION_ANNOUNCEMENT))
            .cloned()
            .ok_or("the former host announced no session")?;
        for _ in 0..REPEATED {
            let to_the_host = Participant::Device(new_host.device);
            let _ = world.inject(to_the_host, &announcement.from_address, announcement.bytes.clone())?;
            settle_network(&mut world, TEST)?;
        }
        let first = |kind| sent_to(&world, new_host.device, mark, kind, &former.reference).first().map(|sent| sent.id);
        in_order &= matches!((first(HOST_LINE), first(ADDRESSED_ANNOUNCEMENT)), (Some(line), Some(own)) if line < own);
        told.push(sent_to(&world, new_host.device, mark, HOST_LINE, &former.reference).len());
    }
    let expected = "the host sends a group member whose announcement comes without a line one HostLine for each session \
                    of it, however often the announcement comes, before it answers the announcement";
    let observed = format!("HostLine messages in each session {told:?}, each before the answer {in_order}");
    let held = told == [1, 1] && in_order;
    let claim = required(TEST, &[], "format 7.4", expected);
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &if held { Vec::new() } else { vec![observed] })
}

/// The group owner updates the owner key and approves the first group state of the new epoch without a
/// group member that is out of reach, from before the update or from after it. In its next session the
/// member learns that it is removed (format 7.6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_removed_by_the_first_group_state_of_an_epoch_learns_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_member_removed_by_the_first_group_state_of_an_epoch_learns_it";
    let mut failed = Vec::new();
    for heard_the_update in [false, true] {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, life_cycle_suite(), TWO_MEMBERS)?;
        let removed = member_at(&group, 0)?;
        let participant = Participant::Device(removed.device);
        if !heard_the_update {
            world.isolated.push(participant);
        }
        update_owner_key(&mut world, TEST, &group)?;
        world.isolated = vec![participant];
        remove_member(&mut world, TEST, &mut group, &removed)?;
        world.isolated.clear();
        let before = state_of(&mut world, removed.device)?;
        let mark = world.mark();
        begin_session(&mut world, TEST, removed.device)?;
        let after = state_of(&mut world, removed.device)?;
        let expected = "a group member that the first group state of a new epoch does not name stops with \
                        CPB_STOP_REMOVED once it announces a session, whether it heard of the owner key update or not";
        let observed = format!(
            "heard of the owner key update {heard_the_update}, epoch {}: then role {:?}, stop reason {:?}; events: {}",
            before.epoch,
            after.role,
            after.stop_reason,
            event_kinds(&world, participant, mark)
        );
        let held = before.role == cpb_role::CPB_ROLE_MEMBER
            && after.role == cpb_role::CPB_ROLE_STOPPED
            && after.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED;
        let claim = required(TEST, &[], "format 7.4, 7.6", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host moves to a new epoch while a group member is out of reach, and begins a session: it announces
/// one session, over the Group of its own epoch, and none over the Group it left. The group member, which
/// holds no Group of that epoch, discards the announcement, naming `CPB_CHECK_EPOCH`. To the
/// announcement of the group member the host answers with one of the group member's epoch, and brings it
/// to its own (format 7.1).
///
/// Requirement: R-086
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_announces_its_session_in_its_own_epoch_alone() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/former_hosts.rs::a_host_announces_its_session_in_its_own_epoch_alone";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
    let (host, member) = (group.host.device, member_at(&group, 0)?);
    let left = state_of(&mut world, member.device)?.epoch;
    world.isolated.push(Participant::Device(member.device));
    update_owner_key(&mut world, TEST, &group)?;
    rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
    let mark = world.mark();
    begin_session(&mut world, TEST, host)?;
    world.isolated.clear();
    let mut announced: Vec<Vec<u8>> = world
        .sent_since(Participant::Device(host), mark)
        .iter()
        .filter(|envelope| envelope.destination == Destination::AllDevices)
        .filter_map(|envelope| session_announcement(&envelope.bytes).map(<[u8]>::to_vec))
        .collect();
    announced.dedup();
    let epochs: Vec<Option<u16>> = announced.iter().map(|bytes| announced_epoch(bytes)).collect();
    let mut failed = Vec::new();
    let expected = "a host that begins a session announces it once, over the Group of the epoch it holds, and sends no \
                    announcement over a Group of an earlier epoch it serves";
    let own = left.saturating_add(1);
    let observed = format!("epoch of the host {own}; epochs of its announcements to all devices {epochs:?}");
    let claim = required(TEST, &[], "format 7.1", expected);
    if record(&world, claim, &observed, epochs == [Some(own)])? == Outcome::Failed {
        failed.push(observed);
    }
    if let Some(bytes) = announced.first() {
        let expected = "a group member of the epoch before discards the host's session announcement of a later epoch: \
                        CPB_STATUS_DISCARDED, the log names CPB_CHECK_EPOCH, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-086"], "format 7.1; api.md A.5", expected);
        let address = world.devices.get(host).ok_or("no such device")?.address.clone();
        let check = cpb_check::CPB_CHECK_EPOCH;
        if !discards_naming(&mut world, claim, member.device, &address, bytes.clone(), check)? {
            failed.push(expected.to_owned());
        }
    }
    let mark = world.mark();
    begin_session(&mut world, TEST, member.device)?;
    let answers: Vec<Option<u16>> = sent_to(&world, host, mark, ADDRESSED_ANNOUNCEMENT, &member.reference)
        .iter()
        .map(|envelope| announced_epoch(&envelope.bytes))
        .collect();
    let after = state_of(&mut world, member.device)?;
    let expected = "the host answers the announcement of a group member of an earlier epoch with an addressed session \
                    announcement of that epoch, and the group member then reaches the host's epoch, ready";
    let observed = format!(
        "epochs of the host's answers {answers:?}; the group member of epoch {left} is then in epoch {}, ready {}",
        after.epoch, after.ready
    );
    let held = answers.first() == Some(&Some(left)) && after.epoch == own && after.ready;
    let claim = required(TEST, &[], "format 7.1, 7.2, 9.7", expected);
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group with one core group member and a captured one, whose key is copied: the evidence of it, which
/// no device holds yet though each holds that session.
struct CopiedKey {
    world: World,
    captured: Captured,
    group: Group,
    copied: CapturedDevice,
    evidence: Vec<u8>,
}

fn group_with_a_copied_key(test: &str) -> Result<CopiedKey, Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let mut group = group_with_members(&mut world, test, life_cycle_suite(), ONE_MEMBER)?;
    let copied = join(&mut world, test, &captured, &mut group, "copied member")?;
    begin_member_sessions(&mut world, test, &group)?;
    captured.command(&mut world, &copied, "start_session", [])?;
    settle_network(&mut world, test)?;
    let evidence = bytes_of(&captured.command(&mut world, &copied, "evidence", [])?, "bytes")?;
    Ok(CopiedKey { world, captured, group, copied, evidence })
}

/// Gives `device` the evidence; what it sends of it is lost.
fn learns_alone(test: &str, scene: &mut CopiedKey, device: usize) -> Result<(), Failure> {
    let CopiedKey { world, copied, evidence, .. } = scene;
    let mark = world.mark();
    let _ = world.inject(Participant::Device(device), &copied.address, evidence.clone())?;
    let _ = world.take_in_flight();
    let times = times_reported(world, device, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
    let expected = "a device takes evidence that the key of a device whose session it holds is copied: \
                    CPB_EVENT_COPIED_KEY_EVIDENCE";
    step(world, test, "format 7.3", expected, &format!("reported {times} times"), times == 1)
}

/// Checks that `holder` sent the evidence once since `mark` to `host`, which took it, keeps only the
/// key reference, and sends it no more in its next session.
fn passed_on_once(
    test: &str,
    world: &mut World,
    (holder, host): (&Member, &Member),
    mark: usize,
    who: &str,
) -> Result<Option<String>, Failure> {
    let sent = sent_to(world, holder.device, mark, EVIDENCE, &host.reference).len();
    let taken = times_reported(world, host.device, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
    let kept = [EVIDENCE_RECORD, REFERENCE_RECORD].map(|kind| holds_record(world, holder.device, kind));
    let later = world.mark();
    begin_session(world, test, holder.device)?;
    let again = sent_to(world, holder.device, later, EVIDENCE, &host.reference).len();
    let expected = format!(
        "{who} sends the evidence of a copied key it has not passed on to the host once it takes an announcement of \
         it, once; the host reports CPB_EVENT_COPIED_KEY_EVIDENCE; the group member then keeps the key reference and \
         not the evidence, and does not send it again in its next session"
    );
    let observed = format!(
        "{who}: evidence sent to the host {sent} times, taken {taken}; (evidence, reference) kept {kept:?}; sent in the \
         next session {again} times"
    );
    let held = sent == 1 && taken == 1 && kept == [false, true] && again == 0;
    let claim = required(test, &[], "format 7.3, 11.6, C.3", &expected);
    Ok((record(world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// Evidence of a copied key that its holder has not passed on reaches the host: from a group member whose
/// power failed once the evidence was stored and before it sent it, in its next session; and from a former
/// host, which held it as the host, once it takes an announcement of the new host (format 7.3, 11.6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn evidence_not_passed_on_goes_to_the_host_there_is() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/former_hosts.rs::evidence_not_passed_on_goes_to_the_host_there_is";
    let mut failed = Vec::new();

    let mut scene = group_with_a_copied_key(TEST)?;
    let (host, member) = (scene.group.host.clone(), member_at(&scene.group, 0)?);
    let world = &mut scene.world;
    world.store_policy.hold = true;
    let _ = world.inject(Participant::Device(member.device), &scene.copied.address, scene.evidence.clone())?;
    world.lose_power_choosing(member.device, |_| AfterPowerLoss::New)?;
    world.store_policy.hold = false;
    let _ = world.take_in_flight();
    let kept = holds_record(world, member.device, EVIDENCE_RECORD);
    let expected = "a group member stores the evidence of a copied key before it sends it";
    step(world, TEST, "format 7.3, C.1; api.md 5.2", expected, &format!("evidence stored {kept}"), kept)?;
    let mark = world.mark();
    let call = world.start_device(member.device, Start::default())?;
    step_ok(world, TEST, "api.md 3.1", call)?;
    settle_network(world, TEST)?;
    failed.extend(passed_on_once(TEST, world, (&member, &host), mark, "a group member after a restart")?);

    let mut scene = group_with_a_copied_key(TEST)?;
    let (former, new_host) = (scene.group.host.clone(), member_at(&scene.group, 0)?);
    learns_alone(TEST, &mut scene, former.device)?;
    let mark = scene.world.mark();
    move_host(&mut scene.world, TEST, &mut scene.group, &new_host, FormerHost::Stays)?;
    failed.extend(passed_on_once(TEST, &mut scene.world, (&former, &new_host), mark, "a former host")?);
    fail_if_any(TEST, SEED, &failed)
}

/// The message with which a device comes to the host to be bootstrapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Comes {
    NewDevice,
    ShortCode,
}

/// The ways a device comes to the host in a run whose cipher suite may have no short code.
fn ways_to_come() -> impl Iterator<Item = Comes> {
    let short_codes = short_code_suites().contains(&life_cycle_suite());
    [Comes::NewDevice, Comes::ShortCode].into_iter().filter(move |comes| short_codes || *comes != Comes::ShortCode)
}

/// A bootstrapping code `host` issues, or the digits of a short one typed on it.
fn code_on_host(world: &mut World, test: &str, host: usize, comes: Comes) -> Result<Vec<u8>, Failure> {
    if comes == Comes::ShortCode {
        let length = usize::try_from(short_code_digits(life_cycle_suite())).map_err(|error| error.to_string())?;
        let digits = short_code_of(length);
        let (call, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
        step_ok(world, test, "api.md 7.3, format 8.6", call)?;
        return Ok(digits.into_bytes());
    }
    let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    step_ok(world, test, "api.md 7.2, format 8.1", call)?;
    Ok(issued.code)
}

/// The first message of the captured `device` with `code`, given back in place of being delivered.
fn announced_with(
    world: &mut World,
    captured: &Captured,
    device: &CapturedDevice,
    (comes, code): (Comes, &[u8]),
) -> Result<Vec<u8>, Failure> {
    let (command, field, kind) = match comes {
        Comes::NewDevice => ("accept_code", "code", cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT),
        Comes::ShortCode => ("announce_short_code", "digits", cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT),
    };
    let fields = [(field, json::hex(code)), ("proposed_name", json::hex(b"comes again"))];
    let (_, sent) = captured.quietly(world, device, command, fields)?;
    sent.into_iter()
        .find(|bytes| message_kind(bytes) == Some(kind))
        .ok_or_else(|| Failure::from(format!("the captured device sent no {kind:?}")))
}

/// A host that keeps a key as copied, by the evidence or, having been a group member when it learned of it,
/// by the key reference alone, bootstraps no device with that key, also once its group state names the key
/// no more: it discards the first announcement of the device with a bootstrapping code or a short one, naming
/// `CPB_CHECK_COPIED_KEY`, and holds no admission request (format 7.3, 8.2, 8.6).
///
/// Requirement: R-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_bootstraps_no_device_whose_key_is_copied() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/former_hosts.rs::a_host_bootstraps_no_device_whose_key_is_copied";
    let mut failed = Vec::new();
    for (comes, by_reference) in ways_to_come().flat_map(|comes| [(comes, false), (comes, true)]) {
        let mut scene = group_with_a_copied_key(TEST)?;
        let member = member_at(&scene.group, 0)?;
        if by_reference {
            learns_alone(TEST, &mut scene, member.device)?;
            move_host(&mut scene.world, TEST, &mut scene.group, &member, FormerHost::Stays)?;
            settle_network(&mut scene.world, TEST)?;
        } else {
            let host = scene.group.host.device;
            learns_alone(TEST, &mut scene, host)?;
        }
        let host = scene.group.host.device;
        let world = &mut scene.world;
        approve(world, TEST, &scene.group, &[Change::Remove(&scene.copied.reference)])?;
        let code = code_on_host(world, TEST, host, comes)?;
        let announcement = announced_with(world, &scene.captured, &scene.copied, (comes, &code))?;
        let expected = "a host that keeps a key as copied discards the announcement with which a device with that key \
                        comes to be bootstrapped: CPB_STATUS_DISCARDED, the log names CPB_CHECK_COPIED_KEY, nothing \
                        sent, stored or reported";
        let claim = discard_claim(TEST, &["R-043"], "format 7.3, 8.2, 8.6; goal 8; api.md A.5", expected);
        let check = cpb_check::CPB_CHECK_COPIED_KEY;
        let discarded = discards_naming(world, claim, host, &scene.copied.address, announcement, check)?;
        let requests = world.admission_requests(host)?.1.len();
        if !discarded || requests != 0 {
            failed.push(format!(
                "{comes:?}, key kept by its reference alone {by_reference}: discarded {discarded}, admission requests \
                 {requests}"
            ));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host does not answer the first announcement, with a bootstrapping code or a short one, of a device whose
/// key its group state names: it discards it and holds no admission request. The code stays open: the host
/// answers another device that comes with it (format 8.2, 8.6, C.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_answers_no_new_device_whose_key_its_group_state_names() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_host_answers_no_new_device_whose_key_its_group_state_names";
    let mut failed = Vec::new();
    for comes in ways_to_come() {
        // The host has not seen the evidence: to it the captured device is a group member as any other.
        let CopiedKey { mut world, captured, group, copied: member, .. } = group_with_a_copied_key(TEST)?;
        let host = group.host.device;
        let code = code_on_host(&mut world, TEST, host, comes)?;
        let announcement = announced_with(&mut world, &captured, &member, (comes, &code))?;
        let expected = "a host discards the first announcement of a device whose key its group state names: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 8.2, 8.6, C.3", expected);
        let discarded = discards(&mut world, claim, host, &member.address, announcement)?;
        let requests = world.admission_requests(host)?.1.len();
        let other = captured.add(&mut world, "device not in the group", life_cycle_suite())?;
        let announcement = announced_with(&mut world, &captured, &other, (comes, &code))?;
        let mark = world.mark();
        let _ = world.inject(Participant::Device(host), &other.address, announcement)?;
        let answer = match comes {
            Comes::NewDevice => cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT,
            Comes::ShortCode => cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT,
        };
        let is_open = sent_kinds(&world, host, mark).contains(&answer);
        let observed = format!("{comes:?}: admission requests {requests}, another device answered {is_open}");
        let expected = "the host holds no admission request of that device, and its code stays open: it answers a \
                        device whose key its group state does not name";
        let claim = required(TEST, &[], "format 8.1, 8.2, 8.5, 8.6", expected);
        let held = requests == 0 && is_open;
        if record(&world, claim, &observed, held)? == Outcome::Failed || !discarded {
            failed.push(format!("{observed}, discarded {discarded}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host that answered a device twice, for two codes, and learned after the device had joined with one of
/// them that its key is copied, does not bootstrap it with the other: it takes no bootstrap device
/// announcement of a key it keeps as copied, sends no bootstrap packet and holds no admission request
/// (format 7.3, 8.4). A host may drop the other exchange before that, or answer one announcement alone.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_ends_no_bootstrapping_with_a_key_it_learned_is_copied() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_host_ends_no_bootstrapping_with_a_key_it_learned_is_copied";
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let mut group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
    let copied = captured.add(&mut world, "device with two codes", group.suite)?;
    let host = group.host.device;
    let accept = |world: &mut World| -> Result<(), Failure> {
        let code = code_on_host(world, TEST, host, Comes::NewDevice)?;
        let fields = [("code", json::hex(&code)), ("proposed_name", json::hex(b"comes twice"))];
        captured.command(world, &copied, "accept_code", fields)?;
        Ok(())
    };
    accept(&mut world)?;
    let last_of_one_code = deliver_holding(&mut world, |envelope| {
        message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT)
    })?;
    let [announcement] = last_of_one_code.as_slice() else {
        return Err(Failure::from("the captured device sent no bootstrap device announcement for its first code"));
    };
    let mark = world.mark();
    accept(&mut world)?;
    settle_network(&mut world, TEST)?;
    let has_joined =
        reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
    let mut observed = "the host did not bootstrap the device with its second code".to_owned();
    let mut is_refused = true;
    if has_joined {
        approve_held_devices(&mut world, TEST, &mut group)?;
        let evidence = bytes_of(&captured.command(&mut world, &copied, "evidence", [])?, "bytes")?;
        let mut scene = CopiedKey { world, captured, group, copied, evidence };
        learns_alone(TEST, &mut scene, host)?;
        world = scene.world;
        let mark = world.mark();
        let call = world.inject(Participant::Device(host), &scene.copied.address, announcement.bytes.clone())?;
        let sent = sent_kinds(&world, host, mark);
        let requests = world.admission_requests(host)?.1.len();
        observed = format!("{:?}, sent {sent:?}, admission requests {requests}", call.status);
        is_refused = !sent.contains(&cpb_message_kind::CPB_MESSAGE_PACKET) && requests == 0;
    }
    let expected = "a host that learned that the key of a device is copied sends no bootstrap packet for a bootstrap \
                    device announcement of that key, which answers what the host sent before it learned, and holds no \
                    admission request";
    step(&world, TEST, "format 7.3, 8.4, 9.9", expected, &observed, is_refused)
}

/// A host holds no admission request of a key its group state names, also when the bootstrapping with that
/// key began before: a device whose admission request the host holds comes with another code, the group
/// owner approves the request, and only then the host is given the last message, or the last two, of the
/// other exchange. The bootstrap acknowledgment gives no admission request (format 8.5, 9.9, 11.3). A host
/// may drop the other exchange before that.
///
/// Requirement: F-042
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_holds_no_admission_request_of_a_key_its_group_state_names() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_host_holds_no_admission_request_of_a_key_its_group_state_names";
    // The first message of the device that comes after the group state: its bootstrap device announcement,
    // or the packet with its bootstrap acknowledgment.
    const LATE_MESSAGES: [cpb_message_kind; 2] =
        [cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT, cpb_message_kind::CPB_MESSAGE_PACKET];
    let mut failed = Vec::new();
    for late in LATE_MESSAGES {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
        let device = bootstrap_captured(&mut world, TEST, &captured, &group, "device with two codes")?;
        let host = group.host.device;
        let code = code_on_host(&mut world, TEST, host, Comes::NewDevice)?;
        let fields = [("code", json::hex(&code)), ("proposed_name", json::hex(b"comes twice"))];
        captured.command(&mut world, &device, "accept_code", fields)?;
        let sender = Participant::Captured(device.position);
        let held = deliver_holding(&mut world, |envelope| {
            envelope.from == sender && message_kind(&envelope.bytes) == Some(late)
        })?;
        approve_held_devices(&mut world, TEST, &mut group)?;
        let mark = world.mark();
        for envelope in &held {
            let _ = world.inject(Participant::Device(host), &device.address, envelope.bytes.clone())?;
        }
        settle_network(&mut world, TEST)?;
        let requests = world.admission_requests(host)?.1.len();
        let is_reported =
            reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
        let observed = format!(
            "{late:?} given after the group state, {} messages: admission requests {requests}, reported {is_reported}",
            held.len()
        );
        let expected = "a host whose group state names a key holds no admission request of that key and reports no \
                        CPB_EVENT_ADMISSION_REQUEST_HELD, whatever is left of a bootstrapping with it that began before";
        let claim = required(TEST, &[], "format 8.5, 9.9, 11.3", expected);
        if record(&world, claim, &observed, requests == 0 && !is_reported)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The new host is lost before the former one learned of it, and the former host goes on as the host of
/// its epoch: nobody has shown it another. Then the group owner makes it the host again with the group copy
/// of the new host: it cannot take a copy while it is the host, and learns from the `HostLine` alone.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_former_host_becomes_the_host_again_with_a_later_group_copy() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_former_host_becomes_the_host_again_with_a_later_group_copy";
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, TEST, life_cycle_suite(), TWO_MEMBERS)?;
    let (first, second) = (group.host.clone(), member_at(&group, 0)?);
    move_host(&mut world, TEST, &mut group, &second, FormerHost::Stays)?;
    let mark = world.mark();
    let first = group.members.iter().find(|member| member.reference == first.reference).cloned().ok_or("no line")?;
    move_host(&mut world, TEST, &mut group, &first, FormerHost::Stays)?;
    let states = [first.device, second.device, member_at(&group, 0)?.device].map(|device| state_of(&mut world, device));
    let mut seen = Vec::new();
    for state in states {
        let state = state?;
        seen.push((state.role, state.ready, state.epoch, state.group_state_number));
    }
    let taken = group_states_taken(&world, first.device, mark).len();
    let lost = times_reported(&world, second.device, mark, HOST_LOST);
    let expected = "a former host that is a group member becomes the host again with the group copy of the host after \
                    it, two epochs on, which reports CPB_EVENT_HOST_LOST once and is a group member; all are ready";
    let (host, others) = seen.split_first().ok_or("no device")?;
    let held = host.0 == cpb_role::CPB_ROLE_HOST
        && host.1
        && taken == 1
        && lost == 1
        && others
            .iter()
            .all(|other| other.0 == cpb_role::CPB_ROLE_MEMBER && other.1 && (other.2, other.3) == (host.2, host.3));
    let observed = format!("(role, ready, epoch, group state) {seen:?}; group states taken {taken}, host lost {lost}");
    let claim = required(TEST, &[], "format 11.6, 13.3", expected);
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &if held { Vec::new() } else { vec![observed] })
}

/// The device `device` as a group state that adds it names it, under the display name `name`.
fn line_of(world: &mut World, device: usize, name: &[u8]) -> Result<Member, Failure> {
    let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
    Ok(Member { device, key, reference, line: 0, name: name.to_vec() })
}

/// A bootstrapped device was shown the host of the group state its host holds. Anyone brings it the
/// `HostLine` of a later group state of that epoch, approved by the group owner, that names the device and
/// another group member as host: the device discards it. The one of that number that names the host it was
/// shown it takes, and is a group member (format 6.1, 7.4, 9.9).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_takes_no_other_host_than_the_one_it_was_shown() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_new_device_takes_no_other_host_than_the_one_it_was_shown";
    const NEW_DEVICE_NAME: &[u8] = b"new device";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let other = member_at(&group, 0)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, NEW_DEVICE_NAME)?;
        let bearer = captured.add_detached(&mut world, "bearer", suite)?;
        let named = line_of(&mut world, device, NEW_DEVICE_NAME)?;
        let later = state_of(&mut world, other.device)?.group_state_number.saturating_add(1);
        let state = captured.full_group_state(&mut world, &owner, &[&other, &group.host, &named], later)?;
        let line = captured.host_line_of(&mut world, &bearer, &state, &named.reference, &[])?;
        let expected = "a bootstrapped device discards a HostLine of a later group state of the epoch it was shown \
                        that names it and another host: CPB_STATUS_DISCARDED, the log names \
                        CPB_CHECK_OTHER_HOST_IN_EPOCH, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-084"], "format 6.1, 7.4, 9.9; api.md A.5", expected);
        let check = cpb_check::CPB_CHECK_OTHER_HOST_IN_EPOCH;
        if !discards_naming(&mut world, claim, device, &bearer.address, line, check)? {
            failed.push(format!("{suite:?}: the new device took another host in the epoch it was shown"));
        }
        let state = captured.full_group_state(&mut world, &owner, &[&group.host, &other, &named], later)?;
        let line = captured.host_line_of(&mut world, &bearer, &state, &named.reference, &[])?;
        let _ = world.inject(Participant::Device(device), &bearer.address, line)?;
        let taken = state_of(&mut world, device)?;
        let claim = required(
            TEST,
            &[],
            "format 7.4, C.3",
            "a bootstrapped device takes the HostLine of a later group state of that epoch that names it and the \
             host it was shown: it is a group member",
        );
        let observed = format!("group state {later}: holds {}, role {:?}", taken.group_state_number, taken.role);
        let held = taken.group_state_number == later && taken.role == cpb_role::CPB_ROLE_MEMBER;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner updated the owner key and approved a first group state of the new epoch that names a group
/// member as host, but neither on that group member. Anyone brings it the `HostLine` with the update: the
/// group member discards the whole of it and stays a group member of its epoch, since it becomes the host only
/// by an approval on it (format 7.4, 11.3, 11.6). The one with the same update that names its host it takes.
///
/// Requirement: R-032
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_does_not_become_the_host_by_a_host_line() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/former_hosts.rs::a_member_does_not_become_the_host_by_a_host_line";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let member = member_at(&group, 0)?;
        let bearer = captured.add_detached(&mut world, "bearer", suite)?;
        let held = state_of(&mut world, device)?;
        let update = captured.owner_message(&owner, "owner_key_update", [("advance", Value::Bool(true))])?;
        let first = CPB_FIRST_GROUP_STATE_NUMBER;
        let state = captured.full_group_state(&mut world, &owner, &[&member, &group.host], first)?;
        let line = captured.host_line_of(&mut world, &bearer, &state, &member.reference, &[&update])?;
        let expected = "a group member discards a HostLine, with the owner key update before it, whose group state \
                        names the group member itself as host: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-032"], "format 7.4, 11.3, 11.6", expected);
        if !discards(&mut world, claim, device, &bearer.address, line)? {
            failed.push(format!("R-032 {suite:?}: a group member took a HostLine that names it as host"));
        }
        let state = captured.full_group_state(&mut world, &owner, &[&group.host, &member], first)?;
        let line = captured.host_line_of(&mut world, &bearer, &state, &member.reference, &[&update])?;
        let _ = world.inject(Participant::Device(device), &bearer.address, line)?;
        let taken = state_of(&mut world, device)?;
        let claim = required(
            TEST,
            &["R-032"],
            "format 7.4",
            "the group member takes the HostLine with the same owner key update whose group state names the host it \
             had: it is a group member of the next epoch",
        );
        let observed = format!(
            "epoch {} then {}; group state {}, role {:?}",
            held.epoch, taken.epoch, taken.group_state_number, taken.role
        );
        let is_member = taken.epoch == held.epoch.saturating_add(1)
            && taken.group_state_number == first
            && taken.role == cpb_role::CPB_ROLE_MEMBER;
        if record(&world, claim, &observed, is_member)? == Outcome::Failed {
            failed.push(format!("R-032 {suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Whether the group member `member` is ready, with what it shows of its group state for a result line.
fn readiness(world: &mut World, member: &Member, mark: usize) -> Result<(bool, String), Failure> {
    let state = state_of(world, member.device)?;
    let participant = Participant::Device(member.device);
    let became_ready = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_READY);
    let shown = format!(
        "role {:?}, ready {}, epoch {}, epoch of the group state {:?}, group state {}, host number {}; events: {}",
        state.role,
        state.ready,
        state.epoch,
        epoch_of_group_state(world, member.device),
        state.group_state_number,
        state.host_number,
        event_kinds(world, participant, mark)
    );
    Ok((state.ready || became_ready, shown))
}

/// The group owner moves the group to another host in a new epoch, and a group member takes the owner key
/// update alone: it still holds the group state that names the former host, and makes a pipe with a session
/// of that device in the new epoch. The attacker who holds the former host passes on in that pipe a group
/// state update packet with the group state of the new epoch, the line of the new host and the certificate the
/// new host signed. The group member takes no group state certificate from it, for the session is none of the
/// host the certificate names: it is not ready. It is ready once the new host itself sends its certificate to
/// its session (format 9.6, 9.7, 11.6).
///
/// Requirement: R-055
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_takes_no_certificate_of_the_new_host_from_the_former_one() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/former_hosts.rs::a_member_takes_no_certificate_of_the_new_host_from_the_former_one";
    const SECTION: &str = "format 9.6, 9.7, 11.6";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, former) = captured_host_with_members(&mut world, TEST, &captured, suite, ONE_MEMBER)?;
        let new_host = join_captured_host(&mut world, TEST, &captured, &mut group, &former, "new host")?;
        let member = member_at(&group, 0)?;
        let before = state_of(&mut world, member.device)?;
        move_host_to_captured_in_flight(&mut world, &mut group, &new_host, FormerHost::Stays)?;
        // The new host is out of reach: what it sent the group members is lost.
        let _ = world.take_in_flight();
        world.isolated.push(Participant::Captured(new_host.position));
        let update = captured.updates_kept_by(&mut world, &new_host)?.pop().ok_or("the new host keeps no update")?;
        captured.set(&mut world, &former, "send_certificates", Value::Bool(false))?;
        captured.command(&mut world, &former, "pass_epoch", [("update", json::hex(&update))])?;
        let _ = world.inject(Participant::Device(member.device), &former.address, update)?;
        settle_network(&mut world, TEST)?;
        let paired = holds_pipe_with(&mut world, &captured, &former, &member.reference)?;
        let held = state_of(&mut world, member.device)?;
        let next_epoch = before.epoch.saturating_add(1);
        step(
            &world,
            TEST,
            "format 6.5, 7.2, 7.5",
            "a group member that took the owner key update alone is in the next epoch with the group state it held, not \
             ready, and makes a pipe with the host that group state names",
            &format!(
                "epoch {} then {}, group state {} then {}, ready {}; pipe {paired}",
                before.epoch, held.epoch, before.group_state_number, held.group_state_number, held.ready
            ),
            paired && held.epoch == next_epoch && held.group_state_number == before.group_state_number && !held.ready,
        )?;

        let changes = json::object([
            ("group_state_number", Value::Number(i128::from(held.group_state_number))),
            ("owner_key_updates", Value::Array(Vec::new())),
        ]);
        let content = Content::honest("GroupStateUpdatePacketContent", changes).made_by(&new_host);
        let packet = sealed(&mut world, &captured, &former, &member.reference, content)?;
        let mark = world.mark();
        let _ = world.inject(Participant::Device(member.device), &former.address, packet)?;
        settle_network(&mut world, TEST)?;
        let (ready, observed) = readiness(&mut world, &member, mark)?;
        let expected = "a group member takes no group state certificate from a group state update packet that a session \
                        of the former host passes on, though the certificate is that of the new host: it is not ready \
                        and reports no CPB_EVENT_READY";
        let claim = required(TEST, &["R-055"], SECTION, expected);
        if record(&world, claim, &observed, !ready)? == Outcome::Failed {
            failed.push(format!("{suite:?}: from the former host: {observed}"));
        }

        world.isolated = vec![Participant::Captured(former.position)];
        let mark = world.mark();
        begin_session(&mut world, TEST, member.device)?;
        let (ready, observed) = readiness(&mut world, &member, mark)?;
        let after = state_of(&mut world, member.device)?;
        let expected = "once the new host is in reach, a group member that begins a session holds the first group state \
                        of the new epoch and takes the certificate the new host sends to that session: it is ready";
        let is_brought = ready
            && after.role == cpb_role::CPB_ROLE_MEMBER
            && after.epoch == next_epoch
            && after.group_state_number == CPB_FIRST_GROUP_STATE_NUMBER
            && epoch_of_group_state(&world, member.device) == Some(next_epoch);
        if record(&world, required(TEST, &[], SECTION, expected), &observed, is_brought)? == Outcome::Failed {
            failed.push(format!("{suite:?}: from the new host: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
