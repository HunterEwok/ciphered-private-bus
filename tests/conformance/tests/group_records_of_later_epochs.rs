// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The record of the Group (`CPB_RECORD_GROUP`) that waits or is not written while the device goes on (api.md 5.2).
//! A group member that takes a still later epoch asks only for the record of that epoch from then on, and a former
//! host keeps the records of a host until the record of the group it is a member of now is written (format 11.6).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::restart;
use cpb_conformance::group::{Group, Member, group_with_members, settle_network, state_of, step, step_ok};
use cpb_conformance::manage::{
    Change, FormerHost, approve, last_group_copy, move_host_with_copy, update_owner_key_in_flight,
};
use cpb_conformance::observe::required;
use cpb_conformance::runs::member_at;
use cpb_conformance::states::message_kind;
use cpb_conformance::waiting::come_to_rest;
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::world::{Happening, RecordMark};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_message_kind, cpb_record_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4C41_5445_5245_504F;
/// The group members beside the host.
const MEMBERS: usize = 2;
/// The name of the group in the group state of each later epoch.
const LATER_NAME: &[u8] = b"in a later epoch";
const GROUP: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP;

/// What becomes of the record of the first of the two later epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trouble {
    /// Its write fails, and so does every other write of that record.
    Fails,
    /// The application does not confirm it.
    Waits,
}

/// How the group member learns of the second later epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Comes {
    /// By the owner key update, on its own.
    Update,
    /// By the `HostLine` that the host sends it in the next session, with the group state of that epoch.
    HostLine,
}

const CASES: [(Trouble, Comes); 4] = [
    (Trouble::Fails, Comes::Update),
    (Trouble::Fails, Comes::HostLine),
    (Trouble::Waits, Comes::Update),
    (Trouble::Waits, Comes::HostLine),
];

/// The group owner updates the owner key on the host and approves the first group state of the epoch.
fn begin_epoch(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    update_owner_key_in_flight(world, test, group)?;
    settle_network(world, test)?;
    approve(world, test, group, &[Change::GroupName(LATER_NAME)])
}

/// Where in the history `device` took each message that brings an epoch, since `mark`.
fn epochs_taken(world: &World, device: usize, mark: usize) -> Vec<usize> {
    let brings_an_epoch = |id: u64| {
        let sent = world.seen.iter().find(|envelope| envelope.id == id);
        let kind = sent.and_then(|envelope| message_kind(&envelope.bytes));
        matches!(kind, Some(cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE | cpb_message_kind::CPB_MESSAGE_HOST_LINE))
    };
    let is_taken = |happening: &Happening| {
        matches!(happening, Happening::Delivered { id, call }
            if call.status == cpb_status::CPB_STATUS_OK && brings_an_epoch(*id))
    };
    let of_the_device = |(_, entry): &(usize, &cpb_simulator::world::Entry)| {
        entry.participant == Participant::Device(device) && is_taken(&entry.happening)
    };
    world.history.iter().enumerate().skip(mark).filter(of_the_device).map(|(place, _)| place).collect()
}

/// The records of the Group that `device` asked to write since `mark`, each with its place in the history.
fn groups_asked(world: &World, device: usize, mark: usize) -> Vec<(usize, RecordMark)> {
    let entries = world.history.iter().enumerate().skip(mark);
    entries
        .filter(|(_, entry)| entry.participant == Participant::Device(device))
        .filter_map(|(place, entry)| match &entry.happening {
            Happening::StoreAsked { name, record: Some(record), .. } if name.kind == GROUP.0 => Some((place, *record)),
            _ => None,
        })
        .collect()
}

/// The group member takes the group state of the first later epoch, and the record of its Group meets `trouble`.
fn takes_the_first(
    world: &mut World,
    test: &str,
    group: &Group,
    member: &Member,
    trouble: Trouble,
) -> Result<(), Failure> {
    let participant = Participant::Device(member.device);
    world.isolated.push(participant);
    begin_epoch(world, test, group)?;
    world.isolated.clear();
    match trouble {
        Trouble::Fails => world.fails_at_write.push((member.device, GROUP)),
        Trouble::Waits => world.left_unconfirmed.push((member.device, GROUP)),
    }
    let call = world.start_session(member.device)?;
    step_ok(world, test, "api.md 3.1, 4.3", call)?;
    settle_network(world, test)
}

/// The group member takes the second later epoch, and storage works again after it; the device comes to rest.
fn takes_the_second(
    world: &mut World,
    test: &str,
    group: &Group,
    member: &Member,
    comes: Comes,
) -> Result<(), Failure> {
    let participant = Participant::Device(member.device);
    if comes == Comes::HostLine {
        world.isolated.push(participant);
        begin_epoch(world, test, group)?;
        world.isolated.clear();
        let call = world.start_session(member.device)?;
        step_ok(world, test, "api.md 3.1, 4.3", call)?;
    } else {
        update_owner_key_in_flight(world, test, group)?;
    }
    settle_network(world, test)?;
    world.fails_at_write.clear();
    world.left_unconfirmed.clear();
    come_to_rest(world, test, member.device)?;
    if comes == Comes::Update {
        approve(world, test, group, &[Change::GroupName(LATER_NAME)])?;
    }
    Ok(())
}

/// Whether `member` is a ready group member in the group state of the host; and what it shows.
fn follows(world: &mut World, group: &Group, member: &Member) -> Result<(String, bool), Failure> {
    let (seen, host) = (state_of(world, member.device)?, state_of(world, group.host.device)?);
    let held = seen.ready
        && seen.role == cpb_role::CPB_ROLE_MEMBER
        && (seen.epoch, seen.group_state_number) == (host.epoch, host.group_state_number);
    let observed = format!("{:?}, epoch {}, group state {}", seen.role, seen.epoch, seen.group_state_number);
    Ok((format!("{observed}, ready {}", seen.ready), held))
}

/// A group member takes two later epochs one after the other, and the record of the Group of the first fails or waits
/// when the second comes: from then on it asks for the record of the second alone, and it is in that epoch after a
/// restart too.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_record_of_an_epoch_left_behind_is_not_written() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_records_of_later_epochs.rs::the_record_of_an_epoch_left_behind_is_not_written";
    let mut failed = Vec::new();
    for case in CASES {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, life_cycle_suite(), MEMBERS)?;
        let member = member_at(&group, 0)?;
        let mark = world.mark();
        takes_the_first(&mut world, TEST, &group, &member, case.0)?;
        let first = groups_asked(&world, member.device, mark).first().map(|(_, record)| *record);
        let taken = epochs_taken(&world, member.device, mark).len();
        step(
            &world,
            TEST,
            "format 7.4, api.md 5.2",
            "a group member that takes the group state of a later epoch from a HostLine asks to write its Group",
            &format!("{case:?}: messages taken that bring an epoch {taken}, the record {first:?}"),
            taken == 1 && first.is_some(),
        )?;
        takes_the_second(&mut world, TEST, &group, &member, case.1)?;
        let second_taken = epochs_taken(&world, member.device, mark).get(1).copied().unwrap_or(usize::MAX);
        let asked = groups_asked(&world, member.device, second_taken);
        let last = asked.last().map(|(_, record)| *record);
        let is_the_last_alone =
            last.is_some() && last != first && asked.iter().all(|(_, record)| Some(*record) == last);
        let (now, follows_now) = follows(&mut world, &group, &member)?;
        restart(&mut world, TEST, member.device)?;
        let (then, follows_then) = follows(&mut world, &group, &member)?;
        let observed = format!(
            "{case:?}: the record of the first {first:?}, those asked for after the second came {asked:?}; {now}; after \
             a restart {then}"
        );
        let claim = required(
            TEST,
            &[],
            "format 6.5, 7.4, 13.3; api.md 5.2",
            "a group member that takes a later epoch while the record of the Group of an earlier one is not written asks \
             only for the record of the later one from then on, and is a ready group member of that epoch, after a \
             restart too",
        );
        if record(&world, claim, &observed, is_the_last_alone && follows_now && follows_then)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The records that a device keeps as host and deletes when it is the host no more (api.md A.3).
const RECORDS_OF_A_HOST: [cpb_record_kind; 4] = [
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
];

/// The deletions of records of a host that `device` asked for since `mark`.
fn deletions_asked(world: &World, device: usize, mark: usize) -> usize {
    let asked = world.stores_asked_since(Participant::Device(device), mark);
    let is_one = |(name, is_written): &&(cpb_simulator::storage::RecordName, bool)| {
        !is_written && RECORDS_OF_A_HOST.iter().any(|kind| kind.0 == name.kind)
    };
    asked.iter().filter(is_one).count()
}

/// The host was out of reach while another device became the host, and takes the group state of that one: the write
/// of the Group it is a member of now fails, and is asked for again and fails again. Until it is written the former
/// host deletes no record of a host, which it needs to start again; then it deletes them all.
///
/// Requirement: R-084
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_former_host_keeps_its_records_until_its_group_is_written() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_records_of_later_epochs.rs::\
                        a_former_host_keeps_its_records_until_its_group_is_written";
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, TEST, life_cycle_suite(), MEMBERS)?;
    let (former, new_host) = (group.host.clone(), member_at(&group, 0)?);
    let copy = last_group_copy(&world, &group)?;
    world.isolated.push(Participant::Device(former.device));
    move_host_with_copy(&mut world, TEST, &mut group, &new_host, FormerHost::Stays, &copy)?;
    settle_network(&mut world, TEST)?;
    world.isolated.clear();
    let mark = world.mark();
    world.fails_at_write.push((former.device, GROUP));
    let call = world.start_session(former.device)?;
    step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
    settle_network(&mut world, TEST)?;
    let call = world.tell_time(former.device, world.now)?;
    step_ok(&world, TEST, "api.md 4.2, 5.2", call)?;
    settle_network(&mut world, TEST)?;
    let failures = groups_asked(&world, former.device, mark).len();
    let deleted_before = deletions_asked(&world, former.device, mark);
    world.fails_at_write.clear();
    come_to_rest(&mut world, TEST, former.device)?;
    let deleted = deletions_asked(&world, former.device, mark);
    restart(&mut world, TEST, former.device)?;
    let (shown, is_a_member) = follows(&mut world, &group, &former)?;
    let observed = format!(
        "the write of the Group failed {failures} times, deletions of records of a host until then {deleted_before}, in \
         the end {deleted}; after a restart {shown}"
    );
    let claim = required(
        TEST,
        &["R-084"],
        "format 11.6; api.md 5.2, A.3",
        "a former host whose write of CPB_RECORD_GROUP fails asks for it again and for no deletion of a record of a \
         host; once it is written it deletes them, and is a ready group member after a restart",
    );
    let held = failures > 1 && deleted_before == 0 && deleted == RECORDS_OF_A_HOST.len() && is_a_member;
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        return Err(Failure::from(format!("{TEST}: {observed}")));
    }
    Ok(())
}
