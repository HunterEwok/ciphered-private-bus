// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the owner key update that the group owner makes on a device (format 11.4): what it
//! needs, the order of its records, what a host and its group members do in the epoch it begins, and
//! what the host keeps of the epochs before. Those of the group closure made on a device (format 6.6)
//! are here too.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Limits, MIN_KEPT_OWNER_KEY_UPDATES};
use super::events::{
    EVENT_KIND_EPOCH_CHANGED, EVENT_KIND_GROUP_CLOSED, EVENT_KIND_READY, EVENT_KIND_SESSION_STARTED,
    EVENT_KIND_UPDATE_UNAVAILABLE,
};
use super::log::KeyReference;
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason};
use super::session::{MILLISECONDS_PER_SECOND, SIGNING_KEY_RECOVERY};
use super::transmit::Destination;
use super::unit_behind::sent_by;
use super::unit_bootstrap_support::kind_of;
use super::unit_chain::host_line_with;
use super::unit_former_host::with_new_host;
use super::unit_group_support::{Bytes, TEST_EPOCH, TestGroup};
use super::unit_manage_support::*;
use super::unit_pipes::pipe_key;
use super::unit_pipes_support::*;
use super::unit_session_support::{START, Sent, poll_message};
use super::unit_state::{EARLIER, LATER, anyone, host_line_message};
use super::unit_support::*;
use crate::codec::{
    Announcement, AnyMessage, Element, FIRST_GROUP_STATE_NUMBER, Group, GroupCopy, KeyNotInGroup, LineIndex,
    MessageKind, Number, OWN_MINOR_VERSION, OwnerKeyUpdate, Reader,
};
use crate::status::Status;

/// The first epoch of the tests as the index of a record.
const FIRST_INDEX: u32 = 2;
/// The lines of the first member and of the host.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
const FORMER_HOST_LINE: LineIndex = LineIndex::of(2);
/// The epoch after it.
const NEXT_EPOCH: u16 = TEST_EPOCH + 1;
/// The records of an owner key update before the core takes it.
const UPDATE_RECORDS: [(RecordKind, u32, bool); 5] = [
    (RecordKind::ApprovedChange, 0, false),
    (RecordKind::GroupCopy, 0, false),
    (RecordKind::OwnerKeyUpdate, FIRST_INDEX, false),
    (RecordKind::RecoveryKeyProof, 0, false),
    (RecordKind::Group, 0, false),
];

#[test]
fn the_host_moves_the_group_to_the_next_epoch_and_stays_its_host() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    for node in &mut nodes {
        node.event_kinds();
    }
    update(&mut nodes[HOST], &keys, 0);
    for expected in UPDATE_RECORDS {
        assert_eq!(nodes[HOST].core.state().epoch, TEST_EPOCH);
        assert!(nodes[HOST].event_kinds().is_empty());
        assert_eq!(storages[HOST].store_next(&mut nodes[HOST].core), Some(expected));
    }
    let state = nodes[HOST].core.state();
    assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Host, NEXT_EPOCH, Some(EARLIER)));
    storages[HOST].store_all(&mut nodes[HOST]);
    assert_eq!(nodes[HOST].event_kinds(), [EVENT_KIND_EPOCH_CHANGED, EVENT_KIND_READY, EVENT_KIND_SESSION_STARTED]);
    assert!(!storages[HOST].has(RecordKind::ApprovedChange));

    // The copy ends with the update and has the proof of the Group it reaches.
    let copy = storages[HOST].copy.clone().unwrap();
    let copy = GroupCopy::read(&mut Reader::new(&copy), first_suite()).unwrap();
    let updates: Vec<_> = copy.owner_key_updates.iter().map(|link| link.unwrap()).collect();
    assert_eq!(updates.iter().map(|link| link.group).collect::<Vec<_>>(), [group.group()]);
    let recovery_key_hash = updates[0].recovery_key_hash;
    let reached = Group { confirming_key: keys.next(0), epoch: NEXT_EPOCH, recovery_key_hash };
    assert_eq!(copy.recovery_key_proof.group, reached);
    assert_eq!(copy.full_group_state.group_state.group(), group.group());

    // The update goes to all devices, before the new session.
    let sent = poll_message(&mut nodes[HOST].core).unwrap();
    assert_eq!(sent.destination, Destination::AllDevices);
    assert_eq!(OwnerKeyUpdate::read(&mut Reader::new(&sent.bytes), first_suite()).unwrap(), updates[0]);
    for member in [FIRST, SECOND] {
        give(&mut nodes[member].core, &anyone_at(), &sent.bytes).unwrap();
    }
    settle_stored(&mut nodes, &mut storages);
    for member in [FIRST, SECOND] {
        let state = nodes[member].core.state();
        assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Member, NEXT_EPOCH, Some(EARLIER)));
    }

    // The first group state of the epoch is numbered from the start.
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    bring_up(&mut nodes, &mut storages);
    for node in &nodes {
        let state = node.core.state();
        assert_eq!(
            (state.epoch, state.group_state_number, state.ready),
            (NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER), true)
        );
    }
}

#[test]
fn a_member_is_told_of_no_group_state_of_an_epoch_before_that_of_its_session() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    // The first member hears nothing of a further group state, only of the owner key update after it.
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    sent_by(&mut nodes[HOST]);
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    let sent = sent_by(&mut nodes[HOST]);
    let made = sent.iter().find(|sent| kind_of(&sent.bytes) == MessageKind::OwnerKeyUpdate).unwrap();
    give(&mut nodes[FIRST].core, &anyone_at(), &made.bytes).unwrap();
    storages[FIRST].store_all(&mut nodes[FIRST]);
    let stands = |node: &Node<'_>| (node.core.state().epoch, node.core.state().group_state_number);
    assert_eq!(
        [HOST, FIRST].map(|node| stands(&nodes[node])),
        [(NEXT_EPOCH, Some(LATER)), (NEXT_EPOCH, Some(EARLIER))]
    );
    // The member shows an earlier group state than that of the host, which is of the epoch before too.
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    assert_eq!(kind_of(&announcement), MessageKind::AnnouncementWithLine);
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    let first = nodes[FIRST].device();
    let to_first = |sent: Vec<Sent>, kind: MessageKind| -> Vec<Vec<u8>> {
        let for_it = |sent: &Sent| matches!(sent.destination, Destination::Device { device, .. } if device == first);
        sent.into_iter().filter(|sent| for_it(sent) && kind_of(&sent.bytes) == kind).map(|sent| sent.bytes).collect()
    };
    let answers = sent_by(&mut nodes[HOST]);
    let kinds: Vec<_> = answers.iter().map(|sent| kind_of(&sent.bytes)).collect();
    assert!(kinds.contains(&MessageKind::AddressedSessionAnnouncement), "it is answered as ever: {kinds:?}");
    assert_eq!(to_first(answers, MessageKind::HostLine), Vec::<Vec<u8>>::new());
    // It is told of the first group state of the epoch, once.
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    let host_lines = to_first(sent_by(&mut nodes[HOST]), MessageKind::HostLine);
    assert_eq!(host_lines.len(), 1);
    give_to(&mut nodes, FIRST, HOST, &host_lines[0]).unwrap();
    storages[FIRST].store_all(&mut nodes[FIRST]);
    assert_eq!(stands(&nodes[FIRST]), (NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER)));
}

/// The address of a device that only carries messages.
fn anyone_at() -> super::transmit::TransportAddress {
    anyone()
}

#[test]
fn an_owner_key_update_needs_the_key_the_group_names_and_no_other_change() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let refused = |node: &mut Node<'_>, next: &[u8], new_next: &[u8]| {
        node.core.update_owner_key(START, next, new_next).unwrap_err()
    };
    let (next, after) = (keys.next(0), keys.next(1));
    assert_eq!(refused(&mut nodes[FIRST], next, after), Status::NotHost);
    assert_eq!(nodes[FIRST].core.sign_group_closure(next), Err(Status::NotHost));
    let host = &mut nodes[HOST];
    for wrong in [keys.public(0), after] {
        assert_eq!(refused(host, wrong, after), Status::InvalidArgument);
        assert_eq!(host.core.last_error().map(|record| record.rule), Some(Rule::RecoveryKey));
        assert_eq!(host.core.sign_group_closure(wrong), Err(Status::InvalidArgument));
    }
    // The key that the update reveals is no recovery key of the epoch it begins: nothing is to be signed.
    assert_eq!(refused(host, next, next), Status::InvalidArgument);
    assert_eq!(host.core.last_error().map(|record| record.rule), Some(Rule::RecoveryKey));
    assert!(host.core.poll_signature_request().unwrap().is_none());
    assert_eq!(host.core.state().epoch, TEST_EPOCH);
    let short = |key: &[u8]| key.split_last().unwrap().1.to_vec();
    assert_eq!(refused(host, &short(next), after), Status::InvalidArgument);
    assert_eq!(refused(host, next, &short(after)), Status::InvalidArgument);
    // One change at a time, also a draft that is approved.
    update(host, &keys, 0);
    assert_eq!(refused(host, next, after), Status::WrongState);
    assert_eq!(host.core.sign_group_closure(next), Err(Status::WrongState));
    storages[HOST].store_all(host);
    assert_eq!(refused(host, next, after), Status::InvalidArgument);
    assert_eq!(host.core.state().epoch, NEXT_EPOCH);
}

#[test]
fn an_update_whose_signature_does_not_come_leaves_the_epoch_and_the_draft() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    for answered in 0..2 {
        host.core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
        for _ in 0..answered {
            let request = host.core.poll_signature_request().unwrap().unwrap();
            assert_eq!(request.public_key, keys.next(0));
            let (id, signature) = (request.request_id, keys.sign(request.public_key, request.signed_content));
            host.core.supply_signature(id, &signature).unwrap();
        }
        let request = host.core.poll_signature_request().unwrap().unwrap();
        assert_eq!((request.public_key, request.signing_key), (keys.next(answered), SIGNING_KEY_RECOVERY));
        let (id, wrong) = (request.request_id, keys.sign(keys.public(0), request.signed_content));
        assert_eq!(host.core.supply_signature(id, &wrong), Err(Status::InvalidArgument));
        host.core.cancel_signature_request(id).unwrap();
        assert!(host.core.poll_signature_request().unwrap().is_none());
        assert!(storages[HOST].store_all(host).is_empty());
    }
    assert_eq!(host.core.state().epoch, TEST_EPOCH);
    assert_eq!(host.core.draft_find_member(host.device().as_bytes()), Ok(HOST_LINE));
}

#[test]
fn a_loss_of_power_leaves_the_first_group_state_of_an_epoch_approved_or_not() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    let before = nodes[HOST].core.state();
    assert_eq!((before.epoch, before.group_state_number), (NEXT_EPOCH, Some(EARLIER)));
    // The first number of the epoch is below that of the full group state of the epoch before.
    const { assert!(FIRST_GROUP_STATE_NUMBER.get() < EARLIER.get()) };
    let approve = |node: &mut Node<'_>| {
        node.core.draft_begin().unwrap();
        node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    };
    let reached = lose_power_at_every_record(&config, &keys, &storages[HOST], &approve);
    write_every_part_of_every_set(&config, &keys, &storages[HOST], &approve, &reached);
    let (first, rest) = reached.split_first().unwrap();
    assert_eq!((first.1, first.2), (NEXT_EPOCH, Some(EARLIER)), "that of the epoch before");
    let approved = (Role::Host, NEXT_EPOCH, Some(FIRST_GROUP_STATE_NUMBER));
    assert!(!rest.is_empty() && rest.iter().all(|held| (held.0, held.1, held.2) == approved), "{reached:?}");
}

#[test]
fn a_lost_or_failed_record_leaves_no_half_of_an_owner_key_update() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, _) = started_devices(&mut memories, config);
    let begin = |node: &mut Node<'_>| {
        node.core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
    };
    let reached = lose_power_at_every_record(&config, &keys, &storages[HOST], &begin);
    write_every_part_of_every_set(&config, &keys, &storages[HOST], &begin, &reached);
    let number = |held: &Held| (held.0, held.1, held.2);
    // Before the record of what was approved, and from it on.
    assert_eq!(number(&reached[0]), (Role::Host, TEST_EPOCH, Some(EARLIER)));
    let after = reached.last().unwrap();
    assert_eq!(number(after), (Role::Host, NEXT_EPOCH, Some(EARLIER)));
    assert!(reached.len() > UPDATE_RECORDS.len());
    assert!(reached.iter().skip(1).all(|held| held == after), "{reached:?}");

    let failed = fail_every_record(&config, &keys, &storages[HOST], &begin);
    for (kind, held) in &failed {
        assert_eq!(held, after, "{kind:?}");
    }
    assert_eq!(failed.first().map(|(kind, _)| *kind), Some(RecordKind::ApprovedChange));
    // Among them the group of a host in the epoch before, with which it answers the devices left there.
    assert!([RecordKind::HostedGroup, RecordKind::Group].iter().all(|one| failed.iter().any(|(kind, _)| kind == one)));
}

#[test]
fn updates_that_follow_one_another_all_go_to_all_devices_from_a_host_that_keeps_few_or_more() {
    let keys = OwnerKeys::new();
    for kept in [MIN_KEPT_OWNER_KEY_UPDATES, KEPT_UPDATES] {
        let limits = Limits { kept_owner_key_updates: kept, ..managing_limits() };
        let config = config_with(limits, KeyLocation::InLibrary);
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
        // A group copy leads from its group state on, through no more updates than a device of these limits
        // keeps, and the last of them is left to the device that takes the copy: a host makes one fewer
        // in a row.
        let host = &mut nodes[HOST];
        let in_a_row = usize::try_from(kept).unwrap().checked_sub(1).unwrap();
        for after in 0..in_a_row {
            update(host, &keys, after);
            storages[HOST].store_all(host);
        }
        let one_more = in_a_row.checked_add(1).unwrap();
        assert_eq!(
            host.core.update_owner_key(START, keys.next(in_a_row), keys.next(one_more)),
            Err(Status::Capacity),
            "{kept} kept"
        );
        let last = nodes[HOST].core.state().epoch;
        // A member still writing the first update passes the second one with the group state after it.
        settle_stored(&mut nodes, &mut storages);
        assert!([FIRST, SECOND].iter().all(|member| nodes[*member].core.state().epoch > TEST_EPOCH), "{kept} kept");
        approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
        bring_up(&mut nodes, &mut storages);
        for state in nodes.iter().map(|node| node.core.state()) {
            assert_eq!(
                (state.epoch, state.group_state_number, state.ready),
                (last, Some(FIRST_GROUP_STATE_NUMBER), true)
            );
        }
        let updates = storages[HOST].kept().iter().filter(|(kind, _)| *kind == RecordKind::OwnerKeyUpdate).count();
        assert_eq!(u32::try_from(updates).unwrap(), kept.min(u32::from(last.checked_sub(TEST_EPOCH).unwrap())));
    }
}

/// The owner key updates among the messages that go to all devices from `node` now.
fn updates_sent_by(node: &mut Node<'_>) -> Vec<Vec<u8>> {
    sent_by(node)
        .into_iter()
        .filter(|sent| {
            sent.destination == Destination::AllDevices && kind_of(&sent.bytes) == MessageKind::OwnerKeyUpdate
        })
        .map(|sent| sent.bytes)
        .collect()
}

#[test]
fn a_host_sends_its_updates_to_all_devices_after_a_restart_until_it_hosts_a_group_state_of_its_epoch() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    for updates in [1, 2] {
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
        // The power goes once the Group of the last epoch is written, before any message is polled.
        for after in 0..updates {
            update(&mut nodes[HOST], &keys, after);
            while storages[HOST].store_next(&mut nodes[HOST].core).is_some_and(|(kind, _, _)| kind != RecordKind::Group)
            {
            }
            if after + 1 < updates {
                storages[HOST].store_all(&mut nodes[HOST]);
            }
        }
        let mut memory = Memory::new(&config, u8::MAX);
        let mut host = storages[HOST].start(&mut memory, config);
        storages[HOST].store_all(&mut host);
        let sent = updates_sent_by(&mut host);
        assert_eq!(sent.len(), updates, "every one from the epoch of its group state on");
        for update in &sent {
            give(&mut nodes[FIRST].core, &anyone_at(), update).unwrap();
            storages[FIRST].store_all(&mut nodes[FIRST]);
        }
        assert_eq!(nodes[FIRST].core.state().epoch, host.core.state().epoch);
        approve_state(&mut host, &mut storages[HOST], &keys);
        let mut memory = Memory::new(&config, u8::MAX);
        let mut host = storages[HOST].start(&mut memory, config);
        storages[HOST].store_all(&mut host);
        assert!(updates_sent_by(&mut host).is_empty(), "the group state of its epoch brings the updates");
    }
}

/// What begins a new session of a device between two parts of a message it sends.
const SESSIONS_BEGUN: [fn(&mut Node<'_>); 2] = [
    |node| node.core.start_session(START).unwrap(),
    |node| {
        let lifetime = u64::from(node.core.group.unwrap().max_session_lifetime);
        node.core.handle_timeout(START + lifetime * MILLISECONDS_PER_SECOND).unwrap();
    },
];

/// The rest of the message whose first part is in `sent`, which `node` gives to its end.
fn rest_of(node: &mut Node<'_>, mut sent: Sent) -> Sent {
    loop {
        let part = node.core.poll_transmit().unwrap().unwrap();
        assert_eq!((part.destination, part.offset), (sent.destination, u64::try_from(sent.bytes.len()).unwrap()));
        sent.bytes.extend_from_slice(part.part);
        if u64::try_from(sent.bytes.len()).unwrap() == part.message_length {
            return sent;
        }
    }
}

/// The first part of the next message of `node`, which is longer than one part.
fn first_part(node: &mut Node<'_>) -> Sent {
    let part = node.core.poll_transmit().unwrap().unwrap();
    assert!(part.offset == 0 && part.message_length > u64::try_from(part.part.len()).unwrap());
    Sent { destination: part.destination, bytes: part.part.to_vec() }
}

#[test]
fn a_message_the_group_owner_had_made_is_given_to_its_end_whatever_session_begins_between_its_parts() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    for begins_session in SESSIONS_BEGUN {
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
        let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
        host.core.sign_group_closure(keys.next(0)).unwrap();
        keys.answer(&mut host.core);
        let begun = first_part(host);
        begins_session(host);
        let closure = rest_of(host, begun);
        assert_eq!(
            (closure.destination, kind_of(&closure.bytes)),
            (Destination::Application, MessageKind::GroupClosure)
        );
        storage.store_all(host);
        // The next update, which begins a session too, does not cut short the one before it.
        update(host, &keys, 0);
        storage.store_all(host);
        let begun = first_part(host);
        begins_session(host);
        update(host, &keys, 1);
        storage.store_all(host);
        let mut made = vec![rest_of(host, begun).bytes];
        made.extend(updates_sent_by(host));
        assert_eq!(made.len(), 2);
        for update in &made {
            give(&mut nodes[FIRST].core, &anyone_at(), update).unwrap();
            storages[FIRST].store_all(&mut nodes[FIRST]);
        }
        assert_eq!(nodes[FIRST].core.state().epoch, nodes[HOST].core.state().epoch);
    }
}

/// A bit flipped in a signature.
const FLIPPED_BIT: u8 = 1;

/// The section of the text that the log names for an owner key update approved on the device.
const SECTION_OF_UPDATE: &core::ffi::CStr = c"format 11.4";

#[test]
fn the_same_update_from_the_network_waits_for_the_copy_and_another_ends_the_work_of_the_host() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    // The update made on another device, the same bytes.
    let mut other_memory = Memory::new(&config, 0);
    let mut other = storages[HOST].start(&mut other_memory, config);
    let mut other_storage = storages[HOST].clone();
    let earlier = other_storage.clone();
    update(&mut other, &keys, 0);
    other_storage.store_all(&mut other);
    let same = poll_message(&mut other.core).unwrap().bytes;
    let host = &mut nodes[HOST];
    update(host, &keys, 0);
    assert_eq!(storages[HOST].store_next(&mut host.core), Some(UPDATE_RECORDS[0]));
    assert_eq!(give(&mut host.core, &anyone_at(), &same), Err(Status::Discarded));
    // It fails no check: the core takes it in its order, from what was approved on it (format 11.4).
    assert_eq!(discarded_by(&host.core), Rule::None);
    assert_eq!(host.core.last_error().unwrap().section, SECTION_OF_UPDATE);
    // The group owner made it on another host too, which signed the same fields again: the same update, by
    // which neither of the two hosts gives way to the other.
    let again = update_signed_again(&keys, &same);
    assert_eq!(give(&mut host.core, &anyone_at(), &again), Err(Status::Discarded));
    assert_eq!(discarded_by(&host.core), Rule::None);
    // One with the same fields that the group owner did not sign is not.
    let mut forged = same.clone();
    *forged.last_mut().unwrap() ^= FLIPPED_BIT;
    assert_eq!(give(&mut host.core, &anyone_at(), &forged), Err(Status::Discarded));
    assert_eq!(discarded_by(&host.core), Rule::Signature);
    storages[HOST].store_all(host);
    assert_eq!((host.core.state().role, host.core.state().epoch), (Role::Host, NEXT_EPOCH));

    // Another one from the same epoch, which names another recovery key, is not that of the host.
    let mut third_memory = Memory::new(&config, 0);
    let mut third_storage = earlier.clone();
    let mut third = third_storage.start(&mut third_memory, config);
    third_storage.store_all(&mut third);
    third.core.update_owner_key(START, keys.next(0), keys.next(2)).unwrap();
    assert_eq!(keys.answer(&mut third.core).len(), 2);
    assert_eq!(third_storage.store_next(&mut third.core), Some(UPDATE_RECORDS[0]));
    give(&mut third.core, &anyone_at(), &same).unwrap();
    third_storage.store_all(&mut third);
    assert_eq!((third.core.state().role, third.core.state().epoch), (Role::Member, NEXT_EPOCH));
    assert!(!third_storage.has(RecordKind::ApprovedChange));

    // Before anything is approved it was not made on this device: the host is one no longer.
    let mut restarted = Memory::new(&config, 0);
    let mut former_storage = other_storage.clone();
    let mut former = former_storage.start(&mut restarted, config);
    former_storage.store_all(&mut former);
    former.core.draft_begin().unwrap();
    update(&mut other, &keys, 1);
    other_storage.store_all(&mut other);
    let next = core::iter::from_fn(|| poll_message(&mut other.core))
        .map(|sent| sent.bytes)
        .find(|bytes| OwnerKeyUpdate::read(&mut Reader::new(bytes), first_suite()).is_ok())
        .unwrap();
    give(&mut former.core, &anyone_at(), &next).unwrap();
    former_storage.store_all(&mut former);
    assert_eq!((former.core.state().role, former.core.state().epoch), (Role::Member, NEXT_EPOCH + 1));
    assert_eq!(former.core.draft_begin(), Err(Status::NotHost));
    assert!(!former_storage.has(RecordKind::RecoveryKeyProof) && !former_storage.has(RecordKind::FullGroupState));
}

#[test]
fn a_group_closure_made_on_the_host_goes_to_the_application_and_changes_nothing_by_itself() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    host.core.sign_group_closure(keys.next(0)).unwrap();
    assert_eq!(host.core.sign_group_closure(keys.next(0)), Err(Status::WrongState));
    let id = host.core.poll_signature_request().unwrap().unwrap().request_id;
    host.core.cancel_signature_request(id).unwrap();
    assert!(poll_message(&mut host.core).is_none());
    host.core.sign_group_closure(keys.next(0)).unwrap();
    assert_eq!(keys.answer(&mut host.core), [(MessageKind::GroupClosure, SIGNING_KEY_RECOVERY)]);
    let closure = poll_message(&mut host.core).unwrap();
    assert_eq!(closure.destination, Destination::Application);
    assert!(poll_message(&mut host.core).is_none());
    assert!(storages[HOST].store_all(host).is_empty());
    assert_eq!(host.core.state().role, Role::Host);
    // It closes the group once the application gives it to a device.
    give(&mut host.core, &anyone_at(), &closure.bytes).unwrap();
    settle_stored(&mut nodes, &mut storages);
    assert!(nodes[HOST].event_kinds().contains(&EVENT_KIND_GROUP_CLOSED));
    for member in [FIRST, SECOND] {
        assert_eq!(nodes[member].core.state().stop_reason, StopReason::GroupClosed);
    }
    let host = &mut nodes[HOST].core;
    assert_eq!(host.sign_group_closure(keys.next(0)), Err(Status::WrongState));
    assert_eq!(host.update_owner_key(START, keys.next(0), keys.next(1)), Err(Status::WrongState));
    assert_eq!(host.draft_begin(), Err(Status::WrongState));
}

#[test]
fn a_host_that_takes_the_group_closure_asks_for_no_signature_of_another_closure() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    host.core.sign_group_closure(keys.next(0)).unwrap();
    keys.answer(&mut host.core);
    let closure = poll_message(&mut host.core).unwrap();
    // The group owner asks for the group closure once more and has not signed it when the first one comes.
    host.core.sign_group_closure(keys.next(0)).unwrap();
    give(&mut host.core, &anyone_at(), &closure.bytes).unwrap();
    storages[HOST].store_all(host);
    assert_eq!(host.core.state().role, Role::HostAfterClosure);
    assert!(host.core.poll_signature_request().unwrap().is_none());
}

#[test]
fn a_group_closure_begun_ends_with_the_epoch_it_would_close() {
    // Whether the group owner has signed the closure, which the application has not polled.
    for signed in [false, true] {
        let keys = OwnerKeys::new();
        let config = managing_config();
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
        let host = &mut nodes[HOST];
        host.core.sign_group_closure(keys.next(0)).unwrap();
        if signed {
            keys.answer(&mut host.core);
        }
        let mut storage = core::mem::take(&mut storages[HOST]);
        host.core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
        while let Some(request) = host.core.poll_signature_request().unwrap() {
            let (id, kind) = (request.request_id, request.message_kind);
            let signature = keys.sign(request.public_key, request.signed_content);
            if kind == MessageKind::GroupClosure {
                break;
            }
            host.core.supply_signature(id, &signature).unwrap();
        }
        storage.store_all(host);
        assert_eq!(host.core.state().epoch, NEXT_EPOCH, "signed: {signed}");
        assert!(host.core.poll_signature_request().unwrap().is_none(), "signed: {signed}");
        let sent: Vec<Sent> = core::iter::from_fn(|| poll_message(&mut host.core)).collect();
        assert!(sent.iter().all(|sent| kind_of(&sent.bytes) != MessageKind::GroupClosure), "signed: {signed}");
        // The group owner closes the group in the epoch reached.
        host.core.sign_group_closure(keys.next(1)).unwrap();
        assert_eq!(keys.answer(&mut host.core), [(MessageKind::GroupClosure, SIGNING_KEY_RECOVERY)]);
    }
}

#[test]
fn an_owner_key_update_does_not_wait_for_the_signature_of_a_group_closure() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    host.core.sign_group_closure(keys.next(0)).unwrap();
    let (late, signature) = {
        let request = host.core.poll_signature_request().unwrap().unwrap();
        assert_eq!(request.message_kind, MessageKind::GroupClosure);
        (request.request_id, keys.sign(request.public_key, request.signed_content))
    };
    host.core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
    // The update ends the epoch of the closure, and with it the request.
    assert_eq!(host.core.supply_signature(late, &signature), Err(Status::InvalidArgument));
    assert_eq!(host.core.cancel_signature_request(late), Err(Status::InvalidArgument));
    let signed: Vec<_> = keys.answer(&mut host.core).into_iter().map(|(kind, _)| kind).collect();
    assert_eq!(signed, [MessageKind::OwnerKeyUpdate, MessageKind::RecoveryKeyProof]);
    storages[HOST].store_all(host);
    assert_eq!(host.core.state().epoch, NEXT_EPOCH);
    let sent: Vec<Sent> = core::iter::from_fn(|| poll_message(&mut host.core)).collect();
    assert!(sent.iter().all(|sent| kind_of(&sent.bytes) != MessageKind::GroupClosure));
}

#[test]
fn a_group_state_and_a_group_closure_do_not_wait_for_each_other_to_be_signed() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    let number = host.core.state().group_state_number;
    host.core.sign_group_closure(keys.next(0)).unwrap();
    let (closure, signature) = {
        let request = host.core.poll_signature_request().unwrap().unwrap();
        (request.request_id, keys.sign(request.public_key, request.signed_content))
    };
    approve_state(host, &mut storages[HOST], &keys);
    assert_eq!(host.core.state().group_state_number, number.map(|number| number.plus(1)));
    // The closure of the epoch still stands.
    host.core.supply_signature(closure, &signature).unwrap();
    let mut sent = core::iter::from_fn(|| poll_message(&mut host.core));
    assert!(sent.any(|sent| kind_of(&sent.bytes) == MessageKind::GroupClosure));
}

#[test]
fn an_owner_key_update_not_sent_yet_goes_to_no_device_after_the_group_closure() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    // The application has not polled the update when the group owner closes the group in the next epoch.
    update(host, &keys, 0);
    storages[HOST].store_all(host);
    approve_state(host, &mut storages[HOST], &keys);
    host.core.sign_group_closure(keys.next(1)).unwrap();
    keys.answer(&mut host.core);
    let closure = poll_message(&mut host.core).unwrap();
    assert_eq!((closure.destination, kind_of(&closure.bytes)), (Destination::Application, MessageKind::GroupClosure));
    give(&mut host.core, &anyone_at(), &closure.bytes).unwrap();
    storages[HOST].store_all(host);
    assert_eq!(host.core.state().role, Role::HostAfterClosure);
    // After the group closure the host gives the updates it keeps to the sessions of group members that
    // fell behind, and sends none to all devices (format 6.6).
    let sent: Vec<Sent> = core::iter::from_fn(|| poll_message(&mut host.core)).collect();
    assert!(sent.iter().all(|sent| kind_of(&sent.bytes) != MessageKind::OwnerKeyUpdate), "{sent:?}");
}

/// A `KeyNotInGroup` that names the key of `device` and its session `session`.
pub(super) fn key_not_in_group(device: &KeyReference, session: &KeyReference) -> Vec<u8> {
    let notice = KeyNotInGroup {
        minor_version: OWN_MINOR_VERSION,
        device: device.as_bytes(),
        session: session.as_bytes(),
        tail: &[],
    };
    let mut bytes = Bytes::default();
    notice.write(first_suite(), &mut bytes).unwrap();
    bytes.0
}

/// The one message node `from` sends now, which is of `kind`.
fn the_one_sent(nodes: &mut [Node<'_>], from: usize, kind: MessageKind) -> Vec<u8> {
    let sent = poll_message(&mut nodes[from].core).unwrap();
    assert_eq!(kind_of(&sent.bytes), kind);
    assert!(poll_message(&mut nodes[from].core).is_none());
    sent.bytes
}

#[test]
fn a_host_whose_group_state_is_of_an_earlier_epoch_tells_a_removed_device_once_it_has_a_later_one() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    // The group owner removes a group member, which hears of nothing but the owner key update that follows.
    let removed = nodes[FIRST].device();
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    host.core.draft_remove_member(removed.as_bytes()).unwrap();
    approve_drafted(host, &mut storages[HOST], &keys);
    assert!(core::iter::from_fn(|| poll_message(&mut host.core)).count() > 0);
    update(host, &keys, 0);
    storages[HOST].store_all(host);
    let sent: Vec<Sent> = core::iter::from_fn(|| poll_message(&mut host.core)).collect();
    let update = sent.iter().find(|sent| kind_of(&sent.bytes) == MessageKind::OwnerKeyUpdate).unwrap();
    give_to(&mut nodes, FIRST, HOST, &update.bytes).unwrap();
    storages[FIRST].store_all(&mut nodes[FIRST]);
    assert_eq!(nodes[FIRST].core.state().epoch, NEXT_EPOCH);

    // The group state of the host is of the epoch before, and the device could not check it over the Group
    // it holds: the host does not ask the device for its group state yet (format 7.4, 7.6).
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &announcement), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::Epoch);
    assert!(poll_message(&mut nodes[HOST].core).is_none());
    // A session before one it took of the device is discarded for that first.
    let taken = nodes[HOST].core.taken_sessions.to_vec();
    assert!(nodes[HOST].core.remember_taken(removed, Number::LAST));
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &announcement), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::Session);
    nodes[HOST].core.taken_sessions.copy_from_slice(&taken);
    // Nor does it answer that group state, which the device shows to anyone who tells it that its key is in
    // no group.
    let session = nodes[FIRST].core.session.unwrap().reference;
    let notice = key_not_in_group(&nodes[FIRST].device(), &session);
    give_to(&mut nodes, FIRST, SECOND, &notice).unwrap();
    let with_state = the_one_sent(&mut nodes, FIRST, MessageKind::AnnouncementWithState);
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &with_state), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::Epoch);
    assert!(poll_message(&mut nodes[HOST].core).is_none());

    // The group owner approves a group state in the epoch of the device: the host answers both, in the
    // session it has, and the device learns that it is removed.
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    core::iter::from_fn(|| poll_message(&mut nodes[HOST].core)).for_each(drop);
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    the_one_sent(&mut nodes, HOST, MessageKind::KeyNotInGroup);
    give_to(&mut nodes, HOST, FIRST, &with_state).unwrap();
    let host_line = the_one_sent(&mut nodes, HOST, MessageKind::HostLine);
    give_to(&mut nodes, FIRST, HOST, &host_line).unwrap();
    let written = storages[FIRST].store_all(&mut nodes[FIRST]);
    assert!(written.iter().any(|(kind, _, deleted)| *kind == RecordKind::Removed && !*deleted), "{written:?}");
}

#[test]
fn a_removed_device_of_an_epoch_from_which_the_host_keeps_no_updates_gets_no_answer() {
    for updates_dropped in [false, true] {
        let keys = OwnerKeys::new();
        let config = managing_config();
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
        let removed = nodes[FIRST].device();
        let host = &mut nodes[HOST];
        host.core.draft_begin().unwrap();
        host.core.draft_remove_member(removed.as_bytes()).unwrap();
        approve_drafted(host, &mut storages[HOST], &keys);
        update(host, &keys, 0);
        storages[HOST].store_all(host);
        approve_state(host, &mut storages[HOST], &keys);
        if updates_dropped {
            host.core.kept.drop_before(u32::from(NEXT_EPOCH));
            storages[HOST].store_all(host);
        }
        core::iter::from_fn(|| poll_message(&mut host.core)).for_each(drop);
        // The Group of that epoch, which it hosted, it still holds.
        assert!(host.core.served_groups().group(TEST_EPOCH).unwrap().is_some());

        nodes[FIRST].core.start_session(START).unwrap();
        storages[FIRST].store_all(&mut nodes[FIRST]);
        let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
        let given = give_to(&mut nodes, HOST, FIRST, &announcement);
        if updates_dropped {
            assert_eq!(given, Err(Status::Discarded));
            assert_eq!(discarded_by(&nodes[HOST].core), Rule::Epoch);
            assert!(poll_message(&mut nodes[HOST].core).is_none());
        } else {
            assert_eq!(given, Ok(()));
            the_one_sent(&mut nodes, HOST, MessageKind::KeyNotInGroup);
        }
    }
}

#[test]
fn a_device_without_an_announced_session_discards_what_comes_to_it() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let device = nodes[FIRST].device();
    let session = nodes[FIRST].core.session.unwrap().reference;
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    let sent: Vec<Sent> = core::iter::from_fn(|| poll_message(&mut nodes[HOST].core)).collect();
    let update = sent.iter().find(|sent| kind_of(&sent.bytes) == MessageKind::OwnerKeyUpdate).unwrap();
    give_to(&mut nodes, FIRST, HOST, &update.bytes).unwrap();

    // The device takes the update; the record of the boot count of its new session is not written.
    let mut boot_count = None;
    while let Some(record) = poll_record(&mut nodes[FIRST].core) {
        if record.kind == RecordKind::BootCountAndSeed {
            boot_count = Some(record);
            break;
        }
        nodes[FIRST].core.confirm_store(record.store_id, Status::Ok.value(), 0).unwrap();
    }
    let boot_count = boot_count.unwrap();
    assert_eq!(nodes[FIRST].core.state().epoch, NEXT_EPOCH);
    discards_all(&mut nodes, &device, &session, &sent);
    nodes[FIRST].core.confirm_store(boot_count.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert!(nodes[FIRST].core.announced_session().is_none());
    discards_all(&mut nodes, &device, &session, &sent);

    // It has a session again once the application starts one.
    nodes[FIRST].core.start_session(START).unwrap();
    storages[FIRST].store_all(&mut nodes[FIRST]);
    assert!(core::iter::from_fn(|| poll_message(&mut nodes[FIRST].core)).count() > 0);
    let session = nodes[FIRST].core.session.unwrap().reference;
    give_to(&mut nodes, FIRST, SECOND, &key_not_in_group(&device, &session)).unwrap();
    the_one_sent(&mut nodes, FIRST, MessageKind::AnnouncementWithState);
}

/// Checks that the first device, whose key `device` names, discards a `KeyNotInGroup` that names its
/// earlier session `session`, and that no message of the host in `sent` is an error of the core.
fn discards_all(nodes: &mut [Node<'_>], device: &KeyReference, session: &KeyReference, sent: &[Sent]) {
    let notice = key_not_in_group(device, session);
    assert_eq!(give_to(nodes, FIRST, SECOND, &notice), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Addressee);
    for message in sent {
        let taken = give_to(nodes, FIRST, HOST, &message.bytes);
        assert!(matches!(taken, Ok(()) | Err(Status::Discarded)), "{:?}: {taken:?}", kind_of(&message.bytes));
    }
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
}

#[test]
fn a_host_that_learns_of_the_host_of_its_epoch_sends_its_answers_again_beside_its_line() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    let later = with_new_host(group.in_next_epoch(LATER));
    update(&mut nodes[HOST], &keys, 0);
    storages[HOST].store_all(&mut nodes[HOST]);
    let sent = sent_by(&mut nodes[HOST]);
    let update = sent.iter().find(|sent| kind_of(&sent.bytes) == MessageKind::OwnerKeyUpdate).unwrap();
    give_to(&mut nodes, FIRST, HOST, &update.bytes).unwrap();
    storages[FIRST].store_all(&mut nodes[FIRST]);
    let announcement = sent_by(&mut nodes[FIRST]).remove(0).bytes;
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    let answer = the_one_answer(&sent_by(&mut nodes[HOST]));

    // The member learns first that the group state of the epoch names another host, and discards the answer
    // that has no line beside it.
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&later, FIRST_LINE)).unwrap();
    storages[FIRST].store_all(&mut nodes[FIRST]);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &answer), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::LineNotHeld);
    let session = nodes[HOST].core.session.unwrap();
    assert_eq!(nodes[HOST].core.state().role, Role::Host);
    give(&mut nodes[HOST].core, &anyone(), &host_line_message(&later, FORMER_HOST_LINE)).unwrap();
    storages[HOST].store_all(&mut nodes[HOST]);
    assert_eq!((nodes[HOST].core.state().role, nodes[HOST].core.state().epoch), (Role::Member, NEXT_EPOCH));
    assert_eq!(nodes[HOST].core.session.unwrap().reference, session.reference, "its session goes on");

    // The same answer goes beside its line, and the member takes it.
    let sent = sent_by(&mut nodes[HOST]);
    assert_eq!(the_one_answer(&sent), answer);
    for message in &sent {
        let taken = give_to(&mut nodes, FIRST, HOST, &message.bytes);
        assert!(taken.is_ok() || kind_of(&message.bytes) == MessageKind::Packet, "{taken:?}");
    }
    for message in sent_by(&mut nodes[FIRST]) {
        let taken = give_to(&mut nodes, HOST, FIRST, &message.bytes);
        assert!(matches!(taken, Ok(()) | Err(Status::Discarded)), "{taken:?}");
    }
    let (first, former) = (nodes[FIRST].device(), nodes[HOST].device());
    let sending = pipe_key(&nodes[HOST].core, &first, true);
    assert!(sending.is_some());
    assert_eq!(sending, pipe_key(&nodes[FIRST].core, &former, false));
}

/// The one addressed session announcement in `sent`, without the line that may be beside it.
fn the_one_answer(sent: &[Sent]) -> Vec<u8> {
    let answers = sent.iter().filter_map(|sent| {
        let announcement = match AnyMessage::decode(&sent.bytes, first_suite()).unwrap() {
            AnyMessage::AnnouncementWithLine(with_line) => with_line.announcement,
            AnyMessage::AddressedSessionAnnouncement(answer) => Announcement::Addressed(answer),
            _ => return None,
        };
        let Announcement::Addressed(answer) = announcement else { return None };
        let mut bytes = Bytes::default();
        answer.write(first_suite(), &mut bytes).unwrap();
        Some(bytes.0)
    });
    let answers: Vec<_> = answers.collect();
    let [answer] = answers.as_slice() else { panic!("{} answers", answers.len()) };
    answer.clone()
}

/// The Groups of earlier epochs the host of the next test keeps: one, beside that of its own epoch.
const ONE_HOSTED_EPOCH: u32 = 1;
/// The updates made in it, a group state approved after each.
const UPDATES_WITH_STATES: usize = 3;

#[test]
fn a_loss_of_power_leaves_the_group_of_an_epoch_whose_update_is_dropped() {
    let keys = OwnerKeys::new();
    let limits =
        Limits { kept_owner_key_updates: FEW_UPDATES, max_hosted_epochs: ONE_HOSTED_EPOCH, ..managing_limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    for after in 0..UPDATES_WITH_STATES - 1 {
        update(host, &keys, after);
        storages[HOST].store_all(host);
        approve_state(host, &mut storages[HOST], &keys);
    }
    // Both updates are kept, and the Groups of the two epochs they reach: an update names that of the first.
    let [updates, groups] = kept_epochs(&storages[HOST]);
    assert_eq!((updates, groups), (epochs_after(0..FEW_UPDATES), epochs_after(1..FEW_UPDATES + 1)));
    // The next update drops the first one, whose Group is kept in its place, since no update names it any
    // more, and the Group of the epoch reached takes the place of one that an update kept names. A loss of
    // power after any record leaves the same.
    let before = storages[HOST].clone();
    let begin = |node: &mut Node<'_>| {
        let (next, after) = (keys.next(UPDATES_WITH_STATES - 1), keys.next(UPDATES_WITH_STATES));
        node.core.update_owner_key(START, next, after).unwrap();
    };
    let reached = lose_power_at_every_record(&config, &keys, &before, &begin);
    let after = reached.last().unwrap();
    let groups: Vec<u32> =
        after.3.iter().filter(|(kind, _)| *kind == RecordKind::HostedGroup).map(|kept| kept.1).collect();
    let made = u32::try_from(UPDATES_WITH_STATES).unwrap();
    assert_eq!(groups, [epochs_after(0..1), epochs_after(made..made + 1)].concat());
    for (records, held) in reached.iter().enumerate().skip(1) {
        assert_eq!(held, after, "after {records} records");
    }
}

/// The epochs of the updates `storage` has the records of, and those of the Groups.
fn kept_epochs(storage: &Storage) -> [Vec<u32>; 2] {
    [RecordKind::OwnerKeyUpdate, RecordKind::HostedGroup].map(|kind| {
        let kept = storage.kept().into_iter().filter(|(one, _)| *one == kind);
        kept.map(|(_, index)| index).collect()
    })
}

/// The indexes of the records of the epochs `after` the first.
fn epochs_after(after: core::ops::Range<u32>) -> Vec<u32> {
    let first = u32::from(TEST_EPOCH);
    (first.checked_add(after.start).unwrap()..first.checked_add(after.end).unwrap()).collect()
}

/// The updates the host of the next tests keeps.
const FEW_UPDATES: u32 = 2;
/// The Groups of earlier epochs the host of the next test keeps.
const HOSTED_EPOCHS: u32 = FEW_UPDATES + 1;
/// The updates made in the next tests: enough that a Group of an earlier epoch goes too.
const UPDATES: usize = 5;
/// Those of them that the group members take.
const REACHED: usize = 2;

#[test]
fn a_host_keeps_the_latest_updates_and_the_groups_of_the_epochs_before_them() {
    let keys = OwnerKeys::new();
    let limits = Limits { kept_owner_key_updates: FEW_UPDATES, max_hosted_epochs: HOSTED_EPOCHS, ..managing_limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let mut earlier = None;
    for after in 0..UPDATES {
        earlier = Some(storages[HOST].clone());
        let host = &mut nodes[HOST];
        update(host, &keys, after);
        storages[HOST].store_all(host);
        approve_state(host, &mut storages[HOST], &keys);
        let epoch = u32::try_from(after).unwrap() + 1;
        let [updates, groups] = kept_epochs(&storages[HOST]);
        assert_eq!(updates, epochs_after(epoch.saturating_sub(FEW_UPDATES)..epoch));
        // The Group of the epoch held has a record, and so have those of the epochs before the updates, as many
        // as the host keeps: the Group of an epoch whose update is kept is read from that update.
        let before_updates = epoch.saturating_sub(FEW_UPDATES + HOSTED_EPOCHS)..epoch.saturating_sub(FEW_UPDATES);
        let with_record = epochs_after(before_updates).into_iter().chain(epochs_after(epoch..epoch + 1));
        assert!(with_record.clone().all(|kept| groups.contains(&kept)), "after {epoch} updates: {groups:?}");
        assert!(groups.len() <= usize::try_from(HOSTED_EPOCHS).unwrap() + 1, "after {epoch} updates: {groups:?}");
        // The copy has all of them that lead to its group state.
        let copy = storages[HOST].copy.clone().unwrap();
        let copy = GroupCopy::read(&mut Reader::new(&copy), first_suite()).unwrap();
        assert_eq!(copy.owner_key_updates.iter().count(), updates.len());
        if after < REACHED {
            settle_stored(&mut nodes, &mut storages);
        } else {
            // The transport loses the rest.
            assert!(core::iter::from_fn(|| poll_message(&mut nodes[HOST].core)).count() > 0);
        }
    }
    // A loss of power while the last update takes the place of the earliest leaves the same.
    let before = earlier.unwrap();
    let begin = |node: &mut Node<'_>| {
        let (next, after) = (keys.next(UPDATES - 1), keys.next(UPDATES));
        node.core.update_owner_key(START, next, after).unwrap();
    };
    let reached = lose_power_at_every_record(&config, &keys, &before, &begin);
    write_every_part_of_every_set(&config, &keys, &before, &begin, &reached);
    let after = reached.last().unwrap();
    assert!(reached.iter().skip(1).all(|held| held == after), "{reached:?}");

    // The members are in an epoch whose Group is kept without its update: they learn that they lack it.
    for node in &mut nodes {
        node.event_kinds();
    }
    let mut restarted = [Memory::new(&config, 0), Memory::new(&config, 0)];
    let mut started = Vec::new();
    for ((member, memory), storage) in [FIRST, SECOND].into_iter().zip(&mut restarted).zip(&storages) {
        assert_eq!(usize::from(nodes[member].core.state().epoch), usize::from(TEST_EPOCH) + REACHED);
        started.push(storage.start(memory, config));
    }
    started.push(nodes.pop().unwrap());
    settle_stored(&mut started, &mut storages);
    for member in &mut started[..HOST] {
        assert!(member.core.state().waits_for_owner_key_updates);
        assert!(member.event_kinds().contains(&EVENT_KIND_UPDATE_UNAVAILABLE));
    }
}

/// A host in the epoch after the first, which an update made on it reached, whose record of what was approved
/// is not deleted yet, and which has just written the group state of another host of the epoch after it.
fn host_lost_after_its_update<'m>(memory: &'m mut Memory, before: &Storage, later: &[u8]) -> (Node<'m>, Storage) {
    let config = managing_config();
    let mut storage = before.clone();
    let mut node = storage.start(memory, config);
    storage.store_all(&mut node);
    update(&mut node, &OwnerKeys::new(), 0);
    storage.fail_deletion_of(&mut node, RecordKind::ApprovedChange);
    give(&mut node.core, &anyone(), later).unwrap();
    while node.core.state().role == Role::Host {
        node.take_events();
        assert!(storage.store_next(&mut node.core).is_some());
    }
    (node, storage)
}

/// Writes `most` records of `node` into `storage`; its Group is lost each time, as `lost` says.
fn write_but_the_group(node: &mut Node<'_>, storage: &mut Storage, most: usize, lost: WriteLost) {
    let mut left = most;
    while left > 0 {
        node.take_events();
        let Some(polled) = poll_record(&mut node.core) else { return };
        if polled.kind == RecordKind::Group {
            storage.lose(&mut node.core, polled, lost);
        } else {
            storage.confirm(&mut node.core, polled);
            left = left.saturating_sub(1);
        }
    }
}

/// More records than a former host writes and deletes beside its Group.
const MOST_RECORDS: usize = 16;

#[test]
fn a_host_lost_after_its_own_update_starts_wherever_the_power_goes_before_its_group_is_written() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, group) = started_devices(&mut memories, config);
    let reached = group.in_next_epoch(EARLIER);
    let later = with_new_host(reached.in_next_epoch(LATER));
    let message = host_line_with(&host_line_message(&later, FORMER_HOST_LINE), &[reached.owner_key_update(&later)]);
    for (lost, most) in WriteLost::ALL.into_iter().flat_map(|lost| (0..=MOST_RECORDS).map(move |most| (lost, most))) {
        let mut memories = [(); 2].map(|()| Memory::new(&config, 0));
        let [memory, started] = &mut memories;
        let (mut node, mut storage) = host_lost_after_its_update(memory, &storages[HOST], &message);
        write_but_the_group(&mut node, &mut storage, most, lost);
        // The power is lost here.
        let mut node = storage.try_start(started, config).unwrap_or_else(|status| {
            panic!("{lost:?} after {most} records: {status:?}, {:?}", storage.kept());
        });
        storage.store_all(&mut node);
        let state = node.core.state();
        assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Member, later.epoch, Some(LATER)));
        assert_eq!(storage.bytes_of(RecordKind::Group, 0), later.group_record());
        assert!(!storage.has(RecordKind::FullGroupState) && !storage.has(RecordKind::HostedGroup));
    }
}

#[test]
fn a_former_host_starts_as_a_member_with_what_a_core_that_deleted_too_early_left() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, group) = started_devices(&mut memories, config);
    let reached = group.in_next_epoch(EARLIER);
    let later = with_new_host(reached.in_next_epoch(LATER));
    let message = host_line_with(&host_line_message(&later, FORMER_HOST_LINE), &[reached.owner_key_update(&later)]);
    let mut memory = Memory::new(&config, 0);
    let (node, storage) = host_lost_after_its_update(&mut memory, &storages[HOST], &message);
    assert_eq!(node.core.state().role, Role::Member);
    // In the order in which such a core deleted them; the recovery key proof apart from the others.
    let order = [
        RecordKind::OwnerKeyUpdate,
        RecordKind::OldestKeptEpoch,
        RecordKind::GroupStateCertificate,
        RecordKind::FullGroupState,
        RecordKind::HostedGroup,
    ];
    let kept = storage.kept();
    let of_a_host: Vec<_> =
        order.iter().flat_map(|one| kept.iter().filter(move |(kind, _)| kind == one)).copied().collect();
    let is_of_a_host = |kind: &RecordKind| order.contains(kind) || *kind == RecordKind::RecoveryKeyProof;
    // The record of what was approved stays beside the Group of the epoch the update led to.
    for (deleted, has_proof) in (0..=of_a_host.len()).flat_map(|deleted| [(deleted, true), (deleted, false)]) {
        let mut storage = storage.clone();
        for (kind, index) in &of_a_host[..deleted] {
            storage.remove(*kind, *index);
        }
        if !has_proof {
            storage.remove(RecordKind::RecoveryKeyProof, 0);
        }
        assert!(storage.has(RecordKind::ApprovedChange));
        assert_eq!(storage.bytes_of(RecordKind::Group, 0), reached.group_record());
        let kept = storage.kept();
        let mut memory = Memory::new(&config, 0);
        let mut node = storage.try_start(&mut memory, config).unwrap_or_else(|status| panic!("{status:?}, {kept:?}"));
        storage.store_all(&mut node);
        let state = node.core.state();
        assert_eq!(
            (state.role, state.epoch, state.group_state_number),
            (Role::Member, later.epoch, Some(LATER)),
            "{kept:?}"
        );
        assert_eq!(storage.bytes_of(RecordKind::Group, 0), later.group_record());
        assert!(!storage.kept().iter().any(|(kind, _)| is_of_a_host(kind)), "{kept:?}");
    }
}

/// Writes the records `node` asks for into `storage`: of its next generation those that `written` names, the
/// others lost as `lost` says; the Group of the epoch it hosts is not written. Whether the whole of that
/// generation is in `storage`.
fn write_part_of_generation(node: &mut Node<'_>, storage: &mut Storage, written: &[bool], lost: WriteLost) -> bool {
    let mut of_generation = written.iter();
    let mut done = Vec::new();
    while let Some(polled) = poll_record(&mut node.core) {
        let is_hosted_group = polled.kind == RecordKind::HostedGroup;
        let writes = match polled.kind {
            RecordKind::HostedGroup => false,
            kind if GENERATION_KINDS.contains(&kind) => *of_generation.next().unwrap(),
            _ => true,
        };
        let is_of_generation = GENERATION_KINDS.contains(&polled.kind);
        done.extend((is_of_generation && lost.is_done(writes)).then_some(polled.kind));
        if writes {
            storage.confirm(&mut node.core, polled);
        } else if is_hosted_group && lost.goes_on() {
            storage.lose(&mut node.core, polled, WriteLost::Failed);
        } else {
            storage.lose(&mut node.core, polled, lost);
        }
        node.take_events();
    }
    // After one that failed the core asks for no other of them.
    assert!(lost.goes_on() || of_generation.next().is_none(), "every record was asked for");
    done.len() == GENERATION
}

/// Starts the host of `storage` again, whose Group of the epoch it hosts was not written, beside what is left of
/// the records of what came after it: it is the host and writes that Group, also for the next start.
fn starts_as_host(storage: &mut Storage, epoch: u16, case: &str) {
    for _ in 0..STARTS {
        let config = managing_config();
        let mut memory = Memory::new(&config, u8::MAX);
        let started = storage.try_start(&mut memory, config);
        let mut node = started.unwrap_or_else(|status| panic!("{case}: {status:?}, {:?}", storage.kept()));
        storage.store_all(&mut node);
        assert_eq!((node.core.state().role, node.core.state().epoch), (Role::Host, epoch), "{case}");
        assert!(storage.kept().contains(&(RecordKind::HostedGroup, u32::from(epoch))), "{case}");
    }
}

/// Starts the device of `storage`, which holds the whole group state of another host, again: it is a group
/// member.
fn starts_as_member(storage: &Storage, case: &str) {
    let config = managing_config();
    let mut memory = Memory::new(&config, u8::MAX);
    let started = storage.try_start(&mut memory, config);
    let node = started.unwrap_or_else(|status| panic!("{case}: {status:?}, {:?}", storage.kept()));
    assert_eq!(node.core.state().role, Role::Member, "{case}: {:?}", storage.kept());
}

/// The starts of a device in a test: one with what was left, and one with what that one wrote.
const STARTS: usize = 2;

#[test]
fn a_host_whose_hosted_group_is_not_written_starts_beside_part_of_the_records_of_another_host() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, group) = started_devices(&mut memories, config);
    let reached = group.in_next_epoch(EARLIER);
    let next = with_new_host(reached.in_next_epoch(LATER));
    let line = |group: &TestGroup| host_line_message(group, FORMER_HOST_LINE);
    // A group state of the epoch reached, one of the epoch after it, and the update to that epoch alone.
    let messages = [
        line(&with_new_host(reached.clone())),
        host_line_with(&line(&next), &[reached.owner_key_update(&next)]),
        reached.owner_key_update(&next),
    ];
    for ((order, message), lost) in
        messages.iter().enumerate().flat_map(|message| WriteLost::ALL.map(|lost| (message, lost)))
    {
        for written in every_part_of(GENERATION).into_iter().filter(|written| written.contains(&false)) {
            let mut memory = Memory::new(&config, 0);
            let mut storage = storages[HOST].clone();
            let mut node = storage.start(&mut memory, config);
            storage.store_all(&mut node);
            update(&mut node, &OwnerKeys::new(), 0);
            for _ in UPDATE_RECORDS {
                assert!(storage.store_next(&mut node.core).is_some());
            }
            write_part_of_generation(&mut node, &mut storage, &[], lost);
            give(&mut node.core, &anyone(), message).unwrap();
            let case = format!("message {order}, {written:?} {lost:?}");
            let is_whole = write_part_of_generation(&mut node, &mut storage, &written, lost);
            // Beside the update alone they are those of the group state it hosted, not of another host.
            if is_whole && order != UPDATE_ALONE {
                starts_as_member(&storage, &case);
            } else {
                starts_as_host(&mut storage, NEXT_EPOCH, &case);
                assert!(is_whole || !storage.has(RecordKind::GroupState), "{case}: {:?}", storage.kept());
            }
        }
    }
}

/// The place of the owner key update alone among the messages of a test.
const UPDATE_ALONE: usize = 2;
/// The records of a group state and its lines.
const GENERATION_KINDS: [RecordKind; GENERATION] = [RecordKind::OwnLine, RecordKind::HostLine, RecordKind::GroupState];
/// How many there are.
const GENERATION: usize = 3;

#[test]
fn a_new_host_whose_hosted_group_is_not_written_starts_beside_part_of_the_records_of_another_host() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, group) = started_devices(&mut memories, config);
    let later = with_new_host(group.in_next_epoch(LATER));
    let message = host_line_with(&host_line_message(&later, FORMER_HOST_LINE), &[group.owner_key_update(&later)]);
    // It took the first group state approved on it, and lost the power before it wrote more.
    let mut hosting = storages[HOST].clone();
    hosting.remove(RecordKind::HostedGroup, u32::from(TEST_EPOCH));
    hosting.remove(RecordKind::GroupStateCertificate, 0);
    hosting.put(RecordKind::ApprovedChange, 0, group.approved_change_record());
    for (written, lost) in
        every_part_of(GENERATION).into_iter().flat_map(|written| WriteLost::ALL.map(|lost| (written.clone(), lost)))
    {
        let mut memory = Memory::new(&config, 0);
        let mut storage = hosting.clone();
        let mut node = storage.start(&mut memory, config);
        write_part_of_generation(&mut node, &mut storage, &[], lost);
        assert_eq!(node.core.state().role, Role::Host);
        give(&mut node.core, &anyone(), &message).unwrap();
        let case = format!("{written:?} {lost:?}");
        if write_part_of_generation(&mut node, &mut storage, &written, lost) {
            starts_as_member(&storage, &case);
        } else {
            starts_as_host(&mut storage, TEST_EPOCH, &case);
            assert!(!storage.has(RecordKind::GroupState), "{case}: {:?}", storage.kept());
        }
    }
}
