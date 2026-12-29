// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the owner key of an epoch (format 6.10, 7.1, 11.3, 11.5): the group state that carries its
//! confirmation, the one owner key a device takes in an epoch, the keys that the first approval of an epoch
//! excludes, and an approval that ends between its two signatures.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::names::{GroupStateSource, Role, Rule};
use super::session::SIGNING_KEY_OWNER;
use super::unit_group_support::*;
use super::unit_manage_support::*;
use super::unit_packets_support::device_private;
use super::unit_pipes_support::*;
use super::unit_session_support::START;
use super::unit_state::{
    LATER, anyone, confirm_with, host_line_message, members_behind, number_and_ready, numbered, sealed_between,
    settle_apart, update_with,
};
use super::unit_support::*;
use super::unit_take_copy::{copy_of, give_copy};
use crate::codec::{Element, GroupCopy, LineIndex, MessageKind, Reader};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// The epoch after the first of the keys of the group owner, and the one after it.
const NEXT: usize = 1;
const THIRD: usize = 2;
/// One byte more than an owner key has.
const ONE_MORE: u8 = 0;

/// What the group owner signs in the first approval of an epoch, in order.
const FIRST_APPROVAL: [(MessageKind, u32); 2] = [CONFIRMATION_SIGNED, (MessageKind::GroupState, SIGNING_KEY_OWNER)];
/// What the group owner signs in a later approval.
const LATER_APPROVAL: [(MessageKind, u32); 1] = [(MessageKind::GroupState, SIGNING_KEY_OWNER)];

/// The draft of `core` as it shows it: its epoch, application data hash and name, and of each line the key
/// reference and the name.
type Drafted = (u16, Vec<u8>, Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>);

/// The draft of `core`.
fn drafted(core: &Core<'_>) -> Drafted {
    let draft = core.whole_group_state(GroupStateSource::Draft).unwrap();
    let lines = (0..draft.line_count).map(|index| {
        let line = core.whole_group_state_line(GroupStateSource::Draft, index).unwrap();
        (line.device.as_bytes().to_vec(), line.display_name.to_vec())
    });
    (draft.epoch, draft.application_data_hash.as_bytes().to_vec(), draft.group_name.to_vec(), lines.collect())
}

/// The check that `core` named last.
fn refused_by(core: &Core<'_>) -> Rule {
    core.last_error().unwrap().rule
}

/// An owner key pair of the epoch of the test groups other than the one their group states are signed with.
fn another_owner_key() -> (Vec<u8>, Vec<u8>) {
    owner_key_pair(suite_crypto(first_suite()).unwrap(), TEST_EPOCH + EPOCH_STEP)
}

/// Asserts that `core` refuses to approve its draft with `owner_key`, naming the check of the owner key, and
/// asks for no signature.
fn assert_excluded(core: &mut Core<'_>, owner_key: &[u8]) {
    assert_eq!(core.approve_draft(START, owner_key), Err(Status::InvalidArgument));
    assert_eq!(refused_by(core), Rule::OwnerKey);
    assert!(core.poll_signature_request().unwrap().is_none());
}

/// The signature of the owner key confirmation in the group copy saved last with `storage`.
fn confirmation_in(storage: &Storage) -> Vec<u8> {
    let copy = copy_of(storage);
    let copy = GroupCopy::read(&mut Reader::new(&copy), first_suite()).unwrap();
    copy.full_group_state.group_state.owner_key_confirmation.confirming_signature.to_vec()
}

#[test]
fn a_group_member_takes_no_group_state_of_another_owner_key_in_its_epoch() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    let own = LineIndex::at(FIRST).unwrap();
    let (private, public) = another_owner_key();
    // The confirming key confirmed that key too, and every signature verifies.
    let of_other_key = later.clone().with_owner_key(private.clone(), public.clone());
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&of_other_key, own)), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::OwnerKey);
    assert!(poll_record(&mut nodes[FIRST].core).is_none(), "a refused group state writes nothing");
    // An owner key that nobody confirmed fails the signature, whichever key it is.
    for unconfirmed in [later.clone(), of_other_key].map(TestGroup::with_unsigned_confirmation) {
        let message = host_line_message(&unconfirmed, own);
        assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &message), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Signature);
    }
    // The group state of the owner key of the epoch is taken.
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&later, own)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle_apart(&mut nodes);
    // The number of the certificate that came with it is written next.
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));

    // The same in a group state update packet of the host.
    let ahead = numbered(later, LATER.plus(1));
    let host_private = device_private(&nodes[HOST].core);
    let offer = |group: &TestGroup| update_with(&host_private, group, FIRST, |parts| parts.number = LATER.get());
    let refused = [
        (ahead.clone().with_owner_key(private, public), Rule::OwnerKey),
        (ahead.clone().with_unsigned_confirmation(), Rule::Signature),
    ];
    for (group, rule) in refused {
        let packet = sealed_between(&mut nodes, HOST, FIRST, &offer(&group));
        assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), rule);
        assert!(poll_record(&mut nodes[FIRST].core).is_none());
    }
    let packet = sealed_between(&mut nodes, HOST, FIRST, &offer(&ahead));
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER.plus(1)), true));
}

#[test]
fn a_group_copy_is_taken_by_its_signatures_whatever_owner_key_the_device_holds() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = managed_group(&mut memories, config);
    // The group member holds the group state of one owner key of the epoch, the host that of another one,
    // which the confirming key confirmed as well.
    let (private, public) = another_owner_key();
    assert_eq!(public, keys.owner(NEXT));
    let of_other_key = group.clone().with_owner_key(private, public.clone());
    member_starts(&mut nodes[FIRST], &mut storages[FIRST], &group, LineIndex::at(FIRST).unwrap());
    host_starts(&mut nodes[HOST], &mut storages[HOST], &of_other_key);
    nodes[HOST].core.draft_begin().unwrap();
    // The host approves with the owner key of the group state it holds, and with no other.
    assert_excluded(&mut nodes[HOST].core, keys.owner(0));
    nodes[HOST].core.approve_draft(START, &public).unwrap();
    assert_eq!(keys.answer(&mut nodes[HOST].core), LATER_APPROVAL);
    storages[HOST].store_all(&mut nodes[HOST]);
    let copy = copy_of(&storages[HOST]);
    // From the network the member does not take that group state.
    let later = numbered(of_other_key, LATER);
    let message = host_line_message(&later, LineIndex::at(FIRST).unwrap());
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::OwnerKey);
    // The copy it takes: the group owner gave it on this device (format 11.5).
    let member = &mut nodes[FIRST];
    give_copy(&mut member.core, &copy, keys.next(0), copy.len()).unwrap();
    storages[FIRST].store_all(member);
    assert_eq!(member.core.state().role, Role::Member);
    assert_eq!(member.core.whole_group_state(GroupStateSource::Copy).unwrap().group_state_number, Some(LATER));
}

#[test]
fn the_first_approval_of_an_epoch_takes_no_key_that_the_group_owner_holds_for_something_else() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    draft_first(&mut node.core);
    let before = drafted(&node.core);
    // Not the confirming key of the Group, and not the recovery key that the Group names.
    assert_excluded(&mut node.core, keys.public(0));
    assert_excluded(&mut node.core, keys.next(0));
    // Nor bytes that are no owner key of the cipher suite.
    let owner = keys.owner(0).to_vec();
    let longer = [&owner[..], &[ONE_MORE]].concat();
    for other in [&longer[..], &owner[1..], &[]] {
        assert_eq!(node.core.approve_draft(START, other), Err(Status::InvalidArgument));
        assert!(node.core.poll_signature_request().unwrap().is_none());
    }
    assert_eq!(drafted(&node.core), before, "a refused approval leaves the draft");
    // The confirming key signs the owner key confirmation, then the owner key the group state.
    node.core.approve_draft(START, &owner).unwrap();
    let request = node.core.poll_signature_request().unwrap().unwrap();
    assert_eq!((request.message_kind, request.signing_key), CONFIRMATION_SIGNED);
    assert_eq!(request.public_key, keys.public(0));
    let (id, signature) = (request.request_id, keys.sign(request.public_key, request.signed_content));
    node.core.supply_signature(id, &signature).unwrap();
    let request = node.core.poll_signature_request().unwrap().unwrap();
    assert_eq!((request.message_kind, request.signing_key), LATER_APPROVAL[0]);
    assert_eq!(request.public_key, owner);
    let (id, signature) = (request.request_id, keys.sign(request.public_key, request.signed_content));
    node.core.supply_signature(id, &signature).unwrap();
    storage.store_all(&mut node);
    assert_eq!(node.core.state().role, Role::Host);
    let confirmation = confirmation_in(&storage);

    // A later approval of the epoch takes the owner key of the epoch and no other, asks for its signature
    // alone, and carries the same confirmation.
    node.core.draft_begin().unwrap();
    for other in [keys.owner(NEXT), keys.public(0), keys.next(0)] {
        assert_excluded(&mut node.core, other);
    }
    node.core.approve_draft(START, &owner).unwrap();
    assert_eq!(keys.answer(&mut node.core), LATER_APPROVAL);
    storage.store_all(&mut node);
    assert_eq!(confirmation_in(&storage), confirmation);

    // In the next epoch the first approval takes neither its confirming key, nor its recovery key, nor the
    // owner key of the group state from which the draft is made.
    update(&mut node, &keys, 0);
    storage.store_all(&mut node);
    node.core.draft_begin().unwrap();
    for excluded in [keys.public(NEXT), keys.next(NEXT), &owner[..]] {
        assert_excluded(&mut node.core, excluded);
    }
    node.core.approve_draft(START, keys.owner(NEXT)).unwrap();
    assert_eq!(keys.answer(&mut node.core), FIRST_APPROVAL);
    storage.store_all(&mut node);
    assert_ne!(confirmation_in(&storage), confirmation);
    // That owner key is the one of its epoch from then on.
    node.core.draft_begin().unwrap();
    assert_excluded(&mut node.core, keys.owner(THIRD));
    node.core.approve_draft(START, keys.owner(NEXT)).unwrap();
    assert_eq!(keys.answer(&mut node.core), LATER_APPROVAL);
}

#[test]
fn a_first_approval_that_ends_between_its_two_signatures_leaves_no_owner_key_of_the_epoch() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    // The group owner cancels the first request, or the second one after the first is answered.
    for answered_first in [false, true] {
        let mut memory = Memory::new(&config, 0);
        let (mut node, mut storage) = new_device(&mut memory, config, 0);
        create(&mut node, &keys);
        storage.store_all(&mut node);
        draft_first(&mut node.core);
        let before = drafted(&node.core);
        node.core.approve_draft(START, keys.owner(0)).unwrap();
        storage.store_all(&mut node);
        let mut request = node.core.poll_signature_request().unwrap().unwrap();
        assert_eq!((request.message_kind, request.signing_key), CONFIRMATION_SIGNED);
        if answered_first {
            let (id, signature) = (request.request_id, keys.sign(request.public_key, request.signed_content));
            node.core.supply_signature(id, &signature).unwrap();
            assert!(poll_record(&mut node.core).is_none(), "nothing is written between the two signatures");
            request = node.core.poll_signature_request().unwrap().unwrap();
            assert_eq!((request.message_kind, request.public_key), (MessageKind::GroupState, keys.owner(0)));
        }
        let id = request.request_id;
        node.core.cancel_signature_request(id).unwrap();
        // The draft is as it was, nothing is written, and the epoch has no owner key: the group owner may
        // approve with another one, and is asked for both signatures again.
        assert!(storage.store_all(&mut node).is_empty());
        assert_eq!(drafted(&node.core), before, "{answered_first}");
        node.core.approve_draft(START, keys.owner(NEXT)).unwrap();
        assert_eq!(keys.answer(&mut node.core), FIRST_APPROVAL);
        storage.store_all(&mut node);
        assert_eq!(node.core.state().role, Role::Host);
        node.core.draft_begin().unwrap();
        assert_excluded(&mut node.core, keys.owner(0));
    }
}

#[test]
fn a_loss_of_power_between_the_two_signatures_leaves_no_owner_key_of_the_epoch() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    draft_first(&mut node.core);
    node.core.approve_draft(START, keys.owner(0)).unwrap();
    storage.store_all(&mut node);
    let request = node.core.poll_signature_request().unwrap().unwrap();
    let (id, signature) = (request.request_id, keys.sign(request.public_key, request.signed_content));
    node.core.supply_signature(id, &signature).unwrap();
    assert!(storage.store_all(&mut node).is_empty());
    // The device starts again from what was written: it holds no group state and no draft, and the first
    // approval of the epoch takes another owner key.
    let mut again = Memory::new(&config, 0);
    let mut started = storage.start(&mut again, config);
    assert_eq!(started.core.state().role, Role::HostWithoutGroupState);
    assert!(started.core.poll_signature_request().unwrap().is_none());
    assert_eq!(started.core.whole_group_state(GroupStateSource::Draft).map(|_| ()), Err(Status::WrongState));
    draft_first(&mut started.core);
    approve_with_seed(&mut started, &mut storage, keys.owner(NEXT));
    storage.store_all(&mut started);
    assert_eq!(keys.answer(&mut started.core), FIRST_APPROVAL);
    storage.store_all(&mut started);
    assert_eq!(started.core.state().role, Role::Host);
}
