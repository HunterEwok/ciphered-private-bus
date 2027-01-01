// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Helpers of the unit tests of the group owner's work on a device: the owner keys of every epoch, the
//! answers to signature requests, and the storage of an application, from which a core starts again
//! after a loss of power at any record.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use std::collections::{BTreeMap, BTreeSet};

use super::Core;
use super::config::{Config, Limits};
use super::names::{KeyLocation, RecordKind, Role, Rule, StoreOperation};
use super::session::{SIGNING_KEY_CONFIRMING, SIGNING_KEY_OWNER, SIGNING_KEY_RECOVERY};
use super::transmit::TransportAddress;
use super::unit_group_support::{TEST_EPOCH, TestGroup, confirming_key_pair, owner_key_pair};
use super::unit_pipes_support::{HOST, Node, collect, discarded_by, give, group_of, reaches};
use super::unit_session_support::{SESSION_LOAD_PART, START};
use super::unit_state::{EARLIER, numbered, state_limits};
use super::unit_support::*;
use crate::codec::{AnyMessage, LineIndex, MessageKind, Number, split_signature};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::tests::sign_signed;
use crate::status::Status;

/// The owner key updates a core of these tests keeps.
pub(super) const KEPT_UPDATES: u32 = 3;
/// The Groups of earlier epochs it keeps.
const KEPT_EPOCHS: u32 = 3;
/// The owner keys of a test: more than any uses.
const OWNER_KEY_COUNT: u16 = 7;
/// A byte of the randomness of the owner signatures.
const SIGNING_BYTE: u8 = 0x6B;
/// The same of a signature made again.
const OTHER_SIGNING_BYTE: u8 = 0x6C;
/// The first group member's display name of a group created.
pub(super) const OWN_NAME: &[u8] = b"first host";
/// The display name of a group created.
pub(super) const NEW_GROUP_NAME: &[u8] = b"new group";
/// The longest session lifetime of a group created, in seconds.
pub(super) const NEW_LIFETIME: u32 = 600;
/// The records a test writes before it stops: more than any change has.
const MOST_RECORDS: usize = 64;

/// The configuration of a core on which the group owner manages the group.
pub(super) fn managing_config() -> Config {
    config_with(managing_limits(), KeyLocation::InLibrary)
}

/// The limits of [`managing_config`].
pub(super) fn managing_limits() -> Limits {
    Limits { kept_owner_key_updates: KEPT_UPDATES, max_hosted_epochs: KEPT_EPOCHS, ..state_limits() }
}

/// The key pairs of a group owner, for each epoch, those of the first epoch first.
pub(super) struct OwnerKeys {
    /// The confirming key of each epoch: the recovery key that the epoch before it names.
    confirming: Vec<(Vec<u8>, Vec<u8>)>,
    /// The owner key of each epoch, which signs its group states.
    owner: Vec<(Vec<u8>, Vec<u8>)>,
}

impl OwnerKeys {
    /// The keys of the group owner that the groups of the tests use, from [`TEST_EPOCH`] on. A group created
    /// on a device uses the same from epoch 0 on.
    pub(super) fn new() -> Self {
        let crypto = suite_crypto(first_suite()).unwrap();
        let epochs = || (0..OWNER_KEY_COUNT).map(|after| TEST_EPOCH.checked_add(after).unwrap());
        Self {
            confirming: epochs().map(|epoch| confirming_key_pair(crypto, epoch)).collect(),
            owner: epochs().map(|epoch| owner_key_pair(crypto, epoch)).collect(),
        }
    }

    /// The public confirming key of the epoch `after` epochs after the first.
    pub(super) fn public(&self, after: usize) -> &[u8] {
        &self.confirming[after].1
    }

    /// The public key the epoch `after` epochs after the first names as its recovery key.
    pub(super) fn next(&self, after: usize) -> &[u8] {
        self.public(after.checked_add(1).unwrap())
    }

    /// The public owner key of the epoch `after` epochs after the first.
    pub(super) fn owner(&self, after: usize) -> &[u8] {
        &self.owner[after].1
    }

    /// The public owner key of the epoch of the Group that `core` holds.
    pub(super) fn owner_of(&self, core: &Core<'_>) -> Vec<u8> {
        let group = core.managed_group().unwrap();
        let after = self.confirming.iter().position(|(_, key)| key == group.confirming_key).unwrap();
        self.owner(after).to_vec()
    }

    /// The signature of `content` with the private key of `public`.
    pub(super) fn sign(&self, public: &[u8], content: &[u8]) -> Vec<u8> {
        let (private, _) = self.confirming.iter().chain(&self.owner).find(|(_, key)| key == public).unwrap();
        sign_with(private, content)
    }

    /// Answers every owner signature request of `core`; what was signed, with which of the keys of
    /// `cpb_signing_key` and in which order.
    pub(super) fn answer(&self, core: &mut Core<'_>) -> Vec<(MessageKind, u32)> {
        core::iter::from_fn(|| {
            let request = core.poll_signature_request().unwrap()?;
            let signature = self.sign(request.public_key, request.signed_content);
            let (id, answered) = (request.request_id, (request.message_kind, request.signing_key));
            core.supply_signature(id, &signature).unwrap();
            Some(answered)
        })
        .collect()
    }
}

/// The owner key update `message` that leaves the epoch of the first of `keys`, with another signature of the
/// group owner over the same fields.
pub(super) fn update_signed_again(keys: &OwnerKeys, message: &[u8]) -> Vec<u8> {
    let suite = first_suite();
    let crypto = suite_crypto(suite).unwrap();
    let Ok(AnyMessage::OwnerKeyUpdate(update)) = AnyMessage::decode(message, suite) else {
        panic!("an owner key update")
    };
    let (to_be_signed, before) = split_signature(message, suite.lengths().owner_signature).unwrap();
    let (private, _) = keys.confirming.iter().find(|(_, key)| key == update.confirming_key.public_key).unwrap();
    let randomness = vec![OTHER_SIGNING_BYTE; crypto.private_lengths().signature(Signer::Owner).randomness];
    let mut signature = vec![0; before.len()];
    sign_signed(crypto, Signer::Owner, private, &update.group, to_be_signed, &randomness, &mut signature).unwrap();
    assert_ne!(signature, before);
    [to_be_signed, &signature[..]].concat()
}

/// The owner signature of `content` with `private`.
pub(super) fn sign_with(private: &[u8], content: &[u8]) -> Vec<u8> {
    let suite = first_suite();
    let crypto = suite_crypto(suite).unwrap();
    let randomness = vec![SIGNING_BYTE; crypto.private_lengths().signature(Signer::Owner).randomness];
    let mut signature = vec![0; suite.lengths().owner_signature];
    crypto.sign(Signer::Owner, private, &[content], &randomness, &mut signature).unwrap();
    signature
}

/// A record written or deleted: its kind and index, and whether it was deleted.
pub(super) type Written = (RecordKind, u32, bool);

/// The storage of an application.
#[derive(Clone, Default)]
pub(super) struct Storage {
    /// The records, under the values of their kinds and their indexes.
    records: BTreeMap<(u32, u32), Vec<u8>>,
    /// The records whose write or deletion was reported failed: the core may ask for the deletion of one that
    /// is not there.
    unsure: BTreeSet<(u32, u32)>,
    /// The group copy saved last.
    pub(super) copy: Option<Vec<u8>>,
}

impl Storage {
    /// Writes the next record of `core` and confirms it; `None` if none waits.
    pub(super) fn store_next(&mut self, core: &mut Core<'_>) -> Option<Written> {
        let polled = poll_record(core)?;
        Some(self.confirm(core, polled))
    }

    /// Writes or deletes `polled` and confirms it to `core`.
    pub(super) fn confirm(&mut self, core: &mut Core<'_>, polled: Polled) -> Written {
        let store_id = polled.store_id;
        let written = self.apply(polled);
        core.confirm_store(store_id, Status::Ok.value(), 0).unwrap();
        written
    }

    /// Writes or deletes `polled`, and confirms nothing.
    fn apply(&mut self, polled: Polled) -> Written {
        let deleted = polled.operation == StoreOperation::Delete;
        let place = (polled.kind.value(), polled.index);
        if deleted {
            let was_there = self.records.remove(&place).is_some();
            assert!(was_there || self.unsure.contains(&place), "{:?} {} is not there", polled.kind, polled.index);
        } else if polled.kind == RecordKind::GroupCopy {
            self.copy = Some(polled.bytes);
        } else {
            self.records.insert(place, polled.bytes);
        }
        (polled.kind, polled.index, deleted)
    }

    /// Lets the next record of `core` fail; its kind, or `None` if none waits.
    pub(super) fn fail_next(&mut self, core: &mut Core<'_>) -> Option<RecordKind> {
        let polled = poll_record(core)?;
        let kind = polled.kind;
        self.lose(core, polled, WriteLost::Failed);
        Some(kind)
    }

    /// Has the record `polled` of `core` lost as `lost` says.
    pub(super) fn lose(&mut self, core: &mut Core<'_>, polled: Polled, lost: WriteLost) {
        self.take_part(core, (polled, false), lost);
    }

    /// Writes or deletes a record of `core` and confirms it, if it is the one kept, or has it lost as `lost`
    /// says.
    pub(super) fn take_part(&mut self, core: &mut Core<'_>, (polled, kept): (Polled, bool), lost: WriteLost) {
        let store_id = polled.store_id;
        if !kept {
            self.unsure.insert((polled.kind.value(), polled.index));
        }
        if lost.is_done(kept) {
            self.apply(polled);
        }
        if let Some(status) = lost.reported(kept) {
            core.confirm_store(store_id, status.value(), 0).unwrap();
        }
    }

    /// Writes or deletes the next record of `core`, which is told that it failed all the same: an application
    /// may hold the new record after a failure, as well as the old one (`api.md` 5.2).
    pub(super) fn store_next_as_failed(&mut self, core: &mut Core<'_>) -> Option<Written> {
        let polled = poll_record(core)?;
        let written = (polled.kind, polled.index, polled.operation == StoreOperation::Delete);
        self.lose(core, polled, WriteLost::FailedButDone);
        Some(written)
    }

    /// Writes the records of `node` until the deletion of the record of `kind` waits, and lets that one fail.
    pub(super) fn fail_deletion_of(&mut self, node: &mut Node<'_>, kind: RecordKind) {
        for _ in 0..MOST_RECORDS {
            node.take_events();
            let polled = poll_record(&mut node.core).unwrap();
            if (polled.kind, polled.operation) == (kind, StoreOperation::Delete) {
                self.lose(&mut node.core, polled, WriteLost::Failed);
                return;
            }
            self.confirm(&mut node.core, polled);
        }
        panic!("the record is never deleted");
    }

    /// Writes and confirms every record of `core`, with its events polled between them.
    pub(super) fn store_all(&mut self, node: &mut Node<'_>) -> Vec<Written> {
        core::iter::from_fn(|| {
            node.take_events();
            self.store_next(&mut node.core)
        })
        .collect()
    }

    /// The kinds and indexes of the records kept.
    pub(super) fn kept(&self) -> Vec<(RecordKind, u32)> {
        self.records.keys().map(|(kind, index)| (RecordKind::from_value(*kind).unwrap(), *index)).collect()
    }

    /// Whether a record of `kind` is kept.
    pub(super) fn has(&self, kind: RecordKind) -> bool {
        self.kept().iter().any(|(kept, _)| *kept == kind)
    }

    /// The bytes of the record of `kind` under `index`.
    pub(super) fn bytes_of(&self, kind: RecordKind, index: u32) -> Vec<u8> {
        self.records[&(kind.value(), index)].clone()
    }

    /// Takes the record of `kind` under `index` out of it.
    pub(super) fn remove(&mut self, kind: RecordKind, index: u32) {
        self.records.remove(&(kind.value(), index));
    }

    /// Puts the record `bytes` of `kind` under `index` into it.
    pub(super) fn put(&mut self, kind: RecordKind, index: u32, bytes: Vec<u8>) {
        self.records.insert((kind.value(), index), bytes);
    }

    /// Gives every record to `core`, which is polled and told the time after each.
    pub(super) fn load_into(&self, core: &mut Core<'_>) {
        for ((kind, index), bytes) in &self.records {
            load_at(core, RecordKind::from_value(*kind).unwrap(), *index, bytes, SESSION_LOAD_PART).unwrap();
            poll_between_records(core);
        }
    }

    /// The device of this storage, started again in `memory` as an application starts it: a device with a
    /// session begins it, and the core is told the time.
    pub(super) fn start<'m>(&self, memory: &'m mut Memory, config: Config) -> Node<'m> {
        self.try_start(memory, config).unwrap()
    }

    /// As [`Self::start`]; the status of a start that the core refuses.
    pub(super) fn try_start<'m>(&self, memory: &'m mut Memory, config: Config) -> Result<Node<'m>, Status> {
        let mut core = memory.core(config);
        core.add_entropy(&entropy(RESTART_ENTROPY_BYTE)).unwrap();
        self.load_into(&mut core);
        core.handle_timeout(START)?;
        if core.state().role != Role::HostWithoutGroupState {
            core.start_session(START)?;
        }
        let public = core.device_public_key().unwrap().to_vec();
        let address = TransportAddress::new(RESTARTED_ADDRESS).unwrap();
        Ok(Node { core, public, address, events: Vec::new(), payloads: Vec::new() })
    }
}

/// A byte of the entropy of a core started again.
const RESTART_ENTROPY_BYTE: u8 = 0x77;
/// The transport address of a device started again.
const RESTARTED_ADDRESS: &[u8] = b"restarted";

/// A new device whose device key is made and stored.
pub(super) fn new_device(memory: &mut Memory, config: Config, position: usize) -> (Node<'_>, Storage) {
    let mut storage = Storage::default();
    let mut core = memory.core(config);
    let suite = u32::from(first_suite().value());
    core.add_entropy(&entropy(DEVICE_ENTROPY_BYTE.wrapping_add(u8::try_from(position).unwrap()))).unwrap();
    assert!(core.generate_device_key(suite).is_err(), "the seed is stored first");
    assert!(storage.store_next(&mut core).is_some());
    core.generate_device_key(suite).unwrap();
    take_records_again(&mut core);
    assert!(storage.store_next(&mut core).is_some());
    let public = core.device_public_key().unwrap().to_vec();
    let address = TransportAddress::new(format!("device {position}").as_bytes()).unwrap();
    (Node { core, public, address, events: Vec::new(), payloads: Vec::new() }, storage)
}

/// The first byte of the entropy of a new device; each adds its position.
const DEVICE_ENTROPY_BYTE: u8 = 0x91;

/// Creates a group on `node`: the calls and the signature, no record yet.
pub(super) fn create(node: &mut Node<'_>, keys: &OwnerKeys) {
    let suite = u32::from(first_suite().value());
    node.core.create_group(suite, keys.public(0), keys.public(1)).unwrap();
    assert_eq!(keys.answer(&mut node.core).len(), 1);
}

/// Drafts the first group state on `node`, a device alone in its group.
pub(super) fn draft_first(core: &mut Core<'_>) {
    core.draft_begin().unwrap();
    assert_eq!(core.draft_add_member(None, OWN_NAME), Ok(LineIndex::FIRST));
    core.draft_set_session_lifetime(NEW_LIFETIME).unwrap();
    core.draft_set_group_name(NEW_GROUP_NAME).unwrap();
}

/// Asks for the owner key update on `node` that leaves the epoch `after` epochs after the first of `keys`,
/// and gives its two signatures.
pub(super) fn update(node: &mut Node<'_>, keys: &OwnerKeys, after: usize) {
    node.core.update_owner_key(START, keys.next(after), keys.next(after.checked_add(1).unwrap())).unwrap();
    let signed = [MessageKind::OwnerKeyUpdate, MessageKind::RecoveryKeyProof];
    assert_eq!(keys.answer(&mut node.core), signed.map(|kind| (kind, SIGNING_KEY_RECOVERY)));
}

/// Approves a draft of `node` that changes nothing, and writes every record of it.
pub(super) fn approve_state(node: &mut Node<'_>, storage: &mut Storage, keys: &OwnerKeys) {
    node.core.draft_begin().unwrap();
    approve_drafted(node, storage, keys);
}

/// Approves the draft of `node` with the owner key of its epoch, and writes every record of it.
pub(super) fn approve_drafted(node: &mut Node<'_>, storage: &mut Storage, keys: &OwnerKeys) {
    approve_signed(node, keys);
    storage.store_all(node);
}

/// Approves the draft of `node` with the owner key of its epoch and gives the signatures: that of the owner
/// key confirmation first, in the first approval of an epoch.
pub(super) fn approve_signed(node: &mut Node<'_>, keys: &OwnerKeys) {
    node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    let signed = keys.answer(&mut node.core);
    let (state, confirmation) = signed.split_last().unwrap();
    assert_eq!(*state, (MessageKind::GroupState, SIGNING_KEY_OWNER));
    assert!(confirmation.iter().eq(confirmation.first().filter(|first| **first == CONFIRMATION_SIGNED)));
}

/// The public owner key of the first epoch of the tests, for a call that is refused whatever the key.
pub(super) fn any_owner_key() -> Vec<u8> {
    owner_key_pair(suite_crypto(first_suite()).unwrap(), TEST_EPOCH).1
}

/// What the confirming key signs in the first approval of an epoch.
pub(super) const CONFIRMATION_SIGNED: (MessageKind, u32) = (MessageKind::OwnerKeyConfirmation, SIGNING_KEY_CONFIRMING);

/// Two group members and the host of a group whose Group names the recovery key, with their storages; no
/// session is begun.
pub(super) fn managed_group(memories: &mut [Memory], config: Config) -> (Vec<Node<'_>>, Vec<Storage>, TestGroup) {
    let devices = memories.iter_mut().enumerate();
    let (nodes, storages): (Vec<_>, Vec<_>) =
        devices.map(|(position, memory)| new_device(memory, config, position)).unzip();
    let group = numbered(group_of(&nodes, LineIndex::at(HOST).unwrap()), EARLIER).naming_recovery_key();
    (nodes, storages, group)
}

/// Gives the host of `group` its records and the recovery key proof, and begins its session.
pub(super) fn host_starts(node: &mut Node<'_>, storage: &mut Storage, group: &TestGroup) {
    let mut records = group.host_records();
    records.push((RecordKind::RecoveryKeyProof, group.recovery_key_proof_record()));
    begins_with(node, storage, records);
}

/// Gives the group member at `line` of `group` its records and begins its session.
pub(super) fn member_starts(node: &mut Node<'_>, storage: &mut Storage, group: &TestGroup, line: LineIndex) {
    begins_with(node, storage, group.member_records(line));
}

/// Gives `node` the records `records` and begins its session.
fn begins_with(node: &mut Node<'_>, storage: &mut Storage, records: Vec<(RecordKind, Vec<u8>)>) {
    for (kind, bytes) in records {
        let index = index_of(kind, &bytes, node.core.config());
        load_at(&mut node.core, kind, index, &bytes, SESSION_LOAD_PART).unwrap();
        storage.put(kind, index, bytes);
    }
    node.core.start_session(START).unwrap();
    storage.store_all(node);
}

/// Two group members and the host of a group, their sessions begun and their messages passed. The host has
/// issued no certificate before, so it tells the group members of itself as a new host does, some of them
/// twice.
pub(super) fn started_devices(memories: &mut [Memory], config: Config) -> (Vec<Node<'_>>, Vec<Storage>, TestGroup) {
    let (mut nodes, mut storages, group) = managed_group(memories, config);
    for (index, (node, storage)) in nodes.iter_mut().zip(&mut storages).enumerate() {
        if index == HOST {
            host_starts(node, storage, &group);
        } else {
            member_starts(node, storage, &group, LineIndex::at(index).unwrap());
        }
    }
    bring_up(&mut nodes, &mut storages);
    assert!(nodes.iter().all(|node| node.core.state().ready));
    (nodes, storages, group)
}

/// Passes messages among `nodes` and writes their records until nothing is left; the messages discarded.
pub(super) fn settle_stored(nodes: &mut [Node<'_>], storages: &mut [Storage]) -> Vec<(usize, Rule)> {
    let (mut discarded, mut rounds) = (Vec::new(), Rounds::default());
    loop {
        rounds.begin();
        let written: usize =
            nodes.iter_mut().zip(storages.iter_mut()).map(|(node, storage)| storage.store_all(node).len()).sum();
        let passed = settle_counted(nodes, &mut discarded);
        if written == 0 && passed == 0 {
            return discarded;
        }
    }
}

/// As [`settle_stored`], where the group members discard only what the host sends of a group state they do not hold
/// yet, or hold already.
pub(super) fn bring_up(nodes: &mut [Node<'_>], storages: &mut [Storage]) {
    let discarded = settle_stored(nodes, storages);
    assert!(discarded.iter().all(|(node, rule)| *node != HOST && *rule == Rule::GroupStateNumber), "{discarded:?}");
}

/// Passes the messages the nodes send now; how many there were.
fn settle_counted(nodes: &mut [Node<'_>], discarded: &mut Vec<(usize, Rule)>) -> usize {
    let messages = collect(nodes);
    for message in &messages {
        for to in 0..nodes.len() {
            if reaches(nodes, message, to) {
                let from = nodes[message.from].address;
                match give(&mut nodes[to].core, &from, &message.bytes) {
                    Ok(()) => {}
                    Err(Status::Discarded) => discarded.push((to, discarded_by(&nodes[to].core))),
                    Err(status) => panic!("node {to} refused a message: {status:?}"),
                }
            }
        }
    }
    messages.len()
}

/// What a device holds: its role, epoch and group state number, and the records of its application.
pub(super) type Held = (Role, u16, Option<Number>, Vec<(RecordKind, u32)>);

/// What `core` holds with the records of `storage`.
pub(super) fn held(core: &Core<'_>, storage: &Storage) -> Held {
    let state = core.state();
    (state.role, state.epoch, state.group_state_number, storage.kept())
}

/// Begins on `node` what `act` begins. An approval on a device that made no random value in this startup
/// is refused until the record of its random seed is written: that record is written, and `act` begins again.
fn begin(act: &dyn Fn(&mut Node<'_>), node: &mut Node<'_>, storage: &mut Storage) {
    act(node);
    if !node.core.management.has_change() && !node.core.random.can_fill() {
        storage.store_all(node);
        act(node);
    }
}

/// Drafts the first group state of a group created on `node` and approves it with the owner key of `keys`,
/// unless the approval waits for the record of the random seed of this startup.
pub(super) fn approve_first(node: &mut Node<'_>, keys: &OwnerKeys) {
    draft_first(&mut node.core);
    let approved = node.core.approve_draft(START, &keys.owner_of(&node.core));
    assert!(matches!(approved, Ok(()) | Err(Status::SeedNotStored)), "{approved:?}");
}

/// Approves the draft of `node` with `owner_key` as an application does: an approval refused until the
/// record of the random seed of this startup is written is made again once it is.
pub(super) fn approve_with_seed(node: &mut Node<'_>, storage: &mut Storage, owner_key: &[u8]) {
    if node.core.approve_draft(START, owner_key) == Err(Status::SeedNotStored) {
        storage.store_all(node);
        node.core.approve_draft(START, owner_key).unwrap();
    }
}

/// Has the power lost after each record of what `act` begins on the device of `before`, with the owner
/// signatures it asks for given, starts it again and lets it go on; what it holds each time, that after no
/// record first, that of a whole run last.
pub(super) fn lose_power_at_every_record(
    config: &Config,
    keys: &OwnerKeys,
    before: &Storage,
    act: &dyn Fn(&mut Node<'_>),
) -> Vec<Held> {
    let mut reached = Vec::new();
    for records in 0..MOST_RECORDS {
        let mut storage = before.clone();
        let mut memory = Memory::new(config, 0);
        let mut node = storage.start(&mut memory, *config);
        storage.store_all(&mut node);
        begin(act, &mut node, &mut storage);
        let written = (0..records)
            .take_while(|_| {
                keys.answer(&mut node.core);
                node.take_events();
                storage.store_next(&mut node.core).is_some()
            })
            .count();
        // The change goes on after the start and gives the copy again, though it was saved before.
        let goes_on = node.core.management.has_change();
        let saved = storage.copy.take().filter(|saved| before.copy.as_ref() != Some(saved));
        let mut memory = Memory::new(config, u8::MAX);
        let mut node = storage.start(&mut memory, *config);
        storage.store_all(&mut node);
        // A copy given again is the same one.
        let given_again = storage.copy.is_some();
        assert!(saved.is_none() || storage.copy == saved || !(goes_on || given_again), "after {written} records");
        reached.push(held(&node.core, &storage));
        if written < records {
            return reached;
        }
    }
    panic!("the change has no end")
}

/// Lets one record fail of what `act` begins on the device of `before`, another one each time, and lets it go
/// on at a later time; the record that failed, and what the device holds in the end. That is the same whether
/// what the record asked for was done or not, and after one more start.
pub(super) fn fail_every_record(
    config: &Config,
    keys: &OwnerKeys,
    before: &Storage,
    act: &dyn Fn(&mut Node<'_>),
) -> Vec<(RecordKind, Held)> {
    let scenario = Scenario { config, keys, before, act };
    let [failed, done] = WriteLost::REPORTED.map(|lost| fail_every_record_as(&scenario, lost));
    assert_eq!(failed, done, "whether what failed was done or not");
    failed
}

/// As [`fail_every_record`], where each record is lost as `lost` says.
fn fail_every_record_as(scenario: &Scenario<'_>, lost: WriteLost) -> Vec<(RecordKind, Held)> {
    let Scenario { config, keys, before, act } = *scenario;
    let mut reached = Vec::new();
    for records in 0..MOST_RECORDS {
        let mut storage = before.clone();
        let mut memory = Memory::new(config, 0);
        let mut node = storage.start(&mut memory, *config);
        storage.store_all(&mut node);
        begin(act, &mut node, &mut storage);
        for _ in 0..records {
            keys.answer(&mut node.core);
            node.take_events();
            storage.store_next(&mut node.core);
        }
        keys.answer(&mut node.core);
        node.take_events();
        let Some(polled) = poll_record(&mut node.core) else { return reached };
        let failed = polled.kind;
        storage.lose(&mut node.core, polled, lost);
        // The power may be lost here.
        let mut memory = Memory::new(config, u8::MAX);
        if let Err(status) = storage.try_start(&mut memory, *config) {
            panic!("{failed:?} {lost:?} after {records} records: {status:?}, {:?}", storage.kept());
        }
        for _ in 0..ROUNDS_AFTER_FAILURE {
            keys.answer(&mut node.core);
            storage.store_all(&mut node);
            node.core.handle_timeout(RETRY_TIME).unwrap();
        }
        let after = held(&node.core, &storage);
        let mut memory = Memory::new(config, u8::MAX);
        let mut node = storage.start(&mut memory, *config);
        storage.store_all(&mut node);
        assert_eq!(held(&node.core, &storage), after, "{failed:?} {lost:?} after {records} records");
        reached.push((failed, after));
    }
    panic!("the change has no end")
}

/// A device and what begins on it.
struct Scenario<'a> {
    config: &'a Config,
    keys: &'a OwnerKeys,
    /// The records of the device before.
    before: &'a Storage,
    /// What begins.
    act: &'a dyn Fn(&mut Node<'_>),
}

/// The device of `scenario` in `memory` once what begins on it has begun, with its storage; the first `sets`
/// sets of records that wait together are written, and the set after them waits, polled.
fn before_set<'m>(scenario: &Scenario<'_>, memory: &'m mut Memory, sets: usize) -> (Node<'m>, Storage, Vec<Polled>) {
    let mut storage = scenario.before.clone();
    let mut node = storage.start(memory, *scenario.config);
    storage.store_all(&mut node);
    begin(scenario.act, &mut node, &mut storage);
    let mut waiting = Vec::new();
    for _ in 0..=sets {
        for polled in waiting.drain(..) {
            storage.confirm(&mut node.core, polled);
        }
        scenario.keys.answer(&mut node.core);
        node.take_events();
        waiting.extend(core::iter::from_fn(|| poll_record(&mut node.core)));
    }
    (node, storage, waiting)
}

/// What the device of `scenario` holds once the sets of records before the set `set` are written, and of that
/// set the records that `kept` names of those waiting. The other records of the set are lost as `lost` says:
/// after a failed write the device goes on. Then it is started again from what was written; a start that the
/// core refuses fails the test.
fn held_after_part_of_set(scenario: &Scenario<'_>, set: usize, kept: &[bool], lost: WriteLost) -> Held {
    let (config, keys) = (scenario.config, scenario.keys);
    let mut memory = Memory::new(config, 0);
    let (mut node, mut storage, waiting) = before_set(scenario, &mut memory, set);
    let kinds: Vec<_> = waiting.iter().map(|polled| polled.kind).collect();
    for (polled, kept) in waiting.into_iter().zip(kept) {
        storage.take_part(&mut node.core, (polled, *kept), lost);
    }
    for _ in 0..ROUNDS_AFTER_FAILURE {
        if lost.goes_on() {
            keys.answer(&mut node.core);
            storage.store_all(&mut node);
            node.core.handle_timeout(RETRY_TIME).unwrap();
        }
    }
    storage.copy = None;
    let mut memory = Memory::new(config, u8::MAX);
    let started = storage.try_start(&mut memory, *config);
    let mut node =
        started.unwrap_or_else(|status| panic!("set {set} {kinds:?}, written {kept:?}, {lost:?}: {status:?}"));
    storage.store_all(&mut node);
    held(&node.core, &storage)
}

/// Has every part written of each set of several records that wait together in what `act` begins on the
/// device of `before`, the rest of the set lost by failed writes or by a loss of power, and starts the device
/// again. The start must pass, and the device is then the last of `after_a_record`, what
/// [`lose_power_at_every_record`] gives, if it went on and wrote again what had failed, and one of them after a
/// loss of power. How many records each set has, those of one record too.
pub(super) fn write_every_part_of_every_set(
    config: &Config,
    keys: &OwnerKeys,
    before: &Storage,
    act: &dyn Fn(&mut Node<'_>),
    after_a_record: &[Held],
) -> Vec<usize> {
    let scenario = Scenario { config, keys, before, act };
    let allowed: Vec<_> = after_a_record.iter().map(|(role, epoch, number, _)| (*role, *epoch, *number)).collect();
    let sizes: Vec<usize> = (0..MOST_RECORDS)
        .map(|set| before_set(&scenario, &mut Memory::new(config, 0), set).2.len())
        .take_while(|size| *size > 0)
        .collect();
    assert!(sizes.len() < MOST_RECORDS, "the change has no end");
    let after_all = allowed.last_chunk::<1>().unwrap();
    for (set, size) in sizes.iter().enumerate().filter(|(_, size)| **size > 1) {
        let parts = every_part_of(*size).into_iter().flat_map(|part| WriteLost::ALL.map(|lost| (part.clone(), lost)));
        for (part, lost) in parts {
            let (role, epoch, number, _) = held_after_part_of_set(&scenario, set, &part, lost);
            let allowed = if lost.goes_on() { after_all } else { &allowed[..] };
            assert!(
                allowed.contains(&(role, epoch, number)),
                "set {set} {part:?} {lost:?}: {role:?} {epoch} {number:?}"
            );
        }
    }
    sizes
}

/// The time at which a record that failed is tried again.
pub(super) const RETRY_TIME: u64 = START + 1;
/// The rounds of answers, records and time that let a change go on to its end after a failure.
const ROUNDS_AFTER_FAILURE: usize = 4;
