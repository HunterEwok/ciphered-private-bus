// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The next epoch of the group (format 6.5): the checks of an owner key update as a link from the
//! Group the core holds to the Group of the next epoch, and the move of a group member into it.
//!
//! A group member that takes a link on its own writes the Group it reaches as `CPB_RECORD_GROUP`
//! and holds it once the record is confirmed: it keeps the group state of the epoch before, ends
//! its session and begins a new one, and asks the host for a group state of its epoch when a
//! message of the host names one (format 9.6, 9.11). Until it holds one it takes no group state
//! certificate, opens no transfer and takes no setup packet. A host that takes such a link is the
//! host no longer and moves as a group member ([`super::former_host`]).

use super::Core;
use super::events::Event;
use super::failure::{Failure, here};
use super::group::{encode_group_record, reference};
use super::log::MAX_HASH_LENGTH;
use super::manage_records::Leftover;
use super::names::{RecordKind, Role, Rule};
use super::receive::{Discard, Refusal};
use super::session::held_group;
use super::state::RecordsLeft;
use super::store::{OwedRecord, StoreContent, StoreQueue};
use super::waiting::MissingUpdates;
use crate::codec::{Element, Group, List, Number, OwnerKeyUpdate, RecoveryKey, RefHashValue, label, split_signature};
use crate::crypto::{Signer, SuiteCrypto};
use crate::limits::next_epoch;
use crate::signed::verify_signed;
use crate::status::Status;

/// The section of the owner key update and its checks.
const SECTION_EPOCH: &core::ffi::CStr = c"format 6.5";
/// The section of the records and their confirmation.
const SECTION_STORE: &core::ffi::CStr = c"api 5.2";
/// The section of an owner key update that the group owner approved on the device.
const SECTION_APPROVED_UPDATE: &core::ffi::CStr = c"format 11.4";

/// The records the move writes before the core moves: the Group of the next epoch.
const GROUP_RECORDS: usize = 1;

/// The records of the new session the move begins: the boot count.
pub(super) const SESSION_RECORDS: usize = 1;

/// The Group of the next epoch, whose record is being written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PendingEpoch {
    /// Its epoch.
    epoch: u16,
    /// The records not yet written of those a host writes first, to go on from as a group member.
    member_records: RecordsLeft,
    /// Whether its record is queued: it follows those records.
    queued: bool,
    /// Whether its record is written.
    stored: bool,
    /// Whether a group copy taken leads to it, which the device then goes on holding.
    by_copy: bool,
    /// The latest epoch the core reported or held: a group copy may lead through several.
    reported: u16,
}

impl PendingEpoch {
    /// The records not yet written of those a host writes first.
    pub(super) const fn member_records(&mut self) -> &mut RecordsLeft {
        &mut self.member_records
    }
}

/// Whether `public_key` of the suite of `crypto` is the recovery key that `group` names (format 6.5).
///
/// # Errors
///
/// The provider fails, a defect.
pub(super) fn is_recovery_key(crypto: &dyn SuiteCrypto, group: &Group<'_>, public_key: &[u8]) -> Result<bool, Failure> {
    let hash = recovery_key_hash(crypto, public_key)?;
    Ok(hash.get(..crypto.suite().lengths().hash) == Some(group.recovery_key_hash))
}

/// Whether `group` names its own confirming key as its recovery key: no device takes or makes such a
/// Group, for that key is known to everyone, and a recovery key is not before its update (format 6.5).
///
/// # Errors
///
/// The provider fails, a defect.
pub(super) fn names_its_confirming_key(crypto: &dyn SuiteCrypto, group: &Group<'_>) -> Result<bool, Failure> {
    is_recovery_key(crypto, group, group.confirming_key)
}

/// The hash by which a Group names `public_key` of the suite of `crypto` as its recovery key, in the
/// first Nh bytes (format 6.5).
///
/// # Errors
///
/// The provider fails, a defect.
pub(super) fn recovery_key_hash(crypto: &dyn SuiteCrypto, public_key: &[u8]) -> Result<[u8; MAX_HASH_LENGTH], Failure> {
    let suite = crypto.suite();
    let named = RecoveryKey { cipher_suite: suite, public_key };
    let mut hash = [0; MAX_HASH_LENGTH];
    reference(crypto, label::RECOVERY_KEY, RefHashValue::Written(&|sink| named.write(suite, sink)), &mut hash)?;
    Ok(hash)
}

/// The Group that `link` reaches from `group`, once it passes every check of format 6.5; the
/// costliest, its signature over the bytes `to_be_signed` of the link, comes last.
pub(super) fn follow_link<'a>(
    crypto: &dyn SuiteCrypto,
    group: &Group<'_>,
    link: &OwnerKeyUpdate<'a>,
    to_be_signed: &[u8],
) -> Result<Group<'a>, Rule> {
    if link.group != *group {
        return Err(Rule::Epoch);
    }
    // No epoch comes after `max_epoch` (format 13.1).
    let epoch = next_epoch(group.epoch).map_err(|_| Rule::Epoch)?;
    // Reading refused an update, or a key in it, of another suite than that of the group.
    let confirming_key = link.confirming_key.public_key;
    if !is_recovery_key(crypto, group, confirming_key).map_err(|_| Rule::None)? {
        return Err(Rule::RecoveryKey);
    }
    // The Group reached would name the key just revealed, its own confirming key, as its recovery key.
    if link.recovery_key_hash == group.recovery_key_hash {
        return Err(Rule::RecoveryKey);
    }
    verify_signed(crypto, Signer::Owner, confirming_key, group, to_be_signed, link.owner_signature)
        .map_err(|_| Rule::Signature)?;
    Ok(Group { confirming_key, epoch, recovery_key_hash: link.recovery_key_hash })
}

impl Core<'_> {
    /// Takes an owner key update that came on its own, from anyone: `message` is `link` as it came
    /// (format 6.5; C.3, group member, `owner_key_update`). The Group it reaches is written before
    /// the core moves.
    pub(super) fn take_owner_key_update(&mut self, link: &OwnerKeyUpdate<'_>, message: &[u8]) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location));
        let internal = |location| Failure::new(Status::Internal, SECTION_EPOCH, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        self.retry_kept_records();
        // One change of the group held is written at a time.
        let has_room = if held.is_host() {
            self.has_room_for_member_records()
        } else {
            StoreQueue::has_room(self.store_table, GROUP_RECORDS)
        };
        // The update approved on this device fails no check: the core takes it in its order, from what
        // was approved on it, and the same one from the network changes nothing (format 11.4).
        if self.is_approved_update(link, message).map_err(|rule| discard(rule, SECTION_EPOCH, here!()))? {
            return Err(discard(Rule::None, SECTION_APPROVED_UPDATE, here!()));
        }
        if self.changes_group() || !has_room {
            return Err(discard(Rule::Capacity, SECTION_STORE, here!()));
        }
        let epoch = match self.follow(link, message) {
            Ok(epoch) => epoch,
            Err(rule) => {
                self.drop_next_group();
                return Err(discard(rule, SECTION_EPOCH, here!()));
            }
        };
        // An update made on the device does not come this way: a host that takes one from others is
        // the host no longer (format 6.5, 11.6).
        let member_records = if held.is_host() { self.write_member_records()? } else { RecordsLeft::default() };
        let reported = epoch.saturating_sub(1);
        self.pending_epoch =
            Some(PendingEpoch { epoch, member_records, queued: false, stored: false, by_copy: false, reported });
        self.next_records_wait = false;
        self.advance_epoch_records()?;
        self.step(SECTION_EPOCH, here!());
        Ok(())
    }

    /// Follows `link`, whose bytes are `encoded`, from the Group reached so far, and keeps the Group
    /// it reaches as a candidate beside the one held (format 6.5, 13.3); returns its epoch.
    pub(super) fn follow(&mut self, link: &OwnerKeyUpdate<'_>, encoded: &[u8]) -> Result<u16, Rule> {
        let (suite, crypto) = self.group_crypto().map_err(|_| Rule::None)?;
        let (to_be_signed, _) =
            split_signature(encoded, suite.lengths().owner_signature).map_err(|_| Rule::Malformed)?;
        let next = follow_link(crypto, &self.reached_group().map_err(|_| Rule::None)?, link, to_be_signed)?;
        let length =
            encode_group_record(RecordKind::Group, suite, &|sink| next.write(suite, sink), self.areas.next_group)
                .map_err(|_| Rule::None)?;
        self.group_records.next_group = Some(length);
        Ok(next.epoch)
    }

    /// Follows the owner key updates `links` of an offer of a group state, one at a time and in
    /// order, from the Group held (format 7.4, check 1; 13.3).
    ///
    /// Those of a message longer than the area for messages received were followed as they came
    /// ([`super::long_message`]): the list is empty then, and the first check one failed is kept.
    pub(super) fn follow_all(&mut self, links: &List<'_, OwnerKeyUpdate<'_>>) -> Result<(), Rule> {
        if let Some(rule) = self.failed_link {
            return Err(rule);
        }
        let mut links = links.iter();
        while let Some(next) = links.next_with_encoding() {
            let (link, encoded) = next.map_err(|_| Rule::Malformed)?;
            self.follow(&link, encoded)?;
        }
        Ok(())
    }

    /// Has the record of the Group held written, which a group state of a later epoch brought.
    pub(super) fn owe_group_record(&mut self) -> Result<(), Failure> {
        self.drop_group_record();
        self.group_record = OwedRecord::Owed;
        self.advance_group_record()
    }

    /// The record of the Group held is written no more.
    pub(super) fn drop_group_record(&mut self) {
        StoreQueue::unqueue(self.store_table, |content| *content == StoreContent::Group);
        self.group_record = OwedRecord::None;
    }

    /// Queues the record of the Group held if it is owed. While the record of a later Group is being written,
    /// which takes its place, it waits: that one makes it needless.
    pub(super) fn advance_group_record(&mut self) -> Result<(), Failure> {
        if self.group_record != OwedRecord::Owed
            || self.pending_epoch.is_some()
            || self.management.is_taking()
            || StoreQueue::holds(self.store_table, |content| *content == StoreContent::Group)
            || !StoreQueue::has_room(self.store_table, GROUP_RECORDS)
        {
            return Ok(());
        }
        self.queue_record(StoreContent::Group)?;
        self.group_record = OwedRecord::Writing;
        Ok(())
    }

    /// Whether a former host has the records of a host deleted now: not before the Group it goes on with is
    /// written. A start of the device finds the Group of an epoch it hosted until then, and needs them beside
    /// it.
    pub(super) fn may_delete_records_of_a_host(&self) -> bool {
        !(self.former_host.deletes() && self.group_record.is_missing())
    }

    /// Queues the record of the Group of the next epoch once those a host writes before it are written.
    pub(super) fn advance_epoch_records(&mut self) -> Result<(), Failure> {
        self.advance_group_record()?;
        self.advance_kept()?;
        self.ask_for_next_records()?;
        if !self.next_records_wait
            && self.pending_epoch.is_some_and(|pending| !pending.queued && pending.member_records.is_empty())
            && StoreQueue::has_room(self.store_table, GROUP_RECORDS)
        {
            self.queue_record(StoreContent::NextGroup)?;
            if let Some(pending) = self.pending_epoch.as_mut() {
                pending.queued = true;
            }
        }
        Ok(())
    }

    /// The Group the owner key updates taken so far reach: the candidate beside the Group held, or
    /// the Group held if none was taken.
    pub(super) fn reached_group(&self) -> Result<Group<'_>, Failure> {
        match self.group_records.next_group {
            Some(length) => held_group(self.areas.next_group, Some(length), &self.config),
            None => held_group(self.areas.group, self.group_records.group, &self.config),
        }
    }

    /// Holds the candidate Group, of `epoch`, in place of the one held.
    pub(super) fn take_next_group(&mut self) {
        self.areas.group.swap_with_slice(self.areas.next_group);
        self.group_records.group = self.group_records.next_group;
        // Its record is written, unless a group state brought it.
        self.group_record = OwedRecord::None;
        self.drop_next_group();
        self.drop_outdated_ending();
    }

    /// A group member or a bootstrapped device moves into `epoch`, the last one of a group copy taken,
    /// whose Group is written (format 11.5).
    pub(super) fn move_by_copy(&mut self, epoch: u16) {
        let reported = self.group.map_or_else(|| epoch.saturating_sub(1), |held| held.epoch);
        let member_records = RecordsLeft::default();
        self.pending_epoch =
            Some(PendingEpoch { epoch, member_records, queued: true, stored: true, by_copy: true, reported });
    }

    /// Whether a change of the group held is being written: a group state, an end of the part
    /// the device has in the group, the Group of the next epoch, or a change the group owner made on this
    /// device.
    pub(super) fn changes_group(&self) -> bool {
        self.management.is_taking() || self.management.leftovers.has(Leftover::Member) || self.writes_group_change()
    }

    /// The same without the changes the group owner makes on this device. A record of one dropped may
    /// still wait for its confirmation, which must not count for the next.
    pub(super) fn writes_group_change(&self) -> bool {
        self.pending_state.is_some()
            || self.writes_ending()
            || self.pending_epoch.is_some()
            || StoreQueue::holds(self.store_table, |content| {
                matches!(content, StoreContent::Generation { .. } | StoreContent::NextGroup)
            })
    }

    /// Whether the change of the group held that is being written waits to have a record that failed written
    /// again, and none of its records is being written.
    pub(super) fn next_records_failed(&self) -> bool {
        self.next_records_wait
            && (self.pending_state.is_some() || self.pending_epoch.is_some())
            && !StoreQueue::holds(self.store_table, |content| {
                matches!(content, StoreContent::Generation { .. } | StoreContent::NextGroup)
            })
    }

    /// Takes the confirmation of the record of the Group of the next epoch: a record written lets
    /// the core move at the next chance; one that failed is asked for again.
    pub(super) fn next_group_stored(&mut self, written: bool) {
        match self.pending_epoch.as_mut() {
            Some(pending) if written => pending.stored = true,
            Some(pending) => {
                pending.queued = false;
                self.wait_to_write_next_records();
            }
            None => self.drop_next_group(),
        }
    }

    /// Drops the candidate Group, of the next epoch or the one an offer reached.
    pub(super) fn drop_next_group(&mut self) {
        self.pending_epoch = None;
        self.group_records.next_group = None;
        zeroize::Zeroize::zeroize(&mut *self.areas.next_group);
    }

    /// Reports the move into `epoch`, with the group state still held.
    fn report_epoch(&mut self, epoch: u16, group_state_number: Option<Number>) -> Result<(), Failure> {
        let [own_name, group_name, application_data_hash] = self.lay_held_state()?;
        // A group state may have to name the device yet (goal 2).
        let role = if self.is_bootstrapped() { Role::NewDevice } else { Role::Member };
        self.report(Event::EpochChanged {
            epoch,
            group_state_number,
            role,
            own_name,
            group_name,
            application_data_hash,
        })
    }

    /// The epoch that the last `CPB_EVENT_EPOCH_CHANGED` reported while a group copy leads the device
    /// through several, which the snapshot of the state shows from that event on (`api.md` 5.3); `None`
    /// if it moves through no epoch now.
    pub(super) fn epoch_reported(&self) -> Option<u16> {
        self.pending_epoch.filter(|pending| pending.stored && pending.by_copy).map(|pending| pending.reported)
    }

    /// Reports each epoch a group copy leads through before the last one, as the table of events has room:
    /// a group member or a bootstrapped device takes every owner key update of the copy as one that came
    /// alone (C.3, `cpb_core_take_group_copy`). Whether all are reported.
    fn report_epochs_before(&mut self) -> Result<bool, Failure> {
        let Some(pending) = self.pending_epoch.filter(|pending| pending.stored && pending.by_copy) else {
            return Ok(true);
        };
        let number = self.group.map(|held| held.group_state_number);
        for epoch in pending.reported.saturating_add(1)..pending.epoch {
            if !self.events.has_room(self.event_table) {
                return Ok(false);
            }
            self.report_epoch(epoch, number)?;
            if let Some(pending) = self.pending_epoch.as_mut() {
                pending.reported = epoch;
            }
        }
        Ok(true)
    }

    /// Moves into the next epoch once its Group is written and the tables have room for what the
    /// move reports and writes: the core reports `CPB_EVENT_EPOCH_CHANGED`, forgets the sessions
    /// of the other devices, which are of the epoch before, and begins a new session (format 6.5,
    /// 7.1).
    pub(super) fn advance_epoch(&mut self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_EPOCH, location);
        if !self.report_epochs_before()? {
            return Ok(());
        }
        let Some(pending) = self.pending_epoch.filter(|pending| pending.stored) else { return Ok(()) };
        // It reports `CPB_EVENT_EPOCH_CHANGED`, after `CPB_EVENT_HOST_LOST` at a host; the largest boot
        // count has no session after it, and the core stops (format 13.2). Nothing changes before all has
        // room.
        let events = self.events_of_a_lost_host().saturating_add(self.events_before_session());
        if self.events.room(self.event_table) < events || !StoreQueue::has_room(self.store_table, SESSION_RECORDS) {
            return Ok(());
        }
        self.stop_hosting()?;
        let held = self.group.as_mut().ok_or_else(|| internal(here!()))?;
        held.epoch = pending.epoch;
        held.hosts = None;
        let held = *held;
        self.take_next_group();
        if !pending.by_copy {
            self.drop_management();
        }
        self.missing_updates = MissingUpdates::None;
        self.report_epoch(held.epoch, Some(held.group_state_number))?;
        self.forget_peers();
        self.go_on_as_member(held);
        self.state_request_owed = false;
        self.step(SECTION_EPOCH, here!());
        match self.begin_session() {
            Err(failure) if failure.status == Status::Stopped => Ok(()),
            begun => begun,
        }
    }
}
