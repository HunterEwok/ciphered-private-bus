// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The records of the management of the group on this device, one at a time (format 11.2 to 11.5;
//! `api.md` 8.3).
//!
//! A change goes in this order, each record only once the one before it is confirmed: what the group
//! owner approved, then the group copy, then the records of what the core holds once it takes the change.
//! Only then does the core take it (see `crates/cpb/src/device/take_change.rs`). The record of what was approved is
//! deleted last, so that a start of the device after a loss of power at any point finds either a change
//! still to be taken or one that is taken.
//!
//! A record that failed is written again at the next `cpb_core_handle_timeout` or when a session begins,
//! also that of what was approved: the approval stays, and the group owner signs nothing twice.

use super::Core;
use super::approved::{encode_recovery_key_proof, proof_place};
use super::failure::{Failure, here};
use super::group::{NEXT_INDEX, encode_group_record, mark_record};
use super::kept::{Origin, encode_kept_update, update_record};
use super::manage::{Change, Step, Subject};
use super::names::RecordKind;
use super::records::ONLY_INDEX;
use super::store::{RecordPlace, StoreContent, StoreQueue};
use crate::codec::Element;
use crate::status::Status;

/// The section of the order of these records.
const SECTION_ORDER: &core::ffi::CStr = c"format 11.3";

/// How many records a group member may have.
pub(super) const MEMBER_RECORD_COUNT: usize = 7;

/// The records of a group member that a device deletes once it is a host without a group state (format
/// 11.6, step 2).
const MEMBER_RECORDS: [(RecordKind, u32); MEMBER_RECORD_COUNT] = [
    (RecordKind::CertificateNumber, ONLY_INDEX),
    (RecordKind::OwnLine, ONLY_INDEX),
    (RecordKind::HostLine, ONLY_INDEX),
    (RecordKind::GroupState, ONLY_INDEX),
    (RecordKind::OwnLine, NEXT_INDEX),
    (RecordKind::HostLine, NEXT_INDEX),
    (RecordKind::GroupState, NEXT_INDEX),
];

/// A record of the management of the group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ManagedRecord {
    /// `CPB_RECORD_APPROVED_CHANGE`, lent from its area.
    ApprovedChange,
    /// `CPB_RECORD_GROUP_COPY`, put together part by part.
    GroupCopy,
    /// `CPB_RECORD_FULL_GROUP_STATE` of the group state approved or of the group copy taken, lent from the
    /// area of what was approved.
    FullGroupState,
    /// `CPB_RECORD_RECOVERY_KEY_PROOF` of the Group that the change reaches.
    RecoveryKeyProof,
    /// `CPB_RECORD_OWNER_KEY_UPDATE` of the update approved, or of one of the group copy taken.
    KeptUpdate {
        /// The epoch it leaves.
        epoch: u16,
    },
    /// `CPB_RECORD_GROUP` of the Group that the change reaches.
    Group,
    /// The deletion of a record the core no longer needs.
    Delete {
        /// Its kind.
        kind: RecordKind,
        /// Its index.
        index: u32,
    },
}

impl ManagedRecord {
    /// Whether it is the deletion of a record.
    #[must_use]
    pub(crate) const fn deletes(self) -> bool {
        matches!(self, Self::Delete { .. })
    }

    /// The kind of the record.
    #[must_use]
    pub(crate) const fn kind(self) -> RecordKind {
        match self {
            Self::ApprovedChange => RecordKind::ApprovedChange,
            Self::GroupCopy => RecordKind::GroupCopy,
            Self::FullGroupState => RecordKind::FullGroupState,
            Self::RecoveryKeyProof => RecordKind::RecoveryKeyProof,
            Self::KeptUpdate { .. } => RecordKind::OwnerKeyUpdate,
            Self::Group => RecordKind::Group,
            Self::Delete { kind, .. } => kind,
        }
    }

    /// The index of the record.
    pub(super) fn index(self) -> u32 {
        match self {
            Self::KeptUpdate { epoch } => u32::from(epoch),
            Self::Delete { index, .. } => index,
            _ => ONLY_INDEX,
        }
    }

    /// Whether the record is lent from the area of what was approved.
    pub(super) const fn is_in_approved(self) -> bool {
        matches!(self, Self::ApprovedChange | Self::FullGroupState)
    }
}

/// Which of [`MEMBER_RECORDS`] the application has.
pub(super) type MemberRecords = [bool; MEMBER_RECORD_COUNT];

/// Records the core no longer needs, in the order it deletes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Leftover {
    /// The removal of the device that a later group state or epoch outdated, or the group closure.
    Removal,
    /// The group closure of an epoch that the group left.
    GroupClosure,
    /// The records of a group member, on a device that is none any longer.
    Member,
    /// The Group of a group shown to a new device that did not come to hold it, and the record that the
    /// group was shown.
    Shown,
    /// The full group state of a group copy.
    FullGroupState,
    /// The epoch of the oldest owner key update of a group copy.
    OldestEpoch,
    /// The recovery key proof.
    Proof,
    /// What the group owner approved.
    Approved,
}

/// How many kinds of [`Leftover`] there are.
const LEFTOVER_COUNT: usize = 8;

/// All of them.
const LEFTOVERS: [Leftover; LEFTOVER_COUNT] = [
    Leftover::Removal,
    Leftover::GroupClosure,
    Leftover::Member,
    Leftover::Shown,
    Leftover::FullGroupState,
    Leftover::OldestEpoch,
    Leftover::Proof,
    Leftover::Approved,
];

/// The records the core still has to delete.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Leftovers([bool; LEFTOVER_COUNT]);

impl Leftovers {
    /// Whether `leftover` is still to be deleted.
    pub(super) fn has(self, leftover: Leftover) -> bool {
        LEFTOVERS.iter().zip(self.0).any(|(one, waits)| *one == leftover && waits)
    }

    /// Has `leftover` deleted if the application has it, as `exists` says.
    pub(super) fn add(&mut self, leftover: Leftover, exists: bool) {
        self.set(leftover, exists || self.has(leftover));
    }

    /// Notes that `leftover` is deleted.
    pub(super) fn remove(&mut self, leftover: Leftover) {
        self.set(leftover, false);
    }

    fn set(&mut self, leftover: Leftover, waits: bool) {
        for (_, place) in LEFTOVERS.iter().zip(&mut self.0).filter(|(one, _)| **one == leftover) {
            *place = waits;
        }
    }

    /// The first one to delete.
    fn first(self) -> Option<Leftover> {
        LEFTOVERS.iter().zip(self.0).find(|(_, waits)| *waits).map(|(one, _)| *one)
    }
}

impl StoreContent {
    /// Whether it is a record of the management of the group.
    pub(super) const fn is_managed(&self) -> bool {
        matches!(self, Self::Managed(_))
    }

    /// Whether it is one of them that the core holds: all but the group copy.
    pub(super) const fn is_managed_record(&self) -> bool {
        self.is_managed() && !matches!(self, Self::Managed(ManagedRecord::GroupCopy))
    }
}

impl Core<'_> {
    /// Whether records the core no longer needs are still to be deleted.
    pub(super) fn deletes_leftovers(&self) -> bool {
        self.management.leftovers.first().is_some()
    }

    /// The same, unless one of them failed and waits.
    pub(super) fn deletes_managed_records(&self) -> bool {
        self.deletes_leftovers() && !self.management.waits
    }

    /// Goes on with the change the group owner makes, as far as nothing outside is waited for: salts the
    /// names of the draft, queues the next record, and takes the change once all are written.
    pub(super) fn advance_management(&mut self) -> Result<(), Failure> {
        if self.management.change.is_some_and(|change| change.step == Step::Salting) && self.random.can_fill() {
            self.management.change = Some(self.write_drafted_state()?);
            self.step(SECTION_ORDER, here!());
        }
        if self.management.waits
            || StoreQueue::holds(self.store_table, StoreContent::is_managed_record)
            || !StoreQueue::has_room(self.store_table, 1)
        {
            return Ok(());
        }
        if self.deletes_leftovers() {
            if self.may_delete_records_of_a_host()
                && let Some(record) = self.next_leftover()
            {
                self.queue_record(StoreContent::Managed(record))?;
            }
            return Ok(());
        }
        let Some(change) = self.management.change else { return Ok(()) };
        // A group copy still to be confirmed is of this change, or of one dropped, whose confirmation must
        // not count for this one.
        if StoreQueue::holds(self.store_table, StoreContent::is_managed) {
            return Ok(());
        }
        let record = match change.step {
            Step::Salting | Step::Signing => return Ok(()),
            Step::Approving => ManagedRecord::ApprovedChange,
            Step::Copying => ManagedRecord::GroupCopy,
            Step::Taking(0) if !self.may_begin_taking() || !self.end_bootstrapping_for_change() => return Ok(()),
            Step::Taking(written) => match self.taken_record(change.subject, written) {
                Some(record) => record,
                None => return self.take_change(change),
            },
        };
        self.queue_record(StoreContent::Managed(record))?;
        Ok(())
    }

    /// Has a record of the management that failed written again (`cpb_core_handle_timeout`, and when a
    /// session begins).
    pub(super) const fn retry_managed_records(&mut self) {
        self.management.waits = false;
    }

    /// Whether the records of a change may be written now: no other change of the group held is being
    /// written, nor its Group, nor what is kept of earlier epochs, and the record of the device key is.
    fn may_begin_taking(&self) -> bool {
        let stored = self.device_key.is_some_and(|key| key.stored);
        stored && !self.writes_group_change() && !self.group_record.is_missing() && self.kept_is_settled()
    }

    /// The record of `subject` that is written after `written` others before the core takes the change;
    /// `None` after the last one.
    fn taken_record(&self, subject: Subject, written: usize) -> Option<ManagedRecord> {
        let group = [ManagedRecord::RecoveryKeyProof, ManagedRecord::Group];
        match subject {
            Subject::Creation => group.get(written).copied(),
            Subject::GroupState => (written == 0).then_some(ManagedRecord::FullGroupState),
            Subject::OwnerKeyUpdate => {
                let epoch = self.managed_group().ok()?.epoch;
                [ManagedRecord::KeptUpdate { epoch }].iter().chain(&group).nth(written).copied()
            }
            Subject::Copy { updates, moves, .. } => {
                let Some(after) = written.checked_sub(1) else { return Some(ManagedRecord::FullGroupState) };
                let mut epochs = (updates.from..updates.end).filter_map(|epoch| u16::try_from(epoch).ok());
                if let Some(epoch) = epochs.nth(after) {
                    return Some(ManagedRecord::KeptUpdate { epoch });
                }
                let count = usize::try_from(updates.count()).ok()?;
                let group = if moves { group.as_slice() } else { group.get(..1)? };
                group.get(after.checked_sub(count)?).copied()
            }
        }
    }

    /// The deletion of the next record the core no longer needs; `None` while another record must come
    /// first.
    fn next_leftover(&mut self) -> Option<ManagedRecord> {
        let delete = |kind, index| Some(ManagedRecord::Delete { kind, index });
        // No start of a device that is to stop takes any of them.
        let in_any_order = self.ends_after_deletions() || self.kept_is_settled();
        // Each kind that has no record left makes way for the next.
        while let Some(first) = self.management.leftovers.first() {
            match first {
                Leftover::Removal => return delete(RecordKind::Removed, ONLY_INDEX),
                Leftover::GroupClosure => return delete(RecordKind::GroupClosure, ONLY_INDEX),
                Leftover::Member => {
                    let written = &self.management.member_records;
                    let next = MEMBER_RECORDS.iter().zip(written).find(|(_, written)| **written);
                    if let Some(((kind, index), _)) = next {
                        return delete(*kind, *index);
                    }
                }
                // The record that the group was shown goes last: without it a start of the device takes the
                // others for those of a group member.
                Leftover::Shown if self.writes_shown_records() => return None,
                Leftover::Shown if self.shown_group_record == RecordPlace::Held => {
                    return delete(RecordKind::Group, ONLY_INDEX);
                }
                Leftover::Shown if self.shown_record == RecordPlace::Held => {
                    return delete(RecordKind::ShownGroupState, ONLY_INDEX);
                }
                Leftover::FullGroupState => return delete(RecordKind::FullGroupState, ONLY_INDEX),
                // It follows the updates it says the oldest of.
                Leftover::OldestEpoch if !in_any_order => return None,
                Leftover::OldestEpoch if self.has_oldest_epoch() => {
                    return delete(RecordKind::OldestKeptEpoch, ONLY_INDEX);
                }
                Leftover::Shown | Leftover::OldestEpoch => {}
                Leftover::Proof => return delete(RecordKind::RecoveryKeyProof, ONLY_INDEX),
                // After it a start of the device takes the core for what its other records say.
                Leftover::Approved => {
                    return if in_any_order { delete(RecordKind::ApprovedChange, ONLY_INDEX) } else { None };
                }
            }
            self.management.leftovers.remove(first);
            self.note_progress();
        }
        None
    }

    /// Writes the record `record` into the area it is lent from; its length. The group copy is written
    /// part by part as it is lent.
    pub(super) fn write_managed_record(&mut self, record: ManagedRecord) -> Result<usize, Status> {
        if record.deletes() {
            return Ok(0);
        }
        let change = self.management.change.ok_or(Status::Internal)?;
        let internal = |_: Failure| Status::Internal;
        match record {
            ManagedRecord::ApprovedChange | ManagedRecord::FullGroupState => {
                mark_record(self.areas.approved, record.kind())?;
                Ok(change.length)
            }
            ManagedRecord::GroupCopy => self.group_copy_length().map_err(internal),
            _ => {
                // The record is written from the areas of the core into the one lent.
                let out = core::mem::take(&mut self.areas.record_out);
                let written = self.write_taken_record(record, change, out);
                self.areas.record_out = out;
                written
            }
        }
    }

    fn write_taken_record(&self, record: ManagedRecord, change: Change, out: &mut [u8]) -> Result<usize, Status> {
        let internal = |_: Failure| Status::Internal;
        let suite = self.managed_or_created_suite().map_err(internal)?;
        match (record, change.subject) {
            (ManagedRecord::RecoveryKeyProof, Subject::Creation) => {
                copy_into(self.areas.recovery_key_proof.get(..change.length).ok_or(Status::Internal)?, out)
            }
            (ManagedRecord::RecoveryKeyProof, Subject::Copy { proof_length, .. }) => {
                let end = change.length.checked_add(proof_length).ok_or(Status::Internal)?;
                copy_into(self.areas.approved.get(change.length..end).ok_or(Status::Internal)?, out)
            }
            (ManagedRecord::RecoveryKeyProof, _) => {
                let update = self.approved_update().map_err(internal)?;
                let write = |sink: &mut dyn crate::codec::Sink| sink.put(update.proof_message, proof_place());
                encode_recovery_key_proof(suite, true, &write, out)
            }
            (ManagedRecord::KeptUpdate { epoch }, Subject::Copy { .. }) => {
                let record = update_record(self.areas.copy_updates, u32::from(epoch), &self.config);
                copy_into(record.ok_or(Status::Internal)?, out)
            }
            (ManagedRecord::KeptUpdate { .. }, _) => {
                let update = self.approved_update().map_err(internal)?;
                encode_kept_update(suite, Origin::of_made(self.is_group_host()), update.message, out)
            }
            (ManagedRecord::Group, _) => {
                let group = self.group_reached(change).map_err(internal)?;
                encode_group_record(RecordKind::Group, suite, &|sink| group.write(suite, sink), out)
            }
            _ => Err(Status::Internal),
        }
    }

    /// Takes the confirmation of `record`.
    pub(super) fn managed_record_stored(&mut self, record: ManagedRecord, written: bool) {
        let step = self.management.change.map(|change| change.step);
        if !written {
            // What the group owner approved stays, and no signature is asked for twice.
            if record.deletes() || step.is_some() {
                self.management.waits = true;
            }
            return;
        }
        let next = match (record, step) {
            (ManagedRecord::Delete { kind, index }, _) => return self.leftover_deleted(kind, index),
            (ManagedRecord::ApprovedChange, Some(Step::Approving)) => Step::Copying,
            (ManagedRecord::GroupCopy, Some(Step::Copying)) => Step::Taking(0),
            (_, Some(Step::Taking(count))) => Step::Taking(count.saturating_add(1)),
            // What it was a record of was dropped while it was written.
            (ManagedRecord::ApprovedChange, _) => {
                self.management.leftovers.add(Leftover::Approved, true);
                return;
            }
            _ => return,
        };
        if let Some(change) = self.management.change.as_mut() {
            change.step = next;
        }
    }

    /// The record of `kind` that the core no longer needs is deleted.
    fn leftover_deleted(&mut self, kind: RecordKind, index: u32) {
        let leftovers = &mut self.management.leftovers;
        match kind {
            RecordKind::Removed => leftovers.remove(Leftover::Removal),
            RecordKind::GroupClosure => leftovers.remove(Leftover::GroupClosure),
            RecordKind::FullGroupState => leftovers.remove(Leftover::FullGroupState),
            // Without that record it is no leftover any more.
            RecordKind::OldestKeptEpoch => self.oldest_epoch_deleted(),
            RecordKind::RecoveryKeyProof => leftovers.remove(Leftover::Proof),
            RecordKind::ApprovedChange => leftovers.remove(Leftover::Approved),
            RecordKind::Group => self.shown_group_record = RecordPlace::None,
            RecordKind::ShownGroupState => self.shown_record = RecordPlace::None,
            _ => self.note_member_record(kind, index, false),
        }
    }

    /// Notes that the application has the record of a group member of `kind` and `index`, or has it no
    /// more.
    pub(super) fn note_member_record(&mut self, kind: RecordKind, index: u32, written: bool) {
        let noted = MEMBER_RECORDS.iter().zip(&mut self.management.member_records);
        for (_, place) in noted.filter(|(record, _)| **record == (kind, index)) {
            *place = written;
        }
    }

    /// Notes which records of a group member were given back.
    pub(super) fn note_given_member_records(&mut self) {
        for (kind, index) in MEMBER_RECORDS {
            let given = self.group_records.of(kind, index).is_some_and(|length| length.is_some());
            self.note_member_record(kind, index, given);
        }
    }

    /// Whether the record of what was approved is still being written, from its area.
    pub(super) fn lends_approved(&self) -> bool {
        StoreQueue::holds(
            self.store_table,
            |content| matches!(content, StoreContent::Managed(record) if record.is_in_approved()),
        )
    }
}

/// Copies `record` into the start of `out`; its length.
fn copy_into(record: &[u8], out: &mut [u8]) -> Result<usize, Status> {
    out.get_mut(..record.len()).ok_or(Status::Internal)?.copy_from_slice(record);
    Ok(record.len())
}
