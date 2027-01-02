// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The former host (format 6.5, 7.4, 11.6; `api.md` 7.1): a host stops being the host at once when it
//! takes an owner key update that was not made on it, or a later group state that names another host.
//!
//! It writes first what it goes on from as a group member. A later group state is written as a group
//! member writes it ([`super::state`]), or the record of its removal is ([`super::ending`]). Before
//! the Group an owner key update reaches, it writes the group state it hosts as a group member holds
//! it, with its own line as that of the host: it holds that group state until the first one of the new
//! epoch comes. A loss of power before the last of these records leaves it the host, for it is the
//! host in the epoch of its Group ([`super::kept`]).
//!
//! Once the records are written, it reports `CPB_EVENT_HOST_LOST` and holds from then on nothing of
//! the group it hosted: it issues no group state certificate and brings no group member to a later
//! epoch. It then goes on as a group member, or stops as removed.
//!
//! A former host that goes on deletes the records of a host once the Group it goes on with is written: beside
//! the Group of an epoch it hosted, a start of the device needs them all. A start that finds that Group beside
//! a later group state writes the Group of that group state first. They go one at a time and in this order: the
//! owner key updates it kept, the epoch of the oldest one, the group state certificate it issued
//! last, the full group state, and the Groups of the epochs in which it was the host. While one of
//! these Groups is there and none of the epoch the device holds, a start of the device finds that it
//! is a former host and goes on with the deletion.
//!
//! One that a later group state removed deletes the same records before it stops, and the Groups after all
//! the others. A start of the device that finds the record of its removal and one of these goes on with
//! the deletion, and stops then.

use super::events::Event;
use super::failure::{Failure, here};
use super::group::{
    HeldGroup, decode_group_state, decode_own_line, encode_group_state_record, encode_host_line_record,
    encode_own_line_record,
};
use super::manage_records::{Leftover, ManagedRecord};
use super::state::{GENERATION_RECORDS, RecordsLeft};
use super::store::{StoreContent, StoreQueue};
use super::{Core, RecordLength};
use crate::codec::label;
use crate::status::Status;

/// The section of the former host.
const SECTION_FORMER_HOST: &core::ffi::CStr = c"api 7.1";

/// Where a core that was the host stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Stage {
    /// It is the host, or was none.
    #[default]
    None,
    /// It reported that it is no longer the host, and is to go on as a group member or to stop.
    Lost,
    /// It is a group member, and still has records of a host.
    Deleting,
}

/// What the core knows of the records of a host it has, beside those of [`super::kept`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FormerHost {
    /// Where it stands.
    stage: Stage,
    /// Whether it has the record of a group state certificate it issued.
    certificate_written: bool,
    /// Whether it has the record of the full group state it hosts.
    full_group_state_written: bool,
}

impl FormerHost {
    /// A host, with the record of a group state certificate it issued if `certificate_written`.
    pub(super) const fn host(certificate_written: bool) -> Self {
        Self { stage: Stage::None, certificate_written, full_group_state_written: true }
    }

    /// A former host that still has the records said.
    pub(super) const fn former(certificate_written: bool, full_group_state_written: bool) -> Self {
        Self { stage: Stage::Deleting, certificate_written, full_group_state_written }
    }

    /// Whether records of a host are still to be deleted.
    pub(super) const fn deletes(self) -> bool {
        matches!(self.stage, Stage::Deleting)
    }

    /// Whether it has the record of a group state certificate it issued.
    pub(super) const fn has_certificate(self) -> bool {
        self.certificate_written
    }

    /// Notes that the record of a group state certificate issued is written.
    pub(super) const fn certificate_written(&mut self) {
        self.certificate_written = true;
    }
}

impl Core<'_> {
    /// Whether the core is the host of its group: not once it reported that it is no longer.
    pub(super) fn is_group_host(&self) -> bool {
        self.group.is_some_and(|held| held.is_host()) && self.former_host.stage != Stage::Lost
    }

    /// Whether the table of records has room for what the host writes before it leaves its epoch by an
    /// owner key update that was not made on it.
    pub(super) fn has_room_for_member_records(&self) -> bool {
        StoreQueue::has_room(self.store_table, GENERATION_RECORDS)
    }

    /// Host: writes the group state it hosts as a group member holds it, as the next generation, with
    /// its own line as that of the host too; the records to be written.
    pub(super) fn write_member_records(&mut self) -> Result<RecordsLeft, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_FORMER_HOST, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let generation = held.generation.checked_add(1).ok_or_else(|| internal(here!()))?;
        let lengths = self.group_records;
        let areas = &mut self.areas;
        let state = lengths
            .group_state
            .and_then(|length| length.record_in(areas.group_state))
            .ok_or_else(|| internal(here!()))?;
        let state = decode_group_state(state, &self.config).map_err(|_| internal(here!()))?;
        let own =
            lengths.own_line.and_then(|length| length.record_in(areas.own_line)).ok_or_else(|| internal(here!()))?;
        let own = decode_own_line(own, &self.config).map_err(|_| internal(here!()))?;
        let line = &own.line.line;
        let suite = held.suite;
        let written = |encoded: Result<usize, Status>| encoded.map(RecordLength::new).map_err(|_| internal(here!()));
        self.group_records.next_group_state = written(encode_group_state_record(
            suite,
            generation,
            state.group_name.as_ref(),
            state.message,
            areas.next_group_state,
        ))?;
        self.group_records.next_own_line =
            written(encode_own_line_record(suite, generation, line, own.name.as_ref(), areas.next_own_line))?;
        self.group_records.next_host_line =
            written(encode_host_line_record(suite, generation, line, areas.next_host_line))?;
        for kind in RecordsLeft::ALL.kinds() {
            self.queue_record(StoreContent::Generation { kind, generation })?;
        }
        Ok(RecordsLeft::ALL)
    }

    /// Host: the records of [`Self::write_member_records`] are all written: they are the ones of the
    /// group state it holds, and the next are of a generation after theirs, also if the core does not
    /// leave the epoch after all.
    pub(super) fn hold_member_records(&mut self) {
        self.areas.swap_generations();
        self.group_records.swap_generations();
        self.held_index = self.next_index();
        self.areas.erase_next_generation();
        self.group_records.next_group_state = None;
        self.group_records.next_own_line = None;
        self.group_records.next_host_line = None;
        if let Some(held) = self.group.as_mut() {
            held.generation = held.generation.saturating_add(1);
        }
    }

    /// Whether `key` is the device key of the host of the group state held.
    pub(super) fn is_host_key(&self, key: &[u8]) -> Result<bool, Failure> {
        // A host holds its own line, and no other line of a host beside it.
        if self.group.is_some_and(|held| held.names_itself_host()) {
            return Ok(self.device_public_key() == Some(key));
        }
        Ok(self.reference(label::KEY_REFERENCE, key)? == self.held_host_reference()?)
    }

    /// Before the core takes what makes it a group member or stops it: a host reports
    /// `CPB_EVENT_HOST_LOST` and drops what it holds of the group it hosted. The caller goes on with the
    /// rest of its change at once, so it makes sure before that the table of events has room for this
    /// event ([`Self::events_of_a_lost_host`]) and for its own.
    pub(super) fn stop_hosting(&mut self) -> Result<(), Failure> {
        if !self.is_group_host() {
            return Ok(());
        }
        self.report(Event::HostLost)?;
        self.former_host.stage = Stage::Lost;
        self.drop_management();
        self.stop_bootstrapping_devices();
        self.hosted = None;
        self.forget_certificates();
        self.areas.erase_hosted();
        StoreQueue::unqueue(self.store_table, |content| matches!(content, StoreContent::IssuedCertificate { .. }));
        // What is being sent, or waits to be, is of the host.
        self.transmit = None;
        self.clear_reply = None;
        self.step(SECTION_FORMER_HOST, here!());
        Ok(())
    }

    /// The events [`Self::stop_hosting`] reports: one at a host, none at any other device.
    pub(super) fn events_of_a_lost_host(&self) -> usize {
        usize::from(self.is_group_host())
    }

    /// The core is a group member in the epoch of `held`: a former host goes on as one. It forgets the
    /// sessions of earlier epochs, which only a host serves, owes the evidence it kept to the new
    /// host, and has the records of a host deleted.
    pub(super) fn go_on_as_member(&mut self, held: HeldGroup) {
        if self.former_host.stage != Stage::Lost {
            return;
        }
        self.former_host.stage = Stage::Deleting;
        for slot in 0..self.peer_table.len() {
            if self.peer_epoch(slot).is_some_and(|epoch| epoch != held.epoch) {
                self.forget_peer(slot);
            }
        }
        self.pass_evidence_on();
        self.kept.drop_before(u32::from(held.epoch));
        self.step(SECTION_FORMER_HOST, here!());
    }

    /// A former host that the group state of another host does not name begins to delete the records of a host,
    /// before it stops (C.3, host, `host_line`). From here on it holds nothing of its group but these.
    pub(super) fn begin_deletions_before_stop(&mut self) {
        self.former_host.stage = Stage::Deleting;
        if let Some(held) = self.group.as_mut() {
            held.hosts = None;
        }
        self.drop_group_record();
        self.end_own_session();
        self.forget_peers();
        self.drop_every_update();
        // What failed before is tried once more.
        self.retry_kept_records();
        self.step(SECTION_FORMER_HOST, here!());
    }

    /// Takes the records given back with that of the removal of this device, if some are those of a host: they
    /// are to be deleted. False for a device that has none of them.
    pub(super) fn take_records_of_a_removed_host(&mut self) -> bool {
        let given = self.group_records;
        // Any of them may be the last one left: a deletion that failed does not hold back the others.
        let has_managed = given.full_group_state.is_some()
            || given.recovery_key_proof.is_some()
            || given.approved_change.is_some()
            || self.has_given_kept_records();
        if !has_managed && !self.has_hosted() && given.issued_certificate.is_none() && !self.holds_requests() {
            return false;
        }
        self.group_records = super::GroupRecordLengths::default();
        self.former_host = FormerHost::former(given.issued_certificate.is_some(), given.full_group_state.is_some());
        self.management.leftovers.add(Leftover::Proof, given.recovery_key_proof.is_some());
        self.management.leftovers.add(Leftover::Approved, given.approved_change.is_some());
        self.areas.erase_hosted();
        self.areas.erase_management();
        self.areas.approved.fill(0);
        self.drop_every_update();
        self.drop_group_aside();
        self.delete_admission_requests();
        true
    }

    /// Whether such a device still has records of a host to delete, or a record of its group is being
    /// written; a group copy the application has not answered for is none of them. After a deletion that
    /// failed it does not wait for the others of its kind.
    pub(super) fn has_records_of_a_host(&self) -> bool {
        let being_written = StoreQueue::holds(self.store_table, |content| {
            !matches!(
                content,
                StoreContent::DeviceKey
                    | StoreContent::BootCountAndSeed { .. }
                    | StoreContent::CopiedEvidence { .. }
                    | StoreContent::CopiedReference { .. }
                    | StoreContent::DeleteCopiedEvidence { .. }
                    | StoreContent::Managed(ManagedRecord::GroupCopy)
            )
        });
        being_written || self.deletes_requests() || self.deletes_kept_records() || self.deletes_managed_records()
    }

    /// The next record of a host to delete, after those of the owner key updates; `None` for a core
    /// that has none, or while the record before it is being written.
    pub(super) fn next_host_deletion(&self) -> Option<StoreContent> {
        let issued = |content: &StoreContent| matches!(content, StoreContent::IssuedCertificate { .. });
        if !self.former_host.deletes() || StoreQueue::holds(self.store_table, issued) {
            return None;
        }
        self.oldest_epoch_deletion()
            .or(self.former_host.certificate_written.then_some(StoreContent::DeleteIssuedCertificate))
            .or(self.former_host.full_group_state_written.then_some(StoreContent::DeleteFullGroupState))
            .or_else(|| self.hosted_group_deletion().filter(|_| !self.keeps_hosted_groups()))
    }

    /// Whether a device that is to stop has other records of a host still: the Groups of the epochs it was
    /// the host in tell a start of the device that there are some.
    fn keeps_hosted_groups(&self) -> bool {
        self.ends_after_deletions() && (self.deletes_leftovers() || self.deletes_requests())
    }

    /// The record `content` of a host is deleted.
    pub(super) fn host_record_deleted(&mut self, content: StoreContent) {
        match content {
            StoreContent::DeleteIssuedCertificate => self.former_host.certificate_written = false,
            StoreContent::DeleteFullGroupState => self.former_host.full_group_state_written = false,
            _ => {}
        }
    }

    /// The record of a Group of an epoch in which the device was the host is deleted: a former host
    /// is done with the last one.
    pub(super) fn hosted_group_deleted(&mut self) {
        if self.former_host.deletes() && !self.has_hosted() {
            self.former_host.stage = Stage::None;
        }
    }
}
