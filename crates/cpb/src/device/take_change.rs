// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The core takes a change of the group owner whose records are all written (format 11.2 to 11.6): the
//! group it creates, the group state approved on it, the owner key update made on it, or a group copy.
//!
//! Nothing of a change is seen before this: neither in the state of the core nor in what it sends.

use super::Core;
use super::TakenGroup;
use super::approved::encode_next_owner_key_proof;
use super::events::{Event, PayloadPlace};
use super::failure::{Failure, here};
use super::former_host::FormerHost;
use super::group::{HeldGroup, encode_group_record};
use super::host::{HostAreas, HostRecords, Hosted, take_hosted_group};
use super::kept::Epochs;
use super::manage::{Change, ProofHeld, Subject, WithoutState};
use super::manage_records::Leftover;
use super::names::{RecordKind, Role};
use super::packets::CertificateHeld;
use super::peers::PeerLink;
use super::store::{StoreContent, StoreQueue};
use super::transfers::EndReason;
use super::waiting::MissingUpdates;
use super::{GroupRecordLengths, Phase};
use crate::codec::Element;
use crate::status::Status;
use zeroize::Zeroize;

/// The section of the creation of a group.
const SECTION_CREATION: &core::ffi::CStr = c"format 11.2";
/// The section of a group state taken by its host.
const SECTION_GROUP_STATE: &core::ffi::CStr = c"format 11.3";
/// The section of an owner key update taken on the device it was made on.
const SECTION_UPDATE: &core::ffi::CStr = c"format 11.4";
/// The section of a group copy.
const SECTION_COPY: &core::ffi::CStr = c"format 11.5";

/// The events of a change taken: `CPB_EVENT_GROUP_STATE_ACCEPTED` or `CPB_EVENT_EPOCH_CHANGED`.
const CHANGE_EVENTS: usize = 1;
/// The events of one that ends the session with the largest boot count: the one before and
/// `CPB_EVENT_STOPPED`.
const LAST_SESSION_EVENTS: usize = 2;
/// The records of the session a change begins: the boot count.
const SESSION_RECORDS: usize = 1;
/// The group state number of a host that held no group state before: that of none.
const NO_GROUP_STATE: u32 = 0;

/// A defect of the core.
const fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_GROUP_STATE, location)
}

impl Core<'_> {
    /// Takes `change`, whose records are all written, once the tables have room for what it reports and
    /// writes.
    pub(super) fn take_change(&mut self, change: Change) -> Result<(), Failure> {
        match change.subject {
            Subject::Creation => self.take_creation(change),
            Subject::GroupState => self.take_approved_state(change),
            Subject::OwnerKeyUpdate => self.take_made_update(),
            Subject::Copy { updates, moves, proof_length } => {
                self.take_copied_group(change, updates, moves, proof_length)?;
                // The epoch of the oldest update kept is one of the records of the copy: it does not wait for
                // the next call, which may be of a copy that is refused and changes nothing.
                self.advance_kept()
            }
        }
    }

    /// Whether the tables have room for the event of a change, and for a new session if it
    /// `begins_session`.
    fn has_room_for_change(&self, begins_session: bool) -> bool {
        // The largest boot count has no session after it: the core stops (format 13.2).
        let last_session = begins_session && self.boot_count.checked_add(1).is_none();
        let events = if last_session { LAST_SESSION_EVENTS } else { CHANGE_EVENTS };
        self.events.room(self.event_table) >= events.min(self.event_table.len())
            && (!begins_session || StoreQueue::has_room(self.store_table, SESSION_RECORDS))
    }

    /// Whether an event beside `CPB_EVENT_STOPPED` fits: a table of one event holds only that the core
    /// stopped.
    fn can_report_change(&self, begins_session: bool) -> bool {
        let last_session = begins_session && self.boot_count.checked_add(1).is_none();
        !last_session || self.events.room(self.event_table) >= LAST_SESSION_EVENTS
    }

    /// Ends the change being made: what was approved is deleted if `approved`.
    fn end_change(&mut self, approved: bool) {
        self.management.change = None;
        self.management.leftovers.add(Leftover::Approved, approved);
        self.areas.next_owner_key.zeroize();
        if !approved {
            self.areas.approved.zeroize();
        }
    }

    /// Makes the core a host without a group state that holds the Group of its record, of `epoch`: it holds
    /// no session.
    fn hold_without_state(&mut self, epoch: u16) -> Result<(), Failure> {
        let suite = self.managed_or_created_suite()?;
        self.end_own_session();
        self.management.without_state = Some(WithoutState { suite, epoch });
        self.phase = Phase::Started;
        self.group_taken = TakenGroup::holding(None);
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // The creation of the group.

    fn take_creation(&mut self, change: Change) -> Result<(), Failure> {
        let epoch = self.write_group_reached(change)?;
        self.take_next_group();
        self.hold_without_state(epoch)?;
        self.management.proof = Some(ProofHeld { length: change.length, made_here: true });
        self.end_change(false);
        self.step(SECTION_CREATION, here!());
        Ok(())
    }

    /// Writes the record of the Group that `change` reaches beside the one held; its epoch.
    fn write_group_reached(&mut self, change: Change) -> Result<u16, Failure> {
        let suite = self.managed_or_created_suite()?;
        // The Group is read from another area of the core.
        let next_group = core::mem::take(&mut self.areas.next_group);
        let written = self.group_reached(change).and_then(|group| {
            encode_group_record(RecordKind::Group, suite, &|sink| group.write(suite, sink), next_group)
                .map(|length| (length, group.epoch))
                .map_err(|_| internal(here!()))
        });
        self.areas.next_group = next_group;
        let (length, epoch) = written?;
        self.group_records.next_group = Some(length);
        Ok(epoch)
    }

    // ---------------------------------------------------------------------------------------
    // A group state approved on this device.

    /// The device hosts the group state approved on it: it drafts the first group state certificate of it,
    /// and as a host without a group state begins a session.
    fn take_approved_state(&mut self, change: Change) -> Result<(), Failure> {
        let first = self.management.without_state.is_some();
        let issued = |content: &StoreContent| matches!(content, StoreContent::IssuedCertificate { .. });
        // The number of a certificate of the group state before says nothing of the next one.
        if !self.has_room_for_change(first) || StoreQueue::holds(self.store_table, issued) {
            return Ok(());
        }
        let before = self.group.map_or(NO_GROUP_STATE, |group| group.group_state_number);
        let held = self.host_approved_state(change)?;
        self.management.without_state = None;
        self.management.draft = None;
        self.end_change(true);
        self.host_epoch(held.suite, held.epoch)?;
        self.missing_updates = MissingUpdates::None;
        self.certificate = CertificateHeld::default();
        self.areas.certificate.zeroize();
        self.end_transfers(None, EndReason::GroupStateChanged);
        self.restart_transfer_numbers();
        self.draft_first_certificate()?;
        if self.can_report_change(first) {
            self.report_acceptance(held)?;
        }
        self.step(SECTION_GROUP_STATE, here!());
        if first {
            return self.begin_session_of_change();
        }
        self.place_hosted_peers(held, before)?;
        // The devices it names are group members now (format 8.5, 11.3).
        self.delete_admitted_requests();
        Ok(())
    }

    /// Holds the group state approved in place of the one hosted before, if there was one.
    fn host_approved_state(&mut self, change: Change) -> Result<HeldGroup, Failure> {
        let before = self.group;
        // A new host still tells the group members it has not told yet.
        let untold = self
            .hosted
            .is_some_and(|hosted| hosted.became_host && (hosted.issued.is_none() || hosted.untold_from.is_some()));
        let suite = self.managed_suite().ok_or_else(|| internal(here!()))?;
        let areas = &mut self.areas;
        areas.erase_hosted();
        let record = areas.approved.get(..change.length).ok_or_else(|| internal(here!()))?;
        areas.full_group_state.get_mut(..change.length).ok_or_else(|| internal(here!()))?.copy_from_slice(record);
        let group = self.group_records.group.and_then(|length| areas.group.get(..length));
        let records = HostRecords {
            group: group.ok_or_else(|| internal(here!()))?,
            full_group_state: areas.full_group_state.get(..change.length).ok_or_else(|| internal(here!()))?,
            issued_certificate: None,
        };
        let public = areas.device_public.get(..suite.lengths().device_key).ok_or_else(|| internal(here!()))?;
        let mut made = HostAreas {
            keys: &mut *areas.hosted_keys,
            group_state: &mut *areas.group_state,
            own_line: &mut *areas.own_line,
            marks: &mut *areas.hosted_marks,
        };
        let taken =
            take_hosted_group(&records, &self.config, suite, public, &mut made).map_err(|_| internal(here!()))?;
        let mut held = taken.held;
        held.generation = before.map_or(held.generation, |before| before.generation);
        self.group_records = GroupRecordLengths {
            group: self.group_records.group,
            group_closure: self.group_records.group_closure,
            full_group_state: Some(change.length),
            group_state: Some(taken.group_state_length),
            own_line: Some(taken.own_line_length),
            ..GroupRecordLengths::default()
        };
        self.group = Some(held);
        self.hosted = Some(Hosted { became_host: before.is_none() || untold, ..taken.hosted });
        self.former_host = FormerHost::host(before.is_some() && self.former_host.has_certificate());
        Ok(held)
    }

    /// Gives every device whose session the host holds its place in the group state `held`, which the host
    /// has just taken: a device it does not name loses its pipe and is forgotten (format 7.2, 7.6), and
    /// every other gets the line of the host again and, once it is issued, the certificate. A device it
    /// bootstrapped, which it names for the first time, gets the group state itself (format 9.9), as from
    /// the group state of number `before`.
    fn place_hosted_peers(&mut self, held: HeldGroup, before: u32) -> Result<(), Failure> {
        for slot in 0..self.peer_table.len() {
            let Some(device) = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).map(|peer| peer.device)
            else {
                continue;
            };
            let Some(line_index) = self.hosted_line_of(device.as_bytes()) else {
                // One whose admission request waits for the group owner stays (format 8.5), and gets the
                // line in the new group state as every device does (format 9.13).
                let peer = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut());
                if let Some(peer) = peer.filter(|peer| peer.is_bootstrapped()) {
                    peer.lines_sent = 0;
                    peer.lines_owed = u8::from(peer.pipe.keys.is_some());
                } else {
                    self.forget_peer(slot);
                }
                continue;
            };
            let full = self.hosted_full_group_state()?.ok_or_else(|| internal(here!()))?;
            let line = super::host::line_at(&full, line_index).ok_or_else(|| internal(here!()))?;
            let rights = PeerLink {
                is_host: false,
                may_send_to: true,
                may_receive_from: line.permissions.contains(held.own_index),
            };
            let (_, key_revoked) = self.hosted_marks_of(line_index);
            let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) else { continue };
            // What was owed is of the group state before: the certificate of this one asks again.
            peer.update_owed = None;
            if peer.is_bootstrapped() {
                peer.unnamed_from = Some(before);
                peer.update_owed = peer.unnamed_from;
            }
            peer.line_index = line_index;
            peer.link = rights;
            peer.marks.suspended = false;
            peer.marks.key_revoked = key_revoked;
            peer.line_held = false;
            peer.lines_sent = 0;
            peer.lines_owed = u8::from(peer.pipe.keys.is_some());
            peer.evidence_from = None;
            peer.certificate_owed = false;
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // An owner key update made on this device.

    /// The core moves to the next epoch by the owner key update made on it. A host stays the host and sends
    /// the update to all devices; every other device is from then on a host without a group state (format
    /// 11.6, step 2).
    fn take_made_update(&mut self) -> Result<(), Failure> {
        let hosts = self.is_group_host();
        // The codes that the update before closed are told of first, and take the room until all are.
        self.report_closed_codes()?;
        if !self.has_room_for_change(hosts) {
            return Ok(());
        }
        let suite = self.managed_suite().ok_or_else(|| internal(here!()))?;
        let change = self.management.change.ok_or_else(|| internal(here!()))?;
        let left = self.managed_group()?.epoch;
        self.keep_made_update(suite, left, hosts)?;
        // The proof is of the Group reached, which it is read with before the one held is replaced.
        let proof_area = core::mem::take(&mut self.areas.next_owner_key_proof);
        let written = self.approved_update().and_then(|update| {
            let write =
                |sink: &mut dyn crate::codec::Sink| sink.put(update.proof_message, super::approved::proof_place());
            encode_next_owner_key_proof(suite, true, &write, proof_area).map_err(|_| internal(here!()))
        });
        self.areas.next_owner_key_proof = proof_area;
        let proof_length = written?;
        let epoch = self.write_group_reached(change)?;
        self.take_next_group();
        self.management.proof = Some(ProofHeld { length: proof_length, made_here: true });
        self.end_change(true);
        if hosts {
            return self.go_on_as_host(epoch, left);
        }
        self.become_host_without_state(epoch)
    }

    /// The host goes on in `epoch`, which the owner key update made on it reached from `left`: it keeps the
    /// group state of the epoch before, closes the codes it issued in that epoch, and begins a new session
    /// (format 6.5, 7.1, 8.1).
    fn go_on_as_host(&mut self, epoch: u16, left: u16) -> Result<(), Failure> {
        let held = self.group.as_mut().ok_or_else(|| internal(here!()))?;
        held.epoch = epoch;
        let held = *held;
        self.host_epoch(held.suite, epoch)?;
        self.missing_updates = MissingUpdates::None;
        if self.can_report_change(true) {
            let [own_name, group_name, application_data_hash] = self.lay_held_state()?;
            self.report(Event::EpochChanged {
                epoch,
                group_state_number: held.group_state_number,
                role: Role::Host,
                own_name,
                group_name,
                application_data_hash,
            })?;
        }
        self.forget_peers();
        self.close_codes_of_ended_epoch();
        // Those before it that were not sent yet go first.
        self.management.update_to_send = self.management.update_to_send.or(Some(left));
        self.step(SECTION_UPDATE, here!());
        self.begin_session_of_change()
    }

    /// The device holds the Group of `epoch` and no group state of its own: it ends its session, and as a
    /// group member before drops the group state it held; the copied keys it knows stay.
    fn become_host_without_state(&mut self, epoch: u16) -> Result<(), Failure> {
        self.report(Event::EpochChanged {
            epoch,
            group_state_number: 0,
            role: Role::HostWithoutGroupState,
            own_name: PayloadPlace::default(),
            group_name: PayloadPlace::default(),
            application_data_hash: PayloadPlace::default(),
        })?;
        if self.group.is_some() {
            self.end_own_session();
            self.forget_peers();
            self.drop_member_group();
            self.management.leftovers.add(Leftover::Member, true);
        }
        self.hold_without_state(epoch)?;
        self.step(SECTION_UPDATE, here!());
        Ok(())
    }

    /// Forgets the group state a group member held, with what waits to be sent or written of it.
    fn drop_member_group(&mut self) {
        let suite = self.managed_suite();
        self.management.without_state = suite.map(|suite| WithoutState { suite, epoch: 0 });
        self.group = None;
        self.certificate = CertificateHeld::default();
        self.missing_updates = MissingUpdates::None;
        self.state_request_owed = false;
        self.transmit = None;
        self.clear_reply = None;
        self.abandon_long_message();
        StoreQueue::unqueue(self.store_table, |content| {
            matches!(content, StoreContent::CertificateNumber | StoreContent::Group)
        });
        self.areas.erase_member();
        self.group_records = GroupRecordLengths {
            group: self.group_records.group,
            full_group_state: self.group_records.full_group_state,
            ..GroupRecordLengths::default()
        };
    }

    // ---------------------------------------------------------------------------------------
    // A group copy.

    /// The core holds the group copy taken: beside its group state as a group member, or as a host without
    /// a group state on a device outside any group (format 11.5). A group member moves on to the latest
    /// Group of the copy as by any owner key update.
    fn take_copied_group(
        &mut self,
        change: Change,
        updates: Epochs,
        moves: bool,
        proof_length: usize,
    ) -> Result<(), Failure> {
        let areas = &mut self.areas;
        let record = areas.approved.get(..change.length).ok_or_else(|| internal(here!()))?;
        areas.full_group_state.fill(0);
        areas.full_group_state.get_mut(..change.length).ok_or_else(|| internal(here!()))?.copy_from_slice(record);
        let end = change.length.checked_add(proof_length).ok_or_else(|| internal(here!()))?;
        let proof = areas.approved.get(change.length..end).ok_or_else(|| internal(here!()))?;
        areas.next_owner_key_proof.fill(0);
        areas.next_owner_key_proof.get_mut(..proof_length).ok_or_else(|| internal(here!()))?.copy_from_slice(proof);
        if moves {
            let epoch = self.write_group_reached(change)?;
            if self.group.is_some() {
                self.move_by_copy(epoch);
            } else {
                self.take_next_group();
                self.hold_without_state(epoch)?;
            }
        }
        self.keep_copied_updates(updates);
        self.group_records.full_group_state = Some(change.length);
        self.management.proof = Some(ProofHeld { length: proof_length, made_here: false });
        self.end_change(false);
        self.step(SECTION_COPY, here!());
        self.advance_epoch()
    }

    /// Begins the session that a change of the group calls for; at the largest boot count the core stops.
    fn begin_session_of_change(&mut self) -> Result<(), Failure> {
        self.phase = Phase::Started;
        match self.begin_session() {
            Err(failure) if failure.status == Status::Stopped => Ok(()),
            begun => begun,
        }
    }
}
