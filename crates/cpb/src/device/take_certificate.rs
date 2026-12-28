// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group state certificates a group member takes from its host (format 6.7, 9.6; `api.md` 5.2, 5.3).
//!
//! In force is the group state certificate with the highest host number whose number is stored. It takes
//! the place of the one before whole and at once: the own suspension and the marks of every device change
//! in one step, whatever room the table of events has. The events are the difference between what is in
//! force and what was reported: each goes when the table has room, and neither the end of the session nor
//! the next group state certificate loses it.
//!
//! Of one that passed every check the core keeps the number, the hash and the two sets of lines until the
//! record of the number is confirmed. A later one that comes meanwhile takes its place only if the
//! application has not begun to write that record; otherwise it waits whole, and only the latest waits. The
//! host sends each once in a session, so the core loses none: a record without room in the table of records
//! is asked for later, and one that failed again, at `cpb_core_handle_timeout` and when a session begins.
//!
//! One area holds a whole group state certificate, for the one that waits and for the one that came with a
//! group state whose records are being written. The second has it before the first: once its group state is
//! held, nothing of the one before is in force. If a record of that group state fails, the core asks the
//! host for its latest group state, which comes with the latest group state certificate.

use zeroize::Zeroize;

use super::certify::marks_of;
use super::events::Event;
use super::failure::{Failure, here};
use super::group::{AcceptedCertificate, NO_HOST_NUMBER, TAIL_ALLOWANCE, decode_host_line};
use super::host::{set_bit, split_marks};
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::messages::longest_certificate;
use super::names::{RecordKind, Rule};
use super::peers::Peer;
use super::receive::{Discard, Refusal};
use super::session::held_group;
use super::store::{StoreContent, StoreQueue, StoreSlot};
use super::transfers::EndReason;
use super::{Core, ONLY_INDEX};
use crate::codec::{AnyMessage, CipherSuite, label, split_signature};
use crate::crypto::Signer;
use crate::signed::verify_signed;
use crate::status::Status;

/// The section of the certificate packet.
const SECTION_CERTIFICATE_PACKET: &core::ffi::CStr = c"format 9.6";
/// The section of the group state certificate.
pub(super) const SECTION_CERTIFICATE: &core::ffi::CStr = c"format 6.7";

/// The marks of group state certificates the core keeps: of the one in force, and of the one whose number is
/// being stored.
pub(super) const MARKS_KEPT: usize = 2;

/// Bytes of the group state certificate the core keeps whole in `suite`, with its tail.
pub(super) fn certificate_length(suite: CipherSuite) -> usize {
    longest_certificate(suite).saturating_add(TAIL_ALLOWANCE)
}

/// The group state certificate in force for the group state the core holds (format 6.7), and those taken
/// after it whose number is not stored yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct CertificateHeld {
    /// Its suspensions and key revocations are in the area of marks in force, once one is in force;
    /// the core keeps no copy across a restart, only its number and hash.
    pub(super) marks_held: bool,
    /// Group member: it was taken in the current session (format 6.7, 9.13).
    pub(super) in_session: bool,
    /// It suspends this device (format 6.7).
    pub(super) own_suspended: bool,
    /// What the events said last.
    pub(super) reported: OwnReported,
    /// The one whose number is being stored.
    pub(super) taken: Option<CertificateTaken>,
    /// The latest that came while the record of the number of `taken` was being written.
    pub(super) waiting: Option<CertificateWaiting>,
}

/// A group state certificate that passed every check and waits whole for the record of the number of the one
/// before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CertificateWaiting {
    /// Its number and its hash.
    accepted: AcceptedCertificate,
    /// Its length in the area of the whole group state certificate.
    length: usize,
    /// It was taken in the current session.
    of_session: bool,
}

/// What the events said last of this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct OwnReported {
    /// Whether it is suspended, since the group state held was taken.
    pub(super) suspended: bool,
    /// `CPB_EVENT_READY` was reported in the current session.
    pub(super) ready: bool,
}

/// A group state certificate that passed every check, but changes nothing before the record of its
/// number is confirmed (`api.md` 5.2, format 6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CertificateTaken {
    /// Its number and its hash.
    pub(super) accepted: AcceptedCertificate,
    /// Its suspensions and key revocations are in the area of marks being stored. Not so for one that came
    /// with a group state that began a new session: only its number is kept, and the host gives it again.
    pub(super) marks_held: bool,
    /// It was taken in the current session.
    pub(super) of_session: bool,
    /// Where the record of its number stands.
    pub(super) record: CertificateRecord,
}

/// Where the record of a group state certificate stands: of the number of one taken, or of one the host
/// signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CertificateRecord {
    /// It waits for room in the table of records.
    Owed,
    /// The application is asked to write it, under this `store_id`.
    Asked(u32),
    /// Writing it failed: the application is asked again later.
    Failed,
}

impl CertificateRecord {
    /// Whether the application has begun to write it: what it holds is settled until it is confirmed.
    pub(super) fn is_being_written(self, table: &[StoreSlot]) -> bool {
        matches!(self, Self::Asked(store_id) if StoreQueue::is_being_written(table, store_id))
    }

    /// Asks for one that failed again.
    pub(super) fn retry(&mut self) {
        if *self == Self::Failed {
            *self = Self::Owed;
        }
    }
}

/// Whether a record is that of the number of a group state certificate.
fn is_number(content: &StoreContent) -> bool {
    *content == StoreContent::CertificateNumber
}

/// Writes the suspensions and key revocations of the group state certificate `message` of `suite` into the
/// two bitmaps of `marks`.
fn write_marks(message: &[u8], suite: CipherSuite, marks: &mut [u8]) -> Result<(), Failure> {
    let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
    let Ok(AnyMessage::GroupStateCertificate(certificate)) = AnyMessage::decode(message, suite) else {
        return Err(internal(here!()));
    };
    marks.fill(0);
    let (suspended, revoked) = split_marks(marks).ok_or_else(|| internal(here!()))?;
    for (bitmap, lines) in [(suspended, certificate.suspended), (revoked, certificate.revoked)] {
        for index in lines.indexes() {
            set_bit(bitmap, index, true).ok_or_else(|| internal(here!()))?;
        }
    }
    Ok(())
}

impl Core<'_> {
    /// Takes the `GroupStateCertificate` written as `message` from a session of the host.
    pub(super) fn take_certificate(&mut self, device: KeyReference, message: &[u8]) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE_PACKET, location);
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let (suite, crypto) = self.group_crypto()?;
        let lengths = suite.lengths();
        let Ok(AnyMessage::GroupStateCertificate(certificate)) = AnyMessage::decode(message, suite) else {
            return Err(internal(here!()).into());
        };
        // A later group state or epoch is asked of the host (format 9.11); an earlier one is kept
        // from (format 9.6). A member that holds no group state of its epoch yet asks for whatever the
        // certificate names of that epoch, and takes no certificate of the epoch before.
        let named = (certificate.group.epoch, certificate.group_state_number);
        let holds = (held.epoch, held.group_state_number);
        if named > holds || (named.0 == held.epoch && held.waits_for_state()) {
            if self.is_later_for_next_state(named, certificate.host_number)? {
                self.owe_state_request_after_next_state();
            } else {
                self.owe_state_request(certificate.group.epoch, certificate.group_state_number);
            }
            return Err(discard(Rule::GroupStateNumber, SECTION_CERTIFICATE_PACKET, here!()));
        }
        if named < holds {
            return Err(discard(Rule::GroupStateNumber, SECTION_CERTIFICATE_PACKET, here!()));
        }
        let group = held_group(self.areas.group, self.group_records.group, &self.config)?;
        if certificate.group != group {
            return Err(discard(Rule::Epoch, SECTION_CERTIFICATE_PACKET, here!()));
        }
        if certificate.host != held.host {
            return Err(discard(Rule::Host, SECTION_CERTIFICATE_PACKET, here!()));
        }
        if certificate.check_against(held.line_count).is_err() {
            return Err(discard(Rule::Malformed, SECTION_CERTIFICATE, here!()));
        }
        // Up to the longest of this minor version and the tail allowance (`group::TAIL_ALLOWANCE`): it may
        // have to wait whole. The area of messages taken also holds a group state update packet, so a
        // certificate packet may bring a longer one, which is not taken.
        if message.len() > certificate_length(suite) {
            return Err(discard(Rule::Capacity, SECTION_CERTIFICATE, here!()));
        }
        let (to_be_signed, signature) =
            split_signature(message, lengths.device_signature).map_err(|_| internal(here!()))?;
        let host_line = self
            .group_records
            .host_line
            .and_then(|length| self.areas.host_line.get(..length))
            .ok_or_else(|| internal(here!()))?;
        let host = decode_host_line(host_line, &self.config).map_err(|_| internal(here!()))?.line;
        if verify_signed(crypto, Signer::Device, host.line.line.member_key, &group, to_be_signed, signature).is_err() {
            return Err(discard(Rule::Signature, c"format 3.4", here!()));
        }
        let hash = self.reference(label::GROUP_STATE_CERTIFICATE, to_be_signed)?;
        let mut accepted = AcceptedCertificate { host_number: certificate.host_number, hash: [0; MAX_HASH_LENGTH] };
        let place = accepted.hash.get_mut(..lengths.hash).ok_or_else(|| internal(here!()))?;
        place.copy_from_slice(hash.as_bytes());
        // The last one accepted, its number stored or not, and whether that was in this session; one whose
        // number was not written is taken again.
        let (last, in_session) = match (self.certificate.waiting, self.certificate.taken) {
            (Some(waiting), _) => (Some(waiting.accepted), waiting.of_session),
            (None, Some(taken)) => {
                (Some(taken.accepted), taken.of_session && taken.record != CertificateRecord::Failed)
            }
            (None, None) => (held.certificate, self.certificate.in_session),
        };
        let takes = match last {
            None => accepted.host_number != NO_HOST_NUMBER,
            Some(last) => accepted.host_number > last.host_number || (accepted == last && !in_session),
        };
        if !takes {
            return Err(discard(Rule::GroupStateNumber, SECTION_CERTIFICATE, here!()));
        }
        if !self.hold_certificate(message, accepted)? {
            return Err(discard(Rule::Capacity, SECTION_CERTIFICATE, here!()));
        }
        self.step(SECTION_CERTIFICATE, here!());
        Ok(())
    }

    /// Takes the group state certificate `accepted`, written as `message`, which every check passed: it
    /// changes nothing until its number is stored (`api.md` 5.2). The latest one accepted may come again in a
    /// new session, with its number stored or not. False if it would have to wait while the one that came
    /// with the next group state has the area.
    fn hold_certificate(&mut self, message: &[u8], accepted: AcceptedCertificate) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        if let Some(waiting) = self.certificate.waiting.as_mut().filter(|waiting| waiting.accepted == accepted) {
            waiting.of_session = true;
            return Ok(true);
        }
        let being_written = self.certificate.taken.is_some_and(|taken| taken.record.is_being_written(self.store_table));
        let before = self.certificate.taken.map(|taken| (taken.accepted == accepted, taken.record));
        if being_written && matches!(before, Some((false, _))) {
            if self.next_certificate_length.is_some() {
                return Ok(false);
            }
            let area = self.areas.certificate.get_mut(..message.len()).ok_or_else(|| internal(here!()))?;
            area.copy_from_slice(message);
            self.certificate.waiting = Some(CertificateWaiting { accepted, length: message.len(), of_session: true });
            return Ok(true);
        }
        let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
        write_marks(message, suite, self.areas.marks_being_stored)?;
        let new = CertificateTaken { accepted, marks_held: true, of_session: true, record: CertificateRecord::Owed };
        match before {
            // Its number is stored already, or its record is asked for already.
            None if self.group.is_some_and(|held| held.certificate == Some(accepted)) => {
                self.put_in_force()?;
                self.certificate.in_session = true;
            }
            Some((true, record @ CertificateRecord::Asked(_))) => {
                self.certificate.taken = Some(CertificateTaken { record, ..new });
            }
            _ => {
                // The record of the number of an earlier one, not lent yet, is of no use any more.
                StoreQueue::unqueue(self.store_table, is_number);
                self.certificate.taken = Some(new);
                self.record_certificate_number()?;
            }
        }
        Ok(true)
    }

    /// Keeps the group state certificate written as `message`, which came with a group state whose records
    /// are being written, whole until that group state is held. One that waited is let go: it is of the group
    /// state before, and if a record of the next one fails, the host gives its latest one again.
    pub(super) fn keep_next_certificate(&mut self, message: &[u8]) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        self.certificate.waiting = None;
        self.areas.certificate.zeroize();
        let area = self.areas.certificate.get_mut(..message.len()).ok_or_else(|| internal(here!()))?;
        area.copy_from_slice(message);
        self.next_certificate_length = Some(message.len());
        Ok(())
    }

    /// Whether a group state certificate with the number `host_number` of the host is of the group state
    /// `named` whose records are being written, and later than the one that came with it.
    fn is_later_for_next_state(&self, named: (u16, u32), host_number: u32) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let Some(pending) = self.pending_state.filter(|pending| (pending.epoch, pending.group_state_number) == named)
        else {
            return Ok(false);
        };
        // Without one the host is asked for its certificate anyway (format 7.4).
        let Some(length) = pending.certificate else { return Ok(false) };
        let with_it = self.next_certificate_accepted(length)?.ok_or_else(|| internal(here!()))?;
        Ok(host_number > with_it.host_number)
    }

    /// Erases the group state certificate that came with a group state, taken or not. One that waits stays.
    pub(super) fn drop_next_certificate(&mut self) {
        if self.next_certificate_length.take().is_some() {
            self.areas.certificate.zeroize();
        }
    }

    /// Asks the application to write the number of the group state certificate taken, if that is owed and
    /// the table of records has room.
    pub(super) fn record_certificate_number(&mut self) -> Result<(), Failure> {
        let owed = self.certificate.taken.is_some_and(|taken| taken.record == CertificateRecord::Owed);
        if !owed || !StoreQueue::has_room(self.store_table, 1) {
            return Ok(());
        }
        let store_id = self.queue_record(StoreContent::CertificateNumber)?;
        if let Some(taken) = self.certificate.taken.as_mut() {
            taken.record = CertificateRecord::Asked(store_id);
        }
        Ok(())
    }

    /// The record `store_id` of the number of a group state certificate is written, or not. Written, the
    /// group state certificate comes in force, and the one before stays until then (`api.md` 5.2). The
    /// latest that came meanwhile is next to have its number stored.
    pub(super) fn certificate_number_stored(&mut self, store_id: u32, written: bool) -> Result<(), Failure> {
        if written {
            self.note_member_record(RecordKind::CertificateNumber, ONLY_INDEX, true);
        }
        let of_record = |taken: &CertificateTaken| taken.record == CertificateRecord::Asked(store_id);
        let Some(taken) = self.certificate.taken.filter(of_record) else { return Ok(()) };
        self.certificate.taken =
            if written { None } else { Some(CertificateTaken { record: CertificateRecord::Failed, ..taken }) };
        if written {
            if let Some(group) = self.group.as_mut() {
                group.certificate = Some(taken.accepted);
            }
            if taken.marks_held {
                self.put_in_force()?;
                self.certificate.in_session |= taken.of_session;
            }
        }
        if let Some(waiting) = self.certificate.waiting.take() {
            let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
            let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
            let message = self.areas.certificate.get(..waiting.length).ok_or_else(|| internal(here!()))?;
            write_marks(message, suite, self.areas.marks_being_stored)?;
            self.areas.certificate.zeroize();
            self.certificate.taken = Some(CertificateTaken {
                accepted: waiting.accepted,
                marks_held: true,
                of_session: waiting.of_session,
                record: CertificateRecord::Owed,
            });
        }
        self.record_certificate_number()
    }

    /// Keeps the number `accepted` of a group state certificate that came with a group state which began a
    /// new session: the host gives the certificate itself again (format 6.7).
    pub(super) fn store_number_of(&mut self, accepted: AcceptedCertificate) -> Result<(), Failure> {
        self.certificate.taken =
            Some(CertificateTaken { accepted, marks_held: false, of_session: false, record: CertificateRecord::Owed });
        self.record_certificate_number()
    }

    /// Asks again for the record of a group state certificate that failed, of the one the host signed or of
    /// the number of the one taken (`cpb_core_handle_timeout`, and when a session begins).
    pub(super) fn retry_certificate_records(&mut self) {
        if let Some(taken) = self.certificate.taken.as_mut() {
            taken.record.retry();
        }
        if let Some(hosted) = self.hosted.as_mut() {
            hosted.retry_signed();
        }
    }

    /// The session ends: the host gives a group state certificate in the next one, and only then is the core
    /// ready again (format 6.7, 9.5). What the one in force says stays, also of one whose number is stored
    /// later (format 9.5).
    pub(super) fn end_session_of_certificates(&mut self) {
        let held = &mut self.certificate;
        held.in_session = false;
        held.reported.ready = false;
        if let Some(taken) = held.taken.as_mut() {
            taken.of_session = false;
        }
        if let Some(waiting) = held.waiting.as_mut() {
            waiting.of_session = false;
        }
    }

    /// Forgets every group state certificate of the group state held, which ends. The one that came with
    /// the next stays.
    pub(super) fn forget_certificates(&mut self) {
        if self.certificate.waiting.is_some() {
            self.areas.certificate.zeroize();
        }
        self.certificate = CertificateHeld::default();
        StoreQueue::unqueue(self.store_table, is_number);
    }

    /// Puts the marks being stored in force: these suspensions and key revocations take the place of those
    /// before, for this device and every other whose place in the group state is known; the others get their
    /// marks with their line (format 6.7, 7.2, 9.13).
    fn put_in_force(&mut self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        core::mem::swap(&mut self.areas.marks_in_force, &mut self.areas.marks_being_stored);
        self.certificate.marks_held = true;
        self.certificate.own_suspended = self.certificate_marks(held.own_index).0;
        for slot in 0..self.peer_table.len() {
            let peer = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref());
            let Some((device, line_index)) =
                peer.filter(|peer| !peer.place_unknown).map(|peer| (peer.device, peer.line_index))
            else {
                continue;
            };
            let (suspended, revoked) = self.certificate_marks(line_index);
            let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) else { continue };
            let revoked_now = revoked && !peer.marks.key_revoked;
            peer.marks.suspended = suspended;
            peer.marks.key_revoked = revoked;
            if revoked_now {
                self.end_transfers(Some(device), EndReason::PeerKeyRevoked);
            }
        }
        Ok(())
    }

    /// Reports what the group state certificate in force changed since the last events: each suspension and
    /// key revocation, and then the readiness of the core (format 6.7, 9.5); after them the display names
    /// that came with a line. What finds no room in the table of events goes at a later step.
    pub(super) fn report_certificate_and_names(&mut self) -> Result<(), Failure> {
        // Every call into the core comes here, and hardly one has anything to report of a device.
        let owed = self.peer_table.iter().filter_map(|entry| entry.peer.as_ref()).any(Peer::owes_report);
        let reported = if self.hosted.is_some() { self.report_hosted_marks()? } else { self.report_held_marks(owed)? };
        if reported && self.is_ready() && !self.certificate.reported.ready && self.events.has_room(self.event_table) {
            self.report(Event::Ready)?;
            self.certificate.reported.ready = true;
        }
        if owed { self.report_names() } else { Ok(()) }
    }

    /// A group member reports its own suspension, and then, if any is `owed`, the marks of the devices whose
    /// sessions it holds. Gives whether nothing is left to report.
    fn report_held_marks(&mut self, owed: bool) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let suspended = self.certificate.own_suspended;
        if suspended != self.certificate.reported.suspended {
            if !self.events.has_room(self.event_table) {
                return Ok(false);
            }
            let device = self.device_reference().ok_or_else(|| internal(here!()))?;
            self.report(Event::SuspensionChanged { device, suspended })?;
            self.certificate.reported.suspended = suspended;
        }
        if owed {
            for slot in 0..self.peer_table.len() {
                if !self.report_marks_of(slot)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Reports the marks of the device of slot `slot` that changed since the last events. Gives whether
    /// nothing is left to report.
    pub(super) fn report_marks_of(&mut self, slot: usize) -> Result<bool, Failure> {
        loop {
            let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) else {
                return Ok(true);
            };
            let (device, marks) = (peer.device, peer.marks);
            let event = if marks.suspended != peer.reported.suspended {
                Event::SuspensionChanged { device, suspended: marks.suspended }
            } else if marks.key_revoked != peer.reported.key_revoked {
                Event::KeyRevocationChanged { device, revoked: marks.key_revoked }
            } else {
                return Ok(true);
            };
            if !self.events.has_room(self.event_table) {
                return Ok(false);
            }
            if marks.suspended == peer.reported.suspended {
                peer.reported.key_revoked = marks.key_revoked;
            }
            peer.reported.suspended = marks.suspended;
            self.report(event)?;
        }
    }

    /// What the group state certificate in force says of line `line_index`: whether it is suspended
    /// and whether its key is revoked; nothing before one is in force.
    pub(super) fn certificate_marks(&self, line_index: u16) -> (bool, bool) {
        if self.hosted.is_some() {
            return self.hosted_marks_of(line_index);
        }
        if !self.certificate.marks_held {
            return (false, false);
        }
        marks_of(self.areas.marks_in_force, line_index)
    }
}
