// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group state certificates the host issues (`api.md` 7.1; format 6.7, 9.6, 13.2; C.3, the
//! host functions).
//!
//! The host keeps the sets it certifies as two bitmaps, of the suspended lines and of the lines
//! whose key it revokes, three times over: those in force, of the last certificate issued; those
//! of the certificate signed while its record is written; and those of the certificate to make
//! next. A certificate is written from its bitmaps and its number, so the content to sign is
//! written again whenever it is needed, as the own session announcement is. A certificate is made
//! in three steps: drafted under the next host number, signed with the device key (in the library,
//! or asked of the application), and written as `CPB_RECORD_GROUP_STATE_CERTIFICATE`. It is issued
//! once its record is confirmed: only then does the host send it, so that after a restart it
//! certifies only under a higher number (format 6.7), and only then are its suspensions in force
//! and reported. Until then, the host sends the one issued before, and a signature cancelled or a
//! record not stored leaves the sets of the one issued before. A key the host keeps as copied, by
//! evidence or by its key reference alone, is revoked at once, in force and in every certificate
//! from the next on: what the host keeps of it was stored before (format 7.3).
//!
//! The host issues the first certificate of a group state it takes at once, with no line suspended
//! (format 6.7). Later ones follow `cpb_core_suspend_member`, `cpb_core_cancel_suspension` and
//! `cpb_core_certify_group_state`; a draft not yet signed when another is made is dropped, with the
//! request that asked its signature, and its number is not used again. The first is dropped for
//! none of these functions: what they ask for waits until it is issued and goes into the next one.
//! If the first is not issued, its signature cancelled or its record not stored, the suspensions
//! that waited go with it, and the next function begins with a first certificate again.

use zeroize::Zeroize;

use super::Core;
use super::Phase;
use super::events::Event;
use super::failure::{Failure, SECTION_NUMBERS, SECTION_SIGNATURES, here};
use super::group::{encode_group_record, state_group, with_header};
use super::host::{Draft, FIRST_HOST_NUMBER, Hosted, IssuedCertificate, Signing, bit_of, set_bit, split_marks};
use super::log::{KeyReference, LogRecord};
use super::names::{KeyLocation, LogLevel, RecordKind};
use super::session::{sign_in_library, write_signature_content};
use super::store::{StoreContent, StoreQueue};
use super::transmit::Destination;
use crate::codec::{
    AnyMessage, CertificatePacketContent, GroupStateCertificate, LineSet, OWN_MINOR_VERSION, PacketContent, Sink,
    UpdateUnavailablePacketContent, bitmap_length,
};
use crate::crypto::Signer;
use crate::status::Status;

/// The section of the update unavailable packet.
const SECTION_UNAVAILABLE: &core::ffi::CStr = c"format 9.8";
/// The section of the group state certificate.
const SECTION_CERTIFICATE: &core::ffi::CStr = c"format 6.7";
/// The section of the certificate packet.
const SECTION_CERTIFICATE_PACKET: &core::ffi::CStr = c"format 9.6";
/// The section of the host functions.
const SECTION_HOST: &core::ffi::CStr = c"api 7.1";

/// The purpose of the signature of a group state certificate, in the words of `api.md` 5.4.
pub(super) const PURPOSE_CERTIFICATE: &core::ffi::CStr = c"certify the group state this device hosts";

/// What a host function changes in the sets the host certifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change<'a> {
    /// Suspends the group member of this key reference, or lifts its suspension.
    Suspension {
        /// The key reference of the group member.
        member: &'a [u8],
        /// Suspended from now on.
        suspended: bool,
    },
    /// Nothing: the sets in force are certified again.
    None,
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // The host functions (`api.md` 7.1; C.3).

    /// Suspends the outgoing transfers of another group member, issues a new group state
    /// certificate and sends it (`cpb_core_suspend_member`; format 6.7). The suspension is in
    /// force, and `CPB_EVENT_SUSPENSION_CHANGED` reported, once that certificate is issued: signed
    /// and its record confirmed.
    ///
    /// # Errors
    ///
    /// As [`Self::certify_group_state`]; `CPB_STATUS_INVALID_ARGUMENT` for a key reference of no line
    /// of the group state, or of the host's own.
    pub fn suspend_member(&mut self, now: u64, member: &[u8]) -> Result<(), Status> {
        self.host_function(now, Change::Suspension { member, suspended: true })
    }

    /// Lifts the suspension of a group member, issues a new group state certificate and sends it
    /// (`cpb_core_cancel_suspension`; format 6.7).
    ///
    /// # Errors
    ///
    /// As [`Self::suspend_member`].
    pub fn cancel_suspension(&mut self, now: u64, member: &[u8]) -> Result<(), Status> {
        self.host_function(now, Change::Suspension { member, suspended: false })
    }

    /// Issues a group state certificate again, with the suspensions and key revocations in force,
    /// under the next host number, and sends it to the sessions the core holds
    /// (`cpb_core_certify_group_state`; format 6.7, 9.6).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` before the first session or after [`Self::wipe`];
    /// `CPB_STATUS_STOPPED` once stopped; `CPB_STATUS_NOT_HOST` if the group state held does not
    /// name this device as host; `CPB_STATUS_CAPACITY` for a host that does not hold the whole group
    /// state; `CPB_STATUS_NUMBER_EXHAUSTED` at the largest host number, until a new group state
    /// (format 13.2).
    pub fn certify_group_state(&mut self, now: u64) -> Result<(), Status> {
        self.host_function(now, Change::None)
    }

    fn host_function(&mut self, now: u64, change: Change<'_>) -> Result<(), Status> {
        if self.phase != Phase::Wiped {
            self.time = now;
        }
        let result = self.change_and_certify(change);
        let result = self.finish(result);
        self.advance_and_log();
        result
    }

    fn change_and_certify(&mut self, change: Change<'_>) -> Result<(), Failure> {
        let refuse = |status, location| Failure::new(status, SECTION_HOST, location);
        self.check_not_wiped()?;
        match self.phase {
            Phase::Started => {}
            Phase::Stopped(_) => return Err(refuse(Status::Stopped, here!())),
            _ => return Err(refuse(Status::WrongState, here!())),
        }
        let held = self.group.ok_or_else(|| refuse(Status::NotHost, here!()))?;
        if !self.is_group_host() {
            return Err(refuse(Status::NotHost, here!()));
        }
        if self.is_closed() {
            return Err(refuse(Status::GroupClosed, here!()));
        }
        // A host that does not hold the whole group state issues no certificate (format 6.7).
        let hosted = self.hosted.ok_or_else(|| refuse(Status::Capacity, here!()))?;
        let host_number =
            next_host_number(hosted).ok_or_else(|| Failure::new(Status::NumberExhausted, SECTION_NUMBERS, here!()))?;
        if let Change::Suspension { member, suspended } = change {
            KeyReference::new(member).ok_or_else(|| refuse(Status::InvalidArgument, here!()))?;
            let line = self.hosted_line_of(member).ok_or_else(|| refuse(Status::InvalidArgument, here!()))?;
            if line == held.host {
                return Err(refuse(Status::InvalidArgument, here!()));
            }
            // The change waits for the certificate that carries it to be issued.
            let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
            let (bitmap, _) = split_marks(self.areas.draft_marks).ok_or_else(|| internal(here!()))?;
            set_bit(bitmap, line, suspended).ok_or_else(|| internal(here!()))?;
        }
        self.draft_after_first(host_number, change != Change::None);
        self.step(SECTION_CERTIFICATE, here!());
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // Drafting and signing (format 6.7; `api.md` 5.4).

    /// Begins the first group state certificate of the group state just taken, with no line
    /// suspended and in `revoked` the line of each device whose key the host keeps as copied, by
    /// evidence or by its key reference alone (format 6.7, 7.3).
    pub(super) fn draft_first_certificate(&mut self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let (suspended, revoked) = split_marks(self.areas.hosted_marks).ok_or_else(|| internal(here!()))?;
        suspended.fill(0);
        revoked.fill(0);
        for slot in 0..self.copied_table.len() {
            let Some(line_index) = self.copied_device(slot).and_then(|device| self.hosted_line_of(device.as_bytes()))
            else {
                continue;
            };
            let (_, revoked) = split_marks(self.areas.hosted_marks).ok_or_else(|| internal(here!()))?;
            set_bit(revoked, line_index, true).ok_or_else(|| internal(here!()))?;
        }
        self.areas.draft_marks.copy_from_slice(self.areas.hosted_marks);
        self.areas.signed_marks.zeroize();
        self.areas.signed_certificate.zeroize();
        if let Some(hosted) = self.hosted.as_mut() {
            hosted.signed = None;
            hosted.last_drafted = None;
        }
        self.draft_certificate(FIRST_HOST_NUMBER);
        Ok(())
    }

    /// Makes the certificate of `host_number` the next to sign, in place of any draft before it.
    fn draft_certificate(&mut self, host_number: u32) {
        if let Some(hosted) = self.hosted.as_mut() {
            hosted.draft = Some(Draft { host_number, signing: Signing::Needed });
            hosted.last_drafted = Some(host_number);
        }
    }

    /// Makes the certificate of `host_number` the next to sign; but while the first certificate of
    /// the group state is still to be issued, that one goes first and the next is owed after it, and
    /// if none is being made, this one is the first, with one more owed for the suspensions
    /// `changed` (format 6.7).
    fn draft_after_first(&mut self, host_number: u32, changed: bool) {
        let Some(hosted) = self.hosted.as_mut() else { return };
        if hosted.issued.is_some() {
            return self.draft_certificate(host_number);
        }
        if hosted.draft.is_some() || hosted.signed.is_some() {
            hosted.next_owed = true;
            return;
        }
        hosted.next_owed = changed;
        self.draft_certificate(host_number);
    }

    /// What the bitmaps in force say of line `line_index`: suspended, revoked.
    pub(super) fn hosted_marks_of(&self, line_index: u16) -> (bool, bool) {
        marks_of(self.areas.hosted_marks, line_index)
    }

    /// Sets whether line `line_index` is suspended, in the bitmap and in its session, if the core
    /// holds one.
    fn set_suspended(&mut self, line_index: u16, suspended: bool) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let (bitmap, _) = split_marks(self.areas.hosted_marks).ok_or_else(|| internal(here!()))?;
        set_bit(bitmap, line_index, suspended).ok_or_else(|| internal(here!()))?;
        for entry in self.peer_table.iter_mut() {
            if let Some(peer) = entry.peer.as_mut().filter(|peer| peer.line_index == line_index) {
                peer.marks.suspended = suspended;
            }
        }
        Ok(())
    }

    /// Revokes the key of line `line_index`, whose key the host keeps as copied, and drafts the
    /// certificate that lists it, under the next host number while one is left (format 6.7, 7.3).
    pub(super) fn revoke_copied_line(&mut self, line_index: u16) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        if self.hosted_marks_of(line_index).1 {
            return Ok(());
        }
        let areas = &mut self.areas;
        for marks in [&mut *areas.hosted_marks, &mut *areas.draft_marks] {
            let (_, bitmap) = split_marks(marks).ok_or_else(|| internal(here!()))?;
            set_bit(bitmap, line_index, true).ok_or_else(|| internal(here!()))?;
        }
        for entry in self.peer_table.iter_mut() {
            if let Some(peer) = entry.peer.as_mut().filter(|peer| peer.line_index == line_index) {
                peer.marks.key_revoked = true;
            }
        }
        // The first certificate, once signed, is issued before the next is drafted; one not yet
        // signed is drafted again with the revocation (format 6.7).
        if let Some(hosted) = self.hosted.as_mut().filter(|hosted| hosted.issued.is_none() && hosted.signed.is_some()) {
            hosted.next_owed = true;
        } else if let Some(host_number) = self.hosted.and_then(next_host_number) {
            self.draft_certificate(host_number);
        }
        Ok(())
    }

    /// Writes the record of the draft of `host_number`, without its signature, into the area of the
    /// certificate signed; gives the length written, which is where the signature goes. The one
    /// issued before stays in its own area.
    fn write_draft_record(&mut self, host_number: u32) -> Result<usize, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let group = state_group(self.areas.group_state, self.group_records.group_state, &self.config)?;
        let certificate = draft_fields(held.suite, group, held.group_state_number, held.host, host_number);
        let (suspended, revoked) =
            draft_bitmaps(self.areas.draft_marks, self.areas.hosted_marks, self.hosted, held.line_count)?;
        encode_group_record(
            RecordKind::GroupStateCertificate,
            held.suite,
            &|sink: &mut dyn Sink| {
                certificate.write_to_be_signed_with_bitmaps(sink, suspended, revoked, held.line_count)
            },
            self.areas.signed_certificate,
        )
        .map_err(|_| internal(here!()))
    }

    /// Writes the `SignatureContent` of the draft of `host_number` into the area of content to
    /// sign; gives its length.
    fn write_draft_content(&mut self, host_number: u32) -> Result<usize, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let group = state_group(self.areas.group_state, self.group_records.group_state, &self.config)?;
        let certificate = draft_fields(held.suite, group, held.group_state_number, held.host, host_number);
        let (suspended, revoked) =
            draft_bitmaps(self.areas.draft_marks, self.areas.hosted_marks, self.hosted, held.line_count)?;
        write_signature_content(
            held.suite,
            &group,
            &|sink| certificate.write_to_be_signed_with_bitmaps(sink, suspended, revoked, held.line_count),
            self.areas.signature_content,
        )
    }

    /// Signs the draft in the library once the generator gives bytes; for a device key held outside
    /// the library the draft waits for its request (`api.md` 5.4). A record owed is queued once
    /// the table has room.
    pub(super) fn advance_certificate(&mut self) -> Result<(), Failure> {
        // None is issued after the group closure (format 6.6).
        if self.is_closed() {
            return Ok(());
        }
        if self.hosted.and_then(|hosted| hosted.signed).is_some_and(|signed| signed.stored) {
            self.issue_signed()?;
        }
        let Some(hosted) = self.hosted else { return Ok(()) };
        // The host is ready while it holds a group state certificate it issued for the group
        // state it hosts (C.1, "Host").
        if hosted.issued.is_some() && !self.certificate.in_session && self.events.room(self.event_table) > 0 {
            self.report(Event::Ready)?;
            self.certificate.in_session = true;
        }
        if hosted.record_owed && StoreQueue::has_room(self.store_table, 1) {
            self.queue_issued_record()?;
        }
        let Some(draft) = hosted.draft.filter(|draft| draft.signing == Signing::Needed) else {
            return Ok(());
        };
        let key = self.device_key.ok_or_else(|| Failure::new(Status::Internal, SECTION_SIGNATURES, here!()))?;
        if key.location != KeyLocation::InLibrary || !self.random.can_fill() {
            return Ok(());
        }
        let internal = || Failure::new(Status::Internal, SECTION_SIGNATURES, here!());
        let content_length = self.write_draft_content(draft.host_number)?;
        let record_length = self.write_draft_record(draft.host_number)?;
        let (suite, crypto) = self.group_crypto()?;
        let private_length = crypto.private_lengths().signature(Signer::Device).private_key;
        let signature_end = record_length.checked_add(suite.lengths().device_signature).ok_or_else(internal)?;
        let areas = &mut self.areas;
        let private = areas.device_private.get(..private_length).ok_or_else(internal)?;
        let content = areas.signature_content.get(..content_length).ok_or_else(internal)?;
        let signature = areas.signed_certificate.get_mut(record_length..signature_end).ok_or_else(internal)?;
        sign_in_library(crypto, private, content, &mut self.random, signature)?;
        self.areas.signature_content.zeroize();
        self.certificate_signed(draft.host_number, signature_end)
    }

    /// Opens the signature request of the draft, if one waits for it: its number and the length of
    /// its content. None is asked for a device key in the library, whose draft
    /// [`Self::advance_certificate`] signs once the generator gives bytes: not before the record of
    /// the boot count and the random seed is confirmed (`api.md` 5.2).
    pub(super) fn next_certificate_request(&mut self) -> Result<Option<(u32, usize)>, Failure> {
        if self.device_key.is_none_or(|key| key.location != KeyLocation::External) {
            return Ok(None);
        }
        // A host signs a certificate in a session of its own, and none after the group closure (format
        // 6.6): the draft made as its records are given back waits for the first session.
        if !matches!(self.phase, Phase::Started) || self.is_closed() {
            return Ok(None);
        }
        let draft = self.hosted.and_then(|hosted| hosted.draft);
        let Some(draft) = draft.filter(|draft| draft.signing == Signing::Needed) else {
            return Ok(None);
        };
        let content_length = self.write_draft_content(draft.host_number)?;
        self.last_request_id = self.last_request_id.wrapping_add(1);
        let request_id = self.last_request_id;
        if let Some(hosted) = self.hosted.as_mut() {
            hosted.draft = Some(Draft { signing: Signing::Requested(request_id), ..draft });
        }
        self.step(SECTION_SIGNATURES, here!());
        Ok(Some((request_id, content_length)))
    }

    /// Takes the signature of the draft whose request is `request_id`; `None` if that request is
    /// not open.
    pub(super) fn take_certificate_signature(
        &mut self,
        request_id: u32,
        signature: &[u8],
    ) -> Option<Result<(), Failure>> {
        let draft = self
            .hosted
            .and_then(|hosted| hosted.draft)
            .filter(|draft| draft.signing == Signing::Requested(request_id))?;
        Some(self.check_certificate_signature(draft.host_number, signature))
    }

    fn check_certificate_signature(&mut self, host_number: u32, signature: &[u8]) -> Result<(), Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_SIGNATURES, location);
        let internal = |location| Failure::new(Status::Internal, SECTION_SIGNATURES, location);
        let (suite, crypto) = self.group_crypto()?;
        if signature.len() != suite.lengths().device_signature {
            return Err(invalid(here!()));
        }
        // Written again from the sets the host keeps: the request lent the content, and the
        // application might have written into the bytes it was lent.
        let content_length = self.write_draft_content(host_number)?;
        let public = self.device_public_key().ok_or_else(|| internal(here!()))?;
        let content = self.areas.signature_content.get(..content_length).ok_or_else(|| internal(here!()))?;
        if crypto.verify(Signer::Device, public, &[content], signature).is_err() {
            return Err(invalid(here!()).with_rule(super::names::Rule::Signature));
        }
        let record_length = self.write_draft_record(host_number)?;
        let signature_end = record_length.checked_add(signature.len()).ok_or_else(|| internal(here!()))?;
        self.areas
            .signed_certificate
            .get_mut(record_length..signature_end)
            .ok_or_else(|| internal(here!()))?
            .copy_from_slice(signature);
        self.areas.signature_content.zeroize();
        self.certificate_signed(host_number, signature_end)
    }

    /// Drops the draft whose request `request_id` the application cancelled: the certificate is not
    /// issued, the one issued before stays the latest (`api.md` 5.4), and the next starts again
    /// from the suspensions of the last one signed and the key revocations in force: a key revoked
    /// since stays revoked (format 7.3). `None` if that request is not open.
    pub(super) fn drop_certificate_request(&mut self, request_id: u32) -> Option<()> {
        let hosted = self.hosted.as_mut()?;
        hosted.draft.filter(|draft| draft.signing == Signing::Requested(request_id))?;
        hosted.draft = None;
        hosted.next_owed = false;
        let base = if hosted.signed.is_some() { &*self.areas.signed_marks } else { &*self.areas.hosted_marks };
        self.areas.draft_marks.copy_from_slice(base);
        let (_, in_force) = split_marks(self.areas.hosted_marks)?;
        let (_, revoked) = split_marks(self.areas.draft_marks)?;
        revoked.copy_from_slice(in_force);
        self.areas.signature_content.zeroize();
        let failure = Failure::new(Status::SignatureCancelled, SECTION_SIGNATURES, here!());
        let record = LogRecord::of_failure(&failure, LogLevel::Warning, self.time, self.effective_diagnostics());
        self.log.push(self.log_table, record);
        Some(())
    }

    /// The draft of `host_number`, whose record is `record_length` bytes in its area, is signed: it
    /// is issued once its record is confirmed.
    fn certificate_signed(&mut self, host_number: u32, record_length: usize) -> Result<(), Failure> {
        let Some(hosted) = self.hosted.as_mut() else { return Ok(()) };
        hosted.draft = None;
        hosted.signed = Some(IssuedCertificate { host_number, record_length, stored: false });
        hosted.record_owed = true;
        let first = hosted.issued.is_none();
        self.areas.signed_marks.copy_from_slice(self.areas.draft_marks);
        if first && let Some((suspended, _)) = split_marks(self.areas.signed_marks) {
            // What was asked meanwhile stays among the sets of the next (format 6.7).
            suspended.fill(0);
        }
        self.step(SECTION_CERTIFICATE, here!());
        if StoreQueue::has_room(self.store_table, 1) {
            self.queue_issued_record()?;
        }
        Ok(())
    }

    /// Queues the record of the certificate issued, unless one queued and not yet lent will hold it.
    fn queue_issued_record(&mut self) -> Result<(), Failure> {
        if let Some(hosted) = self.hosted.as_mut() {
            hosted.record_owed = false;
        }
        let queued =
            StoreQueue::queued(self.store_table, |content| matches!(content, StoreContent::IssuedCertificate { .. }));
        if !queued {
            self.queue_record(StoreContent::IssuedCertificate { host_number: 0 })?;
        }
        Ok(())
    }

    /// Writes the record of the certificate signed into the area of records lent; gives its number
    /// and length.
    pub(super) fn write_issued_record(&mut self) -> Result<(u32, usize), Status> {
        let signed = self.hosted.and_then(|hosted| hosted.signed).ok_or(Status::Internal)?;
        let record = self.areas.signed_certificate.get(..signed.record_length).ok_or(Status::Internal)?;
        self.areas.record_out.get_mut(..record.len()).ok_or(Status::Internal)?.copy_from_slice(record);
        Ok((signed.host_number, signed.record_length))
    }

    /// The record of the certificate of `host_number` is written, or not: if it is still the one
    /// signed, it is issued at the next step; one not written is dropped, and the next certificate,
    /// unless one is drafted already, starts again from the sets in force (format 6.7): with a
    /// first certificate, what waited for it goes too.
    pub(super) fn issued_record_stored(&mut self, host_number: u32, written: bool) {
        if written {
            self.former_host.certificate_written();
        }
        let Some(hosted) = self.hosted.as_mut() else { return };
        let Some(signed) = hosted.signed.as_mut().filter(|signed| signed.host_number == host_number) else {
            return;
        };
        if written {
            signed.stored = true;
            return;
        }
        hosted.signed = None;
        hosted.next_owed = false;
        let first = hosted.issued.is_none();
        let next_number = next_host_number(*hosted);
        if hosted.draft.is_none() {
            self.areas.draft_marks.copy_from_slice(self.areas.hosted_marks);
        }
        // A key revoked while the first certificate was being written waits for no function: a first
        // one is drafted again (format 7.3).
        let revoked_since = split_marks(self.areas.hosted_marks)
            .zip(split_marks(self.areas.signed_marks))
            .is_some_and(|((_, in_force), (_, signed))| in_force != signed);
        if let Some(host_number) = next_number.filter(|_| first && revoked_since) {
            self.draft_certificate(host_number);
        }
        self.areas.signed_certificate.zeroize();
        self.areas.signed_marks.zeroize();
    }

    /// Issues the certificate signed whose record is confirmed, once the table of events has room
    /// for what it changes: its suspensions come in force and are reported, it takes the place of
    /// the one issued before, and it goes to every session whose pipe has its keys (format 6.7,
    /// 9.6). One that changes more than the table of events holds waits for an empty table; its
    /// suspensions then come in force one by one, as the table has room, and it is issued after the
    /// last of them.
    fn issue_signed(&mut self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let hosted = self.hosted.ok_or_else(|| internal(here!()))?;
        let signed = hosted.signed.ok_or_else(|| internal(here!()))?;
        let changed = (0..held.line_count)
            .filter(|&line| marks_of(self.areas.signed_marks, line).0 != self.hosted_marks_of(line).0)
            .count();
        let events = changed.saturating_add(usize::from(hosted.issued.is_none() || !self.certificate.in_session));
        if self.events.room(self.event_table) < events.min(self.event_table.len()) {
            return Ok(());
        }
        for line in 0..held.line_count {
            let suspended = marks_of(self.areas.signed_marks, line).0;
            if suspended == self.hosted_marks_of(line).0 {
                continue;
            }
            if !self.events.has_room(self.event_table) {
                // The rest goes on at a later step.
                return Ok(());
            }
            self.set_suspended(line, suspended)?;
            let device = self
                .hosted_key_index()
                .and_then(|index| index.key_of_line(line))
                .and_then(KeyReference::new)
                .ok_or_else(|| internal(here!()))?;
            self.report(Event::SuspensionChanged { device, suspended })?;
        }
        let record = self.areas.signed_certificate.get(..signed.record_length).ok_or_else(|| internal(here!()))?;
        self.areas
            .issued_certificate
            .get_mut(..signed.record_length)
            .ok_or_else(|| internal(here!()))?
            .copy_from_slice(record);
        self.areas.signed_certificate.zeroize();
        if let Some(hosted) = self.hosted.as_mut() {
            if hosted.became_host && hosted.issued.is_none() {
                hosted.untold_from = Some(0);
            }
            hosted.issued = Some(signed);
            hosted.signed = None;
        }
        self.areas.signed_marks.zeroize();
        for entry in self.peer_table.iter_mut() {
            // A device it bootstrapped gets no certificate before a group state names it (format 9.4).
            if let Some(peer) = entry.peer.as_mut().filter(|peer| peer.is_named_with_keys()) {
                peer.owe_certificate();
            }
        }
        self.step(SECTION_CERTIFICATE, here!());
        // What was asked for while the first certificate was being made goes into the next one.
        if let Some(hosted) = self.hosted.as_mut().filter(|hosted| hosted.next_owed) {
            hosted.next_owed = false;
            if let Some(host_number) = next_host_number(*hosted) {
                self.draft_certificate(host_number);
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // Certificate packets (format 9.6).

    /// Writes the next certificate packet the host owes, with its latest certificate whose record
    /// is confirmed, into the area of messages lent.
    pub(super) fn write_certificate_packet(&mut self) -> Result<Option<(Destination, usize)>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE_PACKET, location);
        let Some(issued) = self.hosted.and_then(|hosted| hosted.issued).filter(|issued| issued.stored) else {
            return Ok(None);
        };
        let Some(slot) = self.sending_slot(|peer| peer.certificate_owed) else { return Ok(None) };
        // A session of an epoch from which the host no longer holds the updates learns that instead (format
        // 9.6, 9.8).
        if self.peer_epoch(slot).is_some_and(|epoch| !self.can_bring_from(epoch)) {
            return self.write_update_unavailable(slot);
        }
        let (suite, crypto) = self.group_crypto()?;
        let address = self.latest_address(slot);
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        let device = peer.device;
        let keys = peer.pipe.keys.as_mut().ok_or_else(|| internal(here!()))?;
        let record = self.areas.issued_certificate.get(..issued.record_length).ok_or_else(|| internal(here!()))?;
        let message = record.get(with_header(0)..).ok_or_else(|| internal(here!()))?;
        let Ok(AnyMessage::GroupStateCertificate(certificate)) = AnyMessage::decode(message, suite) else {
            return Err(internal(here!()));
        };
        let content = PacketContent::Certificate(CertificatePacketContent { group_state_certificate: certificate });
        let sealed = super::packets::seal_into(crypto, suite, keys, &content, self.areas.message_out)
            .map_err(|_| internal(here!()))?;
        if sealed.is_some()
            && let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut())
        {
            peer.certificate_owed = false;
            // The evidence about the keys it revokes follows (format 9.14).
            peer.evidence_from = Some(0);
        }
        self.sent_or_renewed(sealed, device, address, SECTION_CERTIFICATE_PACKET)
    }

    /// Writes an update unavailable packet to the session of slot `slot` into the area of messages
    /// lent: it answers whatever the host owed it (format 9.8).
    pub(super) fn write_update_unavailable(&mut self, slot: usize) -> Result<Option<(Destination, usize)>, Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let address = self.latest_address(slot);
        let content = PacketContent::UpdateUnavailable(UpdateUnavailablePacketContent);
        let (device, sealed) =
            self.seal_for(slot, |keys, out| super::packets::seal_into(crypto, suite, keys, &content, out))?;
        if sealed.is_some()
            && let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut())
        {
            peer.certificate_owed = false;
            peer.update_owed = None;
        }
        self.sent_or_renewed(sealed, device, address, SECTION_UNAVAILABLE)
    }
}

/// The two halves of the area of marks: the bitmap of the suspended lines and of the revoked.
const MARK_HALVES: usize = 2;

/// The fields of the draft of `host_number`; its sets are written from the bitmaps.
const fn draft_fields(
    suite: crate::codec::CipherSuite,
    group: crate::codec::Group<'_>,
    group_state_number: u32,
    host: u16,
    host_number: u32,
) -> GroupStateCertificate<'_> {
    GroupStateCertificate {
        minor_version: OWN_MINOR_VERSION,
        cipher_suite: suite,
        group,
        group_state_number,
        host,
        host_number,
        suspended: LineSet::EMPTY,
        revoked: LineSet::EMPTY,
        tail: &[],
        host_signature: &[],
    }
}

/// The bitmaps of the suspended and of the revoked lines in `marks`, of a group state of
/// `line_count` lines.
fn held_bitmaps(marks: &[u8], line_count: u16) -> Result<(&[u8], &[u8]), Failure> {
    let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
    let bitmap = bitmap_length(line_count);
    let half = marks.len().checked_div(MARK_HALVES).ok_or_else(|| internal(here!()))?;
    let (suspended, revoked) = marks.split_at_checked(half).ok_or_else(|| internal(here!()))?;
    Ok((
        suspended.get(..bitmap).ok_or_else(|| internal(here!()))?,
        revoked.get(..bitmap).ok_or_else(|| internal(here!()))?,
    ))
}

/// The bitmaps of the suspended and of the revoked lines of the certificate to sign next, of a group
/// state of `line_count` lines: the first one of the group state suspends nobody, as the sets in
/// force before it do (format 6.7).
fn draft_bitmaps<'a>(
    draft_marks: &'a [u8],
    marks_in_force: &'a [u8],
    hosted: Option<Hosted>,
    line_count: u16,
) -> Result<(&'a [u8], &'a [u8]), Failure> {
    let (suspended, revoked) = held_bitmaps(draft_marks, line_count)?;
    if hosted.is_some_and(|hosted| hosted.issued.is_none()) {
        return Ok((held_bitmaps(marks_in_force, line_count)?.0, revoked));
    }
    Ok((suspended, revoked))
}

/// The number of the next certificate: one above the highest drafted, or above the issued one's.
fn next_host_number(hosted: Hosted) -> Option<u32> {
    let issued = hosted.issued.map(|issued| issued.host_number);
    hosted.last_drafted.max(issued).map_or(Some(FIRST_HOST_NUMBER), |last| crate::limits::next_host_number(last).ok())
}

/// What the bitmaps of `marks` say of line `line_index`: suspended, revoked.
pub(super) fn marks_of(marks: &[u8], line_index: u16) -> (bool, bool) {
    let half = marks.len().checked_div(MARK_HALVES).unwrap_or(0);
    let (suspended, revoked) = marks.split_at(half);
    (bit_of(suspended, line_index), bit_of(revoked, line_index))
}
