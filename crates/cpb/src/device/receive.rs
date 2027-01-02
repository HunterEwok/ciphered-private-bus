// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages from the transport (`api.md` 2.6, 4.1; format 3.5, 7.5).
//!
//! The application gives each message in parts in order, the first at offset 0; the core holds
//! them in its area of messages taken, which is as long as the longest message this minor version
//! takes with the longest tails (format 3.3). A part at offset 0 begins a new message and
//! drops one not yet whole. A message longer than the area is discarded when its last part comes,
//! with `CPB_CHECK_CAPACITY`. A whole message is read in the suite of the group held (format 3.5)
//! and taken as its kind says; one the core does not take is discarded: the call returns
//! `CPB_STATUS_DISCARDED` and queues a log record that names the check (`api.md` 4.1, 9.2).
//!
//! Of announcements (format 7.5), a group member takes the host's alone, checked with the host's
//! line it holds, and any other device's in an `AnnouncementWithLine`, checked in the order of
//! format 7.5: the group state number, the key reference and the inclusion proof of the line, a
//! permission that links the two (not for the host), copied and revoked keys, then the epoch and
//! the addressee, and last the signature, the costliest check. The session rules of format 7.5
//! follow.

use core::cmp::Ordering;

use super::failure::{Failure, SECTION_PARTS, here};
use super::group::{self, ReadLine};
use super::log::{KeyReference, LogRecord, MAX_HASH_LENGTH};
use super::name_packets::{NameHash, NamesOwed, kept_name_hash};
use super::names::{LogLevel, Rule};
use super::peers::{
    GroupStateShown, HostLineAnswer, MAX_SHARED_SECRET_LENGTH, MarksReported, NameReport, Peer, PeerLink, PeerMarks,
    Pipe, peer_bytes,
};
use super::transmit::TransportAddress;
use super::{Core, Phase};
use crate::codec::{
    Announcement, AnnouncementWithLine, AnyMessage, Check, CipherSuite, DecodeError, Element, LineIndex,
    MESSAGE_HEADER_LENGTH, MessageKind, Number, PACKET_HEADER_LENGTH, PacketKind, SliceWriter, label,
    longer_than_any_packet, named_cipher_suite, read_message_header,
};
use crate::crypto::Signer;
use crate::signed::verify_signed;
use crate::status::Status;

/// The section of the rules of announcements.
const SECTION_ANNOUNCEMENT: &core::ffi::CStr = c"format 7.5";
/// The section of the rules of addressed session announcements.
const SECTION_ADDRESSED: &core::ffi::CStr = c"format 7.2";
/// The section of the group closure.
const SECTION_CLOSED: &core::ffi::CStr = c"format 6.6";
/// The section of the announcement sent back.
const SECTION_SEND_BACK: &core::ffi::CStr = c"format 7.3";
/// The section of the rules every message is read by.
pub(super) const SECTION_READING: &core::ffi::CStr = c"format 3.5";
/// The section of the messages this version of the library does not take yet.
const SECTION_MESSAGES: &core::ffi::CStr = c"format 3.1";

/// A message being given in parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Receiving {
    /// Where it comes from.
    from: TransportAddress,
    /// The length of the whole message.
    length: u64,
    /// The bytes given so far.
    received: u64,
    /// The first bytes of the message, up to the header of a packet, kept apart from the area of
    /// messages received so that a message longer than the area is read by its header first.
    header: [u8; PACKET_HEADER_LENGTH],
}

impl Receiving {
    /// Where the message comes from.
    pub(super) const fn from(&self) -> &TransportAddress {
        &self.from
    }

    /// The length of the whole message.
    pub(super) const fn length(&self) -> u64 {
        self.length
    }

    /// The first bytes of the message, as far as they came.
    pub(super) const fn header(&self) -> &[u8; PACKET_HEADER_LENGTH] {
        &self.header
    }
}

/// Why a message is discarded: the check and the section that states it, and the device if
/// known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Discard {
    rule: Rule,
    section: &'static core::ffi::CStr,
    source_location: &'static core::ffi::CStr,
    device: KeyReference,
    transfer_number: Option<Number>,
    packet_number: Option<Number>,
}

impl Discard {
    /// A discard by `rule` of `section`.
    pub(super) const fn new(
        rule: Rule,
        section: &'static core::ffi::CStr,
        source_location: &'static core::ffi::CStr,
    ) -> Self {
        Self { rule, section, source_location, device: KeyReference::NONE, transfer_number: None, packet_number: None }
    }

    /// The same, naming the device.
    pub(super) const fn of(self, device: KeyReference) -> Self {
        Self { device, ..self }
    }

    /// The check that discards.
    pub(super) const fn rule(&self) -> Rule {
        self.rule
    }

    /// The same, naming the transfer and, if there is one, the packet number.
    pub(super) const fn numbers(self, transfer_number: Number, packet_number: Option<Number>) -> Self {
        Self { transfer_number: Some(transfer_number), packet_number, ..self }
    }
}

/// What taking a message gives: nothing, a discard, or a failure of the core.
pub(super) enum Refusal {
    /// The message is discarded (`CPB_STATUS_DISCARDED`).
    Discard(Discard),
    /// The core failed.
    Failure(Failure),
}

impl From<Failure> for Refusal {
    fn from(failure: Failure) -> Self {
        Self::Failure(failure)
    }
}

impl From<Discard> for Refusal {
    fn from(discard: Discard) -> Self {
        Self::Discard(discard)
    }
}

/// The check of `api.md` A.5 for a rule of format 3.5 a message breaks.
pub(super) const fn rule_of(error: &DecodeError) -> Rule {
    match error.check {
        Check::MajorVersion => Rule::MajorVersion,
        Check::UnknownKind => Rule::UnknownKind,
        Check::CipherSuite => Rule::CipherSuite,
        Check::Length => Rule::Length,
        Check::Malformed => Rule::Malformed,
        // A device keeps room for the longest tail, and for no longer one.
        Check::TailLength => Rule::Capacity,
    }
}

/// Reads the header of a message of `message_length` bytes from `header`, its first bytes: the
/// major version, the kind, and the length it gives (format 3.1, 3.5, 3.6).
pub(super) fn check_header(header: &[u8], message_length: u64) -> Result<(), Rule> {
    let read = read_message_header(header).map_err(|error| rule_of(&error))?;
    let header_length = u64::try_from(MESSAGE_HEADER_LENGTH).unwrap_or(u64::MAX);
    let given = read.length.map(|length| u64::from(length).saturating_add(header_length));
    if given.is_some_and(|given| given != message_length) {
        return Err(Rule::Length);
    }
    Ok(())
}

/// Whether the message of `message_length` bytes whose header `header` holds is a packet longer
/// than any packet of `suite` (format 9.2, 9.10): malformed however long the area for messages.
pub(super) fn packet_past_its_limit(header: &[u8], message_length: u64, suite: CipherSuite) -> bool {
    let packet = read_message_header(header).is_ok_and(|read| read.kind == MessageKind::Packet);
    let sealed_length = usize::try_from(message_length).unwrap_or(usize::MAX).saturating_sub(PACKET_HEADER_LENGTH);
    packet && longer_than_any_packet(sealed_length, suite)
}

/// The bytes that `announcement` takes as it is written.
fn length_written(announcement: &Announcement<'_>, suite: CipherSuite) -> Result<usize, Failure> {
    let mut counter = crate::codec::Counter::new();
    announcement
        .write(suite, &mut counter)
        .map_err(|_| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, here!()))?;
    Ok(counter.total())
}

/// The facts of a line that checked: whose line, and what the group state says of the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LineFacts {
    pub(super) line_index: Option<LineIndex>,
    pub(super) link: PeerLink,
    /// `display_name_hash` of the line, if the device has one.
    pub(super) name_hash: Option<NameHash>,
}

impl Core<'_> {
    /// Takes one part of a message from the transport (`cpb_core_receive`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_DISCARDED` for a whole message the core does not take, with a log record that
    /// names the check; `CPB_STATUS_INVALID_ARGUMENT` for a part out of order or past the length
    /// given, which changes nothing but the time; `CPB_STATUS_WRONG_STATE` before the first session and after
    /// [`Core::wipe`].
    pub fn receive(
        &mut self,
        now: u64,
        from: &TransportAddress,
        message_length: u64,
        offset: u64,
        part: &[u8],
    ) -> Result<(), Status> {
        self.frequent_call(|core| {
            core.take_time(now);
            let result = core.check_serves().and_then(|()| core.take_part(from, message_length, offset, part));
            match result {
                Ok(None) => {
                    core.advance_and_log();
                    Ok(())
                }
                Ok(Some(Refusal::Discard(discard))) => {
                    core.log_discard(discard);
                    core.advance_and_log();
                    Err(Status::Discarded)
                }
                Ok(Some(Refusal::Failure(failure))) | Err(failure) => core.finish_and_advance(Err(failure)),
            }
        })
    }

    /// Queues the log record of a discarded message and keeps it as the last error (`api.md`
    /// 9.2).
    pub(super) fn log_discard(&mut self, discard: Discard) {
        let failure = Failure::new(Status::Discarded, discard.section, discard.source_location).with_rule(discard.rule);
        let mut record = LogRecord::of_failure(&failure, LogLevel::Notice, self.time, self.effective_diagnostics());
        record.message_kind = self.receiving_kind.map_or(0, |kind| u32::from(kind.value()));
        record.packet_kind = self.receiving_packet_kind.map_or(0, |kind| u32::from(kind.value()));
        record.device = discard.device;
        record.transfer_number = discard.transfer_number;
        record.packet_number = discard.packet_number;
        self.last_error = Some(record);
        self.log.push(self.log_table, record);
    }

    /// Holds one part; takes the message when it is whole.
    fn take_part(
        &mut self,
        from: &TransportAddress,
        message_length: u64,
        offset: u64,
        part: &[u8],
    ) -> Result<Option<Refusal>, Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_PARTS, location);
        let part_length = u64::try_from(part.len()).map_err(|_| invalid(here!()))?;
        let end =
            offset.checked_add(part_length).filter(|end| *end <= message_length).ok_or_else(|| invalid(here!()))?;
        // A stopped core still reads a message, so that a broken one is named by its reading
        // (format 3.5).
        match self.phase {
            Phase::Started | Phase::Stopped(_) => {}
            Phase::Loading | Phase::RecordRefused | Phase::Wiped => {
                return Err(Failure::new(Status::WrongState, SECTION_PARTS, here!()));
            }
        }
        let mut receiving = if offset == 0 {
            Receiving { from: *from, length: message_length, received: 0, header: [0; PACKET_HEADER_LENGTH] }
        } else {
            match self.receiving {
                Some(receiving)
                    if receiving.received == offset
                        && receiving.length == message_length
                        && receiving.from == *from =>
                {
                    receiving
                }
                _ => return Err(invalid(here!())),
            }
        };
        // Past what `usize` counts the part lies beyond the header and the area: only counted.
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        for (place, byte) in receiving.header.iter_mut().skip(start).zip(part) {
            *place = *byte;
        }
        let area_length = u64::try_from(self.areas.message_in.len()).map_err(|_| invalid(here!()))?;
        let whole = message_length <= area_length;
        if whole {
            if offset == 0 {
                self.drop_long_message();
            }
            let place = self
                .areas
                .message_in
                .get_mut(start..start.saturating_add(part.len()))
                .ok_or_else(|| invalid(here!()))?;
            place.copy_from_slice(part);
        } else {
            self.note_secrets_left(true);
            if let Err(failure) = self.take_long_part(&receiving, start, part) {
                // Nothing of a message that the core failed to read is held, and no part of it follows.
                self.receiving = None;
                self.drop_long_message();
                return Err(failure);
            }
        }
        if end < message_length {
            self.receiving = Some(Receiving { received: end, ..receiving });
            return Ok(None);
        }
        self.receiving = None;
        self.receiving_kind = read_message_header(&receiving.header).ok().map(|header| header.kind);
        self.receiving_packet_kind = None;
        if !whole {
            return Ok(self.take_long_message(&receiving).err());
        }
        let length = usize::try_from(message_length).map_err(|_| invalid(here!()))?;
        // The area is taken out of the core while the message is read from it, so that the core
        // can change itself meanwhile; it is put back, erased, on every path.
        let area = core::mem::take(&mut self.areas.message_in);
        let result = match area.get_mut(..length) {
            Some(bytes) => self.take_message(from, bytes),
            None => Err(Failure::new(Status::Internal, SECTION_PARTS, here!()).into()),
        };
        zeroize::Zeroize::zeroize(&mut *area);
        self.areas.message_in = area;
        // A packet of a transfer, or one that opens under no key, is opened without a secret left on the stack.
        self.note_secrets_left(
            self.receiving_kind != Some(MessageKind::Packet)
                || !matches!(self.receiving_packet_kind, None | Some(PacketKind::Setup | PacketKind::Data)),
        );
        match result {
            Ok(()) => Ok(None),
            Err(refusal) => Ok(Some(refusal)),
        }
    }

    /// Takes the whole message `bytes`; a packet is opened in place. The rules of reading come
    /// first, in every state (format 3.5).
    pub(super) fn take_message(&mut self, from: &TransportAddress, bytes: &mut [u8]) -> Result<(), Refusal> {
        self.receiving_kind = read_message_header(bytes).ok().map(|header| header.kind);
        self.receiving_packet_kind = None;
        let stopped = self.is_stopping();
        let Some(held) = self.group.filter(|_| !stopped) else {
            self.read_without_taking(bytes)?;
            if stopped {
                return Err(Discard::new(Rule::Stopped, c"api 3.3", here!()).into());
            }
            return self.take_as_new_device(from, bytes);
        };
        let closed = |location| Refusal::Discard(Discard::new(Rule::GroupClosed, SECTION_CLOSED, location));
        if self.receiving_kind == Some(MessageKind::Packet) {
            if self.is_closed() {
                self.read_without_taking(bytes)?;
                return Err(closed(here!()));
            }
            return self.take_packet(from, bytes);
        }
        let message = AnyMessage::decode(bytes, held.suite)
            .map_err(|error| Discard::new(rule_of(&error), SECTION_READING, here!()))?;
        let announced = match &message {
            AnyMessage::SessionAnnouncement(announcement) => Some(Announcement::Session(*announcement)),
            AnyMessage::AddressedSessionAnnouncement(announcement) => Some(Announcement::Addressed(*announcement)),
            AnyMessage::AnnouncementWithLine(message) => Some(message.announcement),
            _ => None,
        };
        if let Some(announcement) = &announced
            && let Some(device) = KeyReference::new(announcement.device())
        {
            // An announcement under the own device key is evidence that it is copied, unless it
            // is of the own session or an earlier one, whoever it is addressed to (format 7.2, 7.3).
            if self.device_reference() == Some(device) {
                return self.take_own_announcement(announcement, device);
            }
            // An announcement addressed to another device or session is discarded before anything
            // answers it (format 7.2).
            self.check_addressee(announcement, device)?;
            // Nothing is taken from a device whose key the core keeps as copied, not even an
            // earlier announcement, which gets nothing back (format 7.3).
            if self.is_copied(device) {
                return Err(Discard::new(Rule::CopiedKey, SECTION_SEND_BACK, here!()).of(device).into());
            }
        }
        if self.is_bootstrapped() {
            Self::check_message_for_bootstrapped(&message)?;
        }
        // After the group closure the host takes nothing but the announcements of group members and
        // evidence that its own key is copied (format 6.6).
        if self.is_closed()
            && announced.is_none()
            && !matches!(&message, AnyMessage::CopiedKeyEvidence(evidence) if self.is_own_key(evidence.device_key))
        {
            return Err(closed(here!()));
        }
        match message {
            AnyMessage::SessionAnnouncement(announcement) => {
                self.take_host_announcement(from, &Announcement::Session(announcement))
            }
            AnyMessage::AddressedSessionAnnouncement(announcement) => {
                self.take_host_announcement(from, &Announcement::Addressed(announcement))
            }
            AnyMessage::AnnouncementWithLine(message) => self.take_announcement_with_line(from, &message),
            AnyMessage::HostLine(message) => self.take_host_line(&message),
            AnyMessage::OwnerKeyUpdate(message) => self.take_owner_key_update(&message, bytes),
            AnyMessage::GroupClosure(message) => self.take_group_closure(&message, bytes),
            AnyMessage::KeyNotInGroup(message) => self.take_key_not_in_group(from, &message),
            AnyMessage::AnnouncementWithState(message) => self.take_announcement_with_state(from, &message, bytes),
            AnyMessage::CopiedKeyEvidence(message) => self.take_copied_key_evidence(&message, false),
            // The host answers a new device in its session. It has none once the record of the session failed,
            // until `cpb_core_start_session` begins the next (`api.md` 5.2).
            AnyMessage::NewDeviceAnnouncement(message) if held.is_host() && self.session.is_some() => {
                self.take_new_device_announcement(from, &message, bytes)
            }
            AnyMessage::BootstrapDeviceAnnouncement(message) if held.is_host() => {
                self.take_bootstrap_device_announcement(from, &message, bytes)
            }
            AnyMessage::ShortCodeAnnouncement(message) if held.is_host() && self.session.is_some() => {
                self.take_short_code_announcement(from, &message, bytes)
            }
            AnyMessage::ShortCodeDeviceAnnouncement(message) if held.is_host() => {
                self.take_short_code_device_announcement(from, &message, bytes)
            }
            AnyMessage::ShortCodeDeviceConfirmation(message) if held.is_host() => {
                self.take_short_code_device_confirmation(from, &message, bytes)
            }
            _ => Err(Discard::new(Rule::None, SECTION_MESSAGES, here!()).into()),
        }
    }

    /// The suite the core reads messages in: that of the group held or of the bootstrapping begun.
    fn reading_suite(&self) -> Option<CipherSuite> {
        self.group.map(|held| held.suite).or_else(|| self.bootstrapping.map(|bootstrapping| bootstrapping.suite))
    }

    /// Whether a message breaks the rule `broken` in the suite the core reads it in, or in every suite of the
    /// configuration if the core has neither a group nor a bootstrapping.
    pub(super) fn breaks_in_its_suite(&self, broken: impl Fn(CipherSuite) -> bool) -> bool {
        match self.reading_suite() {
            Some(suite) => broken(suite),
            None => self.config.suites().all(broken),
        }
    }

    /// Reads `bytes` by the rules of format 3.5 without taking it: in the suite of the group held
    /// or of the bootstrapping begun. A device with neither reads it in the suite the message
    /// names, if the configuration has it, and else in every suite of the configuration: a
    /// message that none of them reads breaks the rule of the reading that went furthest in the
    /// order of format 3.5.
    pub(super) fn read_without_taking(&self, bytes: &[u8]) -> Result<(), Discard> {
        let reading = |rule, location| Discard::new(rule, SECTION_READING, location);
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let header = bytes.get(..MESSAGE_HEADER_LENGTH).unwrap_or(bytes);
        check_header(header, length).map_err(|rule| reading(rule, here!()))?;
        let suite =
            self.reading_suite().or_else(|| named_cipher_suite(bytes).filter(|suite| self.config.supports(*suite)));
        if let Some(suite) = suite {
            return AnyMessage::decode(bytes, suite).map(|_| ()).map_err(|error| reading(rule_of(&error), here!()));
        }
        let mut furthest: Option<DecodeError> = None;
        for suite in self.config.suites() {
            let Err(error) = AnyMessage::decode(bytes, suite) else {
                return Ok(());
            };
            if furthest.is_none_or(|held| held.check < error.check) {
                furthest = Some(error);
            }
        }
        furthest.map_or(Ok(()), |error| Err(reading(rule_of(&error), here!())))
    }

    /// Whether `device_key` is the own device key.
    fn is_own_key(&self, device_key: &[u8]) -> bool {
        self.device_public_key() == Some(device_key)
    }

    /// The facts of the own line and the line count of the group state held.
    pub(super) fn own_line_facts(&self) -> Result<(ReadLine<'_>, u16), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let bytes = self
            .group_records
            .own_line
            .and_then(|length| length.record_in(self.areas.own_line))
            .ok_or_else(|| internal(here!()))?;
        let line = group::decode_own_line(bytes, &self.config).map_err(|_| internal(here!()))?.line;
        Ok((line, held.line_count))
    }

    /// An `AddressedSessionAnnouncement`, alone or beside a line, is for this device's own session
    /// only (format 7.2).
    fn check_addressee(&self, announcement: &Announcement<'_>, device: KeyReference) -> Result<(), Refusal> {
        let Announcement::Addressed(addressed) = announcement else { return Ok(()) };
        let own_session = self.session.map(|session| session.reference);
        let own_device = self.device_reference();
        let to_this_session = own_session
            .is_some_and(|session| session != KeyReference::NONE && session.as_bytes() == addressed.addressee_session);
        if !to_this_session || own_device.is_none_or(|own| own.as_bytes() != addressed.addressee) {
            return Err(Discard::new(Rule::Addressee, SECTION_ADDRESSED, here!()).of(device).into());
        }
        Ok(())
    }

    /// Takes an announcement that came alone: a group member takes only the host's, checked with
    /// the host's line it holds, and the host the announcement of any group member, checked with
    /// the line of it that it holds (format 7.5).
    fn take_host_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &Announcement<'_>,
    ) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let device = KeyReference::new(announcement.device()).ok_or_else(|| internal(here!()))?;
        if held.is_host() {
            // Without a line it may be that of a former host that does not know this one yet (format 7.4).
            self.take_hosted_announcement(from, announcement, device)?;
            // A device it bootstrapped waits for the group state that names it, and needs no `HostLine`.
            if self.hosted_line_of(device.as_bytes()).is_some() {
                self.note_group_state_shown(device, false);
            }
            return Ok(());
        }
        if self.held_host_reference()? != device {
            return Err(Discard::new(Rule::LineNotHeld, SECTION_ANNOUNCEMENT, here!()).of(device).into());
        }
        // A device that was bootstrapped has no line yet, and exchanges no transfers.
        let (may_send_to, may_receive_from) = if self.is_bootstrapped() {
            (false, false)
        } else {
            (self.own_line_facts()?.0.line.line.permissions.contains(held.host), true)
        };
        let facts = LineFacts {
            line_index: Some(held.host),
            link: PeerLink { is_host: true, may_send_to, may_receive_from },
            name_hash: Some(self.held_host_name_hash()?),
        };
        self.take_checked_announcement(from, announcement, MemberKey::HostLine, facts, device)?;
        self.owe_evidence_to_host();
        Ok(())
    }

    /// Takes the announcement of a group member at the host, alone or beside a line: checked with
    /// the line of the group state the host holds whose key reference is `device` of the
    /// announcement (format 7.5; C.3, host, `session_announcement`). The host without the full
    /// group state, which could not hold the group, has no line of a member that came alone.
    fn take_hosted_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &Announcement<'_>,
        device: KeyReference,
    ) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let Some(line_index) = self.hosted_line_of(device.as_bytes()) else {
            // After the group closure the host answers group members only (format 6.6).
            if self.is_closed() {
                return Err(Discard::new(Rule::LineNotHeld, SECTION_CLOSED, here!()).of(device).into());
            }
            // A device it bootstrapped is checked with the key of its admission request (format 8.5).
            if let Some(taken) = self.take_bootstrapped_announcement(from, announcement, device) {
                return taken;
            }
            // A device the group state does not name learns from the host that the group owner
            // removed it (format 7.6).
            return self.answer_not_in_group(from, device, announcement);
        };
        let full = self.hosted_full_group_state()?.ok_or_else(|| internal(here!()))?;
        let line = super::host::line_at(&full, line_index).ok_or_else(|| internal(here!()))?;
        // The host sends to every group member; it receives where the member's line permits it.
        let facts = LineFacts {
            line_index: Some(line_index),
            link: PeerLink {
                is_host: false,
                may_send_to: true,
                may_receive_from: held.is_receiver_in(&line.permissions),
            },
            name_hash: Some(kept_name_hash(line.display_name_hash)?),
        };
        self.take_checked_announcement(from, announcement, MemberKey::Hosted(line_index), facts, device)
    }

    /// Takes an `AnnouncementWithLine` after the checks of format 7.5.
    fn take_announcement_with_line(
        &mut self,
        from: &TransportAddress,
        message: &AnnouncementWithLine<'_>,
    ) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let device = KeyReference::new(message.announcement.device()).ok_or_else(|| internal(here!()))?;
        // The host holds every line of its group state and checks each announcement with the line
        // it holds; the line beside it is not needed (format 7.5). Which group state that line is of
        // tells whether the member knows this host.
        if self.hosted.is_some() {
            let shows_hosted = self.is_line_of_hosted(message)?;
            self.take_hosted_announcement(from, &message.announcement, device)?;
            if self.hosted_line_of(device.as_bytes()).is_some() {
                self.note_group_state_shown(device, shows_hosted);
            }
            return Ok(());
        }
        // The host's announcement is checked with the host's line held, whatever line comes beside
        // it (format 7.5; C.3, `announcement_with_line`).
        if !held.is_host() && device == self.held_host_reference()? {
            return self.take_host_announcement(from, &message.announcement);
        }
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_ANNOUNCEMENT, location).of(device));
        // An announcement of a session before the one held is answered with the one held, whatever
        // group state its line is of and whatever the certificate says of its key: the session held
        // outlives the line (format 7.3, 7.5, 6.7).
        if let Some(slot) = self.peer_slot(device.as_bytes())
            && self
                .held_boot_count(slot)
                .is_some_and(|held_boot_count| held_boot_count > message.announcement.boot_count())
        {
            let member_key = message.line.line.member_key;
            if self.reference(label::KEY_REFERENCE, member_key)? != device {
                return Err(discard(Rule::LineNotHeld, here!()));
            }
            if message.announcement.epoch() != held.epoch {
                return Err(discard(Rule::Epoch, here!()));
            }
            if !self.announcement_verifies(&message.announcement, MemberKey::Given(member_key))? {
                return Err(discard(Rule::Signature, here!()));
            }
            return Err(self.send_back(from, slot, device));
        }
        // 1. The epoch and the group state: a later group state is asked of the host (format 7.5, 9.11). An
        // announcement of an epoch whose Group the receiver does not hold is discarded without an answer
        // (format 7.1, 3.5): of a later epoch it learns from its host.
        let epoch = message.announcement.epoch();
        let shown = (message.group_state_epoch, message.group_state_number);
        let shown_to_held = shown.cmp(&(held.state_epoch, held.group_state_number));
        if epoch < held.epoch || epoch > held.epoch && shown_to_held != Ordering::Greater {
            return Err(discard(Rule::Epoch, here!()));
        }
        if shown_to_held != Ordering::Equal {
            if shown_to_held == Ordering::Greater {
                self.owe_state_request(message.group_state_epoch, message.group_state_number);
            }
            return Err(discard(Rule::GroupStateNumber, here!()));
        }
        let line = &message.line;
        let their_index = line.proof.line_index;
        if line.check_permissions(Some(held.line_count)).is_err() {
            return Err(discard(Rule::Malformed, here!()));
        }
        // 2. The line is the sender's and leads to the signed root.
        if self.reference(label::KEY_REFERENCE, line.line.member_key)? != device {
            return Err(discard(Rule::LineNotHeld, here!()));
        }
        if !self.leads_to_root(line)? {
            return Err(discard(Rule::InclusionProof, here!()));
        }
        // 3. A permission links the two; the host exchanges packets with every group member.
        let (own, _) = self.own_line_facts()?;
        let own_permits = own.line.line.permissions.contains(their_index);
        let their_permits = held.is_receiver_in(&line.line.permissions);
        if !held.is_host() && !own_permits && !their_permits {
            // The line of a device whose place in a later group state was not known yet: no
            // permission links the two any longer, so their pipe ends and its session is not held
            // any more (format 7.2, 7.5).
            if let Some(slot) = self.peer_slot(device.as_bytes()).filter(|slot| self.place_unknown(*slot)) {
                let facts = LineFacts { line_index: Some(their_index), link: PeerLink::default(), name_hash: None };
                self.take_place(slot, facts)?;
                self.step(SECTION_ANNOUNCEMENT, here!());
            }
            return Err(discard(Rule::Permission, here!()));
        }
        // 4. Keys the group state certificate held revokes (format 6.7); copied keys were refused
        // before (format 7.3).
        if self.certificate_marks(Some(their_index)).1 {
            return Err(discard(Rule::KeyRevoked, here!()));
        }
        let facts = LineFacts {
            line_index: Some(their_index),
            link: PeerLink {
                is_host: false,
                may_send_to: held.is_host() || own_permits,
                may_receive_from: their_permits,
            },
            name_hash: Some(kept_name_hash(line.line.display_name_hash)?),
        };
        self.take_checked_announcement(
            from,
            &message.announcement,
            MemberKey::Given(line.line.member_key),
            facts,
            device,
        )
    }

    /// Takes an announcement whose line checked: the epoch, the addressee and the signature, then
    /// the session rules of format 7.5 and the encapsulation of an addressed announcement.
    pub(super) fn take_checked_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &Announcement<'_>,
        member_key: MemberKey<'_>,
        facts: LineFacts,
        device: KeyReference,
    ) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        // A group member keeps only the Group of the epoch it holds; the host also those of the earlier
        // epochs it serves (format 7.1).
        if self.served_groups().group(announcement.epoch())?.is_none() {
            return Err(discard(Rule::Epoch, c"format 7.1", here!()));
        }
        // 5. The signature, the costliest check, last.
        if !self.announcement_verifies(announcement, member_key)? {
            return Err(discard(Rule::Signature, c"format 3.4", here!()));
        }
        let session = self.reference(label::SESSION_REFERENCE, announcement.session_key())?;
        let boot_count = announcement.boot_count();
        let (place, new_session) = match self.peer_slot(device.as_bytes()) {
            Some(slot) => {
                let (held_boot_count, held_session, held_epoch, held_length) = self
                    .peer_table
                    .get(slot)
                    .and_then(|entry| entry.peer.as_ref())
                    .map(|peer| (peer.boot_count, peer.session, peer.epoch, peer.announcement_length))
                    .ok_or_else(|| internal(here!()))?;
                match boot_count.cmp(&held_boot_count) {
                    // A session is of one epoch: it ends at an owner key update (format 7.1).
                    Ordering::Equal if held_session == session && held_epoch != announcement.epoch() => {
                        return Err(discard(Rule::Epoch, c"format 7.1", here!()));
                    }
                    Ordering::Equal if held_session == session => (Some(slot), false),
                    // The host takes no evidence about another key after the group closure (format 6.6).
                    Ordering::Equal if self.is_closed() => {
                        return Err(discard(Rule::GroupClosed, SECTION_CLOSED, here!()));
                    }
                    // The session held came in a bootstrapping exchange, whose messages are no evidence.
                    Ordering::Equal if held_length == 0 => {
                        return Err(discard(Rule::Session, c"format 7.3", here!()));
                    }
                    // Another key with the same boot count is copied key evidence (format 7.3).
                    Ordering::Equal => {
                        return self.evidence_from_sessions(slot, device, announcement, member_key);
                    }
                    // A lower boot count is answered with the announcement held (format 7.3).
                    Ordering::Less => return Err(self.send_back(from, slot, device)),
                    // A later session replaces the one held and ends its pipe (format 7.5).
                    Ordering::Greater => (Some(slot), true),
                }
            }
            // One before a session taken in the own session, whose pipe ended, is not taken either, and
            // there is no announcement held to send back (format 7.5).
            None if self.is_before_session_taken(device, boot_count) => {
                return Err(discard(Rule::Session, SECTION_ANNOUNCEMENT, here!()));
            }
            None => (self.free_peer_slot(), true),
        };
        // A session public key Encap refuses is no session: the one held stays (format 4.9, 7.5).
        if new_session && !self.encapsulation_takes(announcement.session_key())? {
            return Err(discard(Rule::Malformed, c"format 4.9", here!()));
        }
        // The announcement is kept as it came, to be sent back (format 7.3).
        let announcement_length = length_written(announcement, held.suite)?;
        // The first announcement of a session known from a bootstrapping exchange is kept too.
        let keeps = new_session || place.is_some_and(|slot| self.holds_no_announcement(slot));
        // The encapsulation of an addressed announcement, before anything is kept: a rejected
        // one changes nothing.
        let mut their_secret = zeroize::Zeroizing::new([0; MAX_SHARED_SECRET_LENGTH]);
        let mut their_encapsulation = [0; MAX_HASH_LENGTH];
        let decapsulated = match announcement {
            Announcement::Addressed(addressed)
                if new_session || place.is_some_and(|slot| self.needs_their_secret(slot)) =>
            {
                let length = held.suite.lengths().shared_secret;
                let secret = their_secret.get_mut(..length).ok_or_else(|| internal(here!()))?;
                if !self.decapsulate(addressed.encapsulation, secret)? {
                    return Err(discard(Rule::Decapsulation, c"format 4.9", here!()));
                }
                let reference = self.reference(label::ENCAPSULATION_REFERENCE, addressed.encapsulation)?;
                their_encapsulation
                    .get_mut(..reference.as_bytes().len())
                    .ok_or_else(|| internal(here!()))?
                    .copy_from_slice(reference.as_bytes());
                true
            }
            _ => false,
        };
        // Every check has passed, but every place for a session is taken.
        let Some(slot) = place else {
            self.begin_session_for_room()?;
            return Err(discard(Rule::Capacity, SECTION_ANNOUNCEMENT, here!()));
        };
        // Without room to remember this session, the device begins a new session of its own, in which
        // nothing is remembered yet; the other device announces its session again to that one.
        if !self.remember_taken(device, boot_count) {
            self.begin_session_if_possible()?;
            return Err(discard(Rule::Capacity, SECTION_ANNOUNCEMENT, here!()));
        }
        // The line of a session held, which came in the announcement, gives the place of the
        // device in a later group state held (format 9.13).
        if !new_session && self.place_unknown(slot) && !self.take_place(slot, facts)? {
            self.step(SECTION_ANNOUNCEMENT, here!());
            return Ok(());
        }
        if new_session {
            // A new session of the other device ends the transfers with its old one (goal 3).
            self.end_transfers(Some(device), super::transfers::EndReason::PeerRestarted);
            self.end_pipe(slot);
            self.keep_peer_session(slot, device, facts, session, announcement)?;
        }
        if keeps {
            self.keep_announcement(slot, announcement, announcement_length)?;
        }
        self.answer_again_to_announced(slot, announcement);
        if decapsulated {
            self.keep_their_secret(slot, held.suite, &their_secret, their_encapsulation)?;
        }
        self.remember_address(slot, from, self.time);
        self.step(SECTION_ANNOUNCEMENT, here!());
        Ok(())
    }

    /// Keeps the secret that the device of slot `slot` encapsulated, in the first bytes of `secret`, and the
    /// reference of its encapsulation in the pipe with it.
    fn keep_their_secret(
        &mut self,
        slot: usize,
        suite: CipherSuite,
        secret: &[u8; MAX_SHARED_SECRET_LENGTH],
        encapsulation: [u8; MAX_HASH_LENGTH],
    ) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let bytes = peer_bytes(self.areas.peer_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        let secret = secret.get(..suite.lengths().shared_secret).ok_or_else(|| internal(here!()))?;
        bytes.their_secret.copy_from_slice(secret);
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        peer.pipe.their_secret = true;
        peer.pipe.their_encapsulation = encapsulation;
        Ok(())
    }

    /// Makes room for the session of one more device when every place is taken: if some of the sessions held
    /// are of devices that have not shown their lines in the group state held, the device forgets them and
    /// begins a new session, as without room to remember a boot count (format 7.5). Every device that
    /// exchanges packets with it answers the announcement of that session, also one whose session was
    /// forgotten; a device that the group state names no more cannot. Without such sessions nothing changes. Only
    /// a new group state brings such sessions, so no announcement begins one session after another.
    fn begin_session_for_room(&mut self) -> Result<(), Failure> {
        if !(0..self.peer_table.len()).any(|slot| self.place_unknown(slot)) {
            return Ok(());
        }
        // First the session, which may have no room for its record: then nothing is forgotten.
        if !self.begin_session_if_possible()? {
            return Ok(());
        }
        for slot in 0..self.peer_table.len() {
            if self.place_unknown(slot) {
                self.forget_peer(slot);
            }
        }
        Ok(())
    }

    /// Whether the session of slot `slot` is known from a bootstrapping exchange only, without an
    /// announcement that others can check.
    fn holds_no_announcement(&self, slot: usize) -> bool {
        self.peer_table
            .get(slot)
            .and_then(|entry| entry.peer.as_ref())
            .is_some_and(|peer| peer.announcement_length == 0)
    }

    /// Whether the pipe of slot `slot` still needs the secret of the other device: it holds
    /// neither the secret nor the keys derived from it. An addressed announcement of the same
    /// session taken again changes nothing (format 7.2: one answer for each pipe).
    fn needs_their_secret(&self, slot: usize) -> bool {
        self.peer_table
            .get(slot)
            .and_then(|entry| entry.peer.as_ref())
            .is_some_and(|peer| !peer.pipe.their_secret && peer.pipe.keys.is_none())
    }

    /// Whether a later group state is held in which the place of the device of slot `slot` is not
    /// known yet (format 7.2, 9.13).
    fn place_unknown(&self, slot: usize) -> bool {
        self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).is_some_and(|peer| peer.place_unknown)
    }

    /// Keeps a new session of a device in slot `slot`: its line facts, its boot count, its session
    /// and its session public key; a new pipe begins.
    pub(super) fn keep_peer_session(
        &mut self,
        slot: usize,
        device: KeyReference,
        facts: LineFacts,
        session: KeyReference,
        announcement: &Announcement<'_>,
    ) -> Result<(), Failure> {
        let (epoch, boot_count) = (announcement.epoch(), announcement.boot_count());
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let bytes = peer_bytes(self.areas.peer_bytes, held.suite, slot).ok_or_else(|| internal(here!()))?;
        bytes.session_key.copy_from_slice(announcement.session_key());
        let entry = self.peer_table.get_mut(slot).ok_or_else(|| internal(here!()))?;
        let (address_count, last_received, display_name, name_report) =
            entry.peer.as_ref().map_or((0, 0, None, NameReport::NotTaken), |peer| {
                let name = peer.name_under(facts.name_hash);
                // A name that no event has said yet goes on waiting for room.
                let waits = name.is_some() && !peer.place_unknown && peer.name_report == NameReport::Owed;
                let report = if waits { NameReport::Owed } else { NameReport::NotTaken };
                (peer.address_count, peer.last_received, name, report)
            });
        // A change not reported yet is reported in the new session; of a device whose place was not known,
        // nothing was to report.
        let unreported = entry.peer.as_ref().filter(|peer| !peer.place_unknown).map(|peer| peer.reported);
        let (suspended, key_revoked) = self.certificate_marks(facts.line_index);
        let reported = unreported.unwrap_or(MarksReported { suspended, key_revoked });
        let marks = PeerMarks { suspended, key_revoked, key_copied: false };
        let closing_from = self.closing_from(epoch);
        let entry = self.peer_table.get_mut(slot).ok_or_else(|| internal(here!()))?;
        entry.peer = Some(Peer {
            device,
            epoch,
            line_index: facts.line_index,
            link: facts.link,
            boot_count,
            session,
            last_received,
            address_count,
            display_name,
            name_hash: facts.name_hash,
            name_report,
            names_owed: NamesOwed::default(),
            announcement_length: 0,
            line_held: false,
            place_unknown: false,
            lines_owed: 0,
            lines_sent: 0,
            certificate_owed: false,
            evidence_from: None,
            closing_from,
            shown: GroupStateShown::None,
            host_line: HostLineAnswer::NotOwed,
            update_owed: None,
            unnamed_from: None,
            marks,
            reported,
            pipe: Pipe::new(),
        });
        Ok(())
    }

    /// The boot count of the session held in slot `slot`.
    fn held_boot_count(&self, slot: usize) -> Option<Number> {
        self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).map(|peer| peer.boot_count)
    }

    /// Keeps `announcement`, of `length` bytes, as the announcement of the session of slot `slot`.
    fn keep_announcement(
        &mut self,
        slot: usize,
        announcement: &Announcement<'_>,
        length: usize,
    ) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let bytes = peer_bytes(self.areas.peer_bytes, held.suite, slot).ok_or_else(|| internal(here!()))?;
        let place = bytes.announcement.get_mut(..length).ok_or_else(|| internal(here!()))?;
        let mut writer = SliceWriter::new(place);
        announcement.write(held.suite, &mut writer).map_err(|_| internal(here!()))?;
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        peer.announcement_length = length;
        Ok(())
    }

    /// The answer to an announcement from `from` of a session of `device` before the one held in
    /// slot `slot`: the announcement held is sent back to that device as it is, unless the core
    /// keeps its key as copied, and the one that came is not taken (format 7.3). One message of
    /// this kind waits at a time.
    pub(super) fn send_back(&mut self, from: &TransportAddress, slot: usize, device: KeyReference) -> Refusal {
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_SEND_BACK, location).of(device));
        let Some(peer) = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()) else {
            return discard(Rule::Session, here!());
        };
        if peer.marks.key_copied {
            return discard(Rule::CopiedKey, here!());
        }
        // The session of a bootstrapping exchange was announced in no message that others can check.
        if peer.announcement_length == 0 {
            return discard(Rule::Session, here!());
        }
        if self.clear_reply.is_some() {
            return discard(Rule::Capacity, here!());
        }
        self.clear_reply = Some(super::removal::ClearReply::HeldAnnouncement { address: *from, device });
        discard(Rule::Session, here!())
    }

    /// `RefHash(label, value)` in the suite of the group held (format 10.4).
    pub(super) fn reference(&self, label: crate::codec::Label, value: &[u8]) -> Result<KeyReference, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let (suite, crypto) = self.group_crypto()?;
        let mut hash = [0; MAX_HASH_LENGTH];
        let out = hash.get_mut(..suite.lengths().hash).ok_or_else(|| internal(here!()))?;
        let input = crate::codec::RefHashInput { label, value: crate::codec::RefHashValue::Bytes(value) };
        crate::crypto::schedule::ref_hash(crypto, &input, out).map_err(|_| internal(here!()))?;
        KeyReference::new(out).ok_or_else(|| internal(here!()))
    }

    /// Whether `line` leads to the root of the group state held (format 6.2).
    pub(super) fn leads_to_root(&self, line: &crate::codec::ProvenLine<'_>) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let (_, crypto) = self.group_crypto()?;
        let state_bytes = self
            .group_records
            .group_state
            .and_then(|length| length.record_in(self.areas.group_state))
            .ok_or_else(|| internal(here!()))?;
        let state = group::decode_group_state(state_bytes, &self.config).map_err(|_| internal(here!()))?.state;
        group::proven_line_leads_to_root(crypto, line, &state)
    }

    /// Whether the signature of `announcement` verifies with `member_key` over the Group of its epoch,
    /// if the core serves that one (format 3.4, 7.1). The area of content to sign holds `to_be_signed` meanwhile: a request
    /// open for a signature writes its content again when the signature comes.
    pub(super) fn announcement_verifies(
        &mut self,
        announcement: &Announcement<'_>,
        member_key: MemberKey<'_>,
    ) -> Result<bool, Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ANNOUNCEMENT, location);
        let (suite, crypto) = self.group_crypto()?;
        let served = self.served_epochs();
        let areas = &mut self.areas;
        let served = served.among(areas.group, areas.kept_updates, areas.hosted_groups, &self.config);
        let Some(group) = served.group(announcement.epoch())? else { return Ok(false) };
        let host_line;
        let hosted_line;
        let key = match member_key {
            MemberKey::Given(key) => key,
            MemberKey::Own => {
                let length = self.device_key.map(|key| key.suite.lengths().device_key);
                length.and_then(|length| areas.device_public.get(..length)).ok_or_else(|| internal(here!()))?
            }
            MemberKey::HostLine => {
                let bytes = self
                    .group_records
                    .host_line
                    .and_then(|length| length.record_in(areas.host_line))
                    .ok_or_else(|| internal(here!()))?;
                host_line = group::decode_host_line(bytes, &self.config).map_err(|_| internal(here!()))?.line;
                host_line.line.line.member_key
            }
            MemberKey::Hosted(line_index) => {
                let length = self.hosted.map(|hosted| hosted.record_length).ok_or_else(|| internal(here!()))?;
                let bytes = areas.full_group_state.get(..length).ok_or_else(|| internal(here!()))?;
                let (_, full, _) =
                    super::host::decode_full_group_state(bytes, &self.config).map_err(|_| internal(here!()))?;
                hosted_line = super::host::line_at(&full, line_index).ok_or_else(|| internal(here!()))?;
                hosted_line.member_key
            }
        };
        let mut writer = SliceWriter::new(areas.signature_content);
        let written = match announcement {
            Announcement::Session(session) => session.write_to_be_signed(suite, &mut writer),
            Announcement::Addressed(addressed) => addressed.write_to_be_signed(suite, &mut writer),
        };
        written.map_err(|_| internal(here!()))?;
        let length = writer.written();
        let to_be_signed = areas.signature_content.get(..length).ok_or_else(|| internal(here!()))?;
        let signature = match announcement {
            Announcement::Session(session) => session.device_signature,
            Announcement::Addressed(addressed) => addressed.device_signature,
        };
        Ok(verify_signed(crypto, Signer::Device, key, &group, to_be_signed, signature).is_ok())
    }

    /// `Decap` of `encapsulation` with the own session private key into `secret`; false if it is
    /// rejected (format 4.9).
    pub(super) fn decapsulate(&self, encapsulation: &[u8], secret: &mut [u8]) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_ADDRESSED, location);
        let (suite, crypto) = self.group_crypto()?;
        let private = self
            .areas
            .session_private
            .get(..crypto.private_lengths().kem_private_key)
            .ok_or_else(|| internal(here!()))?;
        let public = self.areas.session_public.get(..suite.lengths().session_key).ok_or_else(|| internal(here!()))?;
        Ok(crypto.kem_decap(encapsulation, private, public, secret).is_ok())
    }
}

/// The key that signs an announcement.
#[derive(Clone, Copy, Debug)]
pub(super) enum MemberKey<'k> {
    /// The own device key.
    Own,
    /// The key of the host's line the core holds.
    HostLine,
    /// The key of the line that came with the announcement.
    Given(&'k [u8]),
    /// The key of the line of this index of the group state the host holds.
    Hosted(LineIndex),
}
