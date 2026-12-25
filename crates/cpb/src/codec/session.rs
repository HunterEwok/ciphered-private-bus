// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Session messages (format 7): announcements, copied key evidence, the `HostLine`, the
//! announcement with its line and the two steps of a removal notice.

use super::common::{Group, KeyAbsenceProof, ProvenKey, ProvenLine};
use super::error::{DecodeError, EncodeError, EncodeProblem, Place};
use super::frame::{
    Extent, SignatureField, check_suite_for, read_frame, read_message_header, read_suite, read_tail, write_message,
    write_suite,
};
use super::group_state::{GroupState, OwnerKeyUpdate};
use super::kinds::MessageKind;
use super::list::{Element, LengthWidth, List, write_elements};
use super::numbers::{MAX_OWN_LINE_ELEMENTS, MAX_OWNER_KEY_UPDATE_ELEMENTS};
use super::reader::Reader;
use super::suite::CipherSuite;
use super::writer::{Sink, put_fixed, put_state_number, put_u16, put_u32};

const ANNOUNCEMENT: Place = Place::new("SessionAnnouncement", "header", "7.1");
const ANNOUNCEMENT_EPOCH: Place = Place::new("SessionAnnouncement", "epoch", "7.1");
const ANNOUNCEMENT_DEVICE: Place = Place::new("SessionAnnouncement", "device", "7.1");
const ANNOUNCEMENT_SESSION_KEY: Place = Place::new("SessionAnnouncement", "session_key", "7.1");
const ANNOUNCEMENT_BOOT_COUNT: Place = Place::new("SessionAnnouncement", "boot_count", "7.1");
const ANNOUNCEMENT_SIGNATURE: Place = Place::new("SessionAnnouncement", "device_signature", "7.1");

/// `SessionAnnouncement` (format 7.1), signed with the device key over the Group of `epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionAnnouncement<'a> {
    /// `minor_version` of the message.
    pub(crate) minor_version: u8,
    /// `epoch` of the Group it is signed over.
    pub(crate) epoch: u16,
    /// `device`: the key reference of the device, Nh bytes.
    pub(crate) device: &'a [u8],
    /// `session_key`, Nks bytes.
    pub(crate) session_key: &'a [u8],
    /// `boot_count`.
    pub(crate) boot_count: u32,
    /// Fields of a later minor version.
    pub(crate) tail: &'a [u8],
    /// `device_signature`, Nsd bytes.
    pub(crate) device_signature: &'a [u8],
}

impl SessionAnnouncement<'_> {
    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub(crate) fn write_to_be_signed<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
    ) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
        extent: Extent,
    ) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        let signature = SignatureField {
            bytes: self.device_signature,
            length: lengths.device_signature,
            place: ANNOUNCEMENT_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::SessionAnnouncement,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                put_u16(sink, self.epoch, ANNOUNCEMENT_EPOCH)?;
                put_fixed(sink, self.device, lengths.hash, ANNOUNCEMENT_DEVICE)?;
                put_fixed(sink, self.session_key, lengths.session_key, ANNOUNCEMENT_SESSION_KEY)?;
                put_u32(sink, self.boot_count, ANNOUNCEMENT_BOOT_COUNT)
            },
        )
    }
}

impl<'a> Element<'a> for SessionAnnouncement<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::SessionAnnouncement, ANNOUNCEMENT, suite)?
            .signed(lengths.device_signature, ANNOUNCEMENT_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            epoch: fields.u16(ANNOUNCEMENT_EPOCH)?,
            device: fields.bytes(lengths.hash, ANNOUNCEMENT_DEVICE)?,
            session_key: fields.bytes(lengths.session_key, ANNOUNCEMENT_SESSION_KEY)?,
            boot_count: fields.u32(ANNOUNCEMENT_BOOT_COUNT)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            device_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::Whole)
    }
}

const ADDRESSED: Place = Place::new("AddressedSessionAnnouncement", "header", "7.2");
const ADDRESSED_EPOCH: Place = Place::new("AddressedSessionAnnouncement", "epoch", "7.2");
const ADDRESSED_DEVICE: Place = Place::new("AddressedSessionAnnouncement", "device", "7.2");
const ADDRESSED_SESSION_KEY: Place = Place::new("AddressedSessionAnnouncement", "session_key", "7.2");
const ADDRESSED_BOOT_COUNT: Place = Place::new("AddressedSessionAnnouncement", "boot_count", "7.2");
const ADDRESSED_ADDRESSEE: Place = Place::new("AddressedSessionAnnouncement", "addressee", "7.2");
const ADDRESSED_ADDRESSEE_SESSION: Place = Place::new("AddressedSessionAnnouncement", "addressee_session", "7.2");
const ADDRESSED_ENCAPSULATION: Place = Place::new("AddressedSessionAnnouncement", "encapsulation", "7.2");
const ADDRESSED_SIGNATURE: Place = Place::new("AddressedSessionAnnouncement", "device_signature", "7.2");

/// `AddressedSessionAnnouncement` (format 7.2): an announcement addressed to one session of a
/// device, with an encapsulation to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressedSessionAnnouncement<'a> {
    /// `minor_version` of the message.
    pub(crate) minor_version: u8,
    /// `epoch` of the Group it is signed over.
    pub(crate) epoch: u16,
    /// `device`, Nh bytes.
    pub(crate) device: &'a [u8],
    /// `session_key`, Nks bytes.
    pub(crate) session_key: &'a [u8],
    /// `boot_count`.
    pub(crate) boot_count: u32,
    /// `addressee`: the key reference of the device addressed, Nh bytes.
    pub(crate) addressee: &'a [u8],
    /// `addressee_session`: the session reference addressed, Nh bytes.
    pub(crate) addressee_session: &'a [u8],
    /// `encapsulation`, Nenc bytes.
    pub(crate) encapsulation: &'a [u8],
    /// Fields of a later minor version.
    pub(crate) tail: &'a [u8],
    /// `device_signature`, Nsd bytes.
    pub(crate) device_signature: &'a [u8],
}

impl AddressedSessionAnnouncement<'_> {
    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub(crate) fn write_to_be_signed<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
    ) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(
        &self,
        suite: CipherSuite,
        sink: &mut S,
        extent: Extent,
    ) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        let signature = SignatureField {
            bytes: self.device_signature,
            length: lengths.device_signature,
            place: ADDRESSED_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::AddressedSessionAnnouncement,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                put_u16(sink, self.epoch, ADDRESSED_EPOCH)?;
                put_fixed(sink, self.device, lengths.hash, ADDRESSED_DEVICE)?;
                put_fixed(sink, self.session_key, lengths.session_key, ADDRESSED_SESSION_KEY)?;
                put_u32(sink, self.boot_count, ADDRESSED_BOOT_COUNT)?;
                put_fixed(sink, self.addressee, lengths.hash, ADDRESSED_ADDRESSEE)?;
                put_fixed(sink, self.addressee_session, lengths.hash, ADDRESSED_ADDRESSEE_SESSION)?;
                put_fixed(sink, self.encapsulation, lengths.encapsulation, ADDRESSED_ENCAPSULATION)
            },
        )
    }
}

impl<'a> Element<'a> for AddressedSessionAnnouncement<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        let frame = read_frame(reader, MessageKind::AddressedSessionAnnouncement, ADDRESSED, suite)?
            .signed(lengths.device_signature, ADDRESSED_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            epoch: fields.u16(ADDRESSED_EPOCH)?,
            device: fields.bytes(lengths.hash, ADDRESSED_DEVICE)?,
            session_key: fields.bytes(lengths.session_key, ADDRESSED_SESSION_KEY)?,
            boot_count: fields.u32(ADDRESSED_BOOT_COUNT)?,
            addressee: fields.bytes(lengths.hash, ADDRESSED_ADDRESSEE)?,
            addressee_session: fields.bytes(lengths.hash, ADDRESSED_ADDRESSEE_SESSION)?,
            encapsulation: fields.bytes(lengths.encapsulation, ADDRESSED_ENCAPSULATION)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            device_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(suite, sink, Extent::Whole)
    }
}

/// A field that holds a whole `SessionAnnouncement` or `AddressedSessionAnnouncement`, typed by the
/// kind in its header (format 2.2, 7.3, 7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Announcement<'a> {
    /// A `SessionAnnouncement`.
    Session(SessionAnnouncement<'a>),
    /// An `AddressedSessionAnnouncement`.
    Addressed(AddressedSessionAnnouncement<'a>),
}

impl Announcement<'_> {
    /// `device` of the announcement.
    #[must_use]
    pub(crate) const fn device(&self) -> &[u8] {
        match self {
            Self::Session(announcement) => announcement.device,
            Self::Addressed(announcement) => announcement.device,
        }
    }

    /// `epoch` of the announcement.
    #[must_use]
    pub(crate) const fn epoch(&self) -> u16 {
        match self {
            Self::Session(announcement) => announcement.epoch,
            Self::Addressed(announcement) => announcement.epoch,
        }
    }

    /// `boot_count` of the announcement.
    #[must_use]
    pub(crate) const fn boot_count(&self) -> u32 {
        match self {
            Self::Session(announcement) => announcement.boot_count,
            Self::Addressed(announcement) => announcement.boot_count,
        }
    }

    /// `session_key` of the announcement.
    #[must_use]
    pub(crate) const fn session_key(&self) -> &[u8] {
        match self {
            Self::Session(announcement) => announcement.session_key,
            Self::Addressed(announcement) => announcement.session_key,
        }
    }
}

const ANNOUNCEMENT_FIELD: Place = Place::new("Announcement", "announcement", "7.5");

impl<'a> Element<'a> for Announcement<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let header = read_message_header(reader.peek_rest())?;
        match header.kind {
            MessageKind::SessionAnnouncement => SessionAnnouncement::read(reader, suite).map(Self::Session),
            MessageKind::AddressedSessionAnnouncement => {
                AddressedSessionAnnouncement::read(reader, suite).map(Self::Addressed)
            }
            _ => Err(DecodeError::malformed(ANNOUNCEMENT_FIELD)),
        }
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        match self {
            Self::Session(announcement) => announcement.write(suite, sink),
            Self::Addressed(announcement) => announcement.write(suite, sink),
        }
    }
}

/// `AnnouncedSession` (format 7.3): an announcement with the Group in which it was signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnnouncedSession<'a> {
    /// `group`.
    pub(crate) group: Group<'a>,
    /// `announcement`, read by its own header and length.
    pub(crate) announcement: Announcement<'a>,
}

const ANNOUNCED_SESSION_EPOCH: Place = Place::new("AnnouncedSession", "group", "7.3");

impl<'a> Element<'a> for AnnouncedSession<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        Ok(Self { group: Group::read(reader, suite)?, announcement: Announcement::read(reader, suite)? })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.group.write(suite, sink)?;
        self.announcement.write(suite, sink)
    }
}

impl AnnouncedSession<'_> {
    /// Whether the announcement carries the epoch of the Group beside it (format 7.3).
    ///
    /// # Errors
    ///
    /// It carries another epoch.
    pub(crate) const fn check_epoch(&self) -> Result<(), DecodeError> {
        if self.announcement.epoch() == self.group.epoch {
            Ok(())
        } else {
            Err(DecodeError::malformed(ANNOUNCED_SESSION_EPOCH))
        }
    }
}

const EVIDENCE: Place = Place::new("CopiedKeyEvidence", "header", "7.3");
const EVIDENCE_DEVICE_KEY: Place = Place::new("CopiedKeyEvidence", "device_key", "7.3");

/// `CopiedKeyEvidence` (format 7.3): two session announcements of one device. It has no
/// signature of its own; the validity of the evidence is checked with the keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopiedKeyEvidence<'a> {
    /// `minor_version` of the message.
    pub(crate) minor_version: u8,
    /// `cipher_suite`: the suite of `device_key`.
    pub(crate) cipher_suite: CipherSuite,
    /// `device_key`, Nkd bytes.
    pub(crate) device_key: &'a [u8],
    /// `first`.
    pub(crate) first: AnnouncedSession<'a>,
    /// `second`.
    pub(crate) second: AnnouncedSession<'a>,
    /// Fields of a later minor version.
    pub(crate) tail: &'a [u8],
}

impl<'a> Element<'a> for CopiedKeyEvidence<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::CopiedKeyEvidence, EVIDENCE, suite)?;
        let mut fields = frame.fields();
        Ok(Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            device_key: fields.bytes(suite.lengths().device_key, EVIDENCE_DEVICE_KEY)?,
            first: AnnouncedSession::read(&mut fields, suite)?,
            second: AnnouncedSession::read(&mut fields, suite)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        write_message(
            sink,
            MessageKind::CopiedKeyEvidence,
            self.minor_version,
            self.tail,
            None,
            Extent::Whole,
            &|sink| {
                check_suite_for(self.cipher_suite, suite)?;
                write_suite(sink, self.cipher_suite)?;
                put_fixed(sink, self.device_key, suite.lengths().device_key, EVIDENCE_DEVICE_KEY)?;
                self.first.write(suite, sink)?;
                self.second.write(suite, sink)
            },
        )
    }
}

const HOST_LINE: Place = Place::new("HostLine", "header", "7.4");
const HOST_LINE_UPDATES: Place = Place::new("HostLine", "owner_key_updates", "7.4");
const HOST_LINE_OWN_LINE: Place = Place::new("HostLine", "own_line", "7.4");

/// `HostLine` (format 7.4): a group state with the owner key updates up to it, the line of its
/// host, and the receiver's line or the proof that its key is not in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostLine<'a> {
    /// `minor_version` of the message.
    pub(crate) minor_version: u8,
    /// `owner_key_updates` from the receiver's epoch on.
    pub(crate) owner_key_updates: List<'a, OwnerKeyUpdate<'a>>,
    /// `group_state`.
    pub(crate) group_state: GroupState<'a>,
    /// `host_line`.
    pub host_line: ProvenLine<'a>,
    /// `own_line`: none or one.
    pub(crate) own_line: List<'a, ProvenLine<'a>>,
    /// `own_absence`: no neighbors beside `own_line`, a proof of absence without it.
    pub(crate) own_absence: KeyAbsenceProof<'a>,
    /// Fields of a later minor version.
    pub(crate) tail: &'a [u8],
}

/// `own_absence` has no neighbors when `own_line` holds the receiver's line, and is otherwise a
/// proof of absence of its shape; any other combination is malformed (format 7.4, 9.7).
pub(crate) fn check_own_line_and_absence(
    own_line_is_empty: bool,
    own_absence: &KeyAbsenceProof<'_>,
    line_count: u16,
) -> Result<(), DecodeError> {
    if own_line_is_empty { own_absence.check_absence_shape(line_count) } else { own_absence.check_beside_line() }
}

impl HostLine<'_> {
    /// `own_line` and `own_absence` go together (format 7.4), the host's line has no permission,
    /// and each line's permissions are a line set of `group_state` without its own index
    /// (format 6.2).
    fn check_values(&self) -> Result<(), DecodeError> {
        let line_count = self.group_state.line_count;
        check_own_line_and_absence(self.own_line.is_empty(), &self.own_absence, line_count)?;
        // The host's line has no permission, so it is a line set of any group state.
        self.host_line.line.check_host_line()?;
        for own in &self.own_line {
            own?.check_permissions(Some(line_count))?;
        }
        Ok(())
    }
}

impl HostLine<'_> {
    /// Writes the message with the proof of absence whose neighbors are `neighbors`, written from
    /// a slice rather than read as a list (format 7.4, 7.6). The fields `own_line` and
    /// `own_absence` of `self` are empty.
    ///
    /// # Errors
    ///
    /// `self.own_line` or `self.own_absence` is not empty, the neighbors do not have the shape of
    /// a proof of absence, a field has no encoding, or the sink is full.
    pub(crate) fn encode_with_absence<S: Sink + ?Sized>(
        &self,
        neighbors: &[ProvenKey<'_>],
        suite: CipherSuite,
        sink: &mut S,
    ) -> Result<(), EncodeError> {
        if !self.own_line.is_empty() || !self.own_absence.neighbors.is_empty() {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, HOST_LINE_OWN_LINE));
        }
        self.host_line
            .line
            .check_host_line()
            .map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        write_message(sink, MessageKind::HostLine, self.minor_version, self.tail, None, Extent::Whole, &|sink| {
            self.owner_key_updates.write(
                sink,
                suite,
                LengthWidth::Four,
                MAX_OWNER_KEY_UPDATE_ELEMENTS,
                HOST_LINE_UPDATES,
            )?;
            self.group_state.write(suite, sink)?;
            self.host_line.write(suite, sink)?;
            self.own_line.write(sink, suite, LengthWidth::Two, MAX_OWN_LINE_ELEMENTS, HOST_LINE_OWN_LINE)?;
            KeyAbsenceProof::write_neighbors(neighbors, self.group_state.line_count, suite, sink)
        })
    }
}

impl HostLine<'_> {
    /// Writes the message with `own_line` as the receiver's line, written from the line itself
    /// rather than read as a list (format 7.4, 11.6). The fields `own_line` and `own_absence` of
    /// `self` are empty.
    ///
    /// # Errors
    ///
    /// `self.own_line` or `self.own_absence` is not empty, a line has permissions the group state
    /// does not allow, a field has no encoding, or the sink is full.
    pub(crate) fn encode_with_own_line<S: Sink + ?Sized>(
        &self,
        own_line: &ProvenLine<'_>,
        suite: CipherSuite,
        sink: &mut S,
    ) -> Result<(), EncodeError> {
        if !self.own_line.is_empty() || !self.own_absence.neighbors.is_empty() {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, HOST_LINE_OWN_LINE));
        }
        self.host_line
            .line
            .check_host_line()
            .and_then(|()| own_line.check_permissions(Some(self.group_state.line_count)))
            .map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        write_message(sink, MessageKind::HostLine, self.minor_version, self.tail, None, Extent::Whole, &|sink| {
            self.owner_key_updates.write(
                sink,
                suite,
                LengthWidth::Four,
                MAX_OWNER_KEY_UPDATE_ELEMENTS,
                HOST_LINE_UPDATES,
            )?;
            self.group_state.write(suite, sink)?;
            self.host_line.write(suite, sink)?;
            let own = core::slice::from_ref(own_line);
            write_elements(sink, suite, own, LengthWidth::Two, MAX_OWN_LINE_ELEMENTS, HOST_LINE_OWN_LINE)?;
            self.own_absence.write(suite, sink)
        })
    }
}

impl<'a> Element<'a> for HostLine<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::HostLine, HOST_LINE, suite)?;
        let mut fields = frame.fields();
        let message = Self {
            minor_version: frame.minor_version,
            owner_key_updates: List::read(
                &mut fields,
                suite,
                LengthWidth::Four,
                MAX_OWNER_KEY_UPDATE_ELEMENTS,
                HOST_LINE_UPDATES,
            )?,
            group_state: GroupState::read(&mut fields, suite)?,
            host_line: ProvenLine::read(&mut fields, suite)?,
            own_line: List::read(&mut fields, suite, LengthWidth::Two, MAX_OWN_LINE_ELEMENTS, HOST_LINE_OWN_LINE)?,
            own_absence: KeyAbsenceProof::read(&mut fields, suite)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        };
        message.check_values()?;
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.check_values().map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        write_message(sink, MessageKind::HostLine, self.minor_version, self.tail, None, Extent::Whole, &|sink| {
            self.owner_key_updates.write(
                sink,
                suite,
                LengthWidth::Four,
                MAX_OWNER_KEY_UPDATE_ELEMENTS,
                HOST_LINE_UPDATES,
            )?;
            self.group_state.write(suite, sink)?;
            self.host_line.write(suite, sink)?;
            self.own_line.write(sink, suite, LengthWidth::Two, MAX_OWN_LINE_ELEMENTS, HOST_LINE_OWN_LINE)?;
            self.own_absence.write(suite, sink)
        })
    }
}

const WITH_LINE: Place = Place::new("AnnouncementWithLine", "header", "7.5");
const WITH_LINE_EPOCH: Place = Place::new("AnnouncementWithLine", "group_state_epoch", "7.5");
const WITH_LINE_NUMBER: Place = Place::new("AnnouncementWithLine", "group_state_number", "7.5");

/// `AnnouncementWithLine` (format 7.5): an announcement with the line of its sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnouncementWithLine<'a> {
    /// `minor_version` of the message.
    pub(crate) minor_version: u8,
    /// `group_state_epoch`: the epoch of the group state of `line`, no later than that of `announcement`.
    pub(crate) group_state_epoch: u16,
    /// `group_state_number` of the group state of `line`.
    pub(crate) group_state_number: u32,
    /// `line`: the sender's.
    pub(crate) line: ProvenLine<'a>,
    /// `announcement`.
    pub(crate) announcement: Announcement<'a>,
    /// Fields of a later minor version.
    pub(crate) tail: &'a [u8],
}

impl AnnouncementWithLine<'_> {
    /// The checks of the fields among themselves. The message does not carry the group state of the line,
    /// so only the own index of the line is checked.
    fn check(&self) -> Result<(), DecodeError> {
        // No device holds a group state of an epoch later than the one it announces its session in.
        if self.group_state_epoch > self.announcement.epoch() {
            return Err(DecodeError::malformed(WITH_LINE_EPOCH));
        }
        self.line.check_permissions(None)
    }
}

impl<'a> Element<'a> for AnnouncementWithLine<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::AnnouncementWithLine, WITH_LINE, suite)?;
        let mut fields = frame.fields();
        let message = Self {
            minor_version: frame.minor_version,
            group_state_epoch: fields.u16(WITH_LINE_EPOCH)?,
            group_state_number: fields.state_number(WITH_LINE_NUMBER)?,
            line: ProvenLine::read(&mut fields, suite)?,
            announcement: Announcement::read(&mut fields, suite)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        };
        message.check()?;
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.check().map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        write_message(
            sink,
            MessageKind::AnnouncementWithLine,
            self.minor_version,
            self.tail,
            None,
            Extent::Whole,
            &|sink| {
                put_u16(sink, self.group_state_epoch, WITH_LINE_EPOCH)?;
                put_state_number(sink, self.group_state_number, WITH_LINE_NUMBER)?;
                self.line.write(suite, sink)?;
                self.announcement.write(suite, sink)
            },
        )
    }
}

const NOT_IN_GROUP: Place = Place::new("KeyNotInGroup", "header", "7.6");
const NOT_IN_GROUP_DEVICE: Place = Place::new("KeyNotInGroup", "device", "7.6");
const NOT_IN_GROUP_SESSION: Place = Place::new("KeyNotInGroup", "session", "7.6");

/// `KeyNotInGroup` (format 7.6): the first step of a removal notice; it has no signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyNotInGroup<'a> {
    /// `minor_version` of the message.
    pub(crate) minor_version: u8,
    /// `device`, Nh bytes.
    pub(crate) device: &'a [u8],
    /// `session`, Nh bytes.
    pub(crate) session: &'a [u8],
    /// Fields of a later minor version.
    pub(crate) tail: &'a [u8],
}

impl<'a> Element<'a> for KeyNotInGroup<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let hash = suite.lengths().hash;
        let frame = read_frame(reader, MessageKind::KeyNotInGroup, NOT_IN_GROUP, suite)?;
        let mut fields = frame.fields();
        Ok(Self {
            minor_version: frame.minor_version,
            device: fields.bytes(hash, NOT_IN_GROUP_DEVICE)?,
            session: fields.bytes(hash, NOT_IN_GROUP_SESSION)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        let hash = suite.lengths().hash;
        write_message(sink, MessageKind::KeyNotInGroup, self.minor_version, self.tail, None, Extent::Whole, &|sink| {
            put_fixed(sink, self.device, hash, NOT_IN_GROUP_DEVICE)?;
            put_fixed(sink, self.session, hash, NOT_IN_GROUP_SESSION)
        })
    }
}

const WITH_STATE: Place = Place::new("AnnouncementWithState", "header", "7.6");

/// `AnnouncementWithState` (format 7.6): the second step of a removal notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnouncementWithState<'a> {
    /// `minor_version` of the message.
    pub(crate) minor_version: u8,
    /// `group_state`: the latest the sender holds.
    pub(crate) group_state: GroupState<'a>,
    /// `line`: the sender's, in `group_state`.
    pub(crate) line: ProvenLine<'a>,
    /// `announcement`: a whole `SessionAnnouncement`.
    pub(crate) announcement: SessionAnnouncement<'a>,
    /// Fields of a later minor version.
    pub(crate) tail: &'a [u8],
}

impl<'a> Element<'a> for AnnouncementWithState<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::AnnouncementWithState, WITH_STATE, suite)?;
        let mut fields = frame.fields();
        let message = Self {
            minor_version: frame.minor_version,
            group_state: GroupState::read(&mut fields, suite)?,
            line: ProvenLine::read(&mut fields, suite)?,
            announcement: SessionAnnouncement::read(&mut fields, suite)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        };
        message.line.check_permissions(Some(message.group_state.line_count))?;
        Ok(message)
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.line
            .check_permissions(Some(self.group_state.line_count))
            .map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        write_message(
            sink,
            MessageKind::AnnouncementWithState,
            self.minor_version,
            self.tail,
            None,
            Extent::Whole,
            &|sink| {
                self.group_state.write(suite, sink)?;
                self.line.write(suite, sink)?;
                self.announcement.write(suite, sink)
            },
        )
    }
}
