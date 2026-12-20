// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Packets (format 9): the header in the clear, the sealed content, and the ten kinds of
//! content that a packet carries once it is opened.
//!
//! A packet has no length and no tail (format 9.1): the transport delivers it whole, and the
//! content of every kind runs to the end of the plaintext. A field is added to a packet only with
//! a new major version, so bytes beyond the last field of a content are malformed in any minor
//! version (format 3.5).

use super::common::{
    DisplayName, GroupStateLine, InclusionProof, KeyAbsenceProof, NamedLine, ProvenKey, ProvenLine, SaltedName,
};
use super::error::{Check, DecodeError, EncodeError, EncodeProblem, Place};
use super::frame::{INVARIANT_HEADER_LENGTH, finish_without_tail, read_message_header};
use super::group_state::{GroupState, GroupStateCertificate, OwnerKeyUpdate};
use super::kinds::{MessageKind, PacketKind};
use super::list::{Element, LengthWidth, List, write_elements};
use super::numbers::{
    END_OF_TRANSFER, KEY_POINTER_LENGTH, MAX_OWN_LINE_ELEMENTS, MAX_OWNER_KEY_UPDATE_ELEMENTS, MAX_PAYLOAD_LENGTH,
    MIN_PACKET_NUMBER, MIN_TRANSFER_LENGTH, MIN_TRANSFER_NUMBER, NOT_END_OF_TRANSFER, OWN_MAJOR_VERSION,
};
use super::reader::Reader;
use super::session::{CopiedKeyEvidence, check_own_line_and_absence};
use super::suite::CipherSuite;
use super::writer::{Sink, put_state_number, put_u8, put_u16, put_u32};

/// Bytes of `sequence_number` (format 9.1).
const SEQUENCE_NUMBER_LENGTH: usize = 8;

/// Bytes of a block in the counts of packets (format 9.2, 9.10).
pub const PACKET_BLOCK_LENGTH: usize = 16;

/// L of a packet: the 16-byte blocks of its associated data, the 19-byte header, and of its
/// plaintext, each rounded up: 2 + ceil((length of `sealed` - Nt) / 16) (format 9.10).
///
/// `sealed_length` is the length of `sealed`: plaintext and tag. A length shorter than the tag
/// counts as an empty plaintext; such a packet is not read (format 9.1).
#[must_use]
pub fn packet_blocks(sealed_length: usize, tag_length: usize) -> u64 {
    let plaintext_length = sealed_length.saturating_sub(tag_length);
    let blocks = PACKET_HEADER_LENGTH
        .div_ceil(PACKET_BLOCK_LENGTH)
        .saturating_add(plaintext_length.div_ceil(PACKET_BLOCK_LENGTH));
    u64::try_from(blocks).unwrap_or(u64::MAX)
}

/// Whether a packet with `sealed_length` bytes of `sealed` is longer than the longest packet of
/// `suite`, where the suite sets one (format 9.2, 9.10).
#[must_use]
pub fn longer_than_any_packet(sealed_length: usize, suite: CipherSuite) -> bool {
    let lengths = suite.lengths();
    lengths.packet_blocks_limit.is_some_and(|limit| packet_blocks(sealed_length, lengths.aead_tag) > limit)
}

/// Bytes of `PacketHeader`: the two versions, the kind, the key pointer and the sequence number
/// (format 9.1). The whole header is the associated data of the sealing.
pub const PACKET_HEADER_LENGTH: usize = INVARIANT_HEADER_LENGTH + KEY_POINTER_LENGTH + SEQUENCE_NUMBER_LENGTH;

const PACKET_HEADER: Place = Place::new("PacketHeader", "header", "9.1");
const PACKET_KEY_POINTER: Place = Place::new("PacketHeader", "key_pointer", "9.1");
const PACKET_SEQUENCE: Place = Place::new("PacketHeader", "sequence_number", "9.1");
const PACKET_SEALED: Place = Place::new("Packet", "sealed", "9.1");

/// `PacketHeader` (format 9.1), in the clear. The major version and the kind are those of every
/// packet of this major version, so only the fields that vary are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketHeader {
    /// `minor_version`.
    pub minor_version: u8,
    /// `key_pointer`, derived from the key of the direction (format 9.3, 10.2).
    pub key_pointer: [u8; KEY_POINTER_LENGTH],
    /// `sequence_number` (format 9.2).
    pub sequence_number: u64,
}

impl PacketHeader {
    /// The 19 bytes of the header: the associated data of the sealing (format 9.1).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PACKET_HEADER_LENGTH] {
        let mut bytes = [0_u8; PACKET_HEADER_LENGTH];
        let fields = [OWN_MAJOR_VERSION, self.minor_version, MessageKind::Packet.value()]
            .into_iter()
            .chain(self.key_pointer)
            .chain(self.sequence_number.to_be_bytes());
        for (slot, byte) in bytes.iter_mut().zip(fields) {
            *slot = byte;
        }
        bytes
    }
}

/// `Packet` (format 9.1): the header and the sealed content with its tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// `header`.
    pub header: PacketHeader,
    /// `sealed`: the ciphertext of the content followed by the tag of Nt bytes.
    pub sealed: &'a [u8],
}

impl<'a> Packet<'a> {
    /// Reads a packet that the transport delivered whole (format 9.1, 12): the header, then the
    /// sealed bytes to the end, which hold at least the tag of the suite.
    ///
    /// # Errors
    ///
    /// Another major version, a kind other than `packet`, a header cut short, sealed bytes no
    /// longer than the tag of the suite, or, in a suite that sets the most blocks of a packet,
    /// a packet longer than that: it is not opened and does not count as a failed packet, which
    /// is a check of form made before the key is looked for (format 9.2, 9.10).
    pub fn decode(bytes: &'a [u8], suite: CipherSuite) -> Result<Self, DecodeError> {
        let header = read_message_header(bytes)?;
        if header.kind != MessageKind::Packet {
            return Err(DecodeError::malformed(PACKET_HEADER));
        }
        let mut reader = Reader::new(bytes);
        reader.bytes(INVARIANT_HEADER_LENGTH, PACKET_HEADER).map_err(as_length)?;
        let key_pointer = reader.array::<KEY_POINTER_LENGTH>(PACKET_KEY_POINTER).map_err(as_length)?;
        let sequence_number = reader.u64(PACKET_SEQUENCE).map_err(as_length)?;
        let sealed = reader.take_rest();
        // The plaintext of a packet holds at least its kind (format 9.1, 9.4): sealed bytes no
        // longer than the tag hold none, and are malformed before the key is looked for.
        if sealed.len() <= suite.lengths().aead_tag {
            return Err(DecodeError::malformed(PACKET_SEALED));
        }
        if longer_than_any_packet(sealed.len(), suite) {
            return Err(DecodeError::malformed(PACKET_SEALED));
        }
        Ok(Self { header: PacketHeader { minor_version: header.minor_version, key_pointer, sequence_number }, sealed })
    }

    /// Writes the packet of a key of `suite`: its header, then the sealed bytes.
    ///
    /// # Errors
    ///
    /// The sealed bytes are no longer than the tag of `suite` or longer than the longest packet
    /// of `suite`, which no reader takes, or the sink is full.
    pub fn encode<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        if self.sealed.len() <= suite.lengths().aead_tag {
            return Err(EncodeError::new(EncodeProblem::FieldLength, PACKET_SEALED));
        }
        if longer_than_any_packet(self.sealed.len(), suite) {
            return Err(EncodeError::new(EncodeProblem::TooLong, PACKET_SEALED));
        }
        sink.put(&self.header.to_bytes(), PACKET_HEADER)?;
        sink.put(self.sealed, PACKET_SEALED)
    }
}

const fn as_length(error: DecodeError) -> DecodeError {
    DecodeError::new(Check::Length, error.place)
}

const CONTENT_KIND: Place = Place::new("PacketKind", "packet_kind", "9.4");
const CONTENT_END: Place = Place::new("PacketContent", "end of the plaintext", "9.1");

/// The content of an opened packet, by its kind (format 9.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketContent<'a> {
    /// `setup` (format 9.5).
    Setup(SetupPacketContent),
    /// `data` (format 9.5).
    Data(DataPacketContent<'a>),
    /// `certificate` (format 9.6).
    Certificate(CertificatePacketContent<'a>),
    /// `group_state_update` (format 9.7).
    GroupStateUpdate(GroupStateUpdatePacketContent<'a>),
    /// `bootstrap` (format 9.9).
    Bootstrap(BootstrapPacketContent<'a>),
    /// `bootstrap_ack` (format 9.9).
    BootstrapAck(BootstrapAckPacketContent<'a>),
    /// `update_unavailable` (format 9.8).
    UpdateUnavailable(UpdateUnavailablePacketContent),
    /// `state_request` (format 9.11).
    StateRequest(StateRequestPacketContent),
    /// `line` (format 9.13).
    Line(LinePacketContent<'a>),
    /// `evidence` (format 9.14).
    Evidence(EvidencePacketContent<'a>),
}

impl<'a> PacketContent<'a> {
    /// Reads the whole plaintext of an opened packet in the suite of its key. The content runs to
    /// the end of the plaintext; bytes beyond its last field are malformed (format 3.5, 9.1).
    ///
    /// # Errors
    ///
    /// A kind this major version does not have, or a content that breaks a rule of format 3.5.
    pub fn decode(plaintext: &'a [u8], suite: CipherSuite) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(plaintext);
        let kind_value = reader.u8(CONTENT_KIND)?;
        let kind = PacketKind::from_value(kind_value).ok_or(DecodeError::new(Check::UnknownKind, CONTENT_KIND))?;
        let content = match kind {
            PacketKind::Setup => Self::Setup(SetupPacketContent::read_fields(&mut reader)?),
            PacketKind::Data => Self::Data(DataPacketContent::read_fields(&mut reader)?),
            PacketKind::Certificate => Self::Certificate(CertificatePacketContent {
                group_state_certificate: GroupStateCertificate::read(&mut reader, suite)?,
            }),
            PacketKind::GroupStateUpdate => {
                Self::GroupStateUpdate(GroupStateUpdatePacketContent::read_fields(&mut reader, suite)?)
            }
            PacketKind::Bootstrap => {
                let content = BootstrapPacketContent {
                    group_state: GroupState::read(&mut reader, suite)?,
                    host_line: GroupStateLine::read(&mut reader, suite)?,
                    host_line_proof: InclusionProof::read(&mut reader, suite)?,
                };
                content.check_values()?;
                Self::Bootstrap(content)
            }
            PacketKind::BootstrapAck => Self::BootstrapAck(BootstrapAckPacketContent {
                proposed_display_name: DisplayName::read(&mut reader, suite)?,
            }),
            PacketKind::UpdateUnavailable => Self::UpdateUnavailable(UpdateUnavailablePacketContent),
            PacketKind::StateRequest => Self::StateRequest(StateRequestPacketContent {
                group_state_number: reader.state_number(STATE_REQUEST_NUMBER)?,
            }),
            PacketKind::Line => {
                let content = LinePacketContent {
                    group_state_number: reader.state_number(LINE_NUMBER)?,
                    named_line: NamedLine::read(&mut reader, suite)?,
                };
                // The packet does not carry the group state of the line.
                content.named_line.line.check_permissions(None)?;
                Self::Line(content)
            }
            PacketKind::Evidence => {
                Self::Evidence(EvidencePacketContent { evidence: CopiedKeyEvidence::read(&mut reader, suite)? })
            }
        };
        finish_without_tail(&reader, CONTENT_END)?;
        Ok(content)
    }

    /// The kind of the content.
    #[must_use]
    pub const fn kind(&self) -> PacketKind {
        match self {
            Self::Setup(_) => PacketKind::Setup,
            Self::Data(_) => PacketKind::Data,
            Self::Certificate(_) => PacketKind::Certificate,
            Self::GroupStateUpdate(_) => PacketKind::GroupStateUpdate,
            Self::Bootstrap(_) => PacketKind::Bootstrap,
            Self::BootstrapAck(_) => PacketKind::BootstrapAck,
            Self::UpdateUnavailable(_) => PacketKind::UpdateUnavailable,
            Self::StateRequest(_) => PacketKind::StateRequest,
            Self::Line(_) => PacketKind::Line,
            Self::Evidence(_) => PacketKind::Evidence,
        }
    }

    /// Writes the plaintext of the content in its one encoding.
    ///
    /// # Errors
    ///
    /// A field has no encoding, or the sink is full.
    pub fn encode<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        put_u8(sink, self.kind().value(), CONTENT_KIND)?;
        match self {
            Self::Setup(content) => content.write_fields(sink),
            Self::Data(content) => content.write_fields(sink),
            Self::Certificate(content) => content.group_state_certificate.write(suite, sink),
            Self::GroupStateUpdate(content) => content.write_fields(suite, sink),
            Self::Bootstrap(content) => {
                content
                    .check_values()
                    .map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
                content.group_state.write(suite, sink)?;
                content.host_line.write(suite, sink)?;
                content.host_line_proof.write(suite, sink)
            }
            Self::BootstrapAck(content) => content.proposed_display_name.write(suite, sink),
            Self::UpdateUnavailable(_) => Ok(()),
            Self::StateRequest(content) => put_state_number(sink, content.group_state_number, STATE_REQUEST_NUMBER),
            Self::Line(content) => {
                content
                    .named_line
                    .line
                    .check_permissions(None)
                    .map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
                put_state_number(sink, content.group_state_number, LINE_NUMBER)?;
                content.named_line.write(suite, sink)
            }
            Self::Evidence(content) => content.evidence.write(suite, sink),
        }
    }
}

const SETUP_NUMBER: Place = Place::new("SetupPacketContent", "group_state_number", "9.5");
const SETUP_TRANSFER: Place = Place::new("SetupPacketContent", "transfer_number", "9.5");
const SETUP_LENGTH: Place = Place::new("SetupPacketContent", "max_transfer_length", "9.5");
const SETUP_PROTOCOL: Place = Place::new("SetupPacketContent", "application_protocol", "9.5");

/// `SetupPacketContent` (format 9.5), without its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupPacketContent {
    /// `group_state_number` under which the sender made the packet.
    pub group_state_number: u32,
    /// `transfer_number`, at least 1.
    pub transfer_number: u32,
    /// `max_transfer_length`: the most data packets of the transfer, at least 1.
    pub max_transfer_length: u32,
    /// `application_protocol`: every value is allowed (format 3.5, 5).
    pub application_protocol: u16,
}

impl SetupPacketContent {
    fn read_fields(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let content = Self {
            group_state_number: reader.state_number(SETUP_NUMBER)?,
            transfer_number: reader.u32(SETUP_TRANSFER)?,
            max_transfer_length: reader.u32(SETUP_LENGTH)?,
            application_protocol: reader.u16(SETUP_PROTOCOL)?,
        };
        content.check_values().map_err(DecodeError::malformed)?;
        Ok(content)
    }

    const fn check_values(&self) -> Result<(), Place> {
        if self.transfer_number < MIN_TRANSFER_NUMBER {
            return Err(SETUP_TRANSFER);
        }
        if self.max_transfer_length < MIN_TRANSFER_LENGTH {
            return Err(SETUP_LENGTH);
        }
        Ok(())
    }

    fn write_fields<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        self.check_values().map_err(|place| EncodeError::new(EncodeProblem::ValueOutOfRange, place))?;
        put_state_number(sink, self.group_state_number, SETUP_NUMBER)?;
        put_u32(sink, self.transfer_number, SETUP_TRANSFER)?;
        put_u32(sink, self.max_transfer_length, SETUP_LENGTH)?;
        put_u16(sink, self.application_protocol, SETUP_PROTOCOL)
    }
}

const DATA_NUMBER: Place = Place::new("DataPacketContent", "group_state_number", "9.5");
const DATA_TRANSFER: Place = Place::new("DataPacketContent", "transfer_number", "9.5");
const DATA_PACKET_NUMBER: Place = Place::new("DataPacketContent", "packet_number", "9.5");
const DATA_END: Place = Place::new("DataPacketContent", "end_of_transfer", "9.5");
const DATA_PAYLOAD: Place = Place::new("DataPacketContent", "payload", "9.5");

/// `DataPacketContent` (format 9.5), without its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataPacketContent<'a> {
    /// `group_state_number` under which the sender made the packet.
    pub group_state_number: u32,
    /// `transfer_number`, at least 1.
    pub transfer_number: u32,
    /// `packet_number`, at least 1; the receiver checks it against the setup packet.
    pub packet_number: u32,
    /// `end_of_transfer`: whether this is the last packet of the transfer.
    pub end_of_transfer: bool,
    /// `payload`: the rest of the plaintext, at most `max_payload_length` bytes.
    pub payload: &'a [u8],
}

impl<'a> DataPacketContent<'a> {
    fn read_fields(reader: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let group_state_number = reader.state_number(DATA_NUMBER)?;
        let transfer_number = reader.u32(DATA_TRANSFER)?;
        let packet_number = reader.u32(DATA_PACKET_NUMBER)?;
        let end_of_transfer = match reader.u8(DATA_END)? {
            NOT_END_OF_TRANSFER => false,
            END_OF_TRANSFER => true,
            _ => return Err(DecodeError::malformed(DATA_END)),
        };
        let content =
            Self { group_state_number, transfer_number, packet_number, end_of_transfer, payload: reader.take_rest() };
        content.check_values().map_err(DecodeError::malformed)?;
        Ok(content)
    }

    const fn check_values(&self) -> Result<(), Place> {
        if self.transfer_number < MIN_TRANSFER_NUMBER {
            return Err(DATA_TRANSFER);
        }
        if self.packet_number < MIN_PACKET_NUMBER {
            return Err(DATA_PACKET_NUMBER);
        }
        if self.payload.len() > MAX_PAYLOAD_LENGTH {
            return Err(DATA_PAYLOAD);
        }
        Ok(())
    }

    fn write_fields<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        self.check_values().map_err(|place| EncodeError::new(EncodeProblem::ValueOutOfRange, place))?;
        put_state_number(sink, self.group_state_number, DATA_NUMBER)?;
        put_u32(sink, self.transfer_number, DATA_TRANSFER)?;
        put_u32(sink, self.packet_number, DATA_PACKET_NUMBER)?;
        put_u8(sink, if self.end_of_transfer { END_OF_TRANSFER } else { NOT_END_OF_TRANSFER }, DATA_END)?;
        sink.put(self.payload, DATA_PAYLOAD)
    }
}

/// `CertificatePacketContent` (format 9.6), without its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificatePacketContent<'a> {
    /// `group_state_certificate`: the host's latest.
    pub group_state_certificate: GroupStateCertificate<'a>,
}

const UPDATE_NUMBER: Place = Place::new("GroupStateUpdatePacketContent", "group_state_number", "9.7");
const UPDATE_UPDATES: Place = Place::new("GroupStateUpdatePacketContent", "owner_key_updates", "9.7");
const UPDATE_OWN_LINE: Place = Place::new("GroupStateUpdatePacketContent", "own_line", "9.7");

/// `GroupStateUpdatePacketContent` (format 9.7), without its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupStateUpdatePacketContent<'a> {
    /// `group_state_number` of the group state the receiver holds.
    pub group_state_number: u32,
    /// `owner_key_updates` from the receiver's epoch on.
    pub owner_key_updates: List<'a, OwnerKeyUpdate<'a>>,
    /// `group_state`.
    pub group_state: GroupState<'a>,
    /// `group_name`.
    pub group_name: SaltedName<'a>,
    /// `host_line`.
    pub host_line: ProvenLine<'a>,
    /// `own_line`: the receiver's, or none.
    pub own_line: List<'a, NamedLine<'a>>,
    /// `own_absence`: no neighbors beside `own_line`, a proof of absence without it.
    pub own_absence: KeyAbsenceProof<'a>,
    /// `group_state_certificate` for `group_state`.
    pub group_state_certificate: GroupStateCertificate<'a>,
}

const UPDATE_REPEATED_KEY: Place = Place::new("GroupStateUpdatePacketContent", "own_line", "6.2");

impl<'a> GroupStateUpdatePacketContent<'a> {
    fn read_fields(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let content = Self {
            group_state_number: reader.state_number(UPDATE_NUMBER)?,
            owner_key_updates: List::read(
                reader,
                suite,
                LengthWidth::Four,
                MAX_OWNER_KEY_UPDATE_ELEMENTS,
                UPDATE_UPDATES,
            )?,
            group_state: GroupState::read(reader, suite)?,
            group_name: SaltedName::read(reader, suite)?,
            host_line: ProvenLine::read(reader, suite)?,
            own_line: List::read(reader, suite, LengthWidth::Two, MAX_OWN_LINE_ELEMENTS, UPDATE_OWN_LINE)?,
            own_absence: KeyAbsenceProof::read(reader, suite)?,
            group_state_certificate: GroupStateCertificate::read(reader, suite)?,
        };
        content.check_shape()?;
        Ok(content)
    }

    /// The combination of `own_line` and `own_absence` (format 9.7), and `host`, `suspended` and
    /// `revoked` of the group state certificate against the `line_count` of `group_state`, for
    /// which it is made (format 9.6, 9.7).
    fn check_shape(&self) -> Result<(), DecodeError> {
        // `own_line` holds at most one line (`MAX_OWN_LINE_ELEMENTS`).
        let own = self.own_line.iter().next().transpose()?;
        self.check_shape_with(own.as_ref())
    }

    /// [`Self::check_shape`] with `own` as the receiver's line in place of `own_line`.
    fn check_shape_with(&self, own: Option<&NamedLine<'_>>) -> Result<(), DecodeError> {
        let line_count = self.group_state.line_count;
        check_own_line_and_absence(own.is_none(), &self.own_absence, line_count)?;
        self.host_line.line.check_host_line()?;
        self.host_line.check_permissions(Some(line_count))?;
        if let Some(own) = own {
            own.line.check_permissions(Some(line_count))?;
            // The two lines of the packet, the host's and the receiver's, do not have one key
            // (format 6.2): the receiver is a group member other than the host (format 9.7), so its
            // line is another line even where the packet gives it the host's index.
            if own.line.line.member_key == self.host_line.line.member_key {
                return Err(DecodeError::malformed(UPDATE_REPEATED_KEY));
            }
        }
        self.group_state_certificate.check_against(line_count)
    }

    /// Writes the content with its kind, as [`PacketContent::encode`] writes it, with `own_line`
    /// as the receiver's line: a host writes it from the lines it holds, which are not encoded as
    /// a list (format 9.7). The field `own_line` of `self` is empty.
    ///
    /// # Errors
    ///
    /// `self.own_line` is not empty, a field has no encoding, or the sink is full.
    pub fn encode_with_own_line<S: Sink + ?Sized>(
        &self,
        own_line: Option<&NamedLine<'_>>,
        suite: CipherSuite,
        sink: &mut S,
    ) -> Result<(), EncodeError> {
        if !self.own_line.is_empty() {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, UPDATE_OWN_LINE));
        }
        self.check_shape_with(own_line)
            .map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        put_u8(sink, PacketKind::GroupStateUpdate.value(), CONTENT_KIND)?;
        put_state_number(sink, self.group_state_number, UPDATE_NUMBER)?;
        self.owner_key_updates.write(sink, suite, LengthWidth::Four, MAX_OWNER_KEY_UPDATE_ELEMENTS, UPDATE_UPDATES)?;
        self.group_state.write(suite, sink)?;
        self.group_name.write(suite, sink)?;
        self.host_line.write(suite, sink)?;
        let own: &[NamedLine<'_>] = own_line.map_or(&[], core::slice::from_ref);
        write_elements(sink, suite, own, LengthWidth::Two, MAX_OWN_LINE_ELEMENTS, UPDATE_OWN_LINE)?;
        self.own_absence.write(suite, sink)?;
        self.group_state_certificate.write(suite, sink)
    }

    /// Writes the content with its kind, as [`PacketContent::encode`] writes it, to a receiver
    /// that `group_state` does not name, with the proof of absence whose neighbors are `neighbors`,
    /// written from a slice rather than read as a list (format 6.8, 9.7). The fields `own_line` and
    /// `own_absence` of `self` are empty.
    ///
    /// # Errors
    ///
    /// `self.own_line` or `self.own_absence` is not empty, the neighbors do not have the shape of
    /// a proof of absence, a field has no encoding, or the sink is full.
    pub fn encode_with_absence<S: Sink + ?Sized>(
        &self,
        neighbors: &[ProvenKey<'_>],
        suite: CipherSuite,
        sink: &mut S,
    ) -> Result<(), EncodeError> {
        if !self.own_line.is_empty() || !self.own_absence.neighbors.is_empty() {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, UPDATE_OWN_LINE));
        }
        let out_of_range = |error: DecodeError| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place);
        let line_count = self.group_state.line_count;
        self.host_line.line.check_host_line().map_err(out_of_range)?;
        self.host_line.check_permissions(Some(line_count)).map_err(out_of_range)?;
        self.group_state_certificate.check_against(line_count).map_err(out_of_range)?;
        put_u8(sink, PacketKind::GroupStateUpdate.value(), CONTENT_KIND)?;
        put_state_number(sink, self.group_state_number, UPDATE_NUMBER)?;
        self.owner_key_updates.write(sink, suite, LengthWidth::Four, MAX_OWNER_KEY_UPDATE_ELEMENTS, UPDATE_UPDATES)?;
        self.group_state.write(suite, sink)?;
        self.group_name.write(suite, sink)?;
        self.host_line.write(suite, sink)?;
        self.own_line.write(sink, suite, LengthWidth::Two, MAX_OWN_LINE_ELEMENTS, UPDATE_OWN_LINE)?;
        KeyAbsenceProof::write_neighbors(neighbors, line_count, suite, sink)?;
        self.group_state_certificate.write(suite, sink)
    }

    fn write_fields<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.check_shape().map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        put_state_number(sink, self.group_state_number, UPDATE_NUMBER)?;
        self.owner_key_updates.write(sink, suite, LengthWidth::Four, MAX_OWNER_KEY_UPDATE_ELEMENTS, UPDATE_UPDATES)?;
        self.group_state.write(suite, sink)?;
        self.group_name.write(suite, sink)?;
        self.host_line.write(suite, sink)?;
        self.own_line.write(sink, suite, LengthWidth::Two, MAX_OWN_LINE_ELEMENTS, UPDATE_OWN_LINE)?;
        self.own_absence.write(suite, sink)?;
        self.group_state_certificate.write(suite, sink)
    }
}

/// `BootstrapPacketContent` (format 9.9), without its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapPacketContent<'a> {
    /// `group_state` the host holds.
    pub group_state: GroupState<'a>,
    /// `host_line`.
    pub host_line: GroupStateLine<'a>,
    /// `host_line_proof`.
    pub host_line_proof: InclusionProof<'a>,
}

impl BootstrapPacketContent<'_> {
    /// The host's line has no permission (format 6.2) and its permissions are a line set of
    /// `group_state` without its own index (format 5, 6.2).
    fn check_values(&self) -> Result<(), DecodeError> {
        self.host_line.check_host_line()?;
        self.host_line.check_permissions(self.host_line_proof.line_index, Some(self.group_state.line_count))
    }
}

/// `BootstrapAckPacketContent` (format 9.9), without its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapAckPacketContent<'a> {
    /// `proposed_display_name`.
    pub proposed_display_name: DisplayName<'a>,
}

/// `UpdateUnavailablePacketContent` (format 9.8): the kind alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdateUnavailablePacketContent;

const STATE_REQUEST_NUMBER: Place = Place::new("StateRequestPacketContent", "group_state_number", "9.11");

/// `StateRequestPacketContent` (format 9.11), without its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateRequestPacketContent {
    /// `group_state_number` of the group state the sender holds.
    pub group_state_number: u32,
}

const LINE_NUMBER: Place = Place::new("LinePacketContent", "group_state_number", "9.13");

/// `LinePacketContent` (format 9.13), without its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinePacketContent<'a> {
    /// `group_state_number` of the group state of the line.
    pub group_state_number: u32,
    /// `named_line`: the sender's.
    pub named_line: NamedLine<'a>,
}

/// `EvidencePacketContent` (format 9.14), without its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidencePacketContent<'a> {
    /// `evidence`.
    pub evidence: CopiedKeyEvidence<'a>,
}
