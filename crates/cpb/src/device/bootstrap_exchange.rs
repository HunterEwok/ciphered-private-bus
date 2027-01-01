// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The bootstrapping exchange, the part both sides have in common (format 8.2 to 8.4, 9.9, 10.2): what
//! a side holds of the other one, the secret it encapsulates to the session of the other, its signed
//! answer, and the keys of the two bootstrap packets.
//!
//! A host has one exchange for each open bootstrapping code, at the slot of the code; a new device
//! has one, at slot 0. An exchange belongs to the own session and ends with it. The secret of the
//! code comes into the keys as a value (`KeyShare` and the code secret), whatever kind of code it
//! is of; with a short code it is the shared key of SPAKE2+ or SESPAKE, once the other side is checked
//! (see [`super::short_code_exchange`]).
//!
//! | Bytes of one exchange | Length | Secret |
//! | --- | --- | --- |
//! | the public key of the other device | Nkd | no |
//! | the session public key of the other device | Nks | no |
//! | the secret this side encapsulated, until the keys are derived | Nss | yes |
//! | the secret the other device encapsulated, until the keys are derived | Nss | yes |
//! | the own encapsulation | Nenc | no |
//! | the signature of the own answer | Nsd | no |

use core::ffi::CStr;

use zeroize::{Zeroize, Zeroizing};

use super::Core;
use super::bootstrap_checks::{ExchangeSide, KeyShare, exchange_key_input};
use super::failure::{Failure, SECTION_SIGNATURES, here};
use super::group::{OWN_TAIL, group_length, group_state_length, longest_line, longest_proof, with_tails};
use super::log::{KeyReference, LogRecord, MAX_HASH_LENGTH};
use super::messages::packet_length;
use super::names::{KeyLocation, LogLevel, Rule};
use super::peers::{MAX_SHARED_SECRET_LENGTH, PipeKeys};
use super::pipes::LONGEST_ENCAPSULATION;
use super::session::{Announcing, MAX_DRAWN_BYTES, OwnSession, held_group, sign_in_library, write_signature_content};
use super::short_code_exchange::{self, ShortCodeExchange};
use super::short_code_records::counts_in_a_row;
use super::transmit::TransportAddress;
use crate::codec::{
    AnyMessage, BootstrapDeviceAnnouncement, BootstrapHostAnnouncement, CODE_SECRET_LENGTH, CipherSuite, EncodeError,
    Exchange, Group, MAX_DISPLAY_NAME_LENGTH, MESSAGE_HEADER_LENGTH, MessageKind, Number, OWN_MINOR_VERSION,
    ShortCodeDeviceAnnouncement, ShortCodeDeviceConfirmation, ShortCodeHostAnnouncement, Sink, SliceWriter, label,
};
use crate::crypto::{Signer, SuiteCrypto};
use crate::status::Status;

/// The section of the bootstrapping messages.
pub(super) const SECTION_BOOTSTRAPPING: &CStr = c"format 8";
/// The section of the keys of the exchange.
const SECTION_KEYS: &CStr = c"format 10.2";
/// The section of encapsulation.
const SECTION_ENCAPSULATION: &CStr = c"format 4.9";

/// The exchanges of a new device.
pub(crate) const NEW_DEVICE_EXCHANGES: usize = 1;
/// The slot of the exchange of a new device.
pub(super) const OWN_EXCHANGE: usize = 0;

/// The purpose of the signature of a bootstrap host announcement, in the words of `api.md` 5.4.
pub const PURPOSE_HOST_ANSWER: &CStr = c"answer a new device";
/// The purpose of the signature of a bootstrap device announcement, in the words of `api.md` 5.4.
pub const PURPOSE_DEVICE_ANSWER: &CStr = c"answer the host in bootstrapping";
/// The purpose of the signature of a short code device confirmation, in the words of `api.md` 5.4.
pub const PURPOSE_DEVICE_CONFIRMATION: &CStr = c"confirm the short bootstrapping code to the host";

/// Bytes of `boot_count`.
const BOOT_COUNT_FIELD: usize = 4;
/// Bytes of a `CipherSuite`.
const SUITE_FIELD: usize = 2;
/// The hashes in each of the two answers beside the device: `code_number`, `addressee` and
/// `addressee_session` (format 8.3, 8.4).
const ANSWER_HASHES: usize = 3;
/// Bytes of the fields before the Group in the content a new device signs: `no_suite`, `code_kind`
/// and `cipher_suite` (format 8.2).
const NEW_DEVICE_CONTENT_START: usize = 5;
/// Bytes of the kind at the start of the content of a packet (format 9.4).
const PACKET_KIND_FIELD: usize = 1;
/// Bytes of the length of a `DisplayName` (format 5).
const NAME_LENGTH_FIELD: usize = 1;

/// The sum of `fields`.
fn sum<const N: usize>(fields: [usize; N]) -> usize {
    fields.into_iter().fold(0, usize::saturating_add)
}

/// Bytes of a `NewDeviceAnnouncement` of `suite` (format 8.2).
#[must_use]
pub(crate) fn new_device_announcement_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    sum([
        MESSAGE_HEADER_LENGTH,
        lengths.device_key,
        lengths.session_key,
        BOOT_COUNT_FIELD,
        lengths.hash,
        lengths.hash,
        lengths.device_signature,
    ])
}

/// Bytes of a `BootstrapHostAnnouncement` of `suite` (format 8.3).
#[must_use]
pub(crate) fn host_answer_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    sum([
        MESSAGE_HEADER_LENGTH,
        SUITE_FIELD,
        group_length(suite),
        lengths.device_key,
        lengths.session_key,
        BOOT_COUNT_FIELD,
        lengths.hash.saturating_mul(ANSWER_HASHES),
        lengths.encapsulation,
        lengths.device_signature,
    ])
}

/// Bytes of a `BootstrapDeviceAnnouncement` of `suite` (format 8.4).
#[must_use]
pub(crate) fn device_answer_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    sum([
        MESSAGE_HEADER_LENGTH,
        lengths.hash,
        lengths.session_key,
        BOOT_COUNT_FIELD,
        lengths.hash.saturating_mul(ANSWER_HASHES),
        lengths.encapsulation,
        lengths.device_signature,
    ])
}

/// Bytes of the longest bootstrap packet of `suite` (format 9.9).
#[must_use]
pub(crate) fn longest_bootstrap_packet(suite: CipherSuite) -> usize {
    packet_length(suite, sum([PACKET_KIND_FIELD, group_state_length(suite), longest_line(suite), longest_proof(suite)]))
}

/// Bytes of the longest bootstrap acknowledgement of `suite` (format 9.9).
#[must_use]
pub(crate) fn longest_bootstrap_ack(suite: CipherSuite) -> usize {
    packet_length(suite, sum([PACKET_KIND_FIELD, NAME_LENGTH_FIELD, MAX_DISPLAY_NAME_LENGTH]))
}

/// Bytes of the longest message of bootstrapping of `suite`, of either side.
#[must_use]
pub(crate) fn longest_bootstrapping_message(suite: CipherSuite) -> usize {
    new_device_announcement_length(suite)
        .max(host_answer_length(suite))
        .max(device_answer_length(suite))
        .max(short_code_exchange::announcement_length(suite))
        .max(short_code_exchange::host_announcement_length(suite))
        .max(short_code_exchange::device_message_length(suite))
        .max(short_code_exchange::confirmation_length(suite))
        .max(longest_bootstrap_packet(suite))
        .max(longest_bootstrap_ack(suite))
}

/// Bytes of the longest content a side of the exchange signs with its device key in `suite` (format 3.4,
/// 8.2).
#[must_use]
pub(crate) fn longest_exchange_signature_content(suite: CipherSuite) -> usize {
    let group = group_length(suite);
    let announcement = new_device_announcement_length(suite).max(short_code_exchange::announcement_length(suite));
    let new_device = sum([NEW_DEVICE_CONTENT_START, group, announcement]);
    let answer = host_answer_length(suite)
        .max(device_answer_length(suite))
        .max(short_code_exchange::host_announcement_length(suite))
        .max(short_code_exchange::device_message_length(suite));
    new_device.max(sum([SUITE_FIELD, group, answer]))
}

/// Bytes the core keeps for one exchange in `suite`, apart from its slot.
#[must_use]
pub(crate) fn exchange_bytes_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    sum([
        lengths.device_key,
        lengths.session_key,
        lengths.shared_secret,
        lengths.shared_secret,
        lengths.encapsulation,
        lengths.device_signature,
    ])
}

/// Bytes a new device keeps of the bootstrapping code it began with, at its longest with its tail, and of the display
/// name it proposes, in `suite` (format 8.1).
#[must_use]
pub(crate) fn own_code_length(suite: CipherSuite) -> usize {
    let hash = suite.lengths().hash;
    let named_by_host = sum([MESSAGE_HEADER_LENGTH, CODE_SECRET_LENGTH, SUITE_FIELD, group_length(suite), hash, hash]);
    with_tails(named_by_host, OWN_TAIL).saturating_add(MAX_DISPLAY_NAME_LENGTH)
}

/// Where the own answer of an exchange stands: the bootstrap host announcement of a host, the bootstrap
/// device announcement of a new device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnAnswer {
    /// New device with a short code: it is made once the record of the failed attempts is written (format
    /// 8.6).
    Counted,
    /// Its signature is to be made, or asked of the application.
    Unsigned,
    /// The signature is asked with this request.
    Requested(u32),
    /// Signed; `queued` while it waits to be polled.
    Signed {
        /// To be sent, also once more.
        queued: bool,
    },
    /// The application cancelled the signature: no answer in this exchange (`api.md` 5.4).
    Cancelled,
}

/// Where the own bootstrap packet of an exchange stands: that of a host, or the acknowledgement of a new
/// device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnPacket {
    /// Not to be sent yet.
    NotOwed,
    /// To be sent, also once more.
    Owed,
    /// Sent.
    Sent,
}

/// The hash of the whole announcement of a new device, by which the host knows the same bytes again. It is
/// neither sent nor signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AnnouncementHash([u8; MAX_HASH_LENGTH]);

impl AnnouncementHash {
    /// The hash of `message`, with the hash function of the suite of `crypto`.
    pub(super) fn of(crypto: &dyn SuiteCrypto, message: &[u8]) -> Result<Self, Failure> {
        let mut bytes = [0; MAX_HASH_LENGTH];
        let hash = bytes.get_mut(..crypto.suite().lengths().hash).ok_or_else(|| internal(here!()))?;
        crypto.hash(&[message], hash).map_err(|_| internal(here!()))?;
        Ok(Self(bytes))
    }
}

/// What a side of a bootstrapping exchange holds.
#[derive(Debug)]
pub(super) struct BootstrapExchange {
    /// The key reference of the other device.
    pub(super) device: KeyReference,
    /// The reference of its session.
    pub(super) session: KeyReference,
    /// The boot count of that session.
    pub(super) boot_count: Number,
    /// The code number.
    pub(super) code_number: KeyReference,
    /// Host: the hash of the whole announcement it answers, the signature included.
    pub(super) announcement: Option<AnnouncementHash>,
    /// Where its last message came from.
    pub(super) address: TransportAddress,
    /// The own answer.
    pub(super) answer: OwnAnswer,
    /// The reference of the own encapsulation.
    own_encapsulation: KeyReference,
    /// The reference of the encapsulation of the other device; none before it comes.
    pub(super) their_encapsulation: KeyReference,
    /// The keys, once both secrets were held.
    pub(super) keys: Option<PipeKeys>,
    /// The own bootstrap packet.
    pub(super) packet: OwnPacket,
    /// The sequence number of the last bootstrap packet taken from the other device (format 9.12).
    pub(super) packet_taken: Option<u64>,
    /// What it holds of a short code, if it is one with such a code (format 8.6).
    pub(super) short: Option<ShortCodeExchange>,
}

/// One entry of the table of exchanges.
#[derive(Debug, Default)]
pub struct ExchangeSlot {
    exchange: Option<BootstrapExchange>,
}

impl ExchangeSlot {
    /// Its exchange, to change.
    pub(super) const fn exchange_mut(&mut self) -> Option<&mut BootstrapExchange> {
        self.exchange.as_mut()
    }

    /// The keys of its exchange, to seal a packet with.
    pub(super) fn keys_mut(&mut self) -> Option<&mut PipeKeys> {
        self.exchange.as_mut()?.keys.as_mut()
    }
}

/// The other side of an exchange as its first message names it.
pub(super) struct OtherSide<'a> {
    /// Its key reference.
    pub(super) device: KeyReference,
    /// Its public key.
    pub(super) device_key: &'a [u8],
    /// The reference of its session.
    pub(super) session: KeyReference,
    /// Its session public key.
    pub(super) session_key: &'a [u8],
    /// Its boot count.
    pub(super) boot_count: Number,
    /// The code number it named.
    pub(super) code_number: KeyReference,
    /// Where the message came from.
    pub(super) address: TransportAddress,
}

/// The bytes of one exchange, split by use.
struct ExchangeBytes<'a> {
    device_key: &'a mut [u8],
    session_key: &'a mut [u8],
    own_secret: &'a mut [u8],
    their_secret: &'a mut [u8],
    own_encapsulation: &'a mut [u8],
    signature: &'a mut [u8],
}

/// The bytes of slot `slot` of the area `area` in `suite`; `None` if the area is too short, which the plan
/// of the memory never makes it.
fn exchange_bytes(area: &mut [u8], suite: CipherSuite, slot: usize) -> Option<ExchangeBytes<'_>> {
    let stride = exchange_bytes_length(suite);
    let start = stride.checked_mul(slot)?;
    let bytes = area.get_mut(start..start.checked_add(stride)?)?;
    let lengths = suite.lengths();
    let (device_key, rest) = bytes.split_at_mut_checked(lengths.device_key)?;
    let (session_key, rest) = rest.split_at_mut_checked(lengths.session_key)?;
    let (own_secret, rest) = rest.split_at_mut_checked(lengths.shared_secret)?;
    let (their_secret, rest) = rest.split_at_mut_checked(lengths.shared_secret)?;
    let (own_encapsulation, signature) = rest.split_at_mut_checked(lengths.encapsulation)?;
    Some(ExchangeBytes { device_key, session_key, own_secret, their_secret, own_encapsulation, signature })
}

/// The bytes of one exchange, to read.
#[derive(Clone, Copy)]
pub(super) struct ExchangeView<'a> {
    /// The public key of the other device.
    pub(super) device_key: &'a [u8],
    /// Its session public key.
    pub(super) session_key: &'a [u8],
    own_secret: &'a [u8],
    their_secret: &'a [u8],
    own_encapsulation: &'a [u8],
    signature: &'a [u8],
}

/// The bytes of slot `slot` of the area `area` in `suite`, to read.
pub(super) fn exchange_view(area: &[u8], suite: CipherSuite, slot: usize) -> Option<ExchangeView<'_>> {
    let stride = exchange_bytes_length(suite);
    let start = stride.checked_mul(slot)?;
    let bytes = area.get(start..start.checked_add(stride)?)?;
    let lengths = suite.lengths();
    let (device_key, rest) = bytes.split_at_checked(lengths.device_key)?;
    let (session_key, rest) = rest.split_at_checked(lengths.session_key)?;
    let (own_secret, rest) = rest.split_at_checked(lengths.shared_secret)?;
    let (their_secret, rest) = rest.split_at_checked(lengths.shared_secret)?;
    let (own_encapsulation, signature) = rest.split_at_checked(lengths.encapsulation)?;
    Some(ExchangeView { device_key, session_key, own_secret, their_secret, own_encapsulation, signature })
}

/// What the own answer is written for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AnswerPart {
    /// The content to sign.
    Content,
    /// The signed message.
    Message,
}

/// The own answer of either side.
enum AnswerMessage<'a> {
    Host(BootstrapHostAnnouncement<'a>),
    Device(BootstrapDeviceAnnouncement<'a>),
    ShortHost(ShortCodeHostAnnouncement<'a>),
    ShortDevice(ShortCodeDeviceAnnouncement<'a>),
    ShortDeviceConfirmation(ShortCodeDeviceConfirmation<'a>),
}

impl AnswerMessage<'_> {
    fn write_to_be_signed(&self, suite: CipherSuite, sink: &mut dyn Sink) -> Result<(), EncodeError> {
        match self {
            Self::Host(message) => message.write_to_be_signed(sink),
            Self::Device(message) => message.write_to_be_signed(suite, sink),
            Self::ShortHost(message) => message.write_to_be_signed(sink),
            Self::ShortDevice(message) => message.write_to_be_signed(suite, sink),
            Self::ShortDeviceConfirmation(message) => message.write_to_be_signed(suite, sink),
        }
    }

    fn write(&self, suite: CipherSuite, sink: &mut dyn Sink) -> Result<(), EncodeError> {
        match self {
            Self::Host(message) => AnyMessage::BootstrapHostAnnouncement(*message).encode(suite, sink),
            Self::Device(message) => AnyMessage::BootstrapDeviceAnnouncement(*message).encode(suite, sink),
            Self::ShortHost(message) => AnyMessage::ShortCodeHostAnnouncement(*message).encode(suite, sink),
            Self::ShortDevice(message) => AnyMessage::ShortCodeDeviceAnnouncement(*message).encode(suite, sink),
            Self::ShortDeviceConfirmation(message) => {
                AnyMessage::ShortCodeDeviceConfirmation(*message).encode(suite, sink)
            }
        }
    }
}

/// The own fields of an answer.
struct OwnFields<'a> {
    suite: CipherSuite,
    group: Group<'a>,
    device: &'a [u8],
    device_key: &'a [u8],
    session_key: &'a [u8],
    boot_count: Number,
    encapsulation: &'a [u8],
    device_signature: &'a [u8],
}

impl<'a> OwnFields<'a> {
    /// The answer of a host in `exchange` (format 8.3, 8.6).
    fn host_answer(&self, exchange: &'a BootstrapExchange) -> AnswerMessage<'a> {
        let Self { group, device_key, session_key, boot_count, encapsulation, device_signature, .. } = *self;
        let (minor_version, cipher_suite, tail) = (OWN_MINOR_VERSION, self.suite, &[][..]);
        let (addressee, addressee_session) = (exchange.device.as_bytes(), exchange.session.as_bytes());
        match exchange.short.as_ref() {
            None => AnswerMessage::Host(BootstrapHostAnnouncement {
                minor_version,
                cipher_suite,
                group,
                device_key,
                session_key,
                boot_count,
                code_number: exchange.code_number.as_bytes(),
                addressee,
                addressee_session,
                encapsulation,
                tail,
                device_signature,
            }),
            Some(short) => AnswerMessage::ShortHost(ShortCodeHostAnnouncement {
                minor_version,
                cipher_suite,
                group,
                device_key,
                session_key,
                boot_count,
                addressee,
                addressee_session,
                encapsulation,
                share_p: short.share_p.as_bytes(),
                tail,
                device_signature,
            }),
        }
    }

    /// The answer of a new device in `exchange` (format 8.4, 8.6): with a short code the one of its step.
    /// `None` without the tag it carries, which a step before made.
    fn device_answer(&self, exchange: &'a BootstrapExchange) -> Option<AnswerMessage<'a>> {
        let Self { device, session_key, boot_count, encapsulation, device_signature, .. } = *self;
        let (minor_version, tail) = (OWN_MINOR_VERSION, &[][..]);
        let (addressee, addressee_session) = (exchange.device.as_bytes(), exchange.session.as_bytes());
        let Some(short) = exchange.short.as_ref() else {
            return Some(AnswerMessage::Device(BootstrapDeviceAnnouncement {
                minor_version,
                device,
                session_key,
                boot_count,
                code_number: exchange.code_number.as_bytes(),
                addressee,
                addressee_session,
                encapsulation,
                tail,
                device_signature,
            }));
        };
        let tag = short.keys.as_ref()?.new_device_tag();
        if exchange.keys.is_some() && counts_in_a_row(self.suite) {
            return Some(AnswerMessage::ShortDeviceConfirmation(ShortCodeDeviceConfirmation {
                minor_version,
                addressee,
                addressee_session,
                confirm_b: tag,
                tail,
                device_signature,
            }));
        }
        Some(AnswerMessage::ShortDevice(ShortCodeDeviceAnnouncement {
            minor_version,
            device,
            session_key,
            boot_count,
            addressee,
            addressee_session,
            encapsulation,
            share_v: short.share_v.as_bytes(),
            // SESPAKE sends the tag of the new device later, after that of the host has verified.
            confirm_v: if counts_in_a_row(self.suite) { &[] } else { tag },
            tail,
            device_signature,
        }))
    }
}

/// A defect of the core.
pub(super) const fn internal(source_location: &'static CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_BOOTSTRAPPING, source_location)
}

impl Core<'_> {
    /// The exchange of slot `slot`.
    pub(super) fn exchange(&self, slot: usize) -> Option<&BootstrapExchange> {
        self.exchange_table.get(slot)?.exchange.as_ref()
    }

    /// The exchange of slot `slot`, to change.
    pub(super) fn exchange_mut(&mut self, slot: usize) -> Option<&mut BootstrapExchange> {
        self.exchange_table.get_mut(slot)?.exchange.as_mut()
    }

    /// The slots of the table of exchanges.
    pub(super) const fn exchange_slots(&self) -> core::ops::Range<usize> {
        0..self.exchange_table.len()
    }

    /// The own session, if it is announced.
    pub(super) fn announced_session(&self) -> Option<OwnSession> {
        self.session.filter(|session| matches!(session.announcing, Announcing::Made { .. }))
    }

    /// Begins an exchange with `other` in slot `slot`, in place of one there: encapsulates a new
    /// secret to its session public key (format 8.3, 8.4). `false`, and nothing changed, if the
    /// provider refuses that key (format 4.9).
    pub(super) fn begin_exchange(&mut self, slot: usize, other: &OtherSide<'_>) -> Result<bool, Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let lengths = suite.lengths();
        let mut drawn = Zeroizing::new([0; MAX_DRAWN_BYTES]);
        let randomness =
            drawn.get_mut(..crypto.private_lengths().kem_encapsulation_randomness).ok_or_else(|| internal(here!()))?;
        self.random.fill(randomness).map_err(|not_ready| not_ready.failure(here!()))?;
        let mut secret = Zeroizing::new([0; MAX_SHARED_SECRET_LENGTH]);
        let mut encapsulation = [0; LONGEST_ENCAPSULATION];
        let shared = secret.get_mut(..lengths.shared_secret).ok_or_else(|| internal(here!()))?;
        let enc = encapsulation.get_mut(..lengths.encapsulation).ok_or_else(|| internal(here!()))?;
        if crypto.kem_encap(other.session_key, randomness, shared, enc).is_err() {
            return Ok(false);
        }
        let own_encapsulation = self.reference(label::ENCAPSULATION_REFERENCE, enc)?;
        self.end_exchange(slot);
        let bytes = exchange_bytes(self.areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        if bytes.device_key.len() != other.device_key.len() || bytes.session_key.len() != other.session_key.len() {
            return Err(internal(here!()));
        }
        bytes.device_key.copy_from_slice(other.device_key);
        bytes.session_key.copy_from_slice(other.session_key);
        bytes.own_secret.copy_from_slice(shared);
        bytes.own_encapsulation.copy_from_slice(enc);
        let entry = self.exchange_table.get_mut(slot).ok_or_else(|| internal(here!()))?;
        entry.exchange = Some(BootstrapExchange {
            device: other.device,
            session: other.session,
            boot_count: other.boot_count,
            code_number: other.code_number,
            announcement: None,
            address: other.address,
            answer: OwnAnswer::Unsigned,
            own_encapsulation,
            their_encapsulation: KeyReference::NONE,
            keys: None,
            packet: OwnPacket::NotOwed,
            packet_taken: None,
            short: None,
        });
        Ok(true)
    }

    /// Ends the exchange of slot `slot`: its keys and its bytes are erased.
    pub(super) fn end_exchange(&mut self, slot: usize) {
        if let Some(entry) = self.exchange_table.get_mut(slot) {
            entry.exchange = None;
        }
        // Without a suite no exchange was begun.
        if let Ok((suite, _)) = self.group_crypto()
            && let Some(bytes) = exchange_bytes(self.areas.exchange_bytes, suite, slot)
        {
            bytes.device_key.zeroize();
            bytes.session_key.zeroize();
            bytes.own_secret.zeroize();
            bytes.their_secret.zeroize();
            bytes.own_encapsulation.zeroize();
            bytes.signature.zeroize();
        }
    }

    /// Ends every exchange.
    pub(super) fn end_exchanges(&mut self) {
        for entry in self.exchange_table.iter_mut() {
            entry.exchange = None;
        }
        self.areas.exchange_bytes.zeroize();
    }

    /// The Group of the exchanges: that of the group held, or at a new device that of the bootstrap host
    /// announcement it took (format 8.3).
    pub(super) fn exchange_group(&self) -> Result<Group<'_>, Failure> {
        if self.group.is_some() {
            held_group(self.areas.group, self.group_records.group, &self.config)
        } else {
            held_group(self.areas.next_group, self.group_records.next_group, &self.config)
        }
    }

    /// Takes the encapsulation `encapsulation` of the other device of slot `slot`: its secret is held until
    /// the keys are derived. `false`, and nothing changed, if it is rejected (format 4.9).
    pub(super) fn take_encapsulation(&mut self, slot: usize, encapsulation: &[u8]) -> Result<bool, Failure> {
        let (suite, _) = self.group_crypto()?;
        let mut secret = Zeroizing::new([0; MAX_SHARED_SECRET_LENGTH]);
        let their_secret = secret.get_mut(..suite.lengths().shared_secret).ok_or_else(|| internal(here!()))?;
        if !self.decapsulate(encapsulation, their_secret)? {
            return Ok(false);
        }
        let their_encapsulation = self.reference(label::ENCAPSULATION_REFERENCE, encapsulation)?;
        let bytes = exchange_bytes(self.areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        bytes.their_secret.copy_from_slice(their_secret);
        self.exchange_mut(slot).ok_or_else(|| internal(here!()))?.their_encapsulation = their_encapsulation;
        Ok(true)
    }

    /// Derives the keys of the exchange of slot `slot` from the secrets of both sides and `third_secret`, the
    /// secret of the code or the shared key a short code gave (format 10.2): both secrets are erased then.
    pub(super) fn derive_exchange_keys(&mut self, slot: usize, third_secret: &[u8]) -> Result<(), Failure> {
        let (suite, _) = self.group_crypto()?;
        // The keys are derived in their slot, while the core beside the table gives what they are derived from.
        let table = core::mem::take(&mut self.exchange_table);
        let derived = table
            .get_mut(slot)
            .and_then(|entry| entry.exchange.as_mut())
            .ok_or_else(|| internal(here!()))
            .and_then(|exchange| self.derive_keys_of(slot, exchange, third_secret));
        self.exchange_table = table;
        derived?;
        if let Some(bytes) = exchange_bytes(self.areas.exchange_bytes, suite, slot) {
            bytes.own_secret.zeroize();
            bytes.their_secret.zeroize();
        }
        self.step(SECTION_KEYS, here!());
        Ok(())
    }

    /// Derives the keys of `exchange`, of slot `slot`, into it.
    fn derive_keys_of(
        &self,
        slot: usize,
        exchange: &mut BootstrapExchange,
        third_secret: &[u8],
    ) -> Result<(), Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let device = self.device_reference().ok_or_else(|| internal(here!()))?;
        let session = self.session.ok_or_else(|| internal(here!()))?;
        let bytes = exchange_view(self.areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        let own = KeyShare {
            side: ExchangeSide {
                device: device.as_bytes(),
                session: session.reference.as_bytes(),
                boot_count: session.boot_count,
            },
            encapsulation: exchange.own_encapsulation.as_bytes(),
            secret: bytes.own_secret,
        };
        let theirs = KeyShare {
            side: ExchangeSide {
                device: exchange.device.as_bytes(),
                session: exchange.session.as_bytes(),
                boot_count: exchange.boot_count,
            },
            encapsulation: exchange.their_encapsulation.as_bytes(),
            secret: bytes.their_secret,
        };
        let kind = if exchange.short.is_some() { Exchange::ShortCode } else { Exchange::Bootstrapping };
        let group = self.exchange_group()?;
        let input = |sender, receiver| exchange_key_input(suite, kind, group, third_secret, sender, receiver);
        let keys = exchange.keys.insert(PipeKeys::underived(suite));
        keys.derive_in_place(crypto, &input(&own, &theirs), &input(&theirs, &own))
            .map_err(|_| Failure::new(Status::Internal, SECTION_KEYS, here!()))
    }

    // ---------------------------------------------------------------------------------------
    // The own answer (format 8.3, 8.4) and its signature.

    /// Writes `part` of the own answer of slot `slot`: the content to sign into its area, or the signed
    /// message into the area of messages lent. Returns its length.
    pub(super) fn write_exchange_answer(&mut self, slot: usize, part: AnswerPart) -> Result<usize, Failure> {
        let (suite, _) = self.group_crypto()?;
        let lengths = suite.lengths();
        let device = self.device_reference().ok_or_else(|| internal(here!()))?;
        let session = self.session.ok_or_else(|| internal(here!()))?;
        let exchange =
            self.exchange_table.get(slot).and_then(|entry| entry.exchange.as_ref()).ok_or_else(|| internal(here!()))?;
        let hosts = self.group.is_some();
        let areas = &mut self.areas;
        let group = if hosts {
            held_group(areas.group, self.group_records.group, &self.config)?
        } else {
            held_group(areas.next_group, self.group_records.next_group, &self.config)?
        };
        let bytes = exchange_view(areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        let session_key = areas.session_public.get(..lengths.session_key).ok_or_else(|| internal(here!()))?;
        let device_signature = match part {
            AnswerPart::Content => &[],
            AnswerPart::Message => bytes.signature,
        };
        let own = OwnFields {
            suite,
            group,
            device: device.as_bytes(),
            device_key: areas.device_public.get(..lengths.device_key).ok_or_else(|| internal(here!()))?,
            session_key,
            boot_count: session.boot_count,
            encapsulation: bytes.own_encapsulation,
            device_signature,
        };
        let message = if hosts { Some(own.host_answer(exchange)) } else { own.device_answer(exchange) };
        let message = message.ok_or_else(|| internal(here!()))?;
        match part {
            AnswerPart::Content => write_signature_content(
                suite,
                &group,
                &|sink| message.write_to_be_signed(suite, sink),
                areas.signature_content,
            ),
            AnswerPart::Message => {
                let mut writer = SliceWriter::new(areas.message_out);
                message.write(suite, &mut writer).map_err(|_| internal(here!()))?;
                Ok(writer.written())
            }
        }
    }

    /// Signs the answers that wait for it, with a device key held in the library, once the own session
    /// is announced.
    pub(super) fn sign_exchange_answers(&mut self) -> Result<(), Failure> {
        let in_library = self.device_key.is_some_and(|key| key.location == KeyLocation::InLibrary);
        if !in_library || self.announced_session().is_none() {
            return Ok(());
        }
        for slot in self.exchange_slots() {
            if self.exchange(slot).is_none_or(|exchange| exchange.answer != OwnAnswer::Unsigned) {
                continue;
            }
            let content_length = self.write_exchange_answer(slot, AnswerPart::Content)?;
            let (suite, crypto) = self.group_crypto()?;
            let lengths = crypto.private_lengths().signature(Signer::Device);
            let areas = &mut self.areas;
            let private = areas.device_private.get(..lengths.private_key).ok_or_else(|| internal(here!()))?;
            let content = areas.signature_content.get(..content_length).ok_or_else(|| internal(here!()))?;
            let bytes = exchange_bytes(areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
            sign_in_library(crypto, private, content, &mut self.random, bytes.signature)?;
            self.answer_of_exchange_signed(slot);
        }
        Ok(())
    }

    /// The answer of slot `slot` is signed: it waits for the area of messages lent.
    fn answer_of_exchange_signed(&mut self, slot: usize) {
        self.areas.signature_content.zeroize();
        if let Some(exchange) = self.exchange_mut(slot) {
            exchange.answer = OwnAnswer::Signed { queued: true };
        }
        self.step(SECTION_BOOTSTRAPPING, here!());
    }

    /// The slot whose answer waits for the signature of request `request_id`.
    fn exchange_of_request(&self, request_id: u32) -> Option<usize> {
        self.exchange_slots().find(|slot| {
            self.exchange(*slot).is_some_and(|exchange| exchange.answer == OwnAnswer::Requested(request_id))
        })
    }

    /// Opens the signature request of the next answer that needs one of the application: its number, the
    /// length of its content, the kind of its message and its purpose.
    pub(super) fn next_exchange_request(
        &mut self,
    ) -> Result<Option<(u32, usize, MessageKind, &'static CStr)>, Failure> {
        let external = self.device_key.is_some_and(|key| key.location == KeyLocation::External);
        if !external || self.announced_session().is_none() {
            return Ok(None);
        }
        let unsigned =
            |slot: &usize| self.exchange(*slot).is_some_and(|exchange| exchange.answer == OwnAnswer::Unsigned);
        let Some(slot) = self.exchange_slots().find(unsigned) else { return Ok(None) };
        let content_length = self.write_exchange_answer(slot, AnswerPart::Content)?;
        self.last_request_id = self.last_request_id.wrapping_add(1);
        let request_id = self.last_request_id;
        self.exchange_mut(slot).ok_or_else(|| internal(here!()))?.answer = OwnAnswer::Requested(request_id);
        self.step(SECTION_SIGNATURES, here!());
        let short = self.exchange(slot).filter(|exchange| exchange.short.is_some());
        let confirms = short.is_some_and(|exchange| exchange.keys.is_some());
        let (kind, purpose) = match (self.group.is_some(), short.is_some()) {
            (true, false) => (MessageKind::BootstrapHostAnnouncement, PURPOSE_HOST_ANSWER),
            (true, true) => (MessageKind::ShortCodeHostAnnouncement, PURPOSE_HOST_ANSWER),
            (false, false) => (MessageKind::BootstrapDeviceAnnouncement, PURPOSE_DEVICE_ANSWER),
            (false, true) if confirms => (MessageKind::ShortCodeDeviceConfirmation, PURPOSE_DEVICE_CONFIRMATION),
            (false, true) => (MessageKind::ShortCodeDeviceAnnouncement, PURPOSE_DEVICE_ANSWER),
        };
        Ok(Some((request_id, content_length, kind, purpose)))
    }

    /// Takes the signature of the answer for request `request_id`; `None` if that request is not open.
    pub(super) fn take_exchange_signature(&mut self, request_id: u32, signature: &[u8]) -> Option<Result<(), Failure>> {
        let slot = self.exchange_of_request(request_id)?;
        Some(self.check_exchange_signature(slot, signature))
    }

    fn check_exchange_signature(&mut self, slot: usize, signature: &[u8]) -> Result<(), Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_SIGNATURES, location);
        let (suite, crypto) = self.group_crypto()?;
        if signature.len() != suite.lengths().device_signature {
            return Err(invalid(here!()));
        }
        // Written again: the application might have written into the bytes it was lent.
        let content_length = self.write_exchange_answer(slot, AnswerPart::Content)?;
        let public = self.device_public_key().ok_or_else(|| internal(here!()))?;
        let content = self.areas.signature_content.get(..content_length).ok_or_else(|| internal(here!()))?;
        if crypto.verify(Signer::Device, public, &[content], signature).is_err() {
            return Err(invalid(here!()).with_rule(Rule::Signature));
        }
        let bytes = exchange_bytes(self.areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        bytes.signature.copy_from_slice(signature);
        self.answer_of_exchange_signed(slot);
        Ok(())
    }

    /// Drops the answer whose request `request_id` the application cancelled: no answer in this exchange
    /// (`api.md` 5.4). `None` if that request is not open.
    pub(super) fn drop_exchange_request(&mut self, request_id: u32) -> Option<()> {
        let slot = self.exchange_of_request(request_id)?;
        let exchange = self.exchange_mut(slot)?;
        exchange.answer = OwnAnswer::Cancelled;
        let device = exchange.device;
        self.areas.signature_content.zeroize();
        let failure = Failure::new(Status::SignatureCancelled, SECTION_SIGNATURES, here!());
        let mut record = LogRecord::of_failure(&failure, LogLevel::Warning, self.time, self.effective_diagnostics());
        record.device = device;
        self.log.push(self.log_table, record);
        Some(())
    }

    /// The refusal of a session public key that the provider does not take (format 4.9).
    pub(super) const fn session_key_refused(device: KeyReference) -> super::receive::Refusal {
        super::receive::Refusal::Discard(
            super::receive::Discard::new(Rule::Malformed, SECTION_ENCAPSULATION, here!()).of(device),
        )
    }
}
