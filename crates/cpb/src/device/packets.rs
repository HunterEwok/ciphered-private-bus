// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Packets of the pair exchange (format 9, 10.2).
//!
//! A packet is opened with the key of a pipe whose key pointer it carries (format 9.3); a packet
//! that opens under no such key counts against each, and a key that reaches Nfail is dropped and
//! reported (format 9.10). An opened packet is taken only if its kind belongs to the direction of
//! its key (format 9.4), the group state certificate held does not revoke the sender's key
//! (format 6.7), and, for a kind without a number of its own, its sequence number is above that of
//! every packet of the kind taken under the key (format 9.12). Of the kinds, this version of the
//! library takes the certificate packet (format 9.6) and the line packet (format 9.13); the others
//! are discarded.
//!
//! The core seals its own line packets and state requests under the sending key of a pipe, and
//! begins a new session when the key may seal no further packet (format 9.2).

use zeroize::{Zeroize, Zeroizing};

use super::bootstrap::names_no_own_line;
use super::certify::marks_of as bitmap_marks_of;
use super::events::{Event, lay_in_event_place};
use super::failure::{Failure, SECTION_LIMITS, here};
use super::group::{AcceptedCertificate, LONGEST_SALTED_NAME, NO_HOST_NUMBER, decode_host_line, decode_own_line};
use super::host::{set_bit, split_marks};
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::names::{RecordKind, Rule};
use super::peers::{KeptAnswer, ONCE_KINDS, Peer, PeerLink, PeerMarks, PipeKeys, peer_bytes};
use super::receive::{Discard, Refusal, SECTION_READING, rule_of};
use super::session::held_group;
use super::store::{StoreContent, StoreQueue};
use super::transfers::EndReason;
use super::transmit::{Destination, Lending, TransportAddress};
use super::{Core, ONLY_INDEX};
use crate::codec::{
    AnyMessage, Element, GroupStateCertificate, KEY_POINTER_LENGTH, LinePacketContent, NamedLine, OWN_MINOR_VERSION,
    PACKET_HEADER_LENGTH, Packet, PacketContent, PacketHeader, PacketKind, SliceWriter, StateRequestPacketContent,
    label, split_signature,
};
use crate::crypto::aead_stream::AeadStream;
use crate::crypto::schedule::{MAX_KEY_LENGTH, MAX_NONCE_LENGTH, PacketKeys, packet_nonce};
use crate::crypto::{CryptoError, Signer};
use crate::limits::{FailedOpen, SealLimit};
use crate::signed::verify_signed;
use crate::status::Status;

/// The section of the kinds of packet and their directions.
const SECTION_KINDS: &core::ffi::CStr = c"format 9.4";
/// The section of the key pointer.
pub(super) const SECTION_POINTER: &core::ffi::CStr = c"format 9.3";
/// The section of failed authentication.
const SECTION_FAILED: &core::ffi::CStr = c"format 9.10";
/// The section of sequence numbers.
const SECTION_SEQUENCE: &core::ffi::CStr = c"format 9.2";
/// The section of packets without a number of their own.
const SECTION_ONCE: &core::ffi::CStr = c"format 9.12";
/// The section of the certificate packet.
const SECTION_CERTIFICATE_PACKET: &core::ffi::CStr = c"format 9.6";
/// The section of the group state certificate.
const SECTION_CERTIFICATE: &core::ffi::CStr = c"format 6.7";
/// The section of the line packet.
const SECTION_LINE: &core::ffi::CStr = c"format 9.13";
/// The event the first line of a device in the group state held reports:
/// `CPB_EVENT_PEER_DISPLAY_NAME`.
const DISPLAY_NAME_EVENTS: usize = 1;
/// The section of the state request packet.
const SECTION_STATE_REQUEST: &core::ffi::CStr = c"format 9.11";
/// The section of the kinds of packet this version of the library does not take yet.
const SECTION_LATER: &core::ffi::CStr = c"format 9.4";
/// The section of the limits of the tables of the core.
const SECTION_TABLES: &core::ffi::CStr = c"api 10";
/// Bytes of the kind at the start of the content of a packet (format 9.4).
const PACKET_KIND_LENGTH: usize = 1;
/// The line packets one device sends in one pipe in one group state, at most (format 9.13).
pub(super) const MOST_LINE_PACKETS: u8 = 2;

/// Whether a packet of `kind` may come under the key of a pipe from a sender that is the host
/// or not, to a receiver that is the host or not (format 9.4).
const fn kind_fits_key(kind: PacketKind, sender_is_host: bool, receiver_is_host: bool) -> bool {
    match kind {
        PacketKind::Setup | PacketKind::Data | PacketKind::Line => true,
        PacketKind::Certificate
        | PacketKind::GroupStateUpdate
        | PacketKind::UpdateUnavailable
        | PacketKind::Evidence => sender_is_host,
        PacketKind::StateRequest => receiver_is_host,
        // Bootstrapping and short code exchanges have keys of their own (format 8, 9.9).
        PacketKind::Bootstrap | PacketKind::BootstrapAck => false,
    }
}

/// The place of `kind` in [`ONCE_KINDS`], if it has no number of its own (format 9.12).
fn once_place(kind: PacketKind) -> Option<usize> {
    ONCE_KINDS.iter().position(|once| *once == kind)
}

/// The key and nonce of the packet of `sequence_number` under `keys` (format 9.2): `record_key`
/// and `nonce` are filled to their lengths in the suite.
fn key_and_nonce(
    crypto: &dyn crate::crypto::SuiteCrypto,
    keys: &PacketKeys,
    sequence_number: u64,
    record_key: &mut [u8],
    nonce: &mut [u8],
) -> Result<(), CryptoError> {
    crypto.record_key(keys.key()?, sequence_number, record_key)?;
    packet_nonce(keys.iv()?, sequence_number, nonce)
}

/// The group state certificate in force for the group state the core holds (format 6.7), and the one
/// taken after it whose number is not stored yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct CertificateHeld {
    /// Its suspensions and key revocations are in the area of marks in force, once one is in force;
    /// the core keeps no copy across a restart, only its number and hash.
    pub(super) marks_held: bool,
    /// One was taken in the current session (format 6.7, 9.13), or, at the host, one it issued
    /// is stored: `CPB_EVENT_READY` was reported.
    pub(super) in_session: bool,
    /// It suspends this device (format 6.7).
    pub(super) own_suspended: bool,
    /// The one taken last, until its number is stored and what it says is applied (`api.md` 5.2).
    pub(super) taken: Option<CertificateTaken>,
}

/// A group state certificate that passed every check, but changes nothing before the record of its
/// number is confirmed (`api.md` 5.2, format 6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CertificateTaken {
    /// Its number and its hash.
    pub(super) accepted: AcceptedCertificate,
    /// Its length in the area of the certificate; `None` if no session goes on in which it was
    /// taken: only its number is kept then, and the host gives it again.
    pub(super) length: Option<usize>,
    /// The `store_id` of the record of its number, until that record is confirmed.
    pub(super) store_id: Option<u32>,
}

/// What a group state certificate changes for one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Marks {
    suspended: bool,
    revoked: bool,
}

impl Core<'_> {
    /// Takes the packet `bytes` from `from`: opens it in place and takes its content.
    pub(super) fn take_packet(&mut self, from: &TransportAddress, bytes: &mut [u8]) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_KINDS, location);
        let (suite, _) = self.group_crypto()?;
        let header = Packet::decode(bytes, suite)
            .map_err(|error| Discard::new(rule_of(&error), SECTION_READING, here!()))?
            .header;
        let (aad, sealed) = bytes.split_at_mut_checked(PACKET_HEADER_LENGTH).ok_or_else(|| internal(here!()))?;
        let aad: &[u8] = aad;
        // A key that reaches Nfail is reported: the table of events has room for each key tried.
        // A packet whose pointer names no key is counted against none and discarded below.
        if !self.has_room_for_failure(header.key_pointer) {
            return Err(Discard::new(Rule::Capacity, SECTION_TABLES, here!()).into());
        }
        let tag = suite.lengths().aead_tag;
        let plaintext_length = sealed.len().checked_sub(tag).ok_or_else(|| internal(here!()))?;
        if let Some(slot) = self.open_in_exchange(&header, aad, sealed)? {
            let plaintext: &[u8] = sealed.get(..plaintext_length).ok_or_else(|| internal(here!()))?;
            return self.take_opened_in_exchange(from, slot, header.sequence_number, plaintext);
        }
        let mut opened = None;
        for slot in 0..self.peer_table.len() {
            if self.receive_pointer(slot) == Some(header.key_pointer) && self.open_under(slot, &header, aad, sealed)? {
                opened = Some(slot);
                break;
            }
        }
        let Some(slot) = opened else {
            return Err(self.count_failed_packet(header.key_pointer, sealed.len())?.into());
        };
        let plaintext: &[u8] = sealed.get(..plaintext_length).ok_or_else(|| internal(here!()))?;
        self.take_opened(from, slot, header.sequence_number, plaintext)
    }

    /// Whether the table of events has room for the drop of each key with `pointer`, if a packet
    /// opens under none of them.
    pub(super) fn has_room_for_failure(&self, pointer: [u8; KEY_POINTER_LENGTH]) -> bool {
        let keys = (0..self.peer_table.len()).filter(|slot| self.receive_pointer(*slot) == Some(pointer)).count();
        let exchanges = self.exchange_slots().filter(|slot| self.exchange_pointer(*slot) == Some(pointer)).count();
        self.events.room(self.event_table) >= keys.saturating_add(exchanges)
    }

    /// The slot of the pipe with the host if its receiving key has `pointer`. A packet longer than the area
    /// for messages is tried under that key alone: only the host sends one (format 9.7), and a packet in
    /// parts is opened once.
    pub(super) fn host_slot_with_pointer(&self, pointer: [u8; KEY_POINTER_LENGTH]) -> Option<usize> {
        let is_host = |slot: &usize| {
            self.peer_table.get(*slot).and_then(|entry| entry.peer.as_ref()).is_some_and(|peer| peer.link.is_host)
        };
        (0..self.peer_table.len()).filter(is_host).find(|slot| self.receive_pointer(*slot) == Some(pointer))
    }

    /// The key pointer of the receiving key of the pipe of slot `slot`, if it holds one.
    pub(super) fn receive_pointer(&self, slot: usize) -> Option<[u8; KEY_POINTER_LENGTH]> {
        let peer = self.peer_table.get(slot)?.peer.as_ref()?;
        let receive = peer.pipe.keys.as_ref()?.receive.as_ref()?;
        Some(*receive.keys.key_pointer())
    }

    /// Opens `sealed` in place under the receiving key of slot `slot`; `false` if the tag does not
    /// match, and then `sealed` is as it came.
    fn open_under(&self, slot: usize, header: &PacketHeader, aad: &[u8], sealed: &mut [u8]) -> Result<bool, Failure> {
        self.with_receiving_key(slot, header.sequence_number, |crypto, key, nonce| {
            open_whole(crypto, key, nonce, aad, sealed)
        })
    }

    /// Begins to open in parts the packet of `sequence_number` under the receiving key of slot
    /// `slot`; `aad` is its header.
    pub(super) fn opening_under(&self, slot: usize, sequence_number: u64, aad: &[u8]) -> Result<AeadStream, Failure> {
        self.with_receiving_key(slot, sequence_number, |crypto, key, nonce| crypto.aead_stream(key, nonce, aad))
    }

    /// Gives `open` the key and nonce of the packet of `sequence_number` under the receiving key of
    /// slot `slot`, and erases them.
    fn with_receiving_key<T>(
        &self,
        slot: usize,
        sequence_number: u64,
        open: impl FnOnce(&dyn crate::crypto::SuiteCrypto, &[u8], &[u8]) -> Result<T, CryptoError>,
    ) -> Result<T, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_FAILED, location);
        let (suite, crypto) = self.group_crypto()?;
        let keys = self
            .peer_table
            .get(slot)
            .and_then(|entry| entry.peer.as_ref())
            .and_then(|peer| peer.pipe.keys.as_ref())
            .and_then(|keys| keys.receive.as_ref())
            .ok_or_else(|| internal(here!()))?;
        with_key_and_nonce(crypto, suite, &keys.keys, sequence_number, open)
    }

    /// Counts a packet of `sealed_length` bytes that opened under none of the keys with
    /// `pointer` against each of them, and drops each that reaches Nfail (format 9.10).
    pub(super) fn count_failed_packet(
        &mut self,
        pointer: [u8; KEY_POINTER_LENGTH],
        sealed_length: usize,
    ) -> Result<Discard, Failure> {
        let mut discard = Discard::new(Rule::PacketKey, SECTION_POINTER, here!());
        for slot in self.exchange_slots() {
            if self.exchange_pointer(slot) != Some(pointer) {
                continue;
            }
            if let Some(device) = self.count_failed_in_exchange(slot, sealed_length) {
                self.report(Event::KeyDropped { device })?;
                discard = Discard::new(Rule::FailedAuthenticationLimit, SECTION_FAILED, here!()).of(device);
            }
        }
        for slot in 0..self.peer_table.len() {
            if self.receive_pointer(slot) != Some(pointer) {
                continue;
            }
            let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) else {
                continue;
            };
            let device = peer.device;
            let Some(keys) = peer.pipe.keys.as_mut() else { continue };
            let verdict = keys.receive.as_mut().map(|receive| receive.failed.count_failure(sealed_length));
            if verdict == Some(FailedOpen::DropKey) {
                // The key is dropped and erased; a new session of the sender brings a new one.
                keys.receive = None;
                self.report(Event::KeyDropped { device })?;
                discard = Discard::new(Rule::FailedAuthenticationLimit, SECTION_FAILED, here!()).of(device);
            }
        }
        Ok(discard)
    }

    /// Takes the opened content `plaintext` of the packet of `sequence_number` under the key of
    /// slot `slot`.
    pub(super) fn take_opened(
        &mut self,
        from: &TransportAddress,
        slot: usize,
        sequence_number: u64,
        plaintext: &[u8],
    ) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_KINDS, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let peer = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).ok_or_else(|| internal(here!()))?;
        let device = peer.device;
        let (sender_is_host, key_revoked, place_unknown) =
            (peer.link.is_host, peer.marks.key_revoked, peer.place_unknown);
        let sender_is_bootstrapped = peer.is_bootstrapped();
        let answer_is_kept = peer.pipe.kept_answer != KeptAnswer::Nothing;
        let taken = peer.pipe.keys.as_ref().and_then(|keys| keys.receive.as_ref()).map(|receive| receive.taken);
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        // The first packet that opens shows that the device took the own answer: it is not sent again.
        if answer_is_kept {
            self.drop_kept_answer(slot);
        }
        let content = PacketContent::decode(plaintext, held.suite)
            .map_err(|error| discard(rule_of(&error), SECTION_READING, here!()))?;
        let kind = content.kind();
        self.receiving_packet_kind = Some(kind);
        self.check_packet_for_bootstrapped(&content, device, sender_is_bootstrapped)?;
        // A device sends no packet of a pipe before it holds a group state that names it (format 9.4).
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.unnamed_from = None;
        }
        if !kind_fits_key(kind, sender_is_host, held.is_host()) {
            return Err(discard(Rule::PacketKindForKey, SECTION_KINDS, here!()));
        }
        // While the group state certificate revokes the sender's key, nothing is taken from it
        // (format 6.7).
        if key_revoked {
            return Err(discard(Rule::KeyRevoked, SECTION_CERTIFICATE, here!()));
        }
        // After a new group state, only the line of the sender in it comes before its place there
        // is known (format 9.13).
        if place_unknown && kind != PacketKind::Line {
            return Err(discard(Rule::LineNotHeld, SECTION_LINE, here!()));
        }
        let once = once_place(kind);
        if let Some(place) = once {
            let last = taken.and_then(|taken| taken.get(place).copied().flatten());
            if last.is_some_and(|last| sequence_number <= last) {
                return Err(discard(Rule::Once, SECTION_ONCE, here!()));
            }
        }
        match content {
            PacketContent::Certificate(_) => {
                let message = plaintext.get(PACKET_KIND_LENGTH..).ok_or_else(|| internal(here!()))?;
                self.take_certificate(device, message)?;
            }
            PacketContent::Line(line) => self.take_line(slot, device, &line)?,
            PacketContent::Setup(setup) => self.take_setup(slot, device, &setup)?,
            PacketContent::Data(data) => self.take_data(slot, device, &data)?,
            PacketContent::GroupStateUpdate(update) => self.take_update(device, &update)?,
            PacketContent::StateRequest(request) => self.take_state_request(slot, device, request)?,
            PacketContent::UpdateUnavailable(_) => self.take_update_unavailable(device)?,
            PacketContent::Evidence(evidence) => self.take_evidence_packet(&evidence.evidence)?,
            _ => return Err(discard(Rule::None, SECTION_LATER, here!())),
        }
        if let Some(place) = once
            && let Some(last) = self
                .peer_table
                .get_mut(slot)
                .and_then(|entry| entry.peer.as_mut())
                .and_then(|peer| peer.pipe.keys.as_mut())
                .and_then(|keys| keys.receive.as_mut())
                .and_then(|receive| receive.taken.get_mut(place))
        {
            *last = Some(sequence_number);
        }
        // A line that lets the two exchange no packets had the sender forgotten.
        if self.peer_table.get(slot).is_some_and(|entry| entry.peer.is_some()) {
            self.remember_address(slot, from, self.time);
        }
        self.step(SECTION_KINDS, here!());
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // The group state certificate (format 6.7, 9.6).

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
            self.owe_state_request(certificate.group.epoch, certificate.group_state_number);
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
        // Held whole, up to the longest of this minor version and the tail allowance
        // (`group::TAIL_ALLOWANCE`). The area of messages taken also holds a group state update
        // packet, so a certificate packet may bring a longer one, which is not held.
        if message.len() > self.areas.certificate.len() {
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
        // The last one accepted, its number stored or not, and whether that was in this session.
        let (last, in_session) = match self.certificate.taken {
            Some(taken) => (Some(taken.accepted), taken.length.is_some()),
            None => (held.certificate, self.certificate.in_session),
        };
        let takes = match last {
            None => certificate.host_number != NO_HOST_NUMBER,
            Some(accepted) => {
                certificate.host_number > accepted.host_number
                    || (certificate.host_number == accepted.host_number
                        && accepted.hash.get(..lengths.hash) == Some(hash.as_bytes())
                        && !in_session)
            }
        };
        if !takes {
            return Err(discard(Rule::GroupStateNumber, SECTION_CERTIFICATE, here!()));
        }
        self.hold_certificate(device, &certificate, message, hash)
    }

    /// The events taking `certificate` reports where the own line is `own_index`, as the core
    /// stands: the own suspension, the readiness, and the marks of each device whose place is known.
    pub(super) fn certificate_events(&self, certificate: &GroupStateCertificate<'_>, own_index: u16) -> usize {
        let own_suspended = certificate.suspended.contains(own_index);
        let mut events = usize::from(own_suspended != self.certificate.own_suspended);
        events = events.saturating_add(usize::from(!self.certificate.in_session));
        for entry in self.peer_table.iter() {
            if let Some(peer) = entry.peer.as_ref().filter(|peer| !peer.place_unknown) {
                let marks = marks_of(certificate, peer.line_index);
                events = events
                    .saturating_add(usize::from(marks.suspended != peer.marks.suspended))
                    .saturating_add(usize::from(marks.revoked != peer.marks.key_revoked));
            }
        }
        events
    }

    /// The events taking `certificate` reports just after a new group state in which the own line
    /// is `own_index`: no certificate is held then and nothing is marked; only the host is placed,
    /// which a certificate never marks (format 6.7, 7.2, 9.13).
    pub(super) fn new_certificate_events(certificate: &GroupStateCertificate<'_>, own_index: u16) -> usize {
        READINESS_EVENTS.saturating_add(usize::from(certificate.suspended.contains(own_index)))
    }

    /// Takes `certificate`, written as `message`, whose hash is `hash` and which every check
    /// passed: it is held whole and its number is asked to be stored, unless it is stored already;
    /// what it says is applied once it is (`api.md` 5.2).
    fn hold_certificate(
        &mut self,
        device: KeyReference,
        certificate: &GroupStateCertificate<'_>,
        message: &[u8],
        hash: KeyReference,
    ) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let mut accepted = AcceptedCertificate { host_number: certificate.host_number, hash: [0; MAX_HASH_LENGTH] };
        accepted
            .hash
            .get_mut(..held.suite.lengths().hash)
            .ok_or_else(|| internal(here!()))?
            .copy_from_slice(hash.as_bytes());
        // Room for every event and the record, before anything changes.
        let number = |content: &StoreContent| *content == StoreContent::CertificateNumber;
        // Accepted before in a session that ended: its number is stored, or its record waits.
        let recorded = match self.certificate.taken {
            Some(taken) => (taken.accepted == accepted).then_some(taken.store_id),
            None => (held.certificate == Some(accepted)).then_some(None),
        };
        // More events than the table holds are reported in parts, from an empty table on.
        let events = self.certificate_events(certificate, held.own_index).min(self.event_table.len());
        let has_room = recorded.is_some()
            || StoreQueue::queued(self.store_table, number)
            || StoreQueue::has_room(self.store_table, 1);
        if self.events.room(self.event_table) < events || !has_room {
            return Err(discard(Rule::Capacity, SECTION_TABLES, here!()));
        }
        // Taken: held whole, its number to be stored.
        let place = self.areas.certificate.get_mut(..message.len()).ok_or_else(|| internal(here!()))?;
        place.copy_from_slice(message);
        let store_id = if let Some(store_id) = recorded {
            store_id
        } else {
            // The record of the number of an earlier one, not lent yet, is of no use any more.
            StoreQueue::unqueue(self.store_table, number);
            Some(self.queue_record(StoreContent::CertificateNumber)?)
        };
        self.certificate.taken = Some(CertificateTaken { accepted, length: Some(message.len()), store_id });
        self.step(SECTION_CERTIFICATE, here!());
        self.apply_certificate()?;
        Ok(())
    }

    /// The record `store_id` of the number of a group state certificate is written, or not: if it is
    /// that of the one taken last, that one is accepted, and applied at the next step. One whose
    /// number is not written is dropped, and the one before stays (`api.md` 5.2).
    pub(super) fn certificate_number_stored(&mut self, store_id: u32, written: bool) {
        if written {
            self.note_member_record(RecordKind::CertificateNumber, ONLY_INDEX, true);
        }
        let Some(taken) = self.certificate.taken.as_mut().filter(|taken| taken.store_id == Some(store_id)) else {
            return;
        };
        if !written {
            self.certificate.taken = None;
            self.areas.certificate.zeroize();
            return;
        }
        taken.store_id = None;
        let accepted = taken.accepted;
        if let Some(group) = self.group.as_mut() {
            group.certificate = Some(accepted);
        }
    }

    /// Applies the group state certificate taken last, once its number is stored: its suspensions and
    /// key revocations, each reported, and the readiness of the core (format 6.7, 9.5). What finds no
    /// room in the table of events goes on at a later step.
    pub(super) fn apply_certificate(&mut self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_CERTIFICATE, location);
        let Some(taken) = self.certificate.taken.filter(|taken| taken.store_id.is_none()) else { return Ok(()) };
        let Some(length) = taken.length else {
            self.certificate.taken = None;
            return Ok(());
        };
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let message = self.areas.certificate.get(..length).ok_or_else(|| internal(here!()))?;
        let Ok(AnyMessage::GroupStateCertificate(certificate)) = AnyMessage::decode(message, held.suite) else {
            return Err(internal(here!()));
        };
        self.areas.marks_in_force.fill(0);
        let (suspended, revoked) = split_marks(self.areas.marks_in_force).ok_or_else(|| internal(here!()))?;
        for (bitmap, lines) in [(suspended, certificate.suspended), (revoked, certificate.revoked)] {
            for index in lines.indexes() {
                set_bit(bitmap, index, true).ok_or_else(|| internal(here!()))?;
            }
        }
        self.certificate.marks_held = true;
        let (own_suspended, _) = self.certificate_marks(held.own_index);
        if own_suspended != self.certificate.own_suspended {
            if !self.events.has_room(self.event_table) {
                return Ok(());
            }
            self.certificate.own_suspended = own_suspended;
            self.report(Event::SuspensionChanged { device: own, suspended: own_suspended })?;
        }
        for peer_slot in 0..self.peer_table.len() {
            if !self.apply_marks_to(peer_slot)? {
                return Ok(());
            }
        }
        if !self.certificate.in_session {
            if !self.events.has_room(self.event_table) {
                return Ok(());
            }
            self.certificate.in_session = true;
            self.report(Event::Ready)?;
        }
        self.certificate.taken = None;
        self.areas.certificate.zeroize();
        self.step(SECTION_CERTIFICATE, here!());
        Ok(())
    }

    /// Gives the device of slot `peer_slot` the marks in force of its line, and reports each that
    /// changes; false while the table of events has no room for that.
    fn apply_marks_to(&mut self, peer_slot: usize) -> Result<bool, Failure> {
        // A device whose line in the group state held is not taken yet gets its marks with it.
        let peer = self.peer_table.get(peer_slot).and_then(|entry| entry.peer.as_ref());
        let Some(peer) = peer.filter(|peer| !peer.place_unknown) else { return Ok(true) };
        let (device, marks_before) = (peer.device, peer.marks);
        let (suspended, revoked) = self.certificate_marks(peer.line_index);
        let suspension_changes = suspended != marks_before.suspended;
        let revocation_changes = revoked != marks_before.key_revoked;
        let changes = usize::from(suspension_changes).saturating_add(usize::from(revocation_changes));
        if self.events.room(self.event_table) < changes {
            return Ok(false);
        }
        if let Some(peer) = self.peer_table.get_mut(peer_slot).and_then(|entry| entry.peer.as_mut()) {
            peer.marks.suspended = suspended;
            peer.marks.key_revoked = revoked;
        }
        if suspension_changes {
            self.report(Event::SuspensionChanged { device, suspended })?;
        }
        if revocation_changes {
            self.report(Event::KeyRevocationChanged { device, revoked })?;
            if revoked {
                self.end_transfers(Some(device), EndReason::PeerKeyRevoked);
            }
        }
        Ok(true)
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
        bitmap_marks_of(self.areas.marks_in_force, line_index)
    }

    // ---------------------------------------------------------------------------------------
    // Line packets (format 9.13).

    /// Takes the line packet `content` from the session of slot `slot`.
    fn take_line(&mut self, slot: usize, device: KeyReference, content: &LinePacketContent<'_>) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_LINE, location);
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let (suite, _) = self.group_crypto()?;
        let lengths = suite.lengths();
        // Its line is in the group state of its number in the epoch of its key (format 9.13).
        if content.group_state_number != held.group_state_number || self.peer_epoch(slot) != Some(held.state_epoch) {
            return Err(discard(Rule::GroupStateNumber, SECTION_LINE, here!()));
        }
        let named = &content.named_line;
        let line = &named.line;
        if line.check_permissions(Some(held.line_count)).is_err() {
            return Err(discard(Rule::Malformed, SECTION_LINE, here!()));
        }
        let (line_index, line_was_held) = self
            .peer_table
            .get(slot)
            .and_then(|entry| entry.peer.as_ref())
            .map(|peer| (peer.line_index, peer.line_held))
            .ok_or_else(|| internal(here!()))?;
        // The first line of a device in the group state held gives its place there: after a later
        // group state is taken, the same device may stand at another index (format 7.4, 9.13).
        let their_index = line.proof.line_index;
        if self.reference(label::KEY_REFERENCE, line.line.member_key)? != device
            || (line_was_held && their_index != line_index)
        {
            return Err(discard(Rule::LineNotHeld, SECTION_LINE, here!()));
        }
        if !self.leads_to_root(line)? {
            return Err(discard(Rule::InclusionProof, c"format 6.2", here!()));
        }
        let is_host = their_index == held.host;
        // A device that was bootstrapped takes the line of the host before it has one of its own.
        let place_link = if self.is_bootstrapped() {
            PeerLink { is_host, may_send_to: false, may_receive_from: false }
        } else {
            let (own, _) = self.own_line_facts()?;
            PeerLink {
                is_host,
                may_send_to: held.is_host() || own.line.line.permissions.contains(their_index),
                may_receive_from: is_host || line.line.permissions.contains(held.own_index),
            }
        };
        let mut written = [0; LONGEST_SALTED_NAME];
        let mut writer = SliceWriter::new(&mut written);
        named.name.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        let name_length = writer.written();
        let name_hash =
            self.reference(label::DISPLAY_NAME, written.get(..name_length).ok_or_else(|| internal(here!()))?)?;
        if line.line.display_name_hash.get(..lengths.hash) != Some(name_hash.as_bytes()) {
            return Err(discard(Rule::Malformed, c"format 6.3", here!()));
        }
        if !line_was_held {
            // While the group state certificate revokes the key of the sender, its place is all that its
            // line gives: the name is not taken, as no later packet of it is (format 6.7).
            let (_, key_revoked) = self.certificate_marks(their_index);
            let more_events = if key_revoked { 0 } else { DISPLAY_NAME_EVENTS };
            if !self.take_place(slot, their_index, place_link, more_events)? {
                self.step(SECTION_LINE, here!());
                return Ok(());
            }
            if key_revoked {
                return Err(discard(Rule::KeyRevoked, SECTION_CERTIFICATE, here!()));
            }
        }
        let name = named.name.name.0;
        let bytes = peer_bytes(self.areas.peer_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        bytes.display_name.get_mut(..name.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(name);
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        peer.display_name = Some(name.len());
        peer.line_held = true;
        if !line_was_held {
            // The own line packet sent before may have come while the other device held an
            // earlier group state, which discarded it: it goes once more.
            if peer.lines_sent > 0 && peer.lines_sent.saturating_add(peer.lines_owed) < MOST_LINE_PACKETS {
                peer.lines_owed = peer.lines_owed.saturating_add(1);
            }
            let event_slot = self
                .events
                .next_slot(self.event_table)
                .ok_or_else(|| Failure::new(Status::Capacity, SECTION_LIMITS, here!()))?;
            let [name] =
                lay_in_event_place(self.areas.event_payloads, event_slot, [name]).ok_or_else(|| internal(here!()))?;
            self.report(Event::PeerDisplayName { device, name })?;
        }
        Ok(())
    }

    /// Takes line `index` of the group state held, which gives `link`, as the place of the device
    /// of slot `slot`, with the marks the certificate held gives that line, and reports what
    /// changes, with room for `more_events` events the caller reports after (format 7.2, 9.13).
    /// A line that lets the two exchange no packets ends their pipe, and the device is forgotten
    /// with its session (format 7.2, 7.5). Gives whether the pipe goes on.
    pub(super) fn take_place(
        &mut self,
        slot: usize,
        index: u16,
        link: PeerLink,
        more_events: usize,
    ) -> Result<bool, Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_LINE, location);
        if !link.lets_packets_pass() {
            self.forget_unlinked_peer(slot);
            return Ok(false);
        }
        let peer = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).ok_or_else(|| internal(here!()))?;
        let (device, held_marks) = (peer.device, peer.marks);
        let (suspended, key_revoked) = self.certificate_marks(index);
        let marks = PeerMarks { suspended, key_revoked, key_copied: held_marks.key_copied };
        let changes = usize::from(marks.suspended != held_marks.suspended)
            .saturating_add(usize::from(marks.key_revoked != held_marks.key_revoked));
        if self.events.room(self.event_table) < changes.saturating_add(more_events) {
            return Err(Discard::new(Rule::Capacity, SECTION_TABLES, here!()).of(device).into());
        }
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        peer.line_index = index;
        peer.link = link;
        peer.place_unknown = false;
        peer.marks = marks;
        if marks.suspended != held_marks.suspended {
            self.report(Event::SuspensionChanged { device, suspended: marks.suspended })?;
        }
        if marks.key_revoked != held_marks.key_revoked {
            self.report(Event::KeyRevocationChanged { device, revoked: marks.key_revoked })?;
        }
        Ok(true)
    }

    // ---------------------------------------------------------------------------------------
    // Packets to send (format 9.2, 9.11, 9.13).

    /// Writes the next packet the core owes into the area of messages lent: a state request to the
    /// host; at the host, the certificate packets and then the group state update packets owed;
    /// then the own line packets owed, to the host at once and to any other device once the core
    /// holds a group state certificate in this session and the line of that device in the group
    /// state held (format 9.6, 9.7, 9.11, 9.13): the packet gives a display name, and a device the
    /// new group state may have removed gets none.
    pub(super) fn write_next_packet(&mut self) -> Result<Option<Lending>, Failure> {
        // A device no group state names yet has no packet to send (format 9.4, 9.13).
        let Some(held) = self.group.filter(|held| !names_no_own_line(held)) else { return Ok(None) };
        let (suite, crypto) = self.group_crypto()?;
        if self.state_request_owed
            && !self.missing_updates.withholds_state_request()
            && !held.is_host()
            && let Some(slot) = self.sending_slot(|peer| peer.link.is_host)
        {
            let content =
                PacketContent::StateRequest(StateRequestPacketContent { group_state_number: held.group_state_number });
            let address = self.latest_address(slot);
            let (device, sealed) = self.seal_for(slot, |keys, out| seal_into(crypto, suite, keys, &content, out))?;
            // Owed until it is sent: a key that seals no further packet leaves it to the next session.
            if sealed.is_some() {
                self.state_request_owed = false;
            }
            return Ok(self.sent_or_renewed(sealed, device, address, SECTION_STATE_REQUEST)?.map(Lending::whole));
        }
        if held.is_host()
            && let Some(sent) = self.write_certificate_packet()?
        {
            return Ok(Some(Lending::whole(sent)));
        }
        if held.is_host()
            && let Some(sent) = self.write_update_packet()?
        {
            return Ok(Some(sent));
        }
        if held.is_host()
            && let Some(sent) = self.write_evidence_packet()?
        {
            return Ok(Some(Lending::whole(sent)));
        }
        let ready = self.sends_to_any_member();
        let wanted = |peer: &Peer| {
            peer.lines_owed > 0
                && held.own_name
                // The packet is of the group state of its number in the epoch of its key (format 9.13).
                && peer.epoch == held.state_epoch
                && (peer.link.is_host || (ready && !peer.place_unknown))
        };
        let Some(slot) = self.sending_slot(wanted) else {
            return Ok(self.write_next_transfer_packet()?.map(Lending::whole));
        };
        let internal = |location| Failure::new(Status::Internal, SECTION_LINE, location);
        let address = self.latest_address(slot);
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        let device = peer.device;
        let keys = peer.pipe.keys.as_mut().ok_or_else(|| internal(here!()))?;
        // The line is read from its record while the packet is written into the area of messages
        // lent: two areas of the core, borrowed apart.
        let own_line = self
            .group_records
            .own_line
            .and_then(|length| self.areas.own_line.get(..length))
            .ok_or_else(|| internal(here!()))?;
        let record = decode_own_line(own_line, &self.config).map_err(|_| internal(here!()))?;
        // Line packets are sent only once the core holds its own display name.
        let (line, name) = (record.line, record.name.ok_or_else(|| internal(here!()))?);
        let content = PacketContent::Line(LinePacketContent {
            group_state_number: held.group_state_number,
            named_line: NamedLine { line: line.line, name },
        });
        let sealed = seal_into(crypto, suite, keys, &content, self.areas.message_out).map_err(|_| internal(here!()))?;
        if sealed.is_some()
            && let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut())
        {
            peer.lines_owed = peer.lines_owed.saturating_sub(1);
            peer.lines_sent = peer.lines_sent.saturating_add(1);
        }
        Ok(self.sent_or_renewed(sealed, device, address, SECTION_LINE)?.map(Lending::whole))
    }

    /// The device of slot `slot` and what `seal` gives with the keys of its pipe and the area of
    /// messages lent.
    pub(super) fn seal_for(
        &mut self,
        slot: usize,
        seal: impl FnOnce(&mut PipeKeys, &mut [u8]) -> Result<Option<usize>, CryptoError>,
    ) -> Result<(KeyReference, Option<usize>), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_SEQUENCE, location);
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        let device = peer.device;
        let keys = peer.pipe.keys.as_mut().ok_or_else(|| internal(here!()))?;
        let sealed = seal(keys, self.areas.message_out).map_err(|_| internal(here!()))?;
        Ok((device, sealed))
    }

    /// The packet of `length` bytes sealed for `device` at `address`; or, if the key may seal no
    /// further packet (`None`), the own session ends and a new one begins, which brings new keys,
    /// and nothing is sent (format 9.2).
    pub(super) fn sent_or_renewed(
        &mut self,
        length: Option<usize>,
        device: KeyReference,
        address: TransportAddress,
        section: &'static core::ffi::CStr,
    ) -> Result<Option<(Destination, usize)>, Failure> {
        let Some(length) = length else {
            // The new session ends the one whose key this is, once nothing can fail; without room
            // for its record nothing changes, and the packet waits. A device whose session was under
            // the largest boot count stops instead, and a stopped core has nothing to send (format
            // 13.2; `api.md` 3.3).
            self.step(SECTION_SEQUENCE, here!());
            match self.begin_session() {
                Err(failure) if failure.status != Status::Stopped => return Err(failure),
                _ => return Ok(None),
            }
        };
        self.step(section, here!());
        Ok(Some((Destination::Device { device, address }, length)))
    }

    /// The first slot with the keys of a pipe, whose key the group state certificate does not
    /// revoke, that `wanted` picks.
    pub(super) fn sending_slot(&self, wanted: impl Fn(&Peer) -> bool) -> Option<usize> {
        self.peer_table.iter().position(|entry| {
            entry.peer.as_ref().is_some_and(|peer| peer.pipe.keys.is_some() && !peer.marks.key_revoked && wanted(peer))
        })
    }
}

/// Gives `open` the key and nonce of the packet of `sequence_number` under `keys` in `suite`, and
/// erases them.
fn with_key_and_nonce<T>(
    crypto: &dyn crate::crypto::SuiteCrypto,
    suite: crate::codec::CipherSuite,
    keys: &PacketKeys,
    sequence_number: u64,
    open: impl FnOnce(&dyn crate::crypto::SuiteCrypto, &[u8], &[u8]) -> Result<T, CryptoError>,
) -> Result<T, Failure> {
    let internal = |location| Failure::new(Status::Internal, SECTION_FAILED, location);
    let lengths = suite.lengths();
    let mut record_key = Zeroizing::new([0; MAX_KEY_LENGTH]);
    let mut nonce = Zeroizing::new([0; MAX_NONCE_LENGTH]);
    let record_key = record_key.get_mut(..lengths.aead_key).ok_or_else(|| internal(here!()))?;
    let nonce = nonce.get_mut(..lengths.aead_nonce).ok_or_else(|| internal(here!()))?;
    key_and_nonce(crypto, keys, sequence_number, record_key, nonce).map_err(|_| internal(here!()))?;
    open(crypto, record_key, nonce).map_err(|_| internal(here!()))
}

/// Opens `sealed` in place with `key` and `nonce`; `false` if the tag does not match, and then
/// `sealed` is as it came.
fn open_whole(
    crypto: &dyn crate::crypto::SuiteCrypto,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: &mut [u8],
) -> Result<bool, CryptoError> {
    match crypto.aead_open(key, nonce, aad, sealed) {
        Ok(()) => Ok(true),
        Err(CryptoError::Open) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Opens the packet of `sequence_number`, whose header is `aad`, in place under `keys`; `false` if the
/// tag does not match, and then `sealed` is as it came.
pub(super) fn open_sealed(
    crypto: &dyn crate::crypto::SuiteCrypto,
    suite: crate::codec::CipherSuite,
    keys: &PacketKeys,
    sequence_number: u64,
    aad: &[u8],
    sealed: &mut [u8],
) -> Result<bool, Failure> {
    with_key_and_nonce(crypto, suite, keys, sequence_number, |crypto, key, nonce| {
        open_whole(crypto, key, nonce, aad, sealed)
    })
}

/// Seals `content` under the sending key of `keys` into `out` and gives the length of the packet;
/// `None` if the key may seal no further packet, and then `out` holds nothing of it (format 9.2).
pub(super) fn seal_into(
    crypto: &dyn crate::crypto::SuiteCrypto,
    suite: crate::codec::CipherSuite,
    keys: &mut PipeKeys,
    content: &PacketContent<'_>,
    out: &mut [u8],
) -> Result<Option<usize>, CryptoError> {
    seal_written(crypto, suite, keys, |writer| content.encode(suite, writer), out)
}

/// [`seal_into`] with the content that `write` writes, its kind first.
pub(super) fn seal_written(
    crypto: &dyn crate::crypto::SuiteCrypto,
    suite: crate::codec::CipherSuite,
    keys: &mut PipeKeys,
    write: impl FnOnce(&mut SliceWriter<'_>) -> Result<(), crate::codec::EncodeError>,
    out: &mut [u8],
) -> Result<Option<usize>, CryptoError> {
    let lengths = suite.lengths();
    let (header_area, rest) = out.split_at_mut_checked(PACKET_HEADER_LENGTH).ok_or(CryptoError::Length)?;
    let mut writer = SliceWriter::new(rest);
    write(&mut writer).map_err(|_| CryptoError::Length)?;
    let sealed_length = writer.written().checked_add(lengths.aead_tag).ok_or(CryptoError::Length)?;
    let sealed = rest.get_mut(..sealed_length).ok_or(CryptoError::Length)?;
    let begun = begin_packet(crypto, suite, keys, sealed_length, header_area, |crypto, key, nonce, header| {
        crypto.aead_seal(key, nonce, header, sealed)
    })?;
    if begun.is_none() {
        sealed.fill(0);
        return Ok(None);
    }
    Ok(Some(PACKET_HEADER_LENGTH.checked_add(sealed_length).ok_or(CryptoError::Length)?))
}

/// Takes the next sequence number of the sending key of `keys` for a packet of `sealed_length`
/// sealed bytes, writes its header into `header_area`, and gives `seal` the key, the nonce and the
/// header; `None` if the key may seal no further packet (format 9.2).
fn begin_packet<T>(
    crypto: &dyn crate::crypto::SuiteCrypto,
    suite: crate::codec::CipherSuite,
    keys: &mut PipeKeys,
    sealed_length: usize,
    header_area: &mut [u8],
    seal: impl FnOnce(&dyn crate::crypto::SuiteCrypto, &[u8], &[u8], &[u8]) -> Result<T, CryptoError>,
) -> Result<Option<T>, CryptoError> {
    let lengths = suite.lengths();
    let sequence_number = match keys.sealed.take(sealed_length) {
        Ok(sequence_number) => sequence_number,
        // No sender seals a packet longer than any of its suite (format 9.2, 9.10).
        Err(SealLimit::PacketLength) => return Err(CryptoError::Length),
        Err(SealLimit::SequenceNumber | SealLimit::SealedBlocks) => return Ok(None),
    };
    let header =
        PacketHeader { minor_version: OWN_MINOR_VERSION, key_pointer: *keys.send.key_pointer(), sequence_number };
    let header_bytes = header.to_bytes();
    header_area.copy_from_slice(&header_bytes);
    let mut record_key = Zeroizing::new([0; MAX_KEY_LENGTH]);
    let mut nonce = Zeroizing::new([0; MAX_NONCE_LENGTH]);
    let record_key = record_key.get_mut(..lengths.aead_key).ok_or(CryptoError::Length)?;
    let nonce = nonce.get_mut(..lengths.aead_nonce).ok_or(CryptoError::Length)?;
    key_and_nonce(crypto, &keys.send, sequence_number, record_key, nonce)?;
    seal(crypto, record_key, nonce, &header_bytes).map(Some)
}

/// A packet that is sealed as its parts are lent: its header is written, and the content without
/// what is still to be put into it.
#[derive(Debug)]
pub(super) struct PacketSealing {
    /// Bytes of its header.
    pub(super) header: usize,
    /// Bytes of the header and of the content written.
    pub(super) written: usize,
    /// Bytes of its tag.
    pub(super) tag_length: usize,
    /// Its sealing, of which nothing is done yet.
    pub(super) stream: AeadStream,
}

/// Begins the packet with the content that `write` writes into `out`, its kind first, and with
/// `more` bytes that are put into the content as the packet is lent: its whole length and its
/// sealing; `None` if the key may seal no further packet (format 9.2).
pub(super) fn begin_sealing(
    crypto: &dyn crate::crypto::SuiteCrypto,
    suite: crate::codec::CipherSuite,
    keys: &mut PipeKeys,
    write: impl FnOnce(&mut SliceWriter<'_>) -> Result<(), crate::codec::EncodeError>,
    more: usize,
    out: &mut [u8],
) -> Result<Option<(usize, PacketSealing)>, CryptoError> {
    let tag_length = suite.lengths().aead_tag;
    let (header_area, rest) = out.split_at_mut_checked(PACKET_HEADER_LENGTH).ok_or(CryptoError::Length)?;
    let mut writer = SliceWriter::new(rest);
    write(&mut writer).map_err(|_| CryptoError::Length)?;
    let content = writer.written();
    let sealed_length = [more, tag_length].into_iter().try_fold(content, usize::checked_add);
    let sealed_length = sealed_length.ok_or(CryptoError::Length)?;
    let begun = begin_packet(crypto, suite, keys, sealed_length, header_area, |crypto, key, nonce, header| {
        crypto.aead_stream(key, nonce, header)
    })?;
    let Some(stream) = begun else {
        rest.get_mut(..content).ok_or(CryptoError::Length)?.fill(0);
        return Ok(None);
    };
    let length = PACKET_HEADER_LENGTH.checked_add(sealed_length).ok_or(CryptoError::Length)?;
    let written = PACKET_HEADER_LENGTH.checked_add(content).ok_or(CryptoError::Length)?;
    Ok(Some((length, PacketSealing { header: PACKET_HEADER_LENGTH, written, tag_length, stream })))
}

/// Events the first group state certificate of a session reports for the readiness it brings.
const READINESS_EVENTS: usize = 1;

/// What `certificate` says of line `line_index`.
fn marks_of(certificate: &GroupStateCertificate<'_>, line_index: u16) -> Marks {
    Marks { suspended: certificate.suspended.contains(line_index), revoked: certificate.revoked.contains(line_index) }
}
