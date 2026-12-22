// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group member takes a later group state (format 6.7, 7.4, 9.5, 9.7, 9.11, 9.13; `api.md` 5.2;
//! goal 3).
//!
//! A group state is offered with the line of its host and the receiver's own line: in a group state
//! update packet from the host, with the names of the group and of the device and the host's group
//! state certificate. The core checks the offer as format 7.4 says, then writes the records of the
//! group state and of its lines as the next generation (see [`super::group`]) and acts on the new
//! group state only once they are confirmed. Then it holds the new group state as after its start:
//! its transfers end with `CPB_TRANSFER_END_GROUP_STATE_CHANGED`, it holds no group state
//! certificate until it takes one in this session, and no suspension or key revocation. The host
//! is the one the host's line names; every other device gets its place anew once its line in the
//! new group state comes, in a line packet or an announcement, and until then the pipe with it
//! carries only line packets; a line that lets the two exchange nothing ends the pipe. The core
//! sends its own line again. It reports `CPB_EVENT_GROUP_STATE_ACCEPTED`, then
//! `CPB_EVENT_READY` if the offer brought the certificate (format 9.5).
//!
//! A group state of a later epoch comes with the owner key updates that lead to it. The core
//! follows them from the Group it holds and keeps the Group they reach as a candidate until the
//! whole offer passes (format 13.3); it then moves into that epoch with the group state: its
//! session ends and a new one begins (format 7.1, 7.4).
//!
//! While one group state is being written, the core takes no other: it discards the offer with
//! `CPB_CHECK_CAPACITY`, and the host gives it again when asked.

use zeroize::Zeroize;

use super::Core;
use super::epoch::SESSION_RECORDS;
use super::events::{Event, PayloadPlace, lay_in_event_place};
use super::failure::{Failure, SECTION_LIMITS, here};
use super::group::{
    self, AcceptedCertificate, GroupRecords, HeldGroup, encode_group_state_record_with, encode_host_line_record,
    encode_own_line_record, with_header,
};
use super::host::{KeyIndex, LONGEST_PATH, LinePath, decode_full_group_state, named_line_at, proven_line_at};
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::names::{RecordKind, Role, Rule, StopReason};
use super::packets::{CertificateHeld, seal_written};
use super::peers::PeerLink;
use super::receive::{Discard, Refusal};
use super::session::Announcing;
use super::store::StoreContent;
use super::transfers::EndReason;
use super::transmit::Destination;
use crate::codec::{
    AnyMessage, Element, GroupState, GroupStateUpdatePacketContent, HostLine, KeyAbsenceProof, List,
    MAX_ABSENCE_NEIGHBORS, MAX_DISPLAY_NAME_LENGTH, OwnerKeyUpdate, ProvenLine, SaltedName, SliceWriter,
    StateRequestPacketContent, label, split_signature,
};
use crate::crypto::{Signer, SuiteCrypto};
use crate::signed::verify_signed;
use crate::status::Status;
use crate::tree::{leaf_hash, proves_inclusion};

/// The section of the state request packet.
const SECTION_STATE_REQUEST: &core::ffi::CStr = c"format 9.11";
/// The section of the `HostLine` and its checks.
const SECTION_HOST_LINE: &core::ffi::CStr = c"format 7.4";
/// The section of the group state update packet.
const SECTION_UPDATE: &core::ffi::CStr = c"format 9.7";
/// The section of the records and their confirmation.
const SECTION_STORE: &core::ffi::CStr = c"api 5.2";
/// The section of the parts this version of the library does not take yet.
const SECTION_LATER: &core::ffi::CStr = c"api 7.4";

/// The records of a group state and its lines, written together.
const GENERATION_RECORDS: u8 = 3;
/// Events the commit of a new group state reports at once: its acceptance. The transfers it ends
/// are reported as the table of events has room.
const ACCEPTANCE_EVENTS: usize = 1;

/// Events the commit reports when it ends the session with the largest boot count: the acceptance
/// and `CPB_EVENT_STOPPED`.
const LAST_ACCEPTANCE_EVENTS: usize = 2;

/// The display names a group state gives: the own one and the group's (format 7.4).
const HELD_NAMES: usize = 2;

/// The records a removal writes: `CPB_RECORD_REMOVED`.
const REMOVAL_RECORDS: usize = 1;

/// A proof of absence at either end of the key tree has one neighbor (format 6.8).
const ONE_NEIGHBOR: usize = 1;

/// A group state whose records are being written: they are in the areas of the next generation,
/// and the group state certificate that came with it in the area of the next certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PendingState {
    /// The epoch of the group state: the one held, or a later one its owner key updates reach.
    pub(super) epoch: u16,
    /// The number of the group state.
    pub(super) group_state_number: u32,
    /// The generation of its records.
    pub(super) generation: u32,
    /// Its records not yet confirmed.
    pub(super) unconfirmed: u8,
    /// The length of the group state certificate that came with it, if one did.
    pub(super) certificate: Option<usize>,
    /// The device of the session it came from: the host.
    pub(super) from: KeyReference,
    /// It is the group state held, written again with the names that came for it (format 9.7):
    /// taking it changes nothing else.
    pub(super) names_only: bool,
}

/// A removal of the device whose record is being written: the core acts on it once the record is
/// stored (`api.md` 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PendingRemoval {
    /// The number of the group state that removes the device.
    pub(super) group_state_number: u32,
    /// Whether its record is written.
    pub(super) stored: bool,
}

/// What an offered group state is to the group state the core holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Offer {
    /// An earlier one: the core takes nothing from the offer.
    Earlier,
    /// The one it holds.
    Same,
    /// A later one that names the device.
    Later,
    /// A later one that does not name the device, with the proof that its key is absent.
    Removed,
}

/// The parts of an offer of a group state (format 7.4, 9.7).
pub(super) struct Offered<'o, 'a> {
    /// The owner key updates from the receiver's epoch to that of the group state.
    pub(super) owner_key_updates: &'o List<'a, OwnerKeyUpdate<'a>>,
    /// The group state.
    pub(super) group_state: &'o GroupState<'a>,
    /// The line of its host.
    pub(super) host_line: &'o ProvenLine<'a>,
    /// The receiver's line, if the group state names it.
    pub(super) own_line: Option<&'o ProvenLine<'a>>,
    /// The proof that the receiver's key is absent, beside no line.
    pub(super) own_absence: &'o KeyAbsenceProof<'a>,
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // The checks of an offer (format 7.4).

    /// Follows the owner key updates of the offer, writes its group state as the record of the next
    /// generation, with `group_name`, and checks its owner signature over the Group reached and its
    /// number against the group state held (format 7.4, checks 1 to 3). The record stays in its
    /// area for the core to write it if it takes the offer, as the Group reached does.
    fn check_offered_state(
        &mut self,
        offered: &Offered<'_, '_>,
        group_name: Option<&SaltedName<'_>>,
    ) -> Result<(Offer, usize), Rule> {
        let held = self.group.ok_or(Rule::None)?;
        self.follow_all(offered.owner_key_updates)?;
        let (suite, crypto) = self.group_crypto().map_err(|_| Rule::None)?;
        if offered.group_state.group != self.reached_group().map_err(|_| Rule::None)? {
            return Err(Rule::Epoch);
        }
        let generation = held.generation.checked_add(1).ok_or(Rule::Capacity)?;
        let length = encode_group_state_record_with(
            suite,
            generation,
            group_name,
            &|sink| offered.group_state.write(suite, sink),
            self.areas.next_group_state,
        )
        .map_err(|_| Rule::Capacity)?;
        let record = self.areas.next_group_state.get(..length).ok_or(Rule::None)?;
        let message = group::decode_group_state(record, &self.config).map_err(|_| Rule::Malformed)?.message;
        let (to_be_signed, signature) =
            split_signature(message, suite.lengths().owner_signature).map_err(|_| Rule::Malformed)?;
        let group = offered.group_state.group;
        if verify_signed(crypto, Signer::Owner, group.owner_key, &group, to_be_signed, signature).is_err() {
            return Err(Rule::Signature);
        }
        let number = offered.group_state.group_state_number;
        // Group states are ordered by epoch, then by number (format 5): any of a later epoch is later
        // than every one of an earlier epoch.
        let offer = match (group.epoch, number).cmp(&(held.state_epoch, held.group_state_number)) {
            core::cmp::Ordering::Less => Offer::Earlier,
            core::cmp::Ordering::Greater if offered.own_line.is_none() => Offer::Removed,
            core::cmp::Ordering::Greater => Offer::Later,
            core::cmp::Ordering::Equal => {
                // One number, one group state: another under the number held conflicts (goal 2).
                let hash = self.reference(label::GROUP_STATE, to_be_signed).map_err(|_| Rule::None)?;
                if held.group_state_hash.get(..suite.lengths().hash) != Some(hash.as_bytes()) {
                    return Err(Rule::ConflictingGroupState);
                }
                Offer::Same
            }
        };
        Ok((offer, length))
    }

    /// Checks the lines of an offer against its group state (format 7.4, checks 4 and 5): the host's
    /// line at `host` leading to the root, and the own line with the device's key leading to the
    /// root, or the proof that the device's key is absent. A group state that names the device as
    /// host is not taken from an offer (format 7.4).
    fn check_offered_lines(&self, offered: &Offered<'_, '_>) -> Result<(), Rule> {
        let (_, crypto) = self.group_crypto().map_err(|_| Rule::None)?;
        let state = offered.group_state;
        if offered.host_line.proof.line_index != state.host {
            return Err(Rule::Host);
        }
        if !group::proven_line_leads_to_root(crypto, offered.host_line, state).map_err(|_| Rule::None)? {
            return Err(Rule::InclusionProof);
        }
        let own_public = self.device_public_key().ok_or(Rule::None)?;
        if let Some(own) = offered.own_line {
            if own.line.member_key != own_public {
                return Err(Rule::LineNotHeld);
            }
            if own.proof.line_index == state.host {
                return Err(Rule::Host);
            }
            if !group::proven_line_leads_to_root(crypto, own, state).map_err(|_| Rule::None)? {
                return Err(Rule::InclusionProof);
            }
        } else {
            let own = self.device_reference().ok_or(Rule::None)?;
            if !proves_absence(crypto, offered.own_absence, own.as_bytes(), state).map_err(|_| Rule::None)? {
                return Err(Rule::AbsenceProof);
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // The group state update packet (format 9.7).

    /// Takes the group state update packet `content` from the session of the host `device`.
    pub(super) fn take_update(
        &mut self,
        device: KeyReference,
        content: &GroupStateUpdatePacketContent<'_>,
    ) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        let held = self.group.ok_or_else(|| Failure::new(Status::Internal, SECTION_UPDATE, here!()))?;
        if content.group_state_number != held.group_state_number {
            return Err(discard(Rule::GroupStateNumber, SECTION_UPDATE, here!()));
        }
        // One change of the group held is written at a time.
        if self.changes_group() {
            return Err(discard(Rule::Capacity, SECTION_STORE, here!()));
        }
        let own_line = content
            .own_line
            .iter()
            .next()
            .transpose()
            .map_err(|_| discard(Rule::Malformed, SECTION_UPDATE, here!()))?;
        let offered = Offered {
            owner_key_updates: &content.owner_key_updates,
            group_state: &content.group_state,
            host_line: &content.host_line,
            own_line: own_line.as_ref().map(|named| &named.line),
            own_absence: &content.own_absence,
        };
        let checked = self.check_offered_state(&offered, Some(&content.group_name)).and_then(|(offer, length)| {
            self.check_offered_lines(&offered)?;
            Ok((offer, length))
        });
        let (offer, state_length) = match checked {
            Ok(checked) => checked,
            Err(rule) => {
                self.drop_next_generation();
                return Err(discard(rule, SECTION_HOST_LINE, here!()));
            }
        };
        let names = self.update_names_match(content, own_line.as_ref());
        let certificate = names.and_then(|()| self.check_update_certificate(content));
        if let Err(rule) = certificate {
            self.drop_next_generation();
            return Err(discard(rule, SECTION_UPDATE, here!()));
        }
        match offer {
            Offer::Earlier => {
                self.drop_next_generation();
                Err(discard(Rule::GroupStateNumber, SECTION_UPDATE, here!()))
            }
            Offer::Removed => self.take_removal(content.group_state.group_state_number, Some(device)),
            Offer::Same if held.names => {
                // The certificate that came with the group state held is taken; nothing else is.
                self.areas.erase_next_generation();
                self.take_update_certificate(device)
            }
            // The group state held, taken from a HostLine without names: the packet brings them,
            // written as the next generation of the same group state.
            Offer::Same | Offer::Later => {
                let own = own_line.ok_or_else(|| Failure::new(Status::Internal, SECTION_UPDATE, here!()))?;
                let certificate = self.next_certificate_length;
                self.write_offered_lines(&own.line, Some(&own.name), &content.host_line, state_length)
                    .map_err(|rule| discard(rule, SECTION_STORE, here!()))?;
                let pending = self
                    .pending_state
                    .as_mut()
                    .ok_or_else(|| Failure::new(Status::Internal, SECTION_UPDATE, here!()))?;
                pending.certificate = certificate;
                pending.from = device;
                pending.names_only = offer == Offer::Same;
                self.step(SECTION_UPDATE, here!());
                Ok(())
            }
        }
    }

    /// Takes a `HostLine` (format 7.4): checked as for a group state update packet, without names
    /// and without a certificate, from anyone. A later group state that names the device is
    /// written as the next generation and taken once written; the core then asks the host for its
    /// names and its certificate (format 9.11).
    pub(super) fn take_host_line(&mut self, message: &HostLine<'_>) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location));
        let held = self.group.ok_or_else(|| Failure::new(Status::Internal, SECTION_HOST_LINE, here!()))?;
        // A device takes the group state it hosts only from the tool (format 7.4): whether it names
        // this device as host is told by the key of its host's line, as line indexes differ from
        // one group state to another. A host that the offered group state no longer names goes on
        // as format 11 says, which this version of the library does not do yet.
        if held.is_host() {
            let names_it = self.device_public_key() == Some(message.host_line.line.member_key);
            let rule = if names_it { Rule::Host } else { Rule::None };
            return Err(discard(rule, SECTION_LATER, here!()));
        }
        if self.changes_group() {
            return Err(discard(Rule::Capacity, SECTION_STORE, here!()));
        }
        let own_line = message
            .own_line
            .iter()
            .next()
            .transpose()
            .map_err(|_| discard(Rule::Malformed, SECTION_HOST_LINE, here!()))?;
        let offered = Offered {
            owner_key_updates: &message.owner_key_updates,
            group_state: &message.group_state,
            host_line: &message.host_line,
            own_line: own_line.as_ref(),
            own_absence: &message.own_absence,
        };
        let checked = self.check_offered_state(&offered, None).and_then(|(offer, length)| {
            self.check_offered_lines(&offered)?;
            Ok((offer, length))
        });
        let refused = |core: &mut Self, rule, location| {
            core.drop_next_generation();
            Err(discard(rule, SECTION_HOST_LINE, location))
        };
        match checked {
            Err(rule) => refused(self, rule, here!()),
            // A group state not later than the one held changes nothing.
            Ok((Offer::Earlier | Offer::Same, _)) => refused(self, Rule::GroupStateNumber, here!()),
            Ok((Offer::Removed, _)) => self.take_removal(message.group_state.group_state_number, None),
            Ok((Offer::Later, state_length)) => {
                let own = own_line.ok_or_else(|| Failure::new(Status::Internal, SECTION_HOST_LINE, here!()))?;
                self.write_offered_lines(&own, None, &message.host_line, state_length)
                    .map_err(|rule| discard(rule, SECTION_STORE, here!()))?;
                self.step(SECTION_HOST_LINE, here!());
                Ok(())
            }
        }
    }

    /// Takes the removal of the device by the later group state numbered `number`, whose proof of
    /// absence was checked, from the session of `device` or from anyone: the core stores
    /// `CPB_RECORD_REMOVED` and, once it is written, reports `CPB_EVENT_STOPPED` with
    /// `CPB_STOP_REMOVED` and takes no further step in the group (format 7.4, 7.6, 9.7; `api.md`
    /// 5.2, 7.4). It keeps no record of that group state: the removal is all it holds of it.
    fn take_removal(&mut self, number: u32, device: Option<KeyReference>) -> Result<(), Refusal> {
        self.drop_next_generation();
        if !self.store.has_room(self.store_table, REMOVAL_RECORDS) {
            let discard = Discard::new(Rule::Capacity, SECTION_STORE, here!());
            return Err(Refusal::Discard(match device {
                Some(device) => discard.of(device),
                None => discard,
            }));
        }
        self.queue_record(StoreContent::Removed { group_state_number: number })?;
        self.pending_removal = Some(PendingRemoval { group_state_number: number, stored: false });
        self.step(SECTION_HOST_LINE, here!());
        Ok(())
    }

    /// Takes the confirmation of the record of the removal by the group state numbered `number`: a
    /// record written makes the core stop at the next chance; one that failed drops the removal,
    /// which the host shows again (format 7.6).
    pub(super) fn removal_record_stored(&mut self, number: u32, written: bool) {
        let Some(pending) = self.pending_removal.as_mut().filter(|pending| pending.group_state_number == number) else {
            return;
        };
        if written {
            pending.stored = true;
        } else {
            self.pending_removal = None;
        }
    }

    /// Stops the core after a removal whose record is written, once the table of events has room
    /// for `CPB_EVENT_STOPPED`.
    pub(super) fn advance_removal(&mut self) -> Result<(), Failure> {
        if !self.pending_removal.is_some_and(|pending| pending.stored) || !self.events.has_room(self.event_table) {
            return Ok(());
        }
        self.pending_removal = None;
        self.stop(StopReason::Removed)
    }

    /// Host: takes the state request `request` from the session of `device` in slot `slot`: it
    /// owes that session a group state update packet from the number named to the group state it
    /// hosts, also when the two are the same (format 9.7, 9.11). That group state names the device:
    /// the host holds sessions only of the devices it names (format 7.2).
    pub(super) fn take_state_request(
        &mut self,
        slot: usize,
        device: KeyReference,
        request: StateRequestPacketContent,
    ) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        let held = self.group.ok_or_else(|| Failure::new(Status::Internal, SECTION_STATE_REQUEST, here!()))?;
        // A member holds no group state of this epoch later than the host's.
        if request.group_state_number > held.group_state_number {
            return Err(discard(Rule::GroupStateNumber, SECTION_STATE_REQUEST, here!()));
        }
        // A core its group state names host that holds no full group state to host has nothing to
        // answer from: in this version of the library that state comes only with its records.
        if self.hosted_key_index().is_none() {
            return Err(discard(Rule::None, SECTION_LATER, here!()));
        }
        let peer = self
            .peer_table
            .get_mut(slot)
            .and_then(|entry| entry.peer.as_mut())
            .ok_or_else(|| Failure::new(Status::Internal, SECTION_STATE_REQUEST, here!()))?;
        peer.update_owed = Some(request.group_state_number);
        Ok(())
    }

    /// Host: writes the next group state update packet owed, from the group state it hosts, with
    /// its latest group state certificate whose record is confirmed, into the area of messages lent
    /// (format 9.7).
    pub(super) fn write_update_packet(&mut self) -> Result<Option<(Destination, usize)>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let (Some(held), Some(hosted)) = (self.group, self.hosted) else { return Ok(None) };
        let Some(issued) = hosted.issued.filter(|issued| issued.stored) else { return Ok(None) };
        let Some(slot) = self.sending_slot(|peer| peer.update_owed.is_some()) else { return Ok(None) };
        let (suite, crypto) = self.group_crypto()?;
        let address = self.latest_address(slot);
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        let group_state_number = peer.update_owed.ok_or_else(|| internal(here!()))?;
        let device = peer.device;
        let keys = peer.pipe.keys.as_mut().ok_or_else(|| internal(here!()))?;
        // The group state, its lines and the certificate are read from their areas while the
        // packet is written into the area of messages lent: areas of the core, borrowed apart.
        let full_record = self.areas.full_group_state.get(..hosted.record_length).ok_or_else(|| internal(here!()))?;
        let (_, full, _) = decode_full_group_state(full_record, &self.config).map_err(|_| internal(here!()))?;
        let index = KeyIndex::new(self.areas.hosted_keys, suite.lengths().hash, held.line_count)
            .ok_or_else(|| internal(here!()))?;
        let certificate_record =
            self.areas.issued_certificate.get(..issued.record_length).ok_or_else(|| internal(here!()))?;
        let certificate_message = certificate_record.get(with_header(0)..).ok_or_else(|| internal(here!()))?;
        let Ok(AnyMessage::GroupStateCertificate(certificate)) = AnyMessage::decode(certificate_message, suite) else {
            return Err(internal(here!()));
        };
        let mut host_path: LinePath = [0; LONGEST_PATH];
        let mut own_path: LinePath = [0; LONGEST_PATH];
        let host_line = proven_line_at(crypto, &full, held.host, &mut host_path)?;
        // The host holds a session of no device that the group state hosted does not name.
        let own_index = index.find(device.as_bytes()).map_err(|_| internal(here!()))?;
        let own_line = named_line_at(crypto, &full, own_index, &mut own_path)?;
        let content = GroupStateUpdatePacketContent {
            group_state_number,
            // Within one epoch the list is empty (format 9.7).
            owner_key_updates: List::empty(suite),
            group_state: full.group_state,
            group_name: full.display_names.group_name,
            host_line,
            own_line: List::empty(suite),
            own_absence: KeyAbsenceProof { neighbors: List::empty(suite) },
            group_state_certificate: certificate,
        };
        let sealed = seal_written(
            crypto,
            suite,
            keys,
            |writer| content.encode_with_own_line(Some(&own_line), suite, writer),
            self.areas.message_out,
        )
        .map_err(|_| internal(here!()))?;
        if sealed.is_some()
            && let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut())
        {
            peer.update_owed = None;
            // The evidence about the keys its certificate revokes follows (format 9.14).
            peer.evidence_from = Some(0);
        }
        self.sent_or_renewed(sealed, device, address, SECTION_UPDATE)
    }

    /// Whether the names of `content` hash to the hashes of its group state and of the own line
    /// (format 9.7).
    fn update_names_match(
        &self,
        content: &GroupStateUpdatePacketContent<'_>,
        own_line: Option<&crate::codec::NamedLine<'_>>,
    ) -> Result<(), Rule> {
        let (_, crypto) = self.group_crypto().map_err(|_| Rule::None)?;
        let state = &content.group_state;
        let group_matches = names_hash_to(crypto, label::GROUP_NAME, &content.group_name, state.group_name_hash)?;
        let own_matches = match own_line {
            Some(own) => names_hash_to(crypto, label::DISPLAY_NAME, &own.name, own.line.line.display_name_hash)?,
            None => true,
        };
        if group_matches && own_matches { Ok(()) } else { Err(Rule::Malformed) }
    }

    /// Checks the group state certificate of `content`: of its group state and the host of it,
    /// signed with the key of the host's line (format 6.7, 9.7). It is written into the area of
    /// the next certificate meanwhile.
    fn check_update_certificate(&mut self, content: &GroupStateUpdatePacketContent<'_>) -> Result<(), Rule> {
        let (suite, crypto) = self.group_crypto().map_err(|_| Rule::None)?;
        let certificate = &content.group_state_certificate;
        let state = &content.group_state;
        self.next_certificate_length = None;
        if certificate.group != state.group || certificate.group_state_number != state.group_state_number {
            return Err(Rule::GroupStateNumber);
        }
        if certificate.host != state.host {
            return Err(Rule::Host);
        }
        let mut writer = SliceWriter::new(self.areas.next_certificate);
        certificate.write(suite, &mut writer).map_err(|_| Rule::Capacity)?;
        let length = writer.written();
        let message = self.areas.next_certificate.get(..length).ok_or(Rule::None)?;
        let (to_be_signed, signature) =
            split_signature(message, suite.lengths().device_signature).map_err(|_| Rule::Malformed)?;
        let host_key = content.host_line.line.member_key;
        if verify_signed(crypto, Signer::Device, host_key, &certificate.group, to_be_signed, signature).is_err() {
            self.areas.next_certificate.zeroize();
            return Err(Rule::Signature);
        }
        self.next_certificate_length = Some(length);
        Ok(())
    }

    /// Takes the group state certificate of an update packet of the group state held, as format
    /// 6.7 says; one it does not take is neither an error nor a second acceptance (format 9.7).
    fn take_update_certificate(&mut self, device: KeyReference) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let length = self.next_certificate_length.take().ok_or_else(|| internal(here!()))?;
        let result = self.take_next_certificate(device, length);
        self.areas.next_certificate.zeroize();
        match result {
            Err(Refusal::Discard(discard)) if discard.rule() == Rule::GroupStateNumber => {
                self.step(SECTION_UPDATE, here!());
                Ok(())
            }
            other => other,
        }
    }

    // ---------------------------------------------------------------------------------------
    // Writing and committing the next generation.

    /// Writes the records of the own line `own` with `own_name` and of the host's line `host` of the
    /// next generation beside the record of its group state of `state_length` bytes, and queues the
    /// three, the group state last.
    fn write_offered_lines(
        &mut self,
        own: &ProvenLine<'_>,
        own_name: Option<&SaltedName<'_>>,
        host: &ProvenLine<'_>,
        state_length: usize,
    ) -> Result<(), Rule> {
        let held = self.group.ok_or(Rule::None)?;
        let suite = held.suite;
        let offered = self.areas.next_group_state.get(..state_length).ok_or(Rule::None)?;
        let offered = group::decode_group_state(offered, &self.config).map_err(|_| Rule::None)?;
        let (epoch, group_state_number) = (offered.state.group.epoch, offered.state.group_state_number);
        let generation = held.generation.checked_add(1).ok_or(Rule::Capacity)?;
        if !self.store.has_room(self.store_table, usize::from(GENERATION_RECORDS)) {
            self.drop_next_generation();
            return Err(Rule::Capacity);
        }
        let written =
            encode_own_line_record(suite, generation, own, own_name, self.areas.next_own_line).and_then(|own_length| {
                let host_length = encode_host_line_record(suite, generation, host, self.areas.next_host_line)?;
                Ok((own_length, host_length))
            });
        let Ok((own_length, host_length)) = written else {
            self.drop_next_generation();
            return Err(Rule::Capacity);
        };
        self.group_records.next_group_state = Some(state_length);
        self.group_records.next_own_line = Some(own_length);
        self.group_records.next_host_line = Some(host_length);
        for kind in [RecordKind::OwnLine, RecordKind::HostLine, RecordKind::GroupState] {
            self.queue_record(StoreContent::Generation { kind, generation }).map_err(|_| Rule::Capacity)?;
        }
        self.pending_state = Some(PendingState {
            epoch,
            group_state_number,
            generation,
            unconfirmed: GENERATION_RECORDS,
            certificate: None,
            from: KeyReference::NONE,
            names_only: false,
        });
        Ok(())
    }

    /// The record index under which the next generation is written.
    pub(super) const fn next_index(&self) -> u32 {
        if self.held_index == group::NEXT_INDEX { super::records::ONLY_INDEX } else { group::NEXT_INDEX }
    }

    /// The display names of the group state the core holds: its own and the group's, each empty
    /// while the core holds none (format 7.4); lent for `CPB_EVENT_GROUP_STATE_ACCEPTED`.
    #[must_use]
    pub fn held_names(&self) -> (&[u8], &[u8]) {
        let own = self
            .group_records
            .own_line
            .and_then(|length| self.areas.own_line.get(..length))
            .and_then(|record| group::decode_own_line(record, &self.config).ok())
            .and_then(|record| record.name)
            .map_or(&[][..], |name| name.name.0);
        let group_name = self
            .group_records
            .group_state
            .and_then(|length| self.areas.group_state.get(..length))
            .and_then(|record| group::decode_group_state(record, &self.config).ok())
            .and_then(|record| record.group_name)
            .map_or(&[][..], |name| name.name.0);
        (own, group_name)
    }

    /// Lays the display names of the group state the core holds in the place of the next event,
    /// which lends them as they are now (`CPB_EVENT_GROUP_STATE_ACCEPTED`).
    pub(super) fn lay_held_names(&mut self) -> Result<[PayloadPlace; HELD_NAMES], Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_STORE, location);
        let mut names = [[0_u8; MAX_DISPLAY_NAME_LENGTH]; HELD_NAMES];
        let mut lengths = [0_usize; HELD_NAMES];
        let (own, group_name) = self.held_names();
        for ((copy, length), name) in names.iter_mut().zip(lengths.iter_mut()).zip([own, group_name]) {
            copy.get_mut(..name.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(name);
            *length = name.len();
        }
        let event_slot = self
            .events
            .next_slot(self.event_table)
            .ok_or_else(|| Failure::new(Status::Capacity, SECTION_LIMITS, here!()))?;
        let [own, group_name] = names;
        let [own_length, group_length] = lengths;
        lay_in_event_place(
            self.areas.event_payloads,
            event_slot,
            [own.get(..own_length).unwrap_or(&[]), group_name.get(..group_length).unwrap_or(&[])],
        )
        .ok_or_else(|| internal(here!()))
    }

    /// A message named the group state `number` of the epoch `epoch`, later than the one held: it is
    /// asked of the host (format 9.11), unless it is the one whose records are being written.
    pub(super) fn owe_state_request(&mut self, epoch: u16, number: u32) {
        let being_written =
            self.pending_state.is_some_and(|pending| (pending.epoch, pending.group_state_number) >= (epoch, number));
        if !being_written {
            self.state_request_owed = true;
        }
    }

    /// Takes the confirmation of the record of the next generation `generation`: once all are
    /// written, the group state is taken at the next chance; a record that failed drops it.
    pub(super) fn generation_record_stored(&mut self, generation: u32, written: bool) {
        let Some(pending) = self.pending_state.as_mut().filter(|pending| pending.generation == generation) else {
            return;
        };
        if written {
            pending.unconfirmed = pending.unconfirmed.saturating_sub(1);
        } else {
            // The records of the group state held stay whole under their index; the offer comes
            // again when the core asks for it.
            self.pending_state = None;
            self.drop_next_generation();
        }
    }

    /// Erases the records of the next generation, the certificate that came with them and the Group
    /// that the owner key updates before them reached.
    fn drop_next_generation(&mut self) {
        self.store.unqueue(self.store_table, |content| matches!(content, StoreContent::Generation { .. }));
        self.areas.erase_next_generation();
        self.areas.next_certificate.zeroize();
        self.next_certificate_length = None;
        self.group_records.next_group_state = None;
        self.group_records.next_own_line = None;
        self.group_records.next_host_line = None;
        self.drop_next_group();
    }

    /// Takes the group state whose records are all written, once the table of events has room
    /// for what it reports; one of a later epoch also waits for room for the record of the new
    /// session.
    pub(super) fn advance_group_state(&mut self) -> Result<(), Failure> {
        let Some(pending) = self.pending_state.filter(|pending| pending.unconfirmed == 0) else {
            return Ok(());
        };
        let later_epoch = self.group.is_some_and(|held| held.epoch != pending.epoch);
        if self.events.room(self.event_table) < self.commit_events(pending)?
            || (later_epoch && !self.store.has_room(self.store_table, SESSION_RECORDS))
        {
            return Ok(());
        }
        self.commit_group_state(pending)
    }

    /// The events the commit of `pending` reports at once, and of the group state certificate that
    /// came with it, so that nothing changes without room for them; at most as many as the table
    /// of events holds.
    fn commit_events(&self, pending: PendingState) -> Result<usize, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        if pending.epoch != held.epoch {
            // The certificate that came is taken in no session of the epoch before (format 7.4); the
            // largest boot count has no session after it (format 13.2).
            let last_session = self.boot_count.checked_add(1).is_none();
            let events = if last_session { LAST_ACCEPTANCE_EVENTS } else { ACCEPTANCE_EVENTS };
            return Ok(events.min(self.event_table.len()));
        }
        let acceptance = if pending.names_only { 0 } else { ACCEPTANCE_EVENTS };
        let certificate = pending
            .certificate
            .and_then(|length| self.areas.next_certificate.get(..length))
            .map(|message| AnyMessage::decode(message, held.suite));
        let Some(Ok(AnyMessage::GroupStateCertificate(certificate))) = certificate else {
            // None came, or one that is refused when it is taken: it reports nothing.
            return Ok(acceptance.min(self.event_table.len()));
        };
        let events = if pending.names_only {
            // The group state held, with its names: the certificate reports as the core stands.
            self.certificate_events(&certificate, held.own_index)
        } else {
            let own = self
                .group_records
                .next_own_line
                .and_then(|length| self.areas.next_own_line.get(..length))
                .ok_or_else(|| internal(here!()))?;
            let own = group::decode_own_line(own, &self.config).map_err(|_| internal(here!()))?.line.line;
            Self::new_certificate_events(&certificate, own.proof.line_index)
        };
        Ok(acceptance.saturating_add(events).min(self.event_table.len()))
    }

    /// Holds the next generation as the group state held (format 7.4, 9.5, 9.7, 9.13).
    fn commit_group_state(&mut self, pending: PendingState) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let key = self.device_key.ok_or_else(|| internal(here!()))?;
        let before = self.group;
        let later_epoch = before.is_some_and(|before| before.epoch != pending.epoch);
        self.pending_state = None;
        if later_epoch {
            self.take_next_group();
        }
        self.areas.swap_generations();
        self.group_records.swap_generations();
        self.held_index = self.next_index();
        let lengths = self.group_records;
        let areas = &self.areas;
        let records = GroupRecords {
            group: lengths.group.and_then(|length| areas.group.get(..length)),
            group_state: lengths.group_state.and_then(|length| areas.group_state.get(..length)),
            own_line: lengths.own_line.and_then(|length| areas.own_line.get(..length)),
            host_line: lengths.host_line.and_then(|length| areas.host_line.get(..length)),
            certificate_number: None,
        };
        let public = areas.device_public.get(..key.suite.lengths().device_key).ok_or_else(|| internal(here!()))?;
        // Checked when the offer was taken; read again as the records the core now holds.
        let mut held = group::take_group(&records, &self.config, key.suite, public)
            .map_err(|_| internal(here!()))?
            .ok_or_else(|| internal(here!()))?;
        if pending.names_only {
            // The same group state: the certificate accepted for it still is.
            held.certificate = before.and_then(|before| before.certificate);
        }
        self.areas.erase_next_generation();
        self.group_records.next_group_state = None;
        self.group_records.next_own_line = None;
        self.group_records.next_host_line = None;
        self.group = Some(held);
        if !pending.names_only {
            // As after its start: no group state certificate in this session (format 9.5), and a
            // new group state starts with no suspensions and no key revocations (goal 9). The
            // acceptance reports that change of what the core shows; each certificate after it
            // reports the marks it sets (format 6.7).
            self.certificate = CertificateHeld::default();
            self.areas.certificate.zeroize();
            // The number of a certificate taken while the records were written is of the group state
            // before: none is held to write any more.
            self.store.unqueue(self.store_table, |content| *content == StoreContent::CertificateNumber);
            self.end_transfers(None, EndReason::GroupStateChanged);
            self.restart_transfer_numbers();
            if later_epoch {
                return self.enter_epoch(pending, held);
            }
            self.report_acceptance(held)?;
            self.place_peers_anew()?;
            // The line in the new group state goes to every device beside the session announcement
            // made, the same bytes (format 7.5): each device that stays in the group takes it and
            // answers with its own. The offer is of the epoch held, so the session goes on. So does
            // every device this group state makes a group member, whatever it was before: a host
            // made its announcement without a line. These records are of a group member only: the
            // host of a group state holds the full group state.
            if let Some(session) = self.session.as_mut()
                && matches!(session.announcing, Announcing::Made { .. })
            {
                session.announcing = Announcing::Made { queued: true };
            }
        }
        for entry in self.peer_table.iter_mut() {
            let Some(peer) = entry.peer.as_mut() else { continue };
            // The own line goes again on every pipe, once the core holds its name and the line of
            // the other device, unless that is the host (format 9.13).
            peer.lines_sent = 0;
            peer.lines_owed = u8::from(peer.pipe.keys.is_some());
        }
        // A group state taken without names asks the host for them, with its certificate (format
        // 7.4, 9.11).
        self.state_request_owed = !held.names;
        if let Some(length) = pending.certificate {
            self.next_certificate_length = None;
            let taken = self.take_next_certificate(pending.from, length);
            self.areas.next_certificate.zeroize();
            if let Err(Refusal::Failure(failure)) = taken {
                return Err(failure);
            }
        }
        self.step(SECTION_UPDATE, here!());
        Ok(())
    }

    /// Reports `CPB_EVENT_GROUP_STATE_ACCEPTED` of `held`.
    fn report_acceptance(&mut self, held: HeldGroup) -> Result<(), Failure> {
        let role = if held.is_host() { Role::Host } else { Role::Member };
        let [own_name, group_name] = self.lay_held_names()?;
        self.report(Event::GroupStateAccepted {
            epoch: held.epoch,
            group_state_number: held.group_state_number,
            role,
            own_name,
            group_name,
        })
    }

    /// Goes on in the later epoch of the group state `held`, just taken from `pending`: every session
    /// known was of the epoch before, and a new session begins (format 7.1, 7.4). The group state
    /// certificate that came with the group state is the first of it (format 6.7): its number is
    /// kept, and the session begun takes it again from the host, which makes the core ready.
    fn enter_epoch(&mut self, pending: PendingState, mut held: HeldGroup) -> Result<(), Failure> {
        held.certificate = match pending.certificate {
            Some(length) => Some(self.next_certificate_accepted(length)?),
            None => None,
        };
        self.areas.next_certificate.zeroize();
        self.next_certificate_length = None;
        self.group = Some(held);
        self.report_acceptance(held)?;
        self.forget_peers();
        // A group state taken without names asks the host for them (format 7.4, 9.11).
        self.state_request_owed = !held.names;
        self.step(SECTION_UPDATE, here!());
        match self.begin_session() {
            Err(failure) if failure.status == Status::Stopped => return Ok(()),
            begun => begun?,
        }
        // The two records say nothing the core needs after a restart: the record of the group state
        // carries its Group, and the host gives its certificate again. No record of an earlier Group
        // is still to be polled: it was queued before those of this group state.
        if self.store.has_room(self.store_table, 1) {
            self.queue_record(StoreContent::Group)?;
        }
        if held.certificate.is_some() && self.store.has_room(self.store_table, 1) {
            self.queue_record(StoreContent::CertificateNumber)?;
        }
        Ok(())
    }

    /// The number and the hash of the group state certificate of `length` bytes in the area of the
    /// next certificate (format 6.7).
    fn next_certificate_accepted(&self, length: usize) -> Result<AcceptedCertificate, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let (suite, _) = self.group_crypto()?;
        let message = self.areas.next_certificate.get(..length).ok_or_else(|| internal(here!()))?;
        let Ok(AnyMessage::GroupStateCertificate(certificate)) = AnyMessage::decode(message, suite) else {
            return Err(internal(here!()));
        };
        let (to_be_signed, _) =
            split_signature(message, suite.lengths().device_signature).map_err(|_| internal(here!()))?;
        let reference = self.reference(label::GROUP_STATE_CERTIFICATE, to_be_signed)?;
        let mut hash = [0; MAX_HASH_LENGTH];
        hash.get_mut(..suite.lengths().hash).ok_or_else(|| internal(here!()))?.copy_from_slice(reference.as_bytes());
        Ok(AcceptedCertificate { host_number: certificate.host_number, hash })
    }

    /// After a new group state, the place of every other device in it is decided anew (format
    /// 7.2, 9.13): the host of the new group state by the host's line held, every other device
    /// once its line in the new group state is taken. Until then the pipe with it carries only
    /// line packets. Every suspension and key revocation ends with the group state that held it
    /// (goal 9); a key kept as copied stays refused (format 7.3).
    fn place_peers_anew(&mut self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let host_reference = self.held_host_reference()?;
        let (own, _) = self.own_line_facts()?;
        let link_to_host = PeerLink {
            is_host: true,
            may_send_to: own.line.line.permissions.contains(held.host),
            may_receive_from: true,
        };
        for slot in 0..self.peer_table.len() {
            let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) else { continue };
            peer.marks.suspended = false;
            peer.marks.key_revoked = false;
            peer.line_held = false;
            if peer.device == host_reference {
                peer.line_index = held.host;
                peer.link = link_to_host;
                peer.place_unknown = false;
            } else {
                peer.link = PeerLink::default();
                peer.place_unknown = true;
            }
        }
        Ok(())
    }

    /// Takes the group state certificate of `length` bytes in the area of the next certificate,
    /// which came from the session of the host `device`, as format 6.7 says.
    fn take_next_certificate(&mut self, device: KeyReference, length: usize) -> Result<(), Refusal> {
        // The area is lent out while the certificate in it is taken, as a message being received is.
        let area = core::mem::take(&mut self.areas.next_certificate);
        let result = match area.get(..length) {
            Some(message) => self.take_certificate(device, message),
            None => Err(Failure::new(Status::Internal, SECTION_UPDATE, here!()).into()),
        };
        self.areas.next_certificate = area;
        result
    }
}

/// Whether `name` hashes under `label` to `hash` (format 6.3).
fn names_hash_to(
    crypto: &dyn SuiteCrypto,
    label: crate::codec::Label,
    name: &SaltedName<'_>,
    hash: &[u8],
) -> Result<bool, Rule> {
    let suite = crypto.suite();
    let mut out = [0; MAX_HASH_LENGTH];
    group::reference(crypto, label, crate::codec::RefHashValue::Written(&|sink| name.write(suite, sink)), &mut out)
        .map_err(|_| Rule::None)?;
    Ok(out.get(..suite.lengths().hash) == Some(hash))
}

/// Whether `proof` shows that the key reference `key` is not a leaf of the key tree of `state`
/// (format 6.8): each neighbor leads to `key_root`, and the neighbors stand around `key` in one of
/// the three shapes: two leaves at positions i and i + 1 below and above it, the first leaf alone
/// above it, or the last leaf alone below it. The positions were checked when the message was read.
fn proves_absence(
    crypto: &dyn SuiteCrypto,
    proof: &KeyAbsenceProof<'_>,
    key: &[u8],
    state: &GroupState<'_>,
) -> Result<bool, crate::crypto::CryptoError> {
    let count = u64::from(state.line_count);
    let mut sides = [(0_u16, core::cmp::Ordering::Equal); MAX_ABSENCE_NEIGHBORS];
    let mut taken: usize = 0;
    for neighbor in &proof.neighbors {
        let Ok(neighbor) = neighbor else { return Ok(false) };
        let leaf = leaf_hash(crypto, neighbor.key)?;
        let position = neighbor.proof.line_index;
        if !proves_inclusion(crypto, &leaf, u64::from(position), count, neighbor.proof.path, state.key_root)? {
            return Ok(false);
        }
        let Some(side) = sides.get_mut(taken) else { return Ok(false) };
        *side = (position, neighbor.key.cmp(key));
        taken = taken.saturating_add(1);
    }
    let last = state.line_count.checked_sub(1);
    let below = core::cmp::Ordering::Less;
    let above = core::cmp::Ordering::Greater;
    Ok(match (taken, sides) {
        (MAX_ABSENCE_NEIGHBORS, [(low, low_side), (high, high_side)]) => {
            low.checked_add(1) == Some(high) && low_side == below && high_side == above
        }
        (ONE_NEIGHBOR, [(only, side), _]) => (only == 0 && side == above) || (Some(only) == last && side == below),
        _ => false,
    })
}
