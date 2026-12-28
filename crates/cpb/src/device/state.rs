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

use super::Core;
use super::approved::ApprovedChange;
use super::ending::Ending;
use super::events::{Event, PayloadPlace, lay_in_event_place};
use super::failure::{Failure, SECTION_LIMITS, here};
use super::group::{
    self, AcceptedCertificate, ApplicationDataHash, GroupRecords, HeldGroup, NO_HOST_NUMBER,
    encode_group_state_record_with, encode_host_line_record, encode_own_line_record, with_header,
};
use super::host::{KeyIndex, LONGEST_PATH, LinePath, decode_full_group_state, named_line_at, proven_line_at};
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::manage::{Change, Subject};
use super::names::{RecordKind, Role, Rule};
use super::packets::{begin_sealing, seal_written};
use super::peers::{MarksReported, PeerLink};
use super::receive::{Discard, Refusal};
use super::session::Announcing;
use super::store::{StoreContent, StoreQueue};
use super::take_certificate::certificate_length;
use super::transfers::EndReason;
use super::transmit::Lending;
use super::waiting::MissingUpdates;
use crate::codec::{
    AnyMessage, Counter, Element, GroupState, GroupStateUpdatePacketContent, HostLine, KeyAbsenceProof, List,
    MAX_ABSENCE_NEIGHBORS, MAX_DISPLAY_NAME_LENGTH, OwnerKeyUpdate, ProvenLine, SaltedName, SliceWriter,
    StateRequestPacketContent, label, split_signature,
};
use crate::crypto::{Signer, SuiteCrypto, suite_crypto};
use crate::signed::{verify_group_state, verify_signed};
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

/// How many records of a group state and its lines are written together.
pub(super) const GENERATION_RECORDS: usize = 3;
/// Events the commit of a new group state reports at once: its acceptance. The transfers it ends
/// are reported as the table of events has room.
const ACCEPTANCE_EVENTS: usize = 1;

/// The most records a group state that begins a new session asks to write once it is held: the boot count
/// of that session, the Group of a later epoch, and the number of the group state certificate that came with it.
pub(super) const EPOCH_RECORDS: usize = 3;

/// The display names a group state gives: the own one and the group's (format 7.4).
const HELD_NAMES: usize = 2;
/// What an event of a group state lends of it: the display names and the application data hash.
const LENT_OF_STATE: usize = HELD_NAMES + 1;

/// A proof of absence at either end of the key tree has one neighbor (format 6.8).
const ONE_NEIGHBOR: usize = 1;

/// The records of a next generation that the application has not written yet, in the order the core asks for
/// them: the group state last.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct RecordsLeft([Option<RecordKind>; GENERATION_RECORDS]);

impl RecordsLeft {
    /// All of them.
    pub(super) const ALL: Self =
        Self([Some(RecordKind::OwnLine), Some(RecordKind::HostLine), Some(RecordKind::GroupState)]);

    /// The kinds of those left.
    pub(super) fn kinds(self) -> impl Iterator<Item = RecordKind> {
        self.0.into_iter().flatten()
    }

    /// Whether every one is written.
    pub(super) fn is_empty(self) -> bool {
        self.kinds().next().is_none()
    }

    /// Notes that the one of `kind` is written.
    fn note_written(&mut self, kind: RecordKind) {
        for left in self.0.iter_mut().filter(|left| **left == Some(kind)) {
            *left = None;
        }
    }
}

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
    /// Its records not yet written.
    pub(super) left: RecordsLeft,
    /// The length of the group state certificate that came with it, if one did.
    pub(super) certificate: Option<usize>,
    /// The device of the session it came from: the host.
    pub(super) from: KeyReference,
    /// The host named a later group state or a later group state certificate meanwhile: once this one is held,
    /// the host is asked for it (format 9.6, 9.11).
    pub(super) ask_host_after: bool,
    /// It is the group state held, written again with the names that came for it (format 9.7):
    /// taking it changes nothing else.
    pub(super) names_only: bool,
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
        if offered.group_state.group() != self.reached_group().map_err(|_| Rule::None)? {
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
        let group = offered.group_state.group();
        if verify_group_state(crypto, offered.group_state, message).is_err() {
            return Err(Rule::Signature);
        }
        // A device that has the owner key of an epoch takes no group state of that epoch with another
        // (format 6.1; 7.4, check 2).
        let owner_key = self.epoch_owner_key(group.epoch).map_err(|_| Rule::None)?;
        if owner_key.is_some_and(|held| held != offered.group_state.owner_key()) {
            return Err(Rule::OwnerKey);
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
                let (to_be_signed, _) =
                    split_signature(message, suite.lengths().owner_signature).map_err(|_| Rule::Malformed)?;
                let hash = self.reference(label::GROUP_STATE, to_be_signed).map_err(|_| Rule::None)?;
                if held.group_state_hash.get(..suite.lengths().hash) != Some(hash.as_bytes()) {
                    self.report_conflict(held).map_err(|_| Rule::None)?;
                    return Err(Rule::ConflictingGroupState);
                }
                Offer::Same
            }
        };
        Ok((offer, length))
    }

    /// The owner key of `epoch`, if the device has it: the `owner_key` of the group state of that epoch
    /// that the group owner approved on it and it has not taken yet, or that it holds (format 6.1, 11.3).
    pub(super) fn epoch_owner_key(&self, epoch: u16) -> Result<Option<&[u8]>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let approves = |change: &Change| change.subject == Subject::GroupState && change.is_approved();
        if self.management.change.as_ref().is_some_and(approves)
            && let ApprovedChange::GroupState { full, .. } = self.approved_change()?
            && full.group_state.group().epoch == epoch
        {
            return Ok(Some(full.group_state.owner_key()));
        }
        if self.group.is_none_or(|held| held.state_epoch != epoch) {
            return Ok(None);
        }
        let length = self.group_records.group_state;
        let record = length.and_then(|length| self.areas.group_state.get(..length)).ok_or_else(|| internal(here!()))?;
        let state = group::decode_group_state(record, &self.config).map_err(|_| internal(here!()))?.state;
        Ok(Some(state.owner_key()))
    }

    /// Checks the lines of an offer against its group state (format 7.4, checks 4 and 5): the host's
    /// line at `host` leading to the root, that of the host of the group state held if both are of one
    /// epoch, and the own line with the device's key leading to the root, or the proof that the
    /// device's key is absent. A group state that names the device as host is not taken from an offer
    /// (format 7.4).
    fn check_offered_lines(&self, offered: &Offered<'_, '_>) -> Result<(), Rule> {
        let (_, crypto) = self.group_crypto().map_err(|_| Rule::None)?;
        let state = offered.group_state;
        if offered.host_line.proof.line_index != state.host {
            return Err(Rule::Host);
        }
        if !group::proven_line_leads_to_root(crypto, offered.host_line, state).map_err(|_| Rule::None)? {
            return Err(Rule::InclusionProof);
        }
        // An epoch has one host (format 6.1).
        let held = self.group.ok_or(Rule::None)?;
        let host_key = offered.host_line.line.member_key;
        if state.group().epoch == held.state_epoch && !self.is_host_key(host_key).map_err(|_| Rule::None)? {
            return Err(Rule::OtherHostInEpoch);
        }
        let own_public = self.device_public_key().ok_or(Rule::None)?;
        if host_key == own_public {
            return Err(Rule::Host);
        }
        if let Some(own) = offered.own_line {
            if own.line.member_key != own_public {
                return Err(Rule::LineNotHeld);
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

    /// Takes the group state update packet `content`, read from the whole `plaintext` of the packet, from the
    /// session of the host `device`.
    pub(super) fn take_update(
        &mut self,
        device: KeyReference,
        content: &GroupStateUpdatePacketContent<'_>,
        plaintext: &[u8],
    ) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        let held = self.group.ok_or_else(|| Failure::new(Status::Internal, SECTION_UPDATE, here!()))?;
        // A bootstrapped device has named none in a request: the host sends it the packet by itself (format 9.9).
        if content.group_state_number != held.group_state_number && !self.is_bootstrapped() {
            return Err(discard(Rule::GroupStateNumber, SECTION_UPDATE, here!()));
        }
        // Only the host of a group state sends it in this packet, with its own certificate (format 9.6,
        // 9.7): the host of the group state held speaks for no other host.
        if self.reference(label::KEY_REFERENCE, content.host_line.line.member_key)? != device {
            return Err(discard(Rule::Host, SECTION_UPDATE, here!()));
        }
        // One change of the group held is written at a time.
        if self.changes_group() {
            self.ask_later_for(&content.group_state);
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
        let certificate = match names.and_then(|()| self.check_update_certificate(content, plaintext)) {
            Ok(certificate) => certificate,
            Err(rule) => {
                self.drop_next_generation();
                return Err(discard(rule, SECTION_UPDATE, here!()));
            }
        };
        match offer {
            Offer::Earlier => {
                self.drop_next_generation();
                Err(discard(Rule::GroupStateNumber, SECTION_UPDATE, here!()))
            }
            Offer::Removed => self.take_removal(content.group_state.group_state_number, Some(device)),
            Offer::Same if held.names => {
                // The certificate that came with the group state held is taken; nothing else is.
                self.areas.erase_next_generation();
                self.take_update_certificate(device, certificate)
            }
            // The group state held, taken from a HostLine without names: the packet brings them,
            // written as the next generation of the same group state.
            Offer::Same | Offer::Later => {
                let own = own_line.ok_or_else(|| Failure::new(Status::Internal, SECTION_UPDATE, here!()))?;
                // A bootstrapped device takes the group state it was shown as its first one if that names it: it
                // becomes a group member (C.3, bootstrapped device).
                let names_only = offer == Offer::Same && !self.is_bootstrapped();
                self.write_offered_lines(&own.line, Some(&own.name), &content.host_line, state_length)
                    .map_err(|rule| discard(rule, SECTION_STORE, here!()))?;
                // That of the group state held, which came without names, is in turn already.
                if !names_only {
                    self.keep_next_certificate(certificate)?;
                }
                let pending = self
                    .pending_state
                    .as_mut()
                    .ok_or_else(|| Failure::new(Status::Internal, SECTION_UPDATE, here!()))?;
                pending.from = device;
                pending.names_only = names_only;
                pending.certificate = (!names_only).then_some(certificate.len());
                self.step(SECTION_UPDATE, here!());
                if names_only { self.take_update_certificate(device, certificate) } else { Ok(()) }
            }
        }
    }

    /// Takes a `HostLine` (format 7.4): checked as for a group state update packet, without names
    /// and without a certificate, from anyone. A later group state that names the device is
    /// written as the next generation and taken once written; the core then asks the host for its
    /// names and its certificate (format 9.11). A host that takes one stops being the host first
    /// ([`super::former_host`]).
    pub(super) fn take_host_line(&mut self, message: &HostLine<'_>) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location));
        if self.changes_group() {
            self.ask_later_for(&message.group_state);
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
            // A group state not later than the one held changes nothing (format 7.4, check 3).
            if matches!(offer, Offer::Earlier | Offer::Same) {
                return Err(Rule::GroupStateNumber);
            }
            self.check_offered_lines(&offered)?;
            Ok((offer, length))
        });
        match checked {
            Err(rule) => {
                self.drop_next_generation();
                Err(discard(rule, SECTION_HOST_LINE, here!()))
            }
            Ok((Offer::Removed, _)) => self.take_removal(message.group_state.group_state_number, None),
            Ok((_, state_length)) => {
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
        self.check_room_for_ending().map_err(|rule| {
            let discard = Discard::new(rule, SECTION_STORE, here!());
            device.map_or(discard, |device| discard.of(device))
        })?;
        self.begin_ending(Ending::Removed { group_state_number: number }, SECTION_HOST_LINE)
    }

    /// Host: takes the state request `request` from the session of `device` in slot `slot`: it
    /// owes that session a group state update packet from the number named to the group state it
    /// hosts, also when the two are the same (format 9.7, 9.11). That group state names the device:
    /// the host holds sessions only of the devices it names (format 7.2). The number may be above that of
    /// the host: a member that took an owner key update by itself still holds the group state of the epoch
    /// before that of its session (format 6.5).
    pub(super) fn take_state_request(
        &mut self,
        slot: usize,
        device: KeyReference,
        request: StateRequestPacketContent,
    ) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        // The group state hosted is of the epoch before that of the session: no owner key update leads back
        // to it (format 9.7).
        let held = self.group.ok_or_else(|| Failure::new(Status::Internal, SECTION_STATE_REQUEST, here!()))?;
        if self.peer_epoch(slot).is_none_or(|epoch| epoch > held.state_epoch) {
            return Err(discard(Rule::GroupStateNumber, SECTION_STATE_REQUEST, here!()));
        }
        // Without a group state certificate of its group state it has none to answer with (C.3).
        if !self.has_issued() {
            return Err(discard(Rule::None, SECTION_STATE_REQUEST, here!()));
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
    pub(super) fn write_update_packet(&mut self) -> Result<Option<Lending>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let (Some(held), Some(hosted)) = (self.group, self.hosted) else { return Ok(None) };
        let Some(issued) = hosted.issued else { return Ok(None) };
        let Some(slot) = self.sending_slot(|peer| peer.update_owed.is_some()) else { return Ok(None) };
        let epoch = self.peer_epoch(slot).ok_or_else(|| internal(here!()))?;
        let Some(links) = self.links_from(epoch)? else {
            return Ok(self.write_update_unavailable(slot)?.map(Lending::whole));
        };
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
        // An update is owed only to a device the group state hosted names: a device the host bootstrapped
        // has no line in it and is owed none before a group state names it.
        let own_index = index.find(device.as_bytes()).map_err(|_| internal(here!()))?;
        let own_line = named_line_at(crypto, &full, own_index, &mut own_path)?;
        let content = GroupStateUpdatePacketContent {
            group_state_number,
            // The updates that lead on from the epoch of the session go in as the packet is lent.
            owner_key_updates: List::empty(suite),
            group_state: full.group_state,
            group_name: full.display_names.group_name,
            host_line,
            own_line: List::empty(suite),
            own_absence: KeyAbsenceProof { neighbors: List::empty(suite) },
            group_state_certificate: certificate,
        };
        let write = |writer: &mut SliceWriter<'_>| content.encode_with_own_line(Some(&own_line), suite, writer);
        let out = &mut *self.areas.message_out;
        let (sealed, sealing) = if links.is_empty() {
            (seal_written(crypto, suite, keys, write, out).map_err(|_| internal(here!()))?, None)
        } else {
            begin_sealing(crypto, suite, keys, write, links.length, out).map_err(|_| internal(here!()))?.unzip()
        };
        if sealed.is_some()
            && let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut())
        {
            peer.update_owed = None;
            // The evidence about the keys its certificate revokes follows (format 9.14).
            peer.evidence_from = Some(0);
        }
        let chain = sealing.map(|sealing| self.put_links_in_packet(slot, sealing, links)).transpose()?;
        let sent = self.sent_or_renewed(sealed, device, address, SECTION_UPDATE)?;
        Ok(sent.map(|sent| Lending::with_chain(sent, chain)))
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
    /// signed with the key of the host's line (format 6.7, 9.7). Gives its message, the end of the
    /// `plaintext`: it is the last field, and nothing follows it (format 9.1).
    fn check_update_certificate<'p>(
        &self,
        content: &GroupStateUpdatePacketContent<'_>,
        plaintext: &'p [u8],
    ) -> Result<&'p [u8], Rule> {
        let (suite, crypto) = self.group_crypto().map_err(|_| Rule::None)?;
        let certificate = &content.group_state_certificate;
        let state = &content.group_state;
        if certificate.group != state.group() || certificate.group_state_number != state.group_state_number {
            return Err(Rule::GroupStateNumber);
        }
        if certificate.host != state.host {
            return Err(Rule::Host);
        }
        let mut counter = Counter::new();
        certificate.write(suite, &mut counter).map_err(|_| Rule::Capacity)?;
        if counter.total() > certificate_length(suite) {
            return Err(Rule::Capacity);
        }
        let start = plaintext.len().checked_sub(counter.total()).ok_or(Rule::None)?;
        let message = plaintext.get(start..).ok_or(Rule::None)?;
        let (to_be_signed, signature) =
            split_signature(message, suite.lengths().device_signature).map_err(|_| Rule::Malformed)?;
        let host_key = content.host_line.line.member_key;
        if verify_signed(crypto, Signer::Device, host_key, &certificate.group, to_be_signed, signature).is_err() {
            return Err(Rule::Signature);
        }
        Ok(message)
    }

    /// Takes the group state certificate of an update packet of the group state held, as format
    /// 6.7 says; one it does not take is neither an error nor a second acceptance (format 9.7).
    fn take_update_certificate(&mut self, device: KeyReference, message: &[u8]) -> Result<(), Refusal> {
        match self.take_certificate(device, message) {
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
        let (epoch, group_state_number) = (offered.state.group().epoch, offered.state.group_state_number);
        let generation = held.generation.checked_add(1).ok_or(Rule::Capacity)?;
        // A `HostLine` brings no display name (format 7.4), but the line of a device whose name stays
        // carries the hash of the name held: with it the device sends its line packets as soon as it
        // holds the group state certificate, whether or not the host's answer has come (format 9.13).
        let own_record = self
            .group_records
            .own_line
            .and_then(|length| self.areas.own_line.get(..length))
            .and_then(|record| group::decode_own_line(record, &self.config).ok());
        let own_name = match (own_name, own_record.and_then(|record| record.name)) {
            (None, Some(name)) => {
                let crypto = suite_crypto(suite).ok_or(Rule::None)?;
                names_hash_to(crypto, label::DISPLAY_NAME, &name, own.line.display_name_hash)?.then_some(name)
            }
            (own_name, _) => own_name.copied(),
        };
        if !StoreQueue::has_room(self.store_table, GENERATION_RECORDS) {
            self.drop_next_generation();
            return Err(Rule::Capacity);
        }
        let written = encode_own_line_record(suite, generation, own, own_name.as_ref(), self.areas.next_own_line)
            .and_then(|own_length| {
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
        for kind in RecordsLeft::ALL.kinds() {
            self.queue_record(StoreContent::Generation { kind, generation }).map_err(|_| Rule::Capacity)?;
        }
        self.next_records_wait = false;
        self.pending_state = Some(PendingState {
            epoch,
            group_state_number,
            generation,
            left: RecordsLeft::ALL,
            certificate: None,
            from: KeyReference::NONE,
            ask_host_after: false,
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
        // Of a group state from a `HostLine` they come together, from the host (format 7.4, 9.11).
        if self.group.is_none_or(|held| !held.names) {
            return (&[], &[]);
        }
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

    /// Lays the display names of the group state the core holds, its own and the group's, and the
    /// application data hash in the place of the next event, which lends them as they are now
    /// (`CPB_EVENT_GROUP_STATE_ACCEPTED`, `CPB_EVENT_EPOCH_CHANGED`,
    /// `CPB_EVENT_CONFLICTING_GROUP_STATE`). The names may be missing, the hash is in every group state.
    pub(super) fn lay_held_state(&mut self) -> Result<[PayloadPlace; LENT_OF_STATE], Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_STORE, location);
        let mut names = [[0_u8; MAX_DISPLAY_NAME_LENGTH]; HELD_NAMES];
        let mut lengths = [0_usize; HELD_NAMES];
        let (own, group_name) = self.held_names();
        for ((copy, length), name) in names.iter_mut().zip(lengths.iter_mut()).zip([own, group_name]) {
            copy.get_mut(..name.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(name);
            *length = name.len();
        }
        let application_data_hash = self.group.map_or(ApplicationDataHash::NONE, |held| held.application_data_hash);
        let event_slot = self
            .events
            .next_slot(self.event_table)
            .ok_or_else(|| Failure::new(Status::Capacity, SECTION_LIMITS, here!()))?;
        let [own, group_name] = names;
        let [own_length, group_length] = lengths;
        lay_in_event_place(
            self.areas.event_payloads,
            event_slot,
            [
                own.get(..own_length).unwrap_or(&[]),
                group_name.get(..group_length).unwrap_or(&[]),
                application_data_hash.as_bytes(),
            ],
        )
        .ok_or_else(|| internal(here!()))
    }

    /// A message named the group state `number` of the epoch `epoch`, later than the one held: it is
    /// asked of the host (format 9.11), unless it is the one whose records are being written. The core takes
    /// no other meanwhile: a later one is asked for once that one is held.
    pub(super) fn owe_state_request(&mut self, epoch: u16, number: u32) {
        match self.pending_state {
            None => self.state_request_owed = true,
            Some(pending) if (pending.epoch, pending.group_state_number) < (epoch, number) => {
                self.owe_state_request_after_next_state();
            }
            Some(_) => {}
        }
    }

    /// The host is asked for its latest group state and certificate once the group state whose records are
    /// being written is held.
    pub(super) const fn owe_state_request_after_next_state(&mut self) {
        if let Some(pending) = self.pending_state.as_mut() {
            pending.ask_host_after = true;
        }
    }

    /// A message brings the group state `number` of the epoch `epoch`, which the core does not take while it
    /// writes another: if it is later than that one, the host is asked for it afterwards.
    fn ask_later_for(&mut self, state: &GroupState<'_>) {
        if self.pending_state.is_some() {
            self.owe_state_request(state.group().epoch, state.group_state_number);
        }
    }

    /// Takes the confirmation of the record of `kind` of the next generation `generation`. Once all are
    /// written, the group state is taken at the next chance. One that failed is asked for again: the group
    /// state and its records stay in their areas, and those of the group state held whole under their index.
    pub(super) fn generation_record_stored(&mut self, kind: RecordKind, generation: u32, written: bool) {
        let left = match (self.pending_state.as_mut(), self.pending_epoch.as_mut()) {
            (Some(pending), _) if pending.generation == generation => &mut pending.left,
            (None, Some(pending)) => pending.member_records(),
            _ => return,
        };
        if left.is_empty() {
            return;
        }
        if !written {
            return self.wait_to_write_next_records();
        }
        left.note_written(kind);
        if left.is_empty() && self.pending_state.is_none() {
            self.hold_member_records();
        }
    }

    /// A record of the group state or of the Group being written failed: it is asked for again at the next
    /// `cpb_core_handle_timeout` or with the next session, and those that follow it with it (`api.md` 5.2).
    pub(super) fn wait_to_write_next_records(&mut self) {
        self.next_records_wait = true;
        StoreQueue::unqueue(self.store_table, |content| matches!(content, StoreContent::Generation { .. }));
    }

    /// Asks for the records of the next generation that failed, once none of them is being written.
    pub(super) fn ask_for_next_records(&mut self) -> Result<(), Failure> {
        let next = |held: HeldGroup| held.generation.saturating_add(1);
        let (left, generation) = match (self.pending_state, self.pending_epoch) {
            (Some(pending), _) => (pending.left, pending.generation),
            (None, Some(mut pending)) => (*pending.member_records(), self.group.map_or(0, next)),
            (None, None) => return Ok(()),
        };
        let is_next = |content: &StoreContent| matches!(content, StoreContent::Generation { .. });
        if self.next_records_wait
            || StoreQueue::holds(self.store_table, is_next)
            || !StoreQueue::has_room(self.store_table, left.kinds().count())
        {
            return Ok(());
        }
        for kind in left.kinds() {
            self.queue_record(StoreContent::Generation { kind, generation })?;
        }
        Ok(())
    }

    /// Erases the records of the next generation, the certificate that came with them and the Group
    /// that the owner key updates before them reached.
    pub(super) fn drop_next_generation(&mut self) {
        StoreQueue::unqueue(self.store_table, |content| matches!(content, StoreContent::Generation { .. }));
        self.areas.erase_next_generation();
        self.drop_next_certificate();
        self.group_records.next_group_state = None;
        self.group_records.next_own_line = None;
        self.group_records.next_host_line = None;
        self.drop_next_group();
    }

    /// Takes the group state whose records are all written, once the table of events has room
    /// for what it reports; one that begins a new session also waits for room for the records it
    /// asks to write.
    pub(super) fn advance_group_state(&mut self) -> Result<(), Failure> {
        let Some(pending) = self.pending_state.filter(|pending| pending.left.is_empty()) else {
            return Ok(());
        };
        let begins_session = self.begins_session(pending);
        let events = self.events_of_a_lost_host().saturating_add(self.commit_events(pending));
        if self.events.room(self.event_table) < events
            || (begins_session && !StoreQueue::has_room(self.store_table, EPOCH_RECORDS))
        {
            return Ok(());
        }
        self.stop_hosting()?;
        self.commit_group_state(pending)
    }

    /// The events the commit of `pending` reports at once. What the group state certificate that came with
    /// it changes is reported as the table of events has room.
    fn commit_events(&self, pending: PendingState) -> usize {
        if self.begins_session(pending) {
            // The largest boot count has no session after it (format 13.2).
            self.events_before_session()
        } else if pending.names_only {
            0
        } else {
            ACCEPTANCE_EVENTS
        }
    }

    /// Whether a new session begins with `pending`: with a group state of a later epoch, and with a later
    /// one of the epoch held after a pipe that a withdrawn permission ended (format 7.1).
    fn begins_session(&self, pending: PendingState) -> bool {
        self.group.is_some_and(|held| held.epoch != pending.epoch)
            || !pending.names_only && self.next_state_begins_session()
    }

    /// Holds the next generation as the group state held (format 7.4, 9.5, 9.7, 9.13).
    fn commit_group_state(&mut self, pending: PendingState) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let key = self.device_key.ok_or_else(|| internal(here!()))?;
        let before = self.group;
        let later_epoch = before.is_some_and(|before| before.epoch != pending.epoch);
        let begins_session = self.begins_session(pending);
        self.pending_state = None;
        if later_epoch {
            self.take_next_group();
            // A group copy is of the epoch before (format 11.5).
            self.drop_management();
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
        // The names of a group state are reported with it, or after it if they came later.
        let names_came = pending.names_only && before.is_some_and(|before| !before.names);
        self.names_to_report = names_came.then_some(held.group_state_number);
        if !pending.names_only {
            // A later group state: nothing it waited for is missing any more (format 9.8).
            self.missing_updates = MissingUpdates::None;
            // As after its start: no group state certificate in this session (format 9.5), and a
            // new group state starts with no suspensions and no key revocations (goal 9). The
            // acceptance reports that change of what the core shows; each certificate after it
            // reports the marks it sets (format 6.7).
            // The number of one taken while the records were written is of the group state before.
            self.forget_certificates();
            self.end_transfers(None, EndReason::GroupStateChanged);
            self.restart_transfer_numbers();
            self.go_on_as_member(held);
            if begins_session {
                return self.go_on_in_new_session(pending, held, later_epoch);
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
        // Not again when only the group's name was missing: the line packets of this group state go on.
        let had_own_name = pending.names_only && before.is_some_and(|before| before.own_name);
        for entry in self.peer_table.iter_mut().filter(|_| !had_own_name) {
            let Some(peer) = entry.peer.as_mut() else { continue };
            // The own line goes again on every pipe, once the core holds its name and the line of
            // the other device, unless that is the host (format 9.13).
            peer.lines_sent = 0;
            peer.lines_owed = u8::from(peer.pipe.keys.is_some());
        }
        // A group state taken without names asks the host for them, with its certificate (format
        // 7.4, 9.11).
        self.state_request_owed = !held.names || pending.ask_host_after;
        if let Some(length) = pending.certificate {
            let taken = self.take_next_certificate(pending.from, length);
            self.drop_next_certificate();
            if let Err(Refusal::Failure(failure)) = taken {
                return Err(failure);
            }
        }
        self.step(SECTION_UPDATE, here!());
        Ok(())
    }

    /// Reports `CPB_EVENT_GROUP_STATE_ACCEPTED` of `held`.
    pub(super) fn report_acceptance(&mut self, held: HeldGroup) -> Result<(), Failure> {
        let role = if held.is_host() { Role::Host } else { Role::Member };
        let [own_name, group_name, application_data_hash] = self.lay_held_state()?;
        self.report(Event::GroupStateAccepted {
            epoch: held.epoch,
            group_state_number: held.group_state_number,
            role,
            own_name,
            group_name,
            application_data_hash,
        })
    }

    /// Reports `CPB_EVENT_GROUP_DISPLAY_NAMES`, once the table of events has room, if the names of the group
    /// state held came after it (format 9.7).
    pub(super) fn report_group_names(&mut self) -> Result<(), Failure> {
        let Some(held) = self.group.filter(|held| self.names_to_report == Some(held.group_state_number)) else {
            return Ok(());
        };
        if !self.events.has_room(self.event_table) {
            return Ok(());
        }
        let role = self.state().role;
        let [own_name, group_name, application_data_hash] = self.lay_held_state()?;
        self.report(Event::GroupDisplayNames {
            epoch: held.state_epoch,
            group_state_number: held.group_state_number,
            role,
            own_name,
            group_name,
            application_data_hash,
        })?;
        self.names_to_report = None;
        Ok(())
    }

    /// Reports `CPB_EVENT_CONFLICTING_GROUP_STATE` of `held`: the owner key of its epoch signed another group
    /// state under its number (goal 2). Once for a group state held, so that a message given again and again
    /// fills no table; without room in the table of events the next such message reports it.
    fn report_conflict(&mut self, held: HeldGroup) -> Result<(), Failure> {
        let state = (held.state_epoch, held.group_state_number);
        if self.reported_conflict == Some(state) || !self.events.has_room(self.event_table) {
            return Ok(());
        }
        let role = self.state().role;
        let [own_name, group_name, application_data_hash] = self.lay_held_state()?;
        self.report(Event::ConflictingGroupState {
            epoch: held.state_epoch,
            group_state_number: held.group_state_number,
            role,
            own_name,
            group_name,
            application_data_hash,
        })?;
        self.reported_conflict = Some(state);
        Ok(())
    }

    /// Goes on in a new session with the group state `held`, just taken from `pending`: one of a
    /// `later_epoch`, as every session known was of the epoch before, or one after a pipe that a withdrawn
    /// permission ended, in which the sessions of the other devices stay (format 7.1, 7.4). The group state
    /// certificate that came with the group state is the first of it (format 6.7): its number is
    /// kept, and the session begun takes it again from the host, which makes the core ready.
    fn go_on_in_new_session(
        &mut self,
        pending: PendingState,
        held: HeldGroup,
        later_epoch: bool,
    ) -> Result<(), Failure> {
        let accepted = match pending.certificate {
            Some(length) => self.next_certificate_accepted(length)?,
            None => None,
        };
        self.drop_next_certificate();
        self.report_acceptance(held)?;
        if later_epoch {
            self.forget_peers();
        } else {
            self.place_peers_anew()?;
        }
        // A group state taken without names asks the host for them (format 7.4, 9.11).
        self.state_request_owed = !held.names;
        self.step(SECTION_UPDATE, here!());
        match self.begin_session() {
            Err(failure) if failure.status == Status::Stopped => return Ok(()),
            begun => begun?,
        }
        // The records say nothing the core needs after a restart: the record of the group state
        // carries its Group, and the host gives its certificate again. No record of an earlier Group
        // is still to be polled: it was queued before those of this group state.
        if later_epoch {
            self.queue_record(StoreContent::Group)?;
        }
        if let Some(accepted) = accepted {
            self.store_number_of(accepted)?;
        }
        Ok(())
    }

    /// The number and the hash of the group state certificate of `length` bytes in the area of the
    /// next certificate (format 6.7).
    pub(super) fn next_certificate_accepted(&self, length: usize) -> Result<Option<AcceptedCertificate>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_UPDATE, location);
        let (suite, _) = self.group_crypto()?;
        let message = self.areas.certificate.get(..length).ok_or_else(|| internal(here!()))?;
        let Ok(AnyMessage::GroupStateCertificate(certificate)) = AnyMessage::decode(message, suite) else {
            return Err(internal(here!()));
        };
        if certificate.host_number == NO_HOST_NUMBER {
            return Ok(None);
        }
        let (to_be_signed, _) =
            split_signature(message, suite.lengths().device_signature).map_err(|_| internal(here!()))?;
        let reference = self.reference(label::GROUP_STATE_CERTIFICATE, to_be_signed)?;
        let mut hash = [0; MAX_HASH_LENGTH];
        hash.get_mut(..suite.lengths().hash).ok_or_else(|| internal(here!()))?.copy_from_slice(reference.as_bytes());
        Ok(Some(AcceptedCertificate { host_number: certificate.host_number, hash }))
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
            peer.reported = MarksReported::default();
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
        self.answer_again_in_new_state();
        Ok(())
    }

    /// Takes the group state certificate of `length` bytes in the area of the next certificate,
    /// which came from the session of the host `device`, as format 6.7 says.
    fn take_next_certificate(&mut self, device: KeyReference, length: usize) -> Result<(), Refusal> {
        // The area is lent out while the certificate in it is taken, as a message being received is.
        let area = core::mem::take(&mut self.areas.certificate);
        let result = match area.get(..length) {
            Some(message) => self.take_certificate(device, message),
            None => Err(Failure::new(Status::Internal, SECTION_UPDATE, here!()).into()),
        };
        self.areas.certificate = area;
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
