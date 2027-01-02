// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The display names of a group state and the packets that bring them (format 6.3, 9.15).
//!
//! A display name is for people: no message, packet or transfer waits for one. A device sends its own name
//! after each line packet, the host those of the group and of a group member after each certificate packet.
//! Whichever device brings a name, the hash in the group state or in the line it belongs to decides.
//!
//! The names of the group and of the device stand in the records of the group state and of the own line. One
//! that comes later than its group state goes into the record that the core holds, which is written again in
//! its place: each of the two alone, so that a power loss between them leaves a whole set of records with one
//! name, and the other comes with the next certificate packet. The core holds a name once its record is
//! written.

use super::failure::{Failure, here};
use super::group::{self, HeldGroup, LONGEST_SALTED_NAME, decode_group_state, decode_own_line, reference};
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::names::{RecordKind, Rule};
use super::packets::seal_into;
use super::peers::{NameReport, Peer, peer_bytes};
use super::receive::{Discard, Refusal};
use super::store::{OwedRecord, StoreContent, StoreQueue};
use super::transmit::Destination;
use super::{Core, RecordLength};
use crate::codec::{
    DisplayNamePacketContent, Element, Label, NamedParty, Number, PacketContent, Reader, RefHashValue, SaltedName,
    SliceWriter, label,
};
use crate::crypto::SuiteCrypto;
use crate::status::Status;

/// The section of the display name packet.
const SECTION_DISPLAY_NAME: &core::ffi::CStr = c"format 9.15";

/// The records queued for one display name.
const NAME_RECORDS: usize = 1;

/// A failure that only a defect of the core brings.
const fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_DISPLAY_NAME, location)
}

/// `display_name_hash` of a line, its first Nh bytes.
pub(super) type NameHash = [u8; MAX_HASH_LENGTH];

/// The `display_name_hash` `hash` of a line, as the core keeps it.
pub(super) fn kept_name_hash(hash: &[u8]) -> Result<NameHash, Failure> {
    let mut kept = [0; MAX_HASH_LENGTH];
    kept.get_mut(..hash.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(hash);
    Ok(kept)
}

/// The display names owed to one session, each in a packet of its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct NamesOwed {
    /// The own one, after a line packet. It waits until the core holds it.
    pub(super) own: bool,
    /// Host: that of the group, after a certificate packet.
    pub(super) group: bool,
    /// Host: that of the device of the session, after a certificate packet.
    pub(super) receiver: bool,
}

impl NamesOwed {
    /// Whether the host owes one.
    const fn is_any_of_host(self) -> bool {
        self.group || self.receiver
    }
}

/// Which group state the records in the areas are of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecordsOf {
    epoch: u16,
    group_state_number: Number,
    generation: u32,
}

impl RecordsOf {
    /// Those of `held`.
    const fn new(held: &HeldGroup) -> Self {
        Self { epoch: held.state_epoch, group_state_number: held.group_state_number, generation: held.generation }
    }
}

/// The records of the group state held that are written again with a display name that came after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct NameRecords {
    /// The group state they are of.
    of: Option<RecordsOf>,
    /// That of the group state, with the name of the group.
    group_state: OwedRecord,
    /// That of the own line, with the own name.
    own_line: OwedRecord,
}

impl NameRecords {
    /// The one of `kind`.
    const fn of_kind(&mut self, kind: RecordKind) -> Option<&mut OwedRecord> {
        match kind {
            RecordKind::GroupState => Some(&mut self.group_state),
            RecordKind::OwnLine => Some(&mut self.own_line),
            _ => None,
        }
    }

    /// Has those that failed asked for again.
    pub(super) fn retry(&mut self) {
        self.group_state.retry();
        self.own_line.retry();
    }
}

/// Whether `name` hashes under `label` to `hash` (format 6.3).
pub(super) fn names_hash_to(
    crypto: &dyn SuiteCrypto,
    label: Label,
    name: &SaltedName<'_>,
    hash: &[u8],
) -> Result<bool, Rule> {
    let suite = crypto.suite();
    let mut out = [0; MAX_HASH_LENGTH];
    reference(crypto, label, RefHashValue::Written(&|sink| name.write(suite, sink)), &mut out)
        .map_err(|_| Rule::None)?;
    let length = suite.lengths().hash;
    Ok(out.get(..length) == hash.get(..length))
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // Display name packets taken.

    /// Takes the display name packet `content` from the session of slot `slot`.
    pub(super) fn take_display_name(
        &mut self,
        slot: usize,
        device: KeyReference,
        content: &DisplayNamePacketContent<'_>,
    ) -> Result<(), Refusal> {
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_DISPLAY_NAME, location).of(device));
        let held = self.group.ok_or_else(|| internal(here!()))?;
        // It is of the group state of its number in the epoch of its key.
        if content.group_state_number != held.group_state_number || self.peer_epoch(slot) != Some(held.state_epoch) {
            return Err(discard(Rule::GroupStateNumber, here!()));
        }
        let (_, crypto) = self.group_crypto()?;
        let (label, hash) = match content.named_party {
            NamedParty::Group => (label::GROUP_NAME, self.held_group_name_hash()?),
            NamedParty::Receiver => {
                (label::DISPLAY_NAME, kept_name_hash(self.own_line_facts()?.0.line.line.display_name_hash)?)
            }
            NamedParty::Sender => {
                let of_line = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()?.name_hash);
                (label::DISPLAY_NAME, of_line.ok_or_else(|| discard(Rule::LineNotHeld, here!()))?)
            }
        };
        if !names_hash_to(crypto, label, &content.name, &hash).map_err(|rule| discard(rule, here!()))? {
            return Err(discard(Rule::Malformed, here!()));
        }
        match content.named_party {
            NamedParty::Sender => self.take_peer_name(slot, &content.name)?,
            // The host holds every name of the group state it hosts.
            NamedParty::Group | NamedParty::Receiver if held.is_host() => return Err(discard(Rule::None, here!())),
            NamedParty::Group => self.take_held_name(RecordKind::GroupState, &content.name)?,
            NamedParty::Receiver => self.take_held_name(RecordKind::OwnLine, &content.name)?,
        }
        self.step(SECTION_DISPLAY_NAME, here!());
        Ok(())
    }

    /// `group_name_hash` of the group state held.
    fn held_group_name_hash(&self) -> Result<NameHash, Failure> {
        let record = self.group_records.group_state.and_then(|length| length.record_in(self.areas.group_state));
        let record = decode_group_state(record.ok_or_else(|| internal(here!()))?, &self.config);
        kept_name_hash(record.map_err(|_| internal(here!()))?.state.group_name_hash)
    }

    /// Takes the checked `name` of the device of slot `slot`, and reports it once in its session and the group
    /// state held.
    fn take_peer_name(&mut self, slot: usize, name: &SaltedName<'_>) -> Result<(), Failure> {
        let (suite, _) = self.group_crypto()?;
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        if peer.name_report != NameReport::NotTaken {
            return Ok(());
        }
        let name = name.name.0;
        let bytes = peer_bytes(self.areas.peer_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        bytes.display_name.get_mut(..name.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(name);
        peer.display_name = Some(name.len());
        // It is taken whatever room the table of events has.
        peer.name_report = NameReport::Owed;
        if self.hosted.is_some() || self.report_marks_of(slot)? {
            self.report_name_of(slot)?;
        }
        Ok(())
    }

    /// Takes the checked `name` into the record of `kind` that the core holds, that of the group state for the
    /// name of the group and that of the own line for the own one, and has it written, unless the record has
    /// it already.
    pub(super) fn take_held_name(&mut self, kind: RecordKind, name: &SaltedName<'_>) -> Result<(), Failure> {
        let held = self.group.ok_or_else(|| internal(here!()))?;
        self.drop_names_of_another_state();
        let has_name = if kind == RecordKind::GroupState { held.group_name } else { held.own_name };
        let owed = self.name_records.of_kind(kind).ok_or_else(|| internal(here!()))?;
        if has_name || owed.is_missing() {
            return Ok(());
        }
        let (area, length) = match kind {
            RecordKind::GroupState => (&mut *self.areas.group_state, &mut self.group_records.group_state),
            _ => (&mut *self.areas.own_line, &mut self.group_records.own_line),
        };
        let without_name = length.ok_or_else(|| internal(here!()))?;
        let with_name = group::put_name_in_record(kind, held.suite, name, area, without_name.get());
        *length = RecordLength::new(with_name.map_err(|_| internal(here!()))?);
        *owed = OwedRecord::Owed;
        self.name_records.of = Some(RecordsOf::new(&held));
        self.advance_name_records()
    }

    /// Puts the name of the group that the core holds into the record of the next group state, of `length` bytes,
    /// if that brought none and hashes the same one (format 9.15). Returns the length of the record.
    pub(super) fn keep_group_name(&mut self, length: usize) -> Result<usize, Rule> {
        let (suite, crypto) = self.group_crypto().map_err(|_| Rule::None)?;
        let next = self.areas.next_group_state.get(..length).ok_or(Rule::None)?;
        let next = decode_group_state(next, &self.config).map_err(|_| Rule::None)?;
        let held = self.group_records.group_state.and_then(|length| length.record_in(self.areas.group_state));
        let held_name = held.and_then(|record| decode_group_state(record, &self.config).ok()?.group_name);
        let Some(name) = held_name.filter(|_| next.group_name.is_none()) else { return Ok(length) };
        if !names_hash_to(crypto, label::GROUP_NAME, &name, next.state.group_name_hash)? {
            return Ok(length);
        }
        group::put_name_in_record(RecordKind::GroupState, suite, &name, self.areas.next_group_state, length)
            .map_err(|_| Rule::Capacity)
    }

    // ---------------------------------------------------------------------------------------
    // The records with the names.

    /// Forgets what is owed of the names of a group state held before: its records are written no more.
    pub(super) fn drop_names_of_another_state(&mut self) {
        if self.name_records.of.is_none() || self.name_records.of == self.group.as_ref().map(RecordsOf::new) {
            return;
        }
        self.name_records = NameRecords::default();
        StoreQueue::unqueue(self.store_table, |content| matches!(content, StoreContent::HeldName { .. }));
    }

    /// Queues the records owed, as the table of records has room.
    pub(super) fn advance_name_records(&mut self) -> Result<(), Failure> {
        self.drop_names_of_another_state();
        let Some(of) = self.name_records.of else { return Ok(()) };
        for kind in [RecordKind::GroupState, RecordKind::OwnLine] {
            let owed = self.name_records.of_kind(kind).is_some_and(|owed| *owed == OwedRecord::Owed);
            if !owed || !StoreQueue::has_room(self.store_table, NAME_RECORDS) {
                continue;
            }
            self.queue_record(StoreContent::HeldName { kind, index: self.held_index, generation: of.generation })?;
            if let Some(owed) = self.name_records.of_kind(kind) {
                *owed = OwedRecord::Writing;
            }
        }
        Ok(())
    }

    /// Takes the confirmation of the record of `kind` of `generation` with a display name. Once both names are
    /// written, they are to be reported.
    pub(super) fn name_record_stored(&mut self, kind: RecordKind, generation: u32, written: bool) {
        self.drop_names_of_another_state();
        if self.name_records.of.is_none_or(|of| of.generation != generation) {
            return;
        }
        if let Some(owed) = self.name_records.of_kind(kind) {
            owed.confirmed(written);
        }
        let Some(held) = self.group.as_mut().filter(|_| written) else { return };
        if kind == RecordKind::GroupState {
            held.group_name = true;
        } else {
            held.own_name = true;
        }
        self.names_to_report = held.has_names().then_some(held.group_state_number);
    }

    // ---------------------------------------------------------------------------------------
    // Display name packets sent.

    /// Writes the next display name packet the core owes into the area of messages lent: the names a host owes
    /// after a certificate packet, and the own name after a line packet, under the conditions of that one.
    pub(super) fn write_name_packet(&mut self, held: &HeldGroup) -> Result<Option<(Destination, usize)>, Failure> {
        let to_any_member = self.sends_to_any_member();
        let owes_own = |peer: &Peer| peer.names_owed.own && held.own_name && peer.may_get_line(held, to_any_member);
        let Some(slot) = self.sending_slot(|peer| peer.names_owed.is_any_of_host() || owes_own(peer)) else {
            return Ok(None);
        };
        let (suite, crypto) = self.group_crypto()?;
        let peer = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).ok_or_else(|| internal(here!()))?;
        let named_party = match peer.names_owed {
            NamesOwed { group: true, .. } => NamedParty::Group,
            NamesOwed { receiver: true, .. } => NamedParty::Receiver,
            _ => NamedParty::Sender,
        };
        let mut copy = [0; LONGEST_SALTED_NAME];
        self.copy_name(named_party, slot, &mut copy)?;
        let name = SaltedName::read(&mut Reader::new(&copy), suite).map_err(|_| internal(here!()))?;
        let content = PacketContent::DisplayName(DisplayNamePacketContent {
            group_state_number: held.group_state_number,
            named_party,
            name,
        });
        let address = self.latest_address(slot);
        let (device, sealed) = self.seal_for(slot, |keys, out| seal_into(crypto, suite, keys, &content, out))?;
        if sealed.is_some()
            && let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut())
        {
            match named_party {
                NamedParty::Group => peer.names_owed.group = false,
                NamedParty::Receiver => peer.names_owed.receiver = false,
                NamedParty::Sender => peer.names_owed.own = false,
            }
        }
        self.sent_or_renewed(sealed, device, address, SECTION_DISPLAY_NAME)
    }

    /// Writes the name of `named_party` in a packet to the device of slot `slot` into the start of `copy`.
    fn copy_name(
        &self,
        named_party: NamedParty,
        slot: usize,
        copy: &mut [u8; LONGEST_SALTED_NAME],
    ) -> Result<(), Failure> {
        let (suite, _) = self.group_crypto()?;
        let name = match named_party {
            NamedParty::Group => {
                let record = self.group_records.group_state.and_then(|length| length.record_in(self.areas.group_state));
                record.and_then(|record| decode_group_state(record, &self.config).ok()?.group_name)
            }
            NamedParty::Sender => {
                let record = self.group_records.own_line.and_then(|length| length.record_in(self.areas.own_line));
                record.and_then(|record| decode_own_line(record, &self.config).ok()?.name)
            }
            NamedParty::Receiver => {
                // Found by its key: the index kept of the session may be that of an earlier group state.
                let peer = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref());
                let index = peer.and_then(|peer| self.hosted_line_of(peer.device.as_bytes()));
                let full = self.hosted_full_group_state()?;
                full.zip(index)
                    .and_then(|(full, index)| full.display_names.member_names.iter().nth(usize::from(index))?.ok())
            }
        };
        let name = name.ok_or_else(|| internal(here!()))?;
        name.write(suite, &mut SliceWriter::new(copy)).map_err(|_| internal(here!()))
    }
}
