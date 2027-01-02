// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The removal notice (format 7.6; `api.md` 7.4): the host shows a device that its group state no
//! longer names that the group owner has removed it, in two steps in the clear.
//!
//! 1. The host answers a session announcement of its epoch from a device that no line of its group
//!    state names with a `KeyNotInGroup` naming the device and the session.
//! 2. The device answers a `KeyNotInGroup` that names its key and its current session, once in a
//!    session, with an `AnnouncementWithState` to its sender: its group state, its line in it and its
//!    session announcement. So does a host: the group owner may have made another device the host.
//! 3. The host checks it and answers with a `HostLine` of its group state with the proof that the
//!    device's key is absent, which the device takes as format 7.4 says (see [`super::state`]).
//!
//! The host answers each session of a key at most once in each of its sessions, in both steps, and
//! keeps for that only the key reference and the session reference of what it answered, in volatile
//! memory: at most [`ANSWERED_KEYS`] in a session. A device that begins a new session is so answered
//! again. The messages go out one at a time; while one waits, another that would be answered is
//! discarded with `CPB_CHECK_CAPACITY`, and its sender asks again.

use super::Core;
use super::failure::{Failure, here};
use super::group;
use super::host::{KeyIndex, LONGEST_PATH, LinePath, proven_line_at};
use super::log::KeyReference;
use super::name_packets::{NameHash, kept_name_hash};
use super::names::Rule;
use super::peers::{PeerPart, peer_part};
use super::receive::{Discard, Refusal};
use super::transmit::{Destination, Lending, TransportAddress};
use crate::codec::{
    Announcement, AnnouncementWithState, Element, HostLine, InclusionProof, KeyAbsenceProof, KeyNotInGroup, LineIndex,
    List, MAX_ABSENCE_NEIGHBORS, MESSAGE_HEADER_LENGTH, OWN_MINOR_VERSION, ProvenKey, SessionAnnouncement, SliceWriter,
    label,
};
use crate::crypto::SuiteCrypto;
use crate::signed::verify_group_state;
use crate::status::Status;

/// The section of the removal notice.
const SECTION_REMOVAL_NOTICE: &core::ffi::CStr = c"format 7.6";

/// The sessions of keys a host remembers to have answered in one of its sessions, in both steps (format
/// 7.6).
pub(super) const ANSWERED_KEYS: usize = 4;
/// The entries given up for a session answered when none is free: the one of the session answered first.
const OLDEST_ANSWERED: usize = 1;

/// A session of a key the host answered in its session, and in which steps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AnsweredKey {
    /// The key reference; none in a free entry.
    device: KeyReference,
    /// The reference of the session of that key.
    session: KeyReference,
    /// Whether the host sent it a `KeyNotInGroup`.
    not_in_group: bool,
    /// Whether the host sent it a `HostLine` with the proof that its key is absent.
    absence: bool,
}

/// A message sent in the clear in answer to one the device does not take, waiting to be sent:
/// those of the removal notice and the announcement sent back (format 3.5, 7.3, 7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClearReply {
    /// Host: a `KeyNotInGroup` naming `device` and `session`, to the address of the announcement.
    NotInGroup {
        /// The address of the announcement.
        address: TransportAddress,
        /// The device.
        device: KeyReference,
        /// The reference of its session.
        session: KeyReference,
    },
    /// Host: a `HostLine` with the proof that the key of `device` is absent, to the address of the
    /// `AnnouncementWithState`.
    Absence {
        /// The address of the `AnnouncementWithState`.
        address: TransportAddress,
        /// The device.
        device: KeyReference,
        /// The epoch of its session.
        epoch: u16,
    },
    /// The announcement held of the session of `device`, as it came, to the address of an
    /// announcement of an earlier session of that device (format 7.3).
    HeldAnnouncement {
        /// The address of the earlier announcement.
        address: TransportAddress,
        /// The device.
        device: KeyReference,
    },
    /// An `AnnouncementWithState` to the sender of a `KeyNotInGroup`.
    WithState {
        /// The address of the `KeyNotInGroup`.
        address: TransportAddress,
    },
}

impl ClearReply {
    /// The device it answers; `None` for the sender of a `KeyNotInGroup`, which names no device.
    const fn device(self) -> Option<KeyReference> {
        match self {
            Self::NotInGroup { device, .. } | Self::Absence { device, .. } | Self::HeldAnnouncement { device, .. } => {
                Some(device)
            }
            Self::WithState { .. } => None,
        }
    }
}

/// Which step of the removal notice a host answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The `KeyNotInGroup`.
    NotInGroup,
    /// The `HostLine` with the proof of absence.
    Absence,
}

impl Core<'_> {
    /// Host: the answer to a session announcement from `from` of a device that no line of the
    /// group state it hosts names: a `KeyNotInGroup`, once for that session of the key in this session
    /// (format 7.6, item 1). The host cannot check `announcement`: it has no key to check it with. One of a
    /// session before one it took in its own session gets no answer (format 7.5), nor does one of an epoch from
    /// which the host does not hold every owner key update.
    pub(super) fn answer_not_in_group(
        &mut self,
        from: &TransportAddress,
        device: KeyReference,
        announcement: &Announcement<'_>,
    ) -> Result<(), Refusal> {
        let discard =
            |rule, location| Refusal::Discard(Discard::new(rule, SECTION_REMOVAL_NOTICE, location).of(device));
        if self.hosted.is_none() {
            return Err(discard(Rule::LineNotHeld, here!()));
        }
        // The next message of such a device fails the same check.
        if !self.can_bring_from(announcement.epoch()) {
            return Err(discard(Rule::Epoch, here!()));
        }
        if self.is_before_session_taken(device, announcement.boot_count()) {
            return Err(discard(Rule::Session, here!()));
        }
        if !self.can_show_absence_in(announcement.epoch()) {
            return Err(discard(Rule::Epoch, here!()));
        }
        let session = self.reference(label::SESSION_REFERENCE, announcement.session_key())?;
        self.check_answer_owed(device, session, Step::NotInGroup).map_err(|rule| discard(rule, here!()))?;
        self.clear_reply = Some(ClearReply::NotInGroup { address: *from, device, session });
        self.mark_answered(device, session, Step::NotInGroup);
        self.step(SECTION_REMOVAL_NOTICE, here!());
        Ok(())
    }

    /// Whether the host can show a device whose session is of `epoch` that its group state does not name it:
    /// that group state is of that epoch or a later one. A host that made an owner key update holds the group
    /// state of the epoch before until the group owner approves the next one, and a device of the epoch
    /// reached could not check that one over its Group (format 7.4).
    fn can_show_absence_in(&self, epoch: u16) -> bool {
        self.group.is_some_and(|held| epoch <= held.state_epoch)
    }

    /// Whether the host owes the session `session` of `device` an answer of `step`: not answered in this
    /// session as far as the entries it keeps tell, and no message of the notice waiting.
    fn check_answer_owed(&self, device: KeyReference, session: KeyReference, step: Step) -> Result<(), Rule> {
        let entry = self.answered.iter().find(|entry| entry.is_of(device, session));
        let answered = entry.is_some_and(|entry| match step {
            Step::NotInGroup => entry.not_in_group,
            Step::Absence => entry.absence,
        });
        if answered {
            return Err(Rule::Once);
        }
        if self.clear_reply.is_some() {
            return Err(Rule::Capacity);
        }
        Ok(())
    }

    /// Notes that the session `session` of `device` was answered in `step` in this session. The entries
    /// are kept in the order their sessions were first answered, the free ones last; when none is free, the
    /// session answered first gives its entry up: keys and sessions sent by anyone never keep the host from
    /// answering others.
    fn mark_answered(&mut self, device: KeyReference, session: KeyReference, step: Step) {
        if let Some(entry) = self.answered.iter_mut().find(|entry| entry.is_of(device, session)) {
            match step {
                Step::NotInGroup => entry.not_in_group = true,
                Step::Absence => entry.absence = true,
            }
            return;
        }
        let fresh =
            AnsweredKey { device, session, not_in_group: step == Step::NotInGroup, absence: step == Step::Absence };
        let place = if let Some(free) = self.answered.iter().position(|entry| entry.device == KeyReference::NONE) {
            free
        } else {
            self.answered.rotate_left(OLDEST_ANSWERED);
            self.answered.len().saturating_sub(OLDEST_ANSWERED)
        };
        if let Some(entry) = self.answered.get_mut(place) {
            *entry = fresh;
        }
    }

    /// Takes a `KeyNotInGroup` from `from`; one that names its key and its current session it answers,
    /// once in a session, with an `AnnouncementWithState` to its sender, which may be a host after the
    /// one it knows, also after the device itself (format 7.6, item 2).
    pub(super) fn take_key_not_in_group(
        &mut self,
        from: &TransportAddress,
        message: &KeyNotInGroup<'_>,
    ) -> Result<(), Refusal> {
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_REMOVAL_NOTICE, location));
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        // A device whose session is not announced has none that the message could name.
        let session = self
            .announced_session()
            .filter(|session| own.as_bytes() == message.device && session.reference.as_bytes() == message.session)
            .ok_or_else(|| discard(Rule::Addressee, here!()))?;
        if session.state_shown {
            return Err(discard(Rule::Once, here!()));
        }
        if self.clear_reply.is_some() {
            return Err(discard(Rule::Capacity, here!()));
        }
        self.clear_reply = Some(ClearReply::WithState { address: *from });
        if let Some(own_session) = self.session.as_mut() {
            own_session.state_shown = true;
        }
        self.step(SECTION_REMOVAL_NOTICE, here!());
        Ok(())
    }

    /// The key reference of the host of the group state held.
    pub(super) fn held_host_reference(&self) -> Result<KeyReference, Failure> {
        self.reference(label::KEY_REFERENCE, self.held_host_line()?.line.line.member_key)
    }

    /// `display_name_hash` of the line of the host of the group state held.
    pub(super) fn held_host_name_hash(&self) -> Result<NameHash, Failure> {
        kept_name_hash(self.held_host_line()?.line.line.display_name_hash)
    }

    /// The line of the host of the group state held, from its record.
    fn held_host_line(&self) -> Result<group::ReadLine<'_>, Failure> {
        let bytes = self
            .group_records
            .host_line
            .and_then(|length| length.record_in(self.areas.host_line))
            .ok_or_else(|| internal(here!()))?;
        Ok(group::decode_host_line(bytes, &self.config).map_err(|_| internal(here!()))?.line)
    }

    /// Host: takes an `AnnouncementWithState` from `from`, whose whole bytes are `bytes`, after the
    /// checks of format 7.6, item 3, and answers it with a `HostLine` with the proof that the
    /// device's key is absent from the group state it hosts.
    pub(super) fn take_announcement_with_state(
        &mut self,
        from: &TransportAddress,
        message: &AnnouncementWithState<'_>,
        bytes: &[u8],
    ) -> Result<(), Refusal> {
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let device = KeyReference::new(message.announcement.device).ok_or_else(|| internal(here!()))?;
        let discard =
            |rule, location| Refusal::Discard(Discard::new(rule, SECTION_REMOVAL_NOTICE, location).of(device));
        if self.hosted.is_none() {
            return Err(discard(Rule::Host, here!()));
        }
        let (suite, crypto) = self.group_crypto()?;
        // The epoch of its group state is one the host serves; that of its session, which may be a later
        // one, is one from which it holds every owner key update.
        let state_epoch = message.group_state.group().epoch;
        let served = self.served_groups();
        let group = served.group(state_epoch)?.filter(|group| *group == message.group_state.group());
        let session_epoch = message.announcement.epoch;
        if group.is_none() || !self.can_bring_from(session_epoch) || !self.can_show_absence_in(session_epoch) {
            return Err(discard(Rule::Epoch, here!()));
        }
        if (state_epoch, message.group_state.group_state_number) > (held.state_epoch, held.group_state_number) {
            return Err(discard(Rule::GroupStateNumber, here!()));
        }
        // The device of the announcement is that of the line, and no line of the host's group state.
        let line_key = self.reference(label::KEY_REFERENCE, message.line.line.member_key)?;
        if line_key != device {
            return Err(discard(Rule::LineNotHeld, here!()));
        }
        if self.hosted_line_of(device.as_bytes()).is_some() {
            return Err(discard(Rule::LineNotHeld, here!()));
        }
        let session = self.reference(label::SESSION_REFERENCE, message.announcement.session_key)?;
        self.check_answer_owed(device, session, Step::Absence).map_err(|rule| discard(rule, here!()))?;
        // The owner signature of its group state, read where it stands in the message: after the
        // header, in its one encoding.
        let mut counter = crate::codec::Counter::new();
        message.group_state.write(suite, &mut counter).map_err(|_| internal(here!()))?;
        let state_end = MESSAGE_HEADER_LENGTH.checked_add(counter.total()).ok_or_else(|| internal(here!()))?;
        let state_bytes = bytes.get(MESSAGE_HEADER_LENGTH..state_end).ok_or_else(|| internal(here!()))?;
        // It is checked by its signatures alone, not against the owner key the host holds for the epoch
        // (format 7.6).
        if verify_group_state(crypto, &message.group_state, state_bytes).is_err() {
            return Err(discard(Rule::Signature, here!()));
        }
        if !group::proven_line_leads_to_root(crypto, &message.line, &message.group_state)
            .map_err(|_| internal(here!()))?
        {
            return Err(discard(Rule::InclusionProof, here!()));
        }
        // The signature of the announcement, the costliest check, last.
        let announcement = Announcement::Session(message.announcement);
        if !self.announcement_verifies(&announcement, super::receive::MemberKey::Given(message.line.line.member_key))? {
            return Err(discard(Rule::Signature, here!()));
        }
        self.clear_reply = Some(ClearReply::Absence { address: *from, device, epoch: session_epoch });
        self.mark_answered(device, session, Step::Absence);
        self.step(SECTION_REMOVAL_NOTICE, here!());
        Ok(())
    }

    /// Whether an `AnnouncementWithState` waits to be sent.
    pub(super) const fn owes_state_shown(&self) -> bool {
        matches!(self.clear_reply, Some(ClearReply::WithState { .. }))
    }

    /// Host: takes back the answer that waits for a device the group state it now hosts names: it says that
    /// its key is not in the group. The device was not answered in that step.
    pub(super) fn drop_reply_to_admitted(&mut self) {
        let (device, step) = match self.clear_reply {
            Some(ClearReply::NotInGroup { device, .. }) => (device, Step::NotInGroup),
            Some(ClearReply::Absence { device, .. }) => (device, Step::Absence),
            _ => return,
        };
        if self.hosted_line_of(device.as_bytes()).is_none() {
            return;
        }
        self.clear_reply = None;
        for entry in self.answered.iter_mut().filter(|entry| entry.device == device) {
            match step {
                Step::NotInGroup => entry.not_in_group = false,
                Step::Absence => entry.absence = false,
            }
        }
    }

    /// Drops the answer in the clear that waits for `device`, and what is left of a message to it that the
    /// application is given in parts.
    pub(super) fn drop_message_to(&mut self, device: KeyReference) {
        if self.clear_reply.is_some_and(|reply| reply.device() == Some(device)) {
            self.clear_reply = None;
        }
        if self.transmit.as_ref().is_some_and(|lending| lending.goes_to(device)) {
            self.transmit = None;
        }
    }

    /// Drops the `AnnouncementWithState` that waits, if any.
    pub(super) fn drop_state_shown(&mut self) {
        if self.owes_state_shown() {
            self.clear_reply = None;
        }
    }

    /// Writes the message of the removal notice waiting into the area of messages lent.
    pub(super) fn write_clear_reply(&mut self) -> Result<Option<Lending>, Failure> {
        // The own announcement in it is to be signed first.
        if self.owes_state_shown() && !self.own_announcement_is_signed() {
            return Ok(None);
        }
        let Some(reply) = self.clear_reply.take() else { return Ok(None) };
        let written = match reply {
            ClearReply::NotInGroup { address, device, session } => {
                let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
                let message = KeyNotInGroup {
                    minor_version: OWN_MINOR_VERSION,
                    device: device.as_bytes(),
                    session: session.as_bytes(),
                    tail: &[],
                };
                let mut writer = SliceWriter::new(self.areas.message_out);
                message.write(suite, &mut writer).map_err(|_| internal(here!()))?;
                (Destination::Reply { address }, writer.written())
            }
            ClearReply::Absence { address, device, epoch } => {
                return self.write_absence(address, device, epoch);
            }
            ClearReply::WithState { address } => (Destination::Reply { address }, self.write_with_state()?),
            ClearReply::HeldAnnouncement { address, device } => match self.write_held_announcement(device)? {
                Some(length) => (Destination::Device { device, address }, length),
                // The session held is no longer there: nothing to send back.
                None => return Ok(None),
            },
        };
        self.step(SECTION_REMOVAL_NOTICE, here!());
        Ok(Some(Lending::whole(written)))
    }

    /// Host: writes a `HostLine` of the group state it hosts with the proof that the key of
    /// `device` is absent, after the owner key updates from `epoch`, that of the session of the device
    /// (format 6.8, 7.6); nothing if it holds them no more.
    fn write_absence(
        &mut self,
        address: TransportAddress,
        device: KeyReference,
        epoch: u16,
    ) -> Result<Option<Lending>, Failure> {
        let Some(links) = self.links_from(epoch)? else { return Ok(None) };
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let hosted = self.hosted.ok_or_else(|| internal(here!()))?;
        let (suite, crypto) = self.group_crypto()?;
        let hash = suite.lengths().hash;
        let full_record = self.areas.full_group_state.get(..hosted.record_length).ok_or_else(|| internal(here!()))?;
        let (_, full, _) =
            super::host::decode_full_group_state(full_record, &self.config).map_err(|_| internal(here!()))?;
        let index = KeyIndex::new(self.areas.hosted_keys, hash, held.line_count).ok_or_else(|| internal(here!()))?;
        let mut paths: [LinePath; MAX_ABSENCE_NEIGHBORS] = [[0; LONGEST_PATH]; MAX_ABSENCE_NEIGHBORS];
        let (neighbors, taken) = absence_neighbors(crypto, &index, device.as_bytes(), &mut paths)?;
        let neighbors = neighbors.get(..taken).ok_or_else(|| internal(here!()))?;
        let mut host_path: LinePath = [0; LONGEST_PATH];
        let host_line = proven_line_at(crypto, &full, held.host, &mut host_path)?;
        let message = HostLine {
            minor_version: OWN_MINOR_VERSION,
            owner_key_updates: List::empty(suite),
            group_state: full.group_state,
            host_line,
            own_line: List::empty(suite),
            own_absence: KeyAbsenceProof { neighbors: List::empty(suite) },
            tail: &[],
        };
        let mut writer = SliceWriter::new(self.areas.message_out);
        message.encode_with_absence(neighbors, suite, &mut writer).map_err(|_| internal(here!()))?;
        let written = writer.written();
        let (length, chain) = self.put_links_in_host_line(written, links)?;
        self.step(SECTION_REMOVAL_NOTICE, here!());
        Ok(Some(Lending::with_chain((Destination::Reply { address }, length), chain)))
    }

    /// Writes the announcement held of the session of `device`, as it came, into the area of
    /// messages lent: its length; none if the core no longer holds a session of that device, or holds one
    /// known from a bootstrapping exchange only, without an announcement.
    fn write_held_announcement(&mut self, device: KeyReference) -> Result<Option<usize>, Failure> {
        let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
        let Some(slot) = self.peer_slot(device.as_bytes()) else { return Ok(None) };
        let length = self
            .peer_table
            .get(slot)
            .and_then(|entry| entry.peer.as_ref())
            .map(|peer| peer.announcement_length)
            .ok_or_else(|| internal(here!()))?;
        if length == 0 {
            return Ok(None);
        }
        let held = peer_part(self.areas.peer_bytes, suite, slot, PeerPart::Announcement { length })
            .filter(|held| held.len() == length)
            .ok_or_else(|| internal(here!()))?;
        self.areas.message_out.get_mut(..length).ok_or_else(|| internal(here!()))?.copy_from_slice(held);
        Ok(Some(length))
    }

    /// Group member: writes an `AnnouncementWithState` with the group state it holds, its line in
    /// it and its session announcement (format 7.6).
    fn write_with_state(&mut self) -> Result<usize, Failure> {
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let suite = held.suite;
        let lengths = suite.lengths();
        let device = self.device_reference().ok_or_else(|| internal(here!()))?;
        let session = self.session.ok_or_else(|| internal(here!()))?;
        let areas = &mut self.areas;
        let records = self.group_records;
        let state_record = records
            .group_state
            .and_then(|length| length.record_in(areas.group_state))
            .ok_or_else(|| internal(here!()))?;
        let state = group::decode_group_state(state_record, &self.config).map_err(|_| internal(here!()))?.state;
        let own_record =
            records.own_line.and_then(|length| length.record_in(areas.own_line)).ok_or_else(|| internal(here!()))?;
        let line = group::decode_own_line(own_record, &self.config).map_err(|_| internal(here!()))?.line.line;
        let message = AnnouncementWithState {
            minor_version: OWN_MINOR_VERSION,
            group_state: state,
            line,
            announcement: SessionAnnouncement {
                minor_version: OWN_MINOR_VERSION,
                epoch: held.epoch,
                device: device.as_bytes(),
                session_key: areas.session_public.get(..lengths.session_key).ok_or_else(|| internal(here!()))?,
                boot_count: session.boot_count,
                tail: &[],
                device_signature: areas
                    .session_signature
                    .get(..lengths.device_signature)
                    .ok_or_else(|| internal(here!()))?,
            },
            tail: &[],
        };
        let mut writer = SliceWriter::new(areas.message_out);
        message.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        Ok(writer.written())
    }
}

/// The neighbors of the proof that the key reference `device` is absent from the key tree of
/// `index`, with their paths written into `paths`, and how many there are: the leaves below and
/// above it, or the one leaf at the end it lies beyond (format 6.8). `CPB_STATUS_INTERNAL` if the
/// key is in the tree.
fn absence_neighbors<'p>(
    crypto: &dyn SuiteCrypto,
    index: &KeyIndex<'p>,
    device: &[u8],
    paths: &'p mut [LinePath; MAX_ABSENCE_NEIGHBORS],
) -> Result<([ProvenKey<'p>; MAX_ABSENCE_NEIGHBORS], usize), Failure> {
    let Err(above) = index.find(device) else {
        return Err(internal(here!()));
    };
    let count = index.count();
    let positions = match above.checked_sub(1) {
        None => [Some(above), None],
        Some(below) if above == count => [Some(below), None],
        Some(below) => [Some(below), Some(above)],
    };
    let mut lengths = [0_usize; MAX_ABSENCE_NEIGHBORS];
    for ((position, path), length) in positions.iter().zip(paths.iter_mut()).zip(lengths.iter_mut()) {
        if let Some(position) = position {
            *length = index.path(crypto, *position, path).map_err(|_| internal(here!()))?;
        }
    }
    let paths: &'p [LinePath; MAX_ABSENCE_NEIGHBORS] = paths;
    let mut neighbors = [ProvenKey { key: &[], proof: InclusionProof { line_index: LineIndex::FIRST, path: &[] } };
        MAX_ABSENCE_NEIGHBORS];
    let mut taken: usize = 0;
    for ((position, path), length) in positions.iter().zip(paths.iter()).zip(lengths.iter()) {
        let Some(position) = position else { continue };
        let neighbor = neighbors.get_mut(taken).ok_or_else(|| internal(here!()))?;
        *neighbor = ProvenKey {
            key: index.key_at_position(*position).ok_or_else(|| internal(here!()))?,
            proof: InclusionProof {
                line_index: LineIndex::at(*position).ok_or_else(|| internal(here!()))?,
                path: path.get(..*length).ok_or_else(|| internal(here!()))?,
            },
        };
        taken = taken.saturating_add(1);
    }
    Ok((neighbors, taken))
}

/// A defect of the core.
fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_REMOVAL_NOTICE, location)
}

/// A free entry of the sessions answered.
pub(super) const NO_ANSWER: AnsweredKey =
    AnsweredKey { device: KeyReference::NONE, session: KeyReference::NONE, not_in_group: false, absence: false };

impl AnsweredKey {
    /// Whether it is the entry of the session `session` of `device`.
    fn is_of(&self, device: KeyReference, session: KeyReference) -> bool {
        self.device == device && self.session == session
    }
}
