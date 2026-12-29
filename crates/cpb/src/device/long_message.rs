// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A message longer than the area for messages received: a `HostLine` or a group state update
//! packet whose owner key updates are read one link at a time (format 7.4, 9.7, 13.3).
//!
//! Such a message is read as its parts come. The area holds its start up to the list of owner key
//! updates and the part of the list not read yet: each link that is whole there is followed from
//! the Group reached so far and leaves the area. After the last one the area holds the message as
//! it would be with an empty list, and it is taken as such; the Group reached is the candidate it
//! is checked over ([`super::epoch`]). A packet is opened as its parts come, and nothing of it is
//! taken before its tag verifies.
//!
//! A link that does not lead on from the Group before it makes the message discarded, but the rest
//! of it is still read, so that one that breaks a rule of reading is named by that rule (format
//! 3.5). Any other message longer than the area is read by its header only.

use zeroize::Zeroize;

use super::failure::{Failure, SECTION_PARTS, here};
use super::names::Rule;
use super::receive::{Discard, Receiving, Refusal, SECTION_READING, check_header, packet_past_its_limit, rule_of};
use super::{Core, Phase};
use crate::codec::{
    CipherSuite, Element, KEY_POINTER_LENGTH, MAX_OWNER_KEY_UPDATE_ELEMENTS, MESSAGE_HEADER_LENGTH, MessageKind,
    OwnerKeyUpdate, PACKET_HEADER_LENGTH, PacketHeader, PacketKind, Reader, kind_defined, read_message_header,
    read_whole,
};
use crate::crypto::CryptoError;
use crate::crypto::aead_stream::AeadStream;
use crate::status::Status;

/// The section of the key pointer.
const SECTION_POINTER: &core::ffi::CStr = c"format 9.3";
/// The section of failed authentication.
const SECTION_FAILED: &core::ffi::CStr = c"format 9.10";
/// The section of the owner key updates read one at a time.
const SECTION_LINKS: &core::ffi::CStr = c"format 13.3";
/// Bytes of the length of the list of owner key updates.
const LIST_LENGTH: usize = 4;
/// The length of the cipher suite that a link names after its header.
const SUITE_LENGTH: usize = 2;
/// Where the list begins in a `HostLine`: after the header.
const HOST_LINE_LIST: usize = MESSAGE_HEADER_LENGTH;
/// Where the list begins in the content of a group state update packet: after the kind and the
/// group state number.
const UPDATE_LIST: usize = 5;
/// Where the length of a message stands in its header.
const LENGTH_PLACE: usize = 3;
/// The longest tag of a suite.
const LONGEST_TAG: usize = 16;

/// A packet longer than the area, opened as its parts come.
#[derive(Debug)]
struct LongPacket {
    /// Its key pointer.
    pointer: [u8; KEY_POINTER_LENGTH],
    sequence_number: u64,
    /// Bytes of `sealed` in it.
    sealed_length: usize,
    /// Its opening under the receiving key the pointer names.
    stream: AeadStream,
    /// The tag, as far as it came.
    tag: [u8; LONGEST_TAG],
    tag_length: usize,
    /// Whether the first byte of its text, its kind, was read.
    kind_read: bool,
}

/// A message longer than the area for messages received, as far as it came.
#[derive(Debug)]
pub(super) struct LongMessage {
    /// Bytes of its content after the message header or, in a packet, of its plaintext that are to
    /// come.
    left: usize,
    /// Where the list of owner key updates begins in the area.
    list: usize,
    /// Bytes held at the start of the area.
    held: usize,
    /// Bytes of the list that have not left the area, once its length is read.
    list_left: Option<usize>,
    /// The links read.
    links: usize,
    /// The Group beside the one held is the one its links reached. Otherwise that Group is not of this
    /// message, such as the one a host showed the new device, and stays when the message goes.
    reached: bool,
    /// The first check a link failed.
    failed: Option<Rule>,
    /// Nothing more of the message is held: it is discarded by this rule.
    dropped: Option<Rule>,
    /// The packet it is, if it is one.
    packet: Option<LongPacket>,
}

impl LongMessage {
    /// A message of which nothing is held, discarded by `rule`.
    const fn dropped_by(rule: Rule) -> Self {
        Self {
            left: 0,
            list: 0,
            held: 0,
            list_left: None,
            links: 0,
            reached: false,
            failed: None,
            dropped: Some(rule),
            packet: None,
        }
    }

    /// The length of the list of owner key updates, which `area` holds after what comes before the
    /// list.
    ///
    /// # Errors
    ///
    /// `CPB_CHECK_CAPACITY` for a packet of another kind, which has no such list, and
    /// `CPB_CHECK_MALFORMED` for a list longer than the message.
    fn list_length(&self, area: &[u8]) -> Result<usize, Rule> {
        let kind = area.first().copied().and_then(PacketKind::from_value);
        if self.packet.is_some() && kind != Some(PacketKind::GroupStateUpdate) {
            return Err(Rule::Capacity);
        }
        let first = self.list.saturating_add(LIST_LENGTH);
        let bytes = area.get(self.list..first).and_then(|bytes| bytes.try_into().ok()).ok_or(Rule::None)?;
        let length = usize::try_from(u32::from_be_bytes(bytes)).unwrap_or(usize::MAX);
        let after = self.held.saturating_sub(first).saturating_add(self.left);
        if length > after { Err(Rule::Malformed) } else { Ok(length) }
    }

    /// Holds nothing more of the message, discarded by `rule`: what of it is in `area` is erased.
    fn drop_by(&mut self, rule: Rule, area: &mut [u8]) {
        self.dropped = Some(rule);
        self.held = 0;
        area.zeroize();
    }
}

/// The rule that a link breaks which runs past its list, of which `held` came: the one it breaks in a message
/// that the area holds whole.
fn rule_of_cut_link(held: &[u8], suite: CipherSuite) -> Rule {
    OwnerKeyUpdate::read(&mut Reader::new(held), suite).map_or_else(|error| rule_of(&error), |_| Rule::Length)
}

impl Core<'_> {
    /// Begins the message `receiving`, longer than the area, whose first [`PACKET_HEADER_LENGTH`]
    /// bytes came.
    fn begin_long_message(&mut self, receiving: &Receiving) -> LongMessage {
        let header = receiving.header();
        let kind = read_message_header(header).map(|header| header.kind);
        // A kind the suite does not define is unknown, which is checked before the length (format 3.5).
        if kind.is_ok_and(|kind| self.breaks_in_its_suite(|suite| !kind_defined(kind, suite))) {
            return LongMessage::dropped_by(Rule::UnknownKind);
        }
        if let Err(rule) = check_header(header, receiving.length()) {
            return LongMessage::dropped_by(rule);
        }
        if self.breaks_in_its_suite(|suite| packet_past_its_limit(header, receiving.length(), suite)) {
            return LongMessage::dropped_by(Rule::Malformed);
        }
        if self.is_stopping() {
            return LongMessage::dropped_by(Rule::Stopped);
        }
        if self.is_closed() {
            return LongMessage::dropped_by(Rule::GroupClosed);
        }
        // Held whole up to the longest message of this minor version without owner key updates and
        // its longest tails (format 3.3); longer only for its owner key updates.
        let past_the_area = LongMessage::dropped_by(Rule::Capacity);
        let (Some(held), Phase::Started, Ok(length)) = (self.group, self.phase, usize::try_from(receiving.length()))
        else {
            return past_the_area;
        };
        let begun = |list, left, packet| LongMessage {
            left,
            list,
            held: 0,
            list_left: None,
            links: 0,
            reached: false,
            failed: None,
            dropped: None,
            packet,
        };
        // One change of the group held is written at a time.
        let changes = self.changes_group();
        match kind {
            Ok(MessageKind::HostLine) if !changes => begun(HOST_LINE_LIST, length, None),
            Ok(MessageKind::Packet) => {
                let tag = held.suite.lengths().aead_tag;
                let Ok(packet) = PacketHeader::decode(header) else { return past_the_area };
                let sealed_length = length.saturating_sub(PACKET_HEADER_LENGTH);
                let Some(slot) = self.host_slot_with_pointer(packet.key_pointer) else {
                    return LongMessage::dropped_by(Rule::PacketKey);
                };
                let Ok(stream) = self.opening_under(slot, packet.sequence_number, header) else { return past_the_area };
                let opened = LongPacket {
                    pointer: packet.key_pointer,
                    sequence_number: packet.sequence_number,
                    sealed_length,
                    stream,
                    tag: [0; LONGEST_TAG],
                    tag_length: 0,
                    kind_read: false,
                };
                let mut message = begun(UPDATE_LIST, sealed_length.saturating_sub(tag), Some(opened));
                message.dropped = changes.then_some(Rule::Capacity);
                message
            }
            _ => past_the_area,
        }
    }

    /// Takes `part`, the bytes from `start` on of the message `receiving`, longer than the area.
    pub(super) fn take_long_part(&mut self, receiving: &Receiving, start: usize, part: &[u8]) -> Result<(), Failure> {
        if start == 0 {
            self.drop_long_message();
        }
        let end = start.saturating_add(part.len());
        if end < PACKET_HEADER_LENGTH {
            return Ok(());
        }
        let (mut message, header, rest) = if start < PACKET_HEADER_LENGTH {
            let message = self.begin_long_message(receiving);
            // The first bytes of a message in the clear are part of what the area holds.
            let header = if message.packet.is_none() { receiving.header().as_slice() } else { &[] };
            (message, header, part.get(PACKET_HEADER_LENGTH.saturating_sub(start)..).unwrap_or(&[]))
        } else {
            let internal = || Failure::new(Status::Internal, SECTION_PARTS, here!());
            (self.long_message.take().ok_or_else(internal)?, &[][..], part)
        };
        let fed = self.feed(&mut message, header).and_then(|()| self.feed(&mut message, rest));
        // A message that the core failed to read is still the one being received: the caller drops both.
        self.long_message = Some(message);
        fed
    }

    /// Lets the packet longer than the area being received have no more text that its key opens: a test
    /// reaches that end without the text before it.
    #[cfg(all(
        test,
        any(
            feature = "suite-0x0001",
            feature = "suite-0x0002",
            feature = "suite-0x0003",
            feature = "suite-0x0004",
            feature = "suite-0x0005",
            feature = "suite-0x0006"
        )
    ))]
    pub(super) fn end_text_of_long_packet(&mut self) {
        if let Some(packet) = self.long_message.as_mut().and_then(|message| message.packet.as_mut()) {
            packet.stream.count_every_text();
        }
    }

    /// Reads `bytes`, the next of `message`, into the area as far as they are to be held.
    fn feed(&mut self, message: &mut LongMessage, mut bytes: &[u8]) -> Result<(), Failure> {
        // Of a message dropped nothing is read, but a packet is still opened, so that its tag tells
        // whether it is one that failed (format 9.10).
        while !bytes.is_empty() && (message.dropped.is_none() || message.packet.is_some()) {
            if message.left == 0 {
                if let Some(packet) = message.packet.as_mut() {
                    for (place, byte) in packet.tag.iter_mut().skip(packet.tag_length).zip(bytes) {
                        *place = *byte;
                    }
                    packet.tag_length = packet.tag_length.saturating_add(bytes.len());
                }
                return Ok(());
            }
            let area = core::mem::take(&mut self.areas.message_in);
            let read = self.feed_area(message, bytes, area);
            self.areas.message_in = area;
            bytes = bytes.get(read?..).unwrap_or(&[]);
        }
        Ok(())
    }

    /// Reads the first of `bytes` that `area` has room for; returns how many.
    fn feed_area(&mut self, message: &mut LongMessage, bytes: &[u8], area: &mut [u8]) -> Result<usize, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_PARTS, location);
        if message.held == area.len() {
            // Neither a link nor what follows the list is held in the area whole.
            message.drop_by(message.failed.unwrap_or(Rule::Capacity), area);
        }
        let room = area.get_mut(message.held..).ok_or_else(|| internal(here!()))?;
        let length = room.len().min(bytes.len()).min(message.left);
        let place = room.get_mut(..length).ok_or_else(|| internal(here!()))?;
        place.copy_from_slice(bytes.get(..length).ok_or_else(|| internal(here!()))?);
        let opened = message.packet.as_mut().map_or(Ok(()), |packet| packet.stream.open_part(place));
        message.left = message.left.saturating_sub(length);
        match opened {
            Ok(()) => {}
            // The packet has more text than its key opens, so no tag tells whether it is the one that was
            // sealed: it is malformed, as one longer than any packet of its suite is (format 9.2).
            Err(CryptoError::Length) => {
                message.packet = None;
                message.drop_by(Rule::Malformed, area);
                return Ok(length);
            }
            Err(_) => return Err(internal(here!())),
        }
        // The kind of a packet is its first byte, and an unknown one is checked before anything else of it.
        if let Some(packet) = message.packet.as_mut()
            && !core::mem::replace(&mut packet.kind_read, true)
            && place.first().is_some_and(|kind| PacketKind::from_value(*kind).is_none())
        {
            message.dropped = Some(Rule::UnknownKind);
        }
        if message.dropped.is_some() {
            place.zeroize();
            return Ok(length);
        }
        message.held = message.held.saturating_add(length);
        if let Err(rule) = self.read_links(message, area) {
            message.drop_by(rule, area);
        }
        Ok(length)
    }

    /// Follows and drops every link whole in `area`, the first of which stands after the length of
    /// the list.
    ///
    /// # Errors
    ///
    /// The rule of reading the message breaks, or `CPB_CHECK_CAPACITY` for a message the area does
    /// not hold or that has a link to follow while a change of the group held is written.
    fn read_links(&mut self, message: &mut LongMessage, area: &mut [u8]) -> Result<(), Rule> {
        let suite = self.group.ok_or(Rule::None)?.suite;
        let first = message.list.saturating_add(LIST_LENGTH);
        if message.held < first {
            return Ok(());
        }
        let mut list_left = match message.list_left {
            Some(left) => left,
            None => message.list_length(area)?,
        };
        // Each turn takes one link of the list out of the area.
        while list_left > 0 {
            let held = area.get(first..message.held).ok_or(Rule::None)?;
            let held = held.get(..list_left).unwrap_or(held);
            let Some(header) = held.get(..MESSAGE_HEADER_LENGTH) else {
                if held.len() == list_left {
                    return Err(rule_of_cut_link(held, suite));
                }
                break;
            };
            let header = read_message_header(header).map_err(|error| rule_of(&error))?;
            // However long a message of another kind is, it is no link.
            if header.kind != MessageKind::OwnerKeyUpdate {
                return Err(Rule::Malformed);
            }
            let length = header
                .length
                .and_then(|length| usize::try_from(length).ok())
                .map_or(MESSAGE_HEADER_LENGTH, |length| length.saturating_add(MESSAGE_HEADER_LENGTH));
            if length > list_left {
                if held.len() < list_left.min(MESSAGE_HEADER_LENGTH.saturating_add(SUITE_LENGTH)) {
                    break;
                }
                return Err(rule_of_cut_link(held, suite));
            }
            // One longer than the area fills it before it is whole, which drops the message.
            let Some(encoded) = held.get(..length) else { break };
            let link: OwnerKeyUpdate<'_> = read_whole(encoded, suite).map_err(|error| rule_of(&error))?;
            message.links = message.links.saturating_add(1);
            if message.links > MAX_OWNER_KEY_UPDATE_ELEMENTS {
                return Err(Rule::Malformed);
            }
            if message.failed.is_none() {
                // A group copy may be taken between the parts: the Group being written is not replaced.
                if self.changes_group() {
                    return Err(Rule::Capacity);
                }
                match self.follow(&link, encoded) {
                    Ok(_) => message.reached = true,
                    Err(rule) => message.failed = Some(rule),
                }
            }
            area.copy_within(first.saturating_add(length)..message.held, first);
            message.held = message.held.saturating_sub(length);
            list_left = list_left.saturating_sub(length);
        }
        message.list_left = Some(list_left);
        Ok(())
    }

    /// Takes the message longer than the area whose last part came.
    pub(super) fn take_long_message(&mut self, receiving: &Receiving) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_PARTS, location);
        let message = self.long_message.take().ok_or_else(|| internal(here!()))?;
        let reached = message.reached;
        let area = core::mem::take(&mut self.areas.message_in);
        let taken = self.take_read_message(receiving, message, area);
        area.zeroize();
        self.areas.message_in = area;
        self.failed_link = None;
        self.drop_group_reached(reached);
        taken
    }

    /// Takes `message`, read to its end into `area`, without its owner key updates.
    fn take_read_message(
        &mut self,
        receiving: &Receiving,
        mut message: LongMessage,
        area: &mut [u8],
    ) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_PARTS, location);
        let discarded = |rule| {
            let section = match rule {
                Rule::Capacity => SECTION_PARTS,
                Rule::PacketKey => SECTION_POINTER,
                Rule::MajorVersion | Rule::UnknownKind | Rule::CipherSuite | Rule::Length | Rule::Malformed => {
                    SECTION_READING
                }
                _ => SECTION_LINKS,
            };
            Refusal::Discard(Discard::new(rule, section, here!()))
        };
        let opened = match message.packet.take() {
            Some(packet) => Some(self.finish_long_packet(packet)?),
            None => None,
        };
        if let Some(rule) = message.dropped {
            return Err(discarded(rule));
        }
        // What is left is the message with an empty list; one that ended before its list is read as
        // it came.
        if message.list_left.is_some() {
            let end = message.list.saturating_add(LIST_LENGTH);
            area.get_mut(message.list..end).ok_or_else(|| internal(here!()))?.fill(0);
        }
        self.failed_link = message.failed;
        let bytes = area.get_mut(..message.held).ok_or_else(|| internal(here!()))?;
        if let Some((slot, sequence_number)) = opened {
            return self.take_opened(receiving.from(), slot, sequence_number, bytes);
        }
        let length = bytes.len().checked_sub(MESSAGE_HEADER_LENGTH).and_then(|length| u32::try_from(length).ok());
        let length = length.ok_or_else(|| internal(here!()))?.to_be_bytes();
        bytes.get_mut(LENGTH_PLACE..MESSAGE_HEADER_LENGTH).ok_or_else(|| internal(here!()))?.copy_from_slice(&length);
        self.take_message(receiving.from(), bytes)
    }

    /// Checks the tag of `packet`, opened to its end; returns the slot of the pipe it came in and
    /// its sequence number. One that fails is counted against its key (format 9.10).
    fn finish_long_packet(&mut self, packet: LongPacket) -> Result<(usize, u64), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_FAILED, location);
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location));
        // The pipe may have ended, or its key been dropped, since the first part came.
        let Some(slot) = self.host_slot_with_pointer(packet.pointer) else {
            return Err(discard(Rule::PacketKey, SECTION_POINTER, here!()));
        };
        if self.fails_with_drop(slot, packet.sealed_length) && !self.events.has_room(self.event_table) {
            return Err(discard(Rule::Capacity, SECTION_PARTS, here!()));
        }
        let tag = packet.tag.get(..packet.tag_length).ok_or_else(|| internal(here!()))?;
        match packet.stream.finish_open(tag) {
            Ok(()) => Ok((slot, packet.sequence_number)),
            Err(CryptoError::Open) => Err(self.count_failed_long_packet(slot, packet.sealed_length)?.into()),
            Err(_) => Err(internal(here!()).into()),
        }
    }

    /// Drops the message longer than the area being received, and with it the Group its owner key
    /// updates reached.
    pub(super) fn drop_long_message(&mut self) {
        if let Some(message) = self.long_message.take() {
            self.areas.message_in.zeroize();
            self.drop_group_reached(message.reached);
        }
    }

    /// Drops the Group beside the one held if the owner key updates of a message longer than the area
    /// `reached` it: it stays only for a group state being written. A change the group owner makes on this
    /// device writes its Group there only as it is taken.
    fn drop_group_reached(&mut self, reached: bool) {
        if reached && !self.writes_group_change() {
            self.drop_next_group();
        }
    }

    /// Holds nothing more of the message longer than the area being received: the core stopped.
    pub(super) fn abandon_long_message(&mut self) {
        if let Some(message) = self.long_message.as_mut() {
            message.packet = None;
            message.reached = false;
            message.drop_by(Rule::Stopped, self.areas.message_in);
        }
    }

    /// Ends the opening of a packet longer than the area whose key goes with the pipe of slot
    /// `slot`: the packet is discarded when its last part comes.
    pub(super) fn drop_long_packet_of(&mut self, slot: usize) {
        let pointer = self.receive_pointer(slot);
        if let Some(message) = self.long_message.as_mut()
            && message.packet.as_ref().is_some_and(|packet| Some(packet.pointer) == pointer)
        {
            message.packet = None;
            message.drop_by(Rule::PacketKey, self.areas.message_in);
            let reached = core::mem::take(&mut message.reached);
            self.drop_group_reached(reached);
        }
    }
}
