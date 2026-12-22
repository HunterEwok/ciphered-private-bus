// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The messages of a host that bring a group member of an earlier epoch to its own: a `HostLine` and a
//! group state update packet with the owner key updates from the epoch of the receiver to that of
//! the group state (format 7.4, 9.7, 13.3).
//!
//! Such a message can be longer than any area of the core, so it is never held whole. The area of
//! messages lent holds it as it is with an empty list; each part the application polls is put
//! together in an area of its own from the bytes before the list, the updates as the host keeps
//! them and the bytes after it. A packet is sealed part by part under the one key and nonce of its
//! sequence number. An update that is being lent keeps its place among those kept until the message is
//! lent whole or dropped ([`super::kept`]).

use super::Core;
use super::failure::{Failure, here};
use super::kept::Epochs;
use super::packets::PacketSealing;
use crate::codec::MESSAGE_HEADER_LENGTH;
use crate::crypto::aead_stream::AeadStream;
use crate::status::Status;

/// The section of the owner key updates sent.
const SECTION_LINKS: &core::ffi::CStr = c"format 13.3";
/// Bytes of the length of the list of owner key updates.
const LIST_LENGTH: usize = 4;
/// Where the list begins in a `HostLine`: after the header.
pub(super) const HOST_LINE_LIST: usize = MESSAGE_HEADER_LENGTH;
/// Where the list begins in the content of a group state update packet: after the kind and the
/// group state number.
pub(super) const UPDATE_LIST: usize = 5;
/// Where the length of a message stands in its header, and its bytes.
const LENGTH_PLACE: core::ops::Range<usize> = 3..7;
/// The longest tag of a suite.
const LONGEST_TAG: usize = 16;
/// The parts of a message beside its updates: its header, the bytes before the list, those after it
/// and the tag.
const FIXED_SEGMENTS: usize = 4;

/// The owner key updates that lead from the epoch of a receiver to that of the group state hosted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Links {
    /// The epochs they leave.
    epochs: Epochs,
    /// Their bytes together.
    pub(super) length: usize,
}

impl Links {
    /// Whether there are none: the receiver is of the epoch of the group state.
    pub(super) const fn is_empty(&self) -> bool {
        self.epochs.is_empty()
    }
}

/// What comes next of a message with owner key updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    /// The header of a packet, which is not sealed.
    Header,
    /// The bytes before the updates.
    Before,
    /// The update that leaves this epoch.
    Link(u32),
    /// The bytes after them.
    After,
    /// The tag of a packet.
    Tag,
}

/// The sealing of a packet lent in parts.
#[derive(Debug)]
struct Sealing {
    /// The slot of the session it goes to.
    slot: usize,
    /// Its sealing so far, until the tag is made.
    stream: Option<AeadStream>,
    /// Its tag, once made.
    tag: [u8; LONGEST_TAG],
    /// Bytes of the tag in the suite.
    tag_length: usize,
}

/// A message with owner key updates being lent.
#[derive(Debug)]
pub(super) struct SendingChain {
    /// The updates of the whole message.
    epochs: Epochs,
    /// Bytes of the header of a packet; none for a message in the clear.
    header: usize,
    /// Where the updates go in the bytes written without them.
    list_start: usize,
    /// The bytes written without them.
    written: usize,
    /// What comes next, and how much of it was lent.
    segment: Segment,
    within: usize,
    /// The sealing, for a packet.
    sealing: Option<Sealing>,
}

impl SendingChain {
    /// Whether the update that leaves `epoch` is one of the message.
    pub(super) const fn has(&self, epoch: u32) -> bool {
        self.epochs.has(epoch)
    }

    /// Whether it is a packet to the session of slot `slot`.
    pub(super) fn is_packet_of(&self, slot: usize) -> bool {
        self.sealing.as_ref().is_some_and(|sealing| sealing.slot == slot)
    }

    /// The segment after the one lent whole; `None` after the last.
    fn next_segment(&self) -> Option<Segment> {
        let link_or_after = |epoch: u32| if epoch < self.epochs.end { Segment::Link(epoch) } else { Segment::After };
        match self.segment {
            Segment::Header => Some(Segment::Before),
            Segment::Before => Some(link_or_after(self.epochs.from)),
            Segment::Link(epoch) => Some(link_or_after(epoch.saturating_add(1))),
            Segment::After if self.sealing.is_some() => Some(Segment::Tag),
            Segment::After | Segment::Tag => None,
        }
    }
}

impl Core<'_> {
    /// The updates that lead from `epoch` to the epoch of the group state hosted; `None` if the host
    /// no longer holds each of them (format 7.4, 9.7).
    pub(super) fn links_from(&self, epoch: u16) -> Result<Option<Links>, Failure> {
        let held = self.group.ok_or_else(|| internal(here!()))?;
        if !self.can_bring_from(epoch) {
            return Ok(None);
        }
        // The group state of a host that took an owner key update alone is of an earlier epoch still, and
        // so may be that of the receiver be of a later one: no update leads on then.
        let epochs = Epochs { from: u32::from(epoch), end: u32::from(held.state_epoch) };
        let served = self.served_groups();
        let mut length = 0usize;
        for link in epoch..held.state_epoch {
            let kept = served.update(link).ok_or_else(|| internal(here!()))?;
            length = length.checked_add(kept.message.len()).ok_or_else(|| internal(here!()))?;
        }
        Ok(Some(Links { epochs, length }))
    }

    /// Puts `links` into the `HostLine` written with an empty list, of `written` bytes, in the area of
    /// messages lent: its whole length, and what lends it.
    pub(super) fn put_links_in_host_line(
        &mut self,
        written: usize,
        links: Links,
    ) -> Result<(usize, Option<SendingChain>), Failure> {
        if links.is_empty() {
            return Ok((written, None));
        }
        let length = written.checked_add(links.length).ok_or_else(|| internal(here!()))?;
        let after_header = length.checked_sub(MESSAGE_HEADER_LENGTH).and_then(|length| u32::try_from(length).ok());
        let after_header = after_header.ok_or_else(|| internal(here!()))?;
        self.areas
            .message_out
            .get_mut(LENGTH_PLACE)
            .ok_or_else(|| internal(here!()))?
            .copy_from_slice(&after_header.to_be_bytes());
        let list_start =
            put_list_length(self.areas.message_out, HOST_LINE_LIST, links).ok_or_else(|| internal(here!()))?;
        let chain = SendingChain {
            epochs: links.epochs,
            header: 0,
            list_start,
            written,
            segment: Segment::Header,
            within: 0,
            sealing: None,
        };
        Ok((length, Some(chain)))
    }

    /// What lends the packet to the session of slot `slot` that `sealing` began, written in the area
    /// of messages lent with an empty list.
    pub(super) fn put_links_in_packet(
        &mut self,
        slot: usize,
        sealing: PacketSealing,
        links: Links,
    ) -> Result<SendingChain, Failure> {
        let PacketSealing { header, written, tag_length, stream } = sealing;
        let place = header.checked_add(UPDATE_LIST).ok_or_else(|| internal(here!()))?;
        let list_start = put_list_length(self.areas.message_out, place, links).ok_or_else(|| internal(here!()))?;
        Ok(SendingChain {
            epochs: links.epochs,
            header,
            list_start,
            written,
            segment: Segment::Header,
            within: 0,
            sealing: Some(Sealing { slot, stream: Some(stream), tag: [0; LONGEST_TAG], tag_length }),
        })
    }

    /// Puts the next `length` bytes of the message that `chain` lends together, at the start of the
    /// area of parts.
    pub(super) fn write_chain_part(&mut self, chain: &mut SendingChain, length: usize) -> Result<(), Failure> {
        let served = self.served_epochs().among(
            self.areas.group,
            self.areas.kept_updates,
            self.areas.hosted_groups,
            &self.config,
        );
        let part = self.areas.message_part.get_mut(..length).ok_or_else(|| internal(here!()))?;
        let mut filled = 0usize;
        let links = usize::try_from(chain.epochs.count()).map_err(|_| internal(here!()))?;
        for _ in 0..links.saturating_add(FIXED_SEGMENTS).saturating_add(1) {
            let whole = match chain.segment {
                Segment::Header => self.areas.message_out.get(..chain.header),
                Segment::Before => self.areas.message_out.get(chain.header..chain.list_start),
                Segment::Link(epoch) => served.lent_update(epoch),
                Segment::After => self.areas.message_out.get(chain.list_start..chain.written),
                Segment::Tag => chain.sealing.as_ref().and_then(|sealing| sealing.tag.get(..sealing.tag_length)),
            };
            let rest = whole.and_then(|whole| whole.get(chain.within..)).ok_or_else(|| internal(here!()))?;
            let room = part.get_mut(filled..).ok_or_else(|| internal(here!()))?;
            let taken = rest.len().min(room.len());
            let ends = taken == rest.len();
            let (Some(source), Some(target)) = (rest.get(..taken), room.get_mut(..taken)) else {
                return Err(internal(here!()));
            };
            target.copy_from_slice(source);
            let sealed = !matches!(chain.segment, Segment::Header | Segment::Tag);
            if let Some(sealing) = chain.sealing.as_mut().filter(|_| sealed) {
                let stream = sealing.stream.as_mut().ok_or_else(|| internal(here!()))?;
                stream.seal_part(target).map_err(|_| internal(here!()))?;
            }
            filled = filled.saturating_add(taken);
            chain.within = chain.within.saturating_add(taken);
            if !ends {
                break;
            }
            let Some(next) = chain.next_segment() else { break };
            if next == Segment::Tag
                && let Some(sealing) = chain.sealing.as_mut()
            {
                let stream = sealing.stream.take().ok_or_else(|| internal(here!()))?;
                let tag = sealing.tag.get_mut(..sealing.tag_length).ok_or_else(|| internal(here!()))?;
                stream.finish_seal(tag).map_err(|_| internal(here!()))?;
            }
            chain.segment = next;
            chain.within = 0;
        }
        if filled == length { Ok(()) } else { Err(internal(here!())) }
    }
}

/// Writes the length of the list of `links`, which is empty at `place` of `message`; gives where the
/// updates go.
fn put_list_length(message: &mut [u8], place: usize, links: Links) -> Option<usize> {
    let end = place.checked_add(LIST_LENGTH)?;
    let length = u32::try_from(links.length).ok()?;
    message.get_mut(place..end)?.copy_from_slice(&length.to_be_bytes());
    Some(end)
}

/// A defect of the core.
const fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_LINKS, location)
}
