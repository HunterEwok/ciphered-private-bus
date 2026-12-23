// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages to send (`api.md` 5.1): the core writes the next message whole into its area of
//! messages lent and gives it in parts of at most `max_message_part` bytes, in order (`api.md`
//! 2.6), each with its destination.

use super::bootstrap::names_no_own_line;
use super::failure::{Failure, SECTION_SESSION, SECTION_TRANSMIT, here};
use super::log::KeyReference;
use super::peers::{GroupStateShown, KeptAnswer, PeerSlot, kept_signature, peer_bytes};
use super::pipes::{AnswerFrom, AnswerStage, SECTION_PIPES, answer};
use super::sending_chain::SendingChain;
use super::session::{Announcing, held_group};
use super::{Core, Phase, group};
use crate::codec::{Announcement, AnnouncementWithLine, Element, OWN_MINOR_VERSION, SessionAnnouncement, SliceWriter};
use crate::status::Status;
use zeroize::Zeroize;

/// `CPB_MAX_TRANSPORT_ADDRESS_LENGTH`: the longest transport address the core keeps.
pub const MAX_TRANSPORT_ADDRESS_LENGTH: usize = 64;

/// A transport address the core keeps and compares but does not read (`api.md` 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportAddress {
    length: u8,
    bytes: [u8; MAX_TRANSPORT_ADDRESS_LENGTH],
}

impl Default for TransportAddress {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl TransportAddress {
    /// No address.
    pub const EMPTY: Self = Self { length: 0, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] };

    /// The address of `bytes`; `None` if they are longer than
    /// [`MAX_TRANSPORT_ADDRESS_LENGTH`].
    #[must_use]
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut address = Self::EMPTY;
        address.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        address.length = u8::try_from(bytes.len()).ok()?;
        Some(address)
    }

    /// Its bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.length)).unwrap_or(&[])
    }

    /// The number of bytes used.
    #[must_use]
    pub const fn length(&self) -> u8 {
        self.length
    }

    /// The bytes padded with zeros, as `cpb_transport_address` holds them.
    #[must_use]
    pub const fn padded_bytes(&self) -> &[u8; MAX_TRANSPORT_ADDRESS_LENGTH] {
        &self.bytes
    }
}

/// `CPB_DESTINATION_ALL_DEVICES`.
pub const DESTINATION_ALL_DEVICES: u32 = 0;
/// `CPB_DESTINATION_DEVICE`.
pub const DESTINATION_DEVICE: u32 = 1;
/// `CPB_DESTINATION_REPLY`.
pub const DESTINATION_REPLY: u32 = 2;
/// `CPB_DESTINATION_APPLICATION`.
pub const DESTINATION_APPLICATION: u32 = 3;

/// Where a message goes (`cpb_destination`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    /// Every device the transport can reach for the group.
    AllDevices,
    /// One device, with the address its last message came from.
    Device {
        /// The device.
        device: KeyReference,
        /// The address of its last message; empty if none.
        address: TransportAddress,
    },
    /// The address of the message being answered.
    Reply {
        /// That address.
        address: TransportAddress,
    },
    /// The application itself, which keeps the message: a group closure the group owner had made.
    Application,
}

impl Destination {
    /// Its value of `cpb_destination_kind`.
    #[must_use]
    pub const fn kind(&self) -> u32 {
        match self {
            Self::AllDevices => DESTINATION_ALL_DEVICES,
            Self::Device { .. } => DESTINATION_DEVICE,
            Self::Reply { .. } => DESTINATION_REPLY,
            Self::Application => DESTINATION_APPLICATION,
        }
    }
}

/// One part of a message to send (`cpb_transmit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransmitPart<'a> {
    /// Where the message goes.
    pub destination: Destination,
    /// The length of the whole message.
    pub message_length: u64,
    /// The position of this part in the message.
    pub offset: u64,
    /// The bytes of this part.
    pub part: &'a [u8],
}

/// The message being lent in parts.
#[derive(Debug)]
pub(super) struct Lending {
    destination: Destination,
    length: usize,
    offset: usize,
    /// What puts its parts together, for one with owner key updates; without it the area of
    /// messages lent holds the message whole.
    chain: Option<SendingChain>,
}

impl Lending {
    /// The message of `length` bytes to `destination` that the area of messages lent holds whole.
    pub(super) const fn whole((destination, length): (Destination, usize)) -> Self {
        Self::with_chain((destination, length), None)
    }

    /// The same, whose owner key updates `chain` puts in, if there are any.
    pub(super) const fn with_chain((destination, length): (Destination, usize), chain: Option<SendingChain>) -> Self {
        Self { destination, length, offset: 0, chain }
    }

    /// Whether it is a packet to the session of slot `slot` that is sealed as it is lent.
    pub(super) fn is_sealed_for(&self, slot: usize) -> bool {
        self.chain.as_ref().is_some_and(|chain| chain.is_packet_of(slot))
    }
}

/// One part of a message lent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LentPart {
    destination: Destination,
    message_length: usize,
    /// Its bounds in the message.
    start: usize,
    end: usize,
    /// Whether it was put together in the area of parts.
    put_together: bool,
}

/// Where the signature of the own addressed session announcement being written lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnswerSignature {
    /// In the area of the one just made.
    Made,
    /// Among those a host keeps.
    Kept,
}

impl Core<'_> {
    /// The next part of a message to send (`cpb_core_poll_transmit`), or `None`. The bytes stay
    /// valid until the next call into the core. A message that waits for a record to be confirmed
    /// is not given before the confirmation.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` after [`Core::wipe`]; `CPB_STATUS_INTERNAL` for a defect.
    pub fn poll_transmit(&mut self) -> Result<Option<TransmitPart<'_>>, Status> {
        let result = self.check_not_wiped().map(|()| self.advance_and_log()).and_then(|()| self.next_transmit_part());
        let Some(lent) = self.finish(result)? else {
            return Ok(None);
        };
        let part = if lent.put_together {
            lent.end.checked_sub(lent.start).and_then(|length| self.areas.message_part.get(..length))
        } else {
            self.areas.message_out.get(lent.start..lent.end)
        };
        let part = part.ok_or(Status::Internal)?;
        Ok(Some(TransmitPart {
            destination: lent.destination,
            message_length: u64::try_from(lent.message_length).map_err(|_| Status::Internal)?,
            offset: u64::try_from(lent.start).map_err(|_| Status::Internal)?,
            part,
        }))
    }

    /// Writes the next message if none is being lent, and gives its next part.
    fn next_transmit_part(&mut self) -> Result<Option<LentPart>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_TRANSMIT, location);
        let lending = match self.transmit.take() {
            Some(lending) => Some(lending),
            None if self.ends_after_deletions() => None,
            None => self.write_next_message()?,
        };
        let Some(mut lending) = lending else { return Ok(None) };
        let most = usize::try_from(self.config.limits().max_message_part).map_err(|_| internal(here!()))?;
        let start = lending.offset;
        let end = start.saturating_add(most).min(lending.length);
        let part = LentPart {
            destination: lending.destination,
            message_length: lending.length,
            start,
            end,
            put_together: lending.chain.is_some(),
        };
        if let Some(chain) = lending.chain.as_mut() {
            self.write_chain_part(chain, end.saturating_sub(start))?;
        }
        if end < lending.length {
            lending.offset = end;
            self.transmit = Some(lending);
        }
        Ok(Some(part))
    }

    /// Writes the next message waiting into the area of messages lent.
    fn write_next_message(&mut self) -> Result<Option<Lending>, Failure> {
        if !matches!(self.phase, Phase::Started) {
            return Ok(None);
        }
        // What the group owner had made needs no session of the device.
        if let Some(length) = self.write_made_closure()? {
            return Ok(Some(Lending::whole((Destination::Application, length))));
        }
        if let Some(length) = self.write_made_update()? {
            return Ok(Some(Lending::whole((Destination::AllDevices, length))));
        }
        let Some(session) = self.session.filter(|session| matches!(session.announcing, Announcing::Made { .. })) else {
            return Ok(None);
        };
        if session.announcing == (Announcing::Made { queued: false }) || !self.own_announcement_is_signed() {
            // A new device sends nothing but the messages of its bootstrapping (C.3).
            if self.group.is_none() {
                return self.write_next_bootstrapping();
            }
            // A member that may not know this host learns of it before it is answered.
            if !self.is_closed()
                && let Some(host_line) = self.write_owed_host_line()?
            {
                return Ok(Some(host_line));
            }
            if let Some(answer) = self.write_answer()? {
                return Ok(Some(Lending::whole(answer)));
            }
            if let Some(again) = self.write_answer_again()? {
                return Ok(Some(Lending::whole(again)));
            }
            if self.is_closed() {
                return match self.write_clear_reply()? {
                    Some(reply) => Ok(Some(reply)),
                    None => self.write_next_closing(),
                };
            }
            if let Some(host_line) = self.write_next_host_line()? {
                return Ok(Some(host_line));
            }
            if let Some(reply) = self.write_clear_reply()? {
                return Ok(Some(reply));
            }
            if let Some(evidence) = self.write_evidence_to_host()? {
                return Ok(Some(Lending::whole(evidence)));
            }
            if let Some(bootstrapping) = self.write_next_bootstrapping()? {
                return Ok(Some(bootstrapping));
            }
            return self.write_next_packet();
        }
        let length = if self.group.is_some() {
            self.write_own_announcement(session.boot_count)?
        } else {
            let length = self.write_new_device_announcement()?;
            self.own_message_written();
            length
        };
        if let Some(own) = self.session.as_mut() {
            own.announcing = Announcing::Made { queued: false };
        }
        self.step(SECTION_TRANSMIT, here!());
        Ok(Some(Lending::whole((Destination::AllDevices, length))))
    }

    /// Writes the own addressed session announcement that is signed, if any, to its device with
    /// the address of its last message (format 7.2, `api.md` 5.1); its encapsulation is erased
    /// then. A host keeps both for a device that may not know it as its host yet and so discards
    /// the announcement.
    fn write_answer(&mut self) -> Result<Option<(Destination, usize)>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_PIPES, location);
        let Some(answering) = self.answering.filter(|answering| answering.stage == AnswerStage::Signed) else {
            return Ok(None);
        };
        let slot = answering.slot;
        let written = self.write_addressed_announcement(slot, AnswerSignature::Made)?;
        self.answering = None;
        let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
        let areas = &mut self.areas;
        let peer =
            self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()).ok_or_else(|| internal(here!()))?;
        if peer.shown == GroupStateShown::Other {
            let signature =
                areas.answer_signature.get(..suite.lengths().device_signature).ok_or_else(|| internal(here!()))?;
            kept_signature(areas.kept_signatures, suite, slot)
                .ok_or_else(|| internal(here!()))?
                .copy_from_slice(signature);
            peer.pipe.kept_answer = KeptAnswer::Kept;
        } else if let Some(bytes) = peer_bytes(areas.peer_bytes, suite, slot) {
            bytes.own_encapsulation.zeroize();
        }
        areas.answer_signature.zeroize();
        self.step(SECTION_PIPES, here!());
        Ok(Some(written))
    }

    /// Host: writes the own addressed session announcement kept for a device that now shows it
    /// knows this host, the same bytes as before (format 7.2, 7.5); what was kept is erased.
    fn write_answer_again(&mut self) -> Result<Option<(Destination, usize)>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_PIPES, location);
        let wanted =
            |entry: &PeerSlot| entry.peer.as_ref().is_some_and(|peer| peer.pipe.kept_answer == KeptAnswer::Again);
        let Some(slot) = self.peer_table.iter().position(wanted) else { return Ok(None) };
        let written = self.write_addressed_announcement(slot, AnswerSignature::Kept)?;
        let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
        if let Some(signature) = kept_signature(self.areas.kept_signatures, suite, slot) {
            signature.zeroize();
        }
        if let Some(bytes) = peer_bytes(self.areas.peer_bytes, suite, slot) {
            bytes.own_encapsulation.zeroize();
        }
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.pipe.kept_answer = KeptAnswer::Nothing;
        }
        self.step(SECTION_PIPES, here!());
        Ok(Some(written))
    }

    /// Writes the own addressed session announcement to the device of slot `slot` with the
    /// encapsulation in its bytes and the signature `from`, a group member's beside its line (format
    /// 7.2, 7.5), a bootstrapped device's alone: its destination and length.
    fn write_addressed_announcement(
        &mut self,
        slot: usize,
        from: AnswerSignature,
    ) -> Result<(Destination, usize), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_PIPES, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let suite = held.suite;
        let device = self.device_reference().ok_or_else(|| internal(here!()))?;
        let session = self.session.ok_or_else(|| internal(here!()))?;
        let address = self.latest_address(slot);
        let peer = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).ok_or_else(|| internal(here!()))?;
        let destination = Destination::Device { device: peer.device, address };
        let served = self.served_epochs();
        let areas = &mut self.areas;
        let group = served
            .among(areas.group, areas.kept_updates, areas.hosted_groups, &self.config)
            .group(peer.epoch)?
            .ok_or_else(|| internal(here!()))?;
        let signature = match from {
            AnswerSignature::Made => areas.answer_signature.get(..suite.lengths().device_signature),
            AnswerSignature::Kept => kept_signature(areas.kept_signatures, suite, slot).map(|signature| &*signature),
        }
        .ok_or_else(|| internal(here!()))?;
        let announcement = answer(
            suite,
            &AnswerFrom {
                group: &group,
                device: &device,
                boot_count: session.boot_count,
                session_key: areas.session_public,
            },
            peer,
            areas.peer_bytes,
            slot,
            signature,
        )
        .ok_or_else(|| internal(here!()))?;
        let mut writer = SliceWriter::new(areas.message_out);
        if held.is_host() || names_no_own_line(&held) {
            announcement.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        } else {
            let own_line = self
                .group_records
                .own_line
                .and_then(|length| areas.own_line.get(..length))
                .ok_or_else(|| internal(here!()))?;
            let line = group::decode_own_line(own_line, &self.config).map_err(|_| internal(here!()))?.line;
            let message = AnnouncementWithLine {
                minor_version: OWN_MINOR_VERSION,
                group_state_epoch: held.state_epoch,
                group_state_number: held.group_state_number,
                line: line.line,
                announcement: Announcement::Addressed(announcement),
                tail: &[],
            };
            message.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        }
        Ok((destination, writer.written()))
    }

    /// Writes the own session announcement: a group member's inside an `AnnouncementWithLine`
    /// with its own line, the host's and a bootstrapped device's alone (format 7.5; C.3).
    fn write_own_announcement(&mut self, boot_count: u32) -> Result<usize, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_SESSION, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let suite = held.suite;
        let lengths = suite.lengths();
        let device = self.device_reference().ok_or_else(|| internal(here!()))?;
        let areas = &mut self.areas;
        let group = held_group(areas.group, self.group_records.group, &self.config)?;
        let announcement = SessionAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            epoch: group.epoch,
            device: device.as_bytes(),
            session_key: areas.session_public.get(..lengths.session_key).ok_or_else(|| internal(here!()))?,
            boot_count,
            tail: &[],
            device_signature: areas
                .session_signature
                .get(..lengths.device_signature)
                .ok_or_else(|| internal(here!()))?,
        };
        let mut writer = SliceWriter::new(areas.message_out);
        if held.is_host() || names_no_own_line(&held) {
            announcement.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        } else {
            let own_line = self
                .group_records
                .own_line
                .and_then(|length| areas.own_line.get(..length))
                .ok_or_else(|| internal(here!()))?;
            let line = group::decode_own_line(own_line, &self.config).map_err(|_| internal(here!()))?.line;
            let message = AnnouncementWithLine {
                minor_version: OWN_MINOR_VERSION,
                group_state_epoch: held.state_epoch,
                group_state_number: held.group_state_number,
                line: line.line,
                announcement: Announcement::Session(announcement),
                tail: &[],
            };
            message.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        }
        Ok(writer.written())
    }
}
