// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages to send (`api.md` 5.1): the core writes the next message whole into its area of
//! messages lent and gives it in parts of at most `max_message_part` bytes, in order (`api.md`
//! 2.6), each with its destination.

use super::bootstrap::names_no_own_line;
use super::failure::{Failure, SECTION_SESSION, SECTION_TRANSMIT, here};
use super::log::KeyReference;
use super::peers::{KeptAnswer, PeerSlot, answer_signature};
use super::pipes::{AnswerFrom, AnswerStage, SECTION_PIPES, answer};
use super::sending_chain::SendingChain;
use super::session::{Announcing, held_group};
use super::{Core, Phase, group};
use crate::codec::{
    Announcement, AnnouncementWithLine, Element, Number, OWN_MINOR_VERSION, SessionAnnouncement, SliceWriter,
};
use crate::stack::LeftOnStack;
use crate::status::Status;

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
    /// Whether it is given to its end though the own session ends between two of its parts: nothing in it is of
    /// that session, and the core owes it once.
    outlives_session: bool,
    /// What its writing left on the stack.
    left_on_stack: LeftOnStack,
}

impl Lending {
    /// The message of `length` bytes to `destination` that the area of messages lent holds whole.
    pub(super) const fn whole((destination, length): (Destination, usize)) -> Self {
        Self::with_chain((destination, length), None)
    }

    /// The same, whose owner key updates `chain` puts in, if there are any.
    pub(super) const fn with_chain((destination, length): (Destination, usize), chain: Option<SendingChain>) -> Self {
        Self { destination, length, offset: 0, chain, outlives_session: false, left_on_stack: LeftOnStack::Secrets }
    }

    /// The message of `length` bytes to `destination` that the area of messages lent holds whole, which the end
    /// of the own session does not cut short.
    pub(super) fn outliving_session(message: (Destination, usize)) -> Self {
        Self { outlives_session: true, ..Self::with_chain(message, None) }
    }

    /// The packet of a transfer that the area of messages lent holds whole, whose sealing erased what it left.
    pub(super) fn of_transfer(message: (Destination, usize)) -> Self {
        Self { left_on_stack: LeftOnStack::NoSecret, ..Self::whole(message) }
    }

    /// Whether it goes to `device`.
    pub(super) fn goes_to(&self, device: KeyReference) -> bool {
        matches!(self.destination, Destination::Device { device: to, .. } if to == device)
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

impl Core<'_> {
    /// The next part of a message to send (`cpb_core_poll_transmit`), or `None`. The bytes stay
    /// valid until the next call into the core. A message that waits for a record to be confirmed
    /// is not given before the confirmation.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` after [`Core::wipe`] or a refused record; `CPB_STATUS_INTERNAL` for a
    /// defect.
    pub fn poll_transmit(&mut self) -> Result<Option<TransmitPart<'_>>, Status> {
        let begun = self.frequent_call(|core| {
            let result = core.check_serves().map(|()| core.advance_and_log()).and_then(|()| core.begin_message());
            core.finish(result)
        })?;
        let Some(left_on_stack) = begun else {
            self.progress.message_may_wait = false;
            return Ok(None);
        };
        let give_part = |core: &mut Self| {
            let result = core.lend_part();
            core.finish(result)
        };
        let lent = match left_on_stack {
            LeftOnStack::NoSecret => give_part(self),
            LeftOnStack::Secrets => self.lending_call(give_part),
        }?;
        self.progress.output_taken = true;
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

    /// Writes the next message if none is being lent; what the writing of the one being lent left on the stack.
    fn begin_message(&mut self) -> Result<Option<LeftOnStack>, Failure> {
        if self.transmit.is_none() && !self.ends_after_deletions() {
            let count_before = self.progress.count;
            let written = self.write_next_message();
            self.note_secrets_left(match &written {
                Ok(Some(lending)) => lending.left_on_stack == LeftOnStack::Secrets,
                Ok(None) => self.progress.count != count_before,
                Err(_) => true,
            });
            self.transmit = written?;
        }
        Ok(self.transmit.as_ref().map(|lending| lending.left_on_stack))
    }

    /// Gives the next part of the message being lent.
    fn lend_part(&mut self) -> Result<LentPart, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_TRANSMIT, location);
        let mut lending = self.transmit.take().ok_or_else(|| internal(here!()))?;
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
        Ok(part)
    }

    /// The own session ends: no further part of a message of it is given.
    pub(super) fn cut_message_of_session(&mut self) {
        self.transmit = self.transmit.take().filter(|lending| lending.outlives_session);
    }

    /// Writes the next message waiting into the area of messages lent.
    fn write_next_message(&mut self) -> Result<Option<Lending>, Failure> {
        if !matches!(self.phase, Phase::Started) {
            return Ok(None);
        }
        // What the group owner had made needs no session of the device.
        if let Some(length) = self.write_made_closure()? {
            return Ok(Some(Lending::outliving_session((Destination::Application, length))));
        }
        if let Some(length) = self.write_made_update()? {
            return Ok(Some(Lending::outliving_session((Destination::AllDevices, length))));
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
    /// the address of its last message (format 7.2, `api.md` 5.1). Its encapsulation and signature are
    /// kept until a packet of the pipe opens.
    fn write_answer(&mut self) -> Result<Option<(Destination, usize)>, Failure> {
        let Some(answering) = self.answering.filter(|answering| answering.stage == AnswerStage::Signed) else {
            return Ok(None);
        };
        let written = self.write_addressed_announcement(answering.slot)?;
        self.answering = None;
        Ok(Some(written))
    }

    /// Writes the next own addressed session announcement kept that is to be sent again: the same
    /// announcement, beside the line in the group state held now (format 7.2, 7.5). Nothing goes to a
    /// device whose key is copied or revoked while it is (format 6.7, 7.3).
    fn write_answer_again(&mut self) -> Result<Option<(Destination, usize)>, Failure> {
        let wanted = |entry: &PeerSlot| {
            let peer = entry.peer.as_ref().filter(|peer| !peer.marks.keep_away());
            peer.is_some_and(|peer| peer.pipe.kept_answer == KeptAnswer::Again)
        };
        let Some(slot) = self.peer_table.iter().position(wanted) else { return Ok(None) };
        self.write_addressed_announcement(slot).map(Some)
    }

    /// Writes the own addressed session announcement to the device of slot `slot` with the
    /// encapsulation in its bytes and its signature, a group member's beside its line (format 7.2, 7.5),
    /// a bootstrapped device's alone, and keeps both: its destination and length.
    fn write_addressed_announcement(&mut self, slot: usize) -> Result<(Destination, usize), Failure> {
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
        let signature = answer_signature(areas.answer_signatures, suite, slot).ok_or_else(|| internal(here!()))?;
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
                .and_then(|length| length.record_in(areas.own_line))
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
        let written = writer.written();
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.pipe.kept_answer = KeptAnswer::Kept;
        }
        self.step(SECTION_PIPES, here!());
        Ok((destination, written))
    }

    /// Writes the own session announcement: a group member's inside an `AnnouncementWithLine`
    /// with its own line, the host's and a bootstrapped device's alone (format 7.5; C.3).
    fn write_own_announcement(&mut self, boot_count: Number) -> Result<usize, Failure> {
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
                .and_then(|length| length.record_in(areas.own_line))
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
