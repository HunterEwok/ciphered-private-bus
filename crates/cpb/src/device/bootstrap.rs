// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Where bootstrapping meets the rest of the core: what a bootstrapped device is, what is done at each
//! chance to go on, the packets under the keys of an exchange, the messages to send, and the deadlines
//! (format 8, 9.9; C.3, rows of the new device and of the bootstrapped device).
//!
//! The host's side is in [`super::bootstrap_host`] and [`super::bootstrap_admission`], the new device's in
//! [`super::bootstrap_device`], and what both have in common in [`super::bootstrap_exchange`].
//!
//! A bootstrapped device holds a group whose group state names no line of it: its own line index is
//! [`NO_LINE`]. A host holds the session of such a device under the same index, with no permission that
//! links the two.

use super::Core;
use super::bootstrap_device::SECTION_HOST_ANSWER;
use super::bootstrap_exchange::{OwnAnswer, OwnPacket, SECTION_BOOTSTRAPPING, internal};
use super::failure::{Failure, here};
use super::group::HeldGroup;
use super::log::KeyReference;
use super::names::Rule;
use super::packets::{SECTION_POINTER, open_sealed};
use super::peers::Peer;
use super::receive::{Discard, Refusal, SECTION_READING, rule_of};
use super::short_code_host::SECTION_SHORT_CODE;
use super::transmit::{Lending, TransportAddress};
use crate::codec::{AnyMessage, KEY_POINTER_LENGTH, MessageKind, PacketContent, PacketHeader};
use crate::limits::FailedOpen;

/// The line index of a device that the group state held does not name: no line has it, since a group
/// state has at most 65 535 lines (format 6.1).
pub(super) const NO_LINE: u16 = u16::MAX;

/// The section of the bootstrap packets.
pub(super) const SECTION_PACKETS: &core::ffi::CStr = c"format 9.9";
/// The section of packets without a number of their own.
const SECTION_ONCE: &core::ffi::CStr = c"format 9.12";
/// The section of a device that waits for a group state that names it.
const SECTION_WAITING: &core::ffi::CStr = c"format C.3";
/// The section of the kinds of packet and their directions.
const SECTION_KINDS: &core::ffi::CStr = c"format 9.4";

/// Whether `held` is the group of a bootstrapped device, whose group state names no line of it.
pub(super) const fn names_no_own_line(held: &HeldGroup) -> bool {
    held.own_index == NO_LINE
}

/// Why a device without a group discards a message of `kind` while it bootstraps with no code, and the
/// section: no code of its own is open, the window of its short code is closed, or it holds no key. Any other
/// message is one that no new device takes.
const fn without_bootstrapping(kind: Option<MessageKind>) -> (Rule, &'static core::ffi::CStr) {
    match kind {
        Some(MessageKind::BootstrapHostAnnouncement) => (Rule::BootstrappingCode, SECTION_HOST_ANSWER),
        Some(MessageKind::ShortCodeHostAnnouncement | MessageKind::ShortCodeConfirmation) => {
            (Rule::ShortCode, SECTION_SHORT_CODE)
        }
        Some(MessageKind::Packet) => (Rule::PacketKey, SECTION_POINTER),
        _ => (Rule::None, SECTION_BOOTSTRAPPING),
    }
}

impl Peer {
    /// Whether it is a device the host bootstrapped, which no group state held names yet.
    pub(super) const fn is_bootstrapped(&self) -> bool {
        self.line_index == NO_LINE
    }

    /// Whether the pipe with it has its keys and a group state held names it: what a host sends to the
    /// sessions of group members goes to no device it bootstrapped before that (format 9.4).
    pub(super) const fn is_named_with_keys(&self) -> bool {
        self.pipe.keys.is_some() && !self.is_bootstrapped()
    }

    /// Host: owes the device its latest group state certificate; one that nothing shows yet to hold a group
    /// state that names it gets the group state with it (format 9.6, 9.9). Once that packet went, either it
    /// was lost or what the device sent after it: it gets both, of which it takes the one it needs.
    pub(super) fn owe_certificate(&mut self) {
        self.certificate_owed = self.unnamed_from.is_none() || self.update_owed.is_none();
        if self.unnamed_from.is_some() {
            self.update_owed = self.unnamed_from;
        }
    }
}

impl Core<'_> {
    /// Whether the device is bootstrapped: it knows the group, and no group state it held names it yet
    /// (goal 2).
    pub(super) fn is_bootstrapped(&self) -> bool {
        self.group.is_some_and(|held| names_no_own_line(&held))
    }

    /// Goes on with every bootstrapping: signs the answers that wait, writes and reports the admission
    /// requests, reports the codes that closed, and at a new device takes the group once its records are
    /// written.
    pub(super) fn advance_bootstrapping(&mut self) -> Result<(), Failure> {
        self.sign_exchange_answers()?;
        self.advance_admission_requests()?;
        self.report_closed_codes()?;
        self.advance_group_shown()?;
        self.advance_short_code()?;
        self.advance_shown_record()
    }

    /// The bootstrapping ends with the own session: every exchange, and at a new device the code it began
    /// with (C.3, `startup`, `cpb_core_start_session`). The open codes of a host stay.
    pub(super) fn end_bootstrapping_session(&mut self) {
        self.forget_unrequested_peers();
        self.end_exchanges();
        self.end_own_bootstrapping();
        self.retry_admission_requests();
        self.shown_record.retry();
    }

    /// The device is the host no longer: it deletes what it held as one (C.3, host, `owner_key_update`,
    /// `host_line`). Its admission requests do not pass to the next host (format 8.5), and its codes end
    /// with `CPB_EVENT_HOST_LOST`.
    pub(super) fn stop_bootstrapping_devices(&mut self) {
        self.forget_unrequested_peers();
        self.end_exchanges();
        self.delete_admission_requests();
        super::bootstrap_codes::OpenCodes::erase(self.code_table);
    }

    /// Forgets everything of bootstrapping, the codes of a host included, when the core stops.
    pub(super) fn forget_bootstrapping(&mut self) {
        self.end_exchanges();
        self.end_own_bootstrapping();
        super::bootstrap_codes::OpenCodes::erase(self.code_table);
    }

    // ---------------------------------------------------------------------------------------
    // The messages of a device without a group and of a bootstrapped one (C.3).

    /// Takes the message `bytes` at a device that holds no group: a bootstrap host announcement, or that of a
    /// short code and its confirmation, and, once it answered one, the packets under the keys of that
    /// exchange; it discards every other message.
    pub(super) fn take_as_new_device(&mut self, from: &TransportAddress, bytes: &mut [u8]) -> Result<(), Refusal> {
        self.close_passed_window();
        let Some(suite) = self.bootstrapping.map(|bootstrapping| bootstrapping.suite) else {
            let (rule, section) = without_bootstrapping(self.receiving_kind);
            return Err(Discard::new(rule, section, here!()).into());
        };
        if self.receiving_kind == Some(MessageKind::Packet) {
            return self.take_packet(from, bytes);
        }
        match AnyMessage::decode(bytes, suite) {
            Ok(AnyMessage::BootstrapHostAnnouncement(message)) => {
                self.take_bootstrap_host_announcement(from, &message, bytes)
            }
            Ok(AnyMessage::ShortCodeHostAnnouncement(message)) => {
                self.take_short_code_host_announcement(from, &message, bytes)
            }
            Ok(AnyMessage::ShortCodeConfirmation(message)) => self.take_short_code_confirmation(from, &message),
            Ok(_) => Err(Discard::new(Rule::None, SECTION_BOOTSTRAPPING, here!()).into()),
            Err(error) => Err(Discard::new(rule_of(&error), SECTION_READING, here!()).into()),
        }
    }

    /// Discards at a bootstrapped device what only a group member takes, and a `HostLine` that does not
    /// name it: it waits for a group state that does (C.3, bootstrapped device).
    pub(super) fn check_message_for_bootstrapped(message: &AnyMessage<'_>) -> Result<(), Refusal> {
        let refused = match message {
            AnyMessage::AnnouncementWithLine(_)
            | AnyMessage::CopiedKeyEvidence(_)
            | AnyMessage::KeyNotInGroup(_)
            | AnyMessage::AnnouncementWithState(_) => true,
            AnyMessage::HostLine(message) => message.own_line.is_empty(),
            _ => false,
        };
        if refused { Err(Discard::new(Rule::None, SECTION_WAITING, here!()).into()) } else { Ok(()) }
    }

    /// Discards at a bootstrapped device the packets that only a group member takes: it takes the line of
    /// the host and a group state update that names it (C.3, bootstrapped device). At the host, every packet
    /// of a device it bootstrapped and no group state names.
    pub(super) fn check_packet_for_bootstrapped(
        &self,
        content: &PacketContent<'_>,
        device: KeyReference,
        sender_is_bootstrapped: bool,
    ) -> Result<(), Refusal> {
        let taken = match content {
            PacketContent::Line(_) => true,
            PacketContent::GroupStateUpdate(update) => !update.own_line.is_empty(),
            _ => false,
        };
        if sender_is_bootstrapped || (self.is_bootstrapped() && !taken) {
            return Err(Discard::new(Rule::None, SECTION_WAITING, here!()).of(device).into());
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // Packets under the keys of an exchange (format 9.3, 9.9, 9.10, 9.12).

    /// The key pointer of the receiving key of the exchange of slot `slot`, if it holds one.
    pub(super) fn exchange_pointer(&self, slot: usize) -> Option<[u8; KEY_POINTER_LENGTH]> {
        Some(*self.exchange(slot)?.keys.as_ref()?.receive.as_ref()?.keys.key_pointer())
    }

    /// Opens `sealed` in place under the key of the first exchange whose pointer the header names and
    /// under which it opens; gives its slot.
    pub(super) fn open_in_exchange(
        &self,
        header: &PacketHeader,
        aad: &[u8],
        sealed: &mut [u8],
    ) -> Result<Option<usize>, Failure> {
        for slot in self.exchange_slots() {
            if self.exchange_pointer(slot) != Some(header.key_pointer) {
                continue;
            }
            let (suite, crypto) = self.group_crypto()?;
            let keys = self.exchange(slot).and_then(|exchange| exchange.keys.as_ref()?.receive.as_ref());
            let keys = keys.ok_or_else(|| internal(here!()))?;
            if open_sealed(crypto, suite, &keys.keys, header.sequence_number, aad, sealed)? {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    /// Counts a packet of `sealed_length` bytes that did not open against the key of the exchange of slot
    /// `slot`; at Nfail the key is dropped, and the device of the exchange returned (format 9.10).
    pub(super) fn count_failed_in_exchange(&mut self, slot: usize, sealed_length: usize) -> Option<KeyReference> {
        let exchange = self.exchange_mut(slot)?;
        let keys = exchange.keys.as_mut()?;
        if keys.receive.as_mut()?.failed.count_failure(sealed_length) != FailedOpen::DropKey {
            return None;
        }
        keys.receive = None;
        Some(exchange.device)
    }

    /// Takes the opened content `plaintext` of the packet of `sequence_number` under the key of the
    /// exchange of slot `slot`: at the host the bootstrap acknowledgement, at the new device the
    /// bootstrap packet, and nothing else (format 9.9).
    pub(super) fn take_opened_in_exchange(
        &mut self,
        from: &TransportAddress,
        slot: usize,
        sequence_number: u64,
        plaintext: &[u8],
    ) -> Result<(), Refusal> {
        let (suite, _) = self.group_crypto()?;
        let exchange = self.exchange(slot).ok_or_else(|| internal(here!()))?;
        let (device, last) = (exchange.device, exchange.packet_taken);
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location).of(device));
        let content = PacketContent::decode(plaintext, suite)
            .map_err(|error| discard(rule_of(&error), SECTION_READING, here!()))?;
        self.receiving_packet_kind = Some(content.kind());
        let hosts = self.group.is_some_and(|held| held.is_host());
        let fits = match content {
            PacketContent::Bootstrap(_) => !hosts,
            PacketContent::BootstrapAck(_) => hosts,
            _ => false,
        };
        if !fits {
            return Err(discard(Rule::PacketKindForKey, SECTION_KINDS, here!()));
        }
        if last.is_some_and(|last| sequence_number <= last) {
            return Err(discard(Rule::Once, SECTION_ONCE, here!()));
        }
        // Each side takes the packet of the other once. One that comes again tells that the own answer to
        // it did not come: the device sends its acknowledgement once more, and the host goes on with the
        // record of the request (C.3).
        let again = if hosts { self.retry_request_of_code(slot) } else { self.group.is_some() };
        if again {
            if let Some(exchange) = self.exchange_mut(slot) {
                exchange.packet_taken = Some(sequence_number);
                exchange.address = *from;
                exchange.packet = if hosts { exchange.packet } else { OwnPacket::Owed };
            }
            return Err(discard(Rule::Once, SECTION_WAITING, here!()));
        }
        match content {
            PacketContent::Bootstrap(content) => self.take_bootstrap_packet(slot, &content, plaintext)?,
            PacketContent::BootstrapAck(content) => self.take_bootstrap_ack(slot, content.proposed_display_name)?,
            _ => return Err(internal(here!()).into()),
        }
        if let Some(exchange) = self.exchange_mut(slot) {
            exchange.packet_taken = Some(sequence_number);
            exchange.address = *from;
        }
        self.step(SECTION_PACKETS, here!());
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // The messages to send.

    /// Writes the next message of bootstrapping that waits into the area of messages lent: an answer, then
    /// the confirmation of a short code, then a bootstrap packet or its acknowledgement.
    pub(super) fn write_next_bootstrapping(&mut self) -> Result<Option<Lending>, Failure> {
        let queued = |slot: &usize| {
            self.exchange(*slot).is_some_and(|exchange| exchange.answer == OwnAnswer::Signed { queued: true })
        };
        if let Some(slot) = self.exchange_slots().find(queued) {
            return self.write_queued_answer(slot).map(Some);
        }
        if let Some(slot) = self.owed_confirmation() {
            return self.write_short_code_confirmation(slot).map(Some);
        }
        let owed = |slot: &usize| self.exchange(*slot).is_some_and(|exchange| exchange.packet == OwnPacket::Owed);
        let Some(slot) = self.exchange_slots().find(owed) else { return Ok(None) };
        let length = if self.group.is_some_and(|held| held.is_host()) {
            self.write_bootstrap_packet(slot)?
        } else {
            self.write_bootstrap_ack(slot)?
        };
        let Some(length) = length else {
            // The key seals no further packet: nothing more is sent in this exchange (format 9.2).
            self.end_exchange(slot);
            return Ok(None);
        };
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        exchange.packet = OwnPacket::Sent;
        let destination = super::transmit::Destination::Reply { address: exchange.address };
        self.step(SECTION_PACKETS, here!());
        self.own_message_written();
        self.go_on_after_ack()?;
        Ok(Some(Lending::whole((destination, length))))
    }

    /// Writes the signed answer of slot `slot`, to the address of the message it answers.
    fn write_queued_answer(&mut self, slot: usize) -> Result<Lending, Failure> {
        let length = self.write_exchange_answer(slot, super::bootstrap_exchange::AnswerPart::Message)?;
        let exchange = self.exchange_mut(slot).ok_or_else(|| internal(here!()))?;
        exchange.answer = OwnAnswer::Signed { queued: false };
        let destination = super::transmit::Destination::Reply { address: exchange.address };
        self.step(SECTION_BOOTSTRAPPING, here!());
        self.own_message_written();
        Ok(Lending::whole((destination, length)))
    }

    // ---------------------------------------------------------------------------------------
    // Deadlines (`api.md` 4.2).

    /// The earliest time at which bootstrapping has something to do: a code of a host or the window of a
    /// new device closes, or a new device sends its last message again.
    pub(super) fn bootstrapping_deadline(&self) -> Option<u64> {
        let code = super::bootstrap_codes::OpenCodes::deadline(self.code_table);
        [code, self.window_end(), self.own_repeat_time()].into_iter().flatten().min()
    }

    /// Does what bootstrapping has to do at the time held.
    pub(super) fn bootstrapping_timeout(&mut self) {
        self.close_passed_codes();
        self.close_passed_window();
        self.repeat_own_message();
    }
}
