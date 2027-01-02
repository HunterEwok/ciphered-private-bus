// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Sending: responses, errors and notifications wait in the table of outgoing messages until the
//! logical device takes them, and a response stays there for another copy of its request while no
//! other message needs the place.

use cpb::codec::MIN_PACKET_NUMBER;
use cpb::device::log::KeyReference;
use cpb::status::Status;

use crate::limits::free_place;
use crate::log::{LogCause, LogRecord};
use crate::logical_device::{LogicalDevice, PeerDevice};
use crate::message::{ExchangeId, packets_of, write_notification};
use crate::protocols::has_own_functions;
use crate::refusal::{Cause, Refusal};
use crate::slots::{Exchange, Given, OpenTransfer, Outgoing, OutgoingStage, give_packets};
use crate::transfers::{TransferName, next_to_forget};
use crate::{ApplicationProtocols, MAX_EXCHANGE_NUMBER};

/// Why a waiting message is not sent now.
enum Hold {
    /// It may be sent later.
    Wait,
    /// The logical device has no room: no other message can be sent either.
    NoRoom,
    /// It cannot be sent.
    Never(Status),
}

impl Hold {
    const fn of_status(status: Status) -> Self {
        match status {
            Status::NotReady | Status::NoPeerSession | Status::Suspended => Self::Wait,
            Status::Capacity | Status::NumberExhausted => Self::NoRoom,
            status => Self::Never(status),
        }
    }
}

impl ApplicationProtocols<'_> {
    /// Goes on with everything that waits for the logical device: messages that are not sent yet and
    /// transfers to forget. [`Self::handle_event`] and every call that sends do this too; a call on
    /// its own is needed only after the logical device had no room and then sent packets without
    /// reporting an event.
    ///
    /// An offer of Object Transfer that the application has polled and not answered by now is declined
    /// ([`Self::answer_object_offer`]).
    pub fn advance<D: LogicalDevice>(&mut self, device: &mut D, now: u64) {
        self.decline_unanswered_offers(now);
        self.go_on(device, now);
    }

    /// What [`Self::advance`] does, for every call that gives the logical device something.
    pub(crate) fn go_on<D: LogicalDevice>(&mut self, device: &mut D, now: u64) {
        self.follow(now, &device.state());
        self.go_on_with_requests(device, now);
        self.go_on_with_messages(device, now);
        self.forget_discarded(device, now);
    }

    fn go_on_with_requests<D: LogicalDevice>(&mut self, device: &mut D, now: u64) {
        for slot in 0..self.tables.exchanges.len() {
            let Some(Some(exchange)) = self.tables.exchanges.get(slot) else { continue };
            let Some(transfer) = exchange.sending else { continue };
            if exchange.outcome.is_some() {
                // An earlier copy was answered: the rest of this one is not needed. The transfer may
                // have ended by itself, which is as good.
                let _ = device.cancel_transfer(now, &exchange.device.clone(), transfer.number);
                self.set_exchange_sending(slot, None);
            } else {
                self.give_request(device, now, slot);
            }
        }
    }

    /// Gives further packets of the last copy of the request of exchange `slot`.
    pub(crate) fn give_request<D: LogicalDevice>(&mut self, device: &mut D, now: u64, slot: usize) {
        let start = slot.saturating_mul(self.lengths.request);
        let Some(Some(exchange)) = self.tables.exchanges.get_mut(slot) else { return };
        let Some(transfer) = exchange.sending.as_mut() else { return };
        let end = start.saturating_add(exchange.length);
        let request = self.tables.requests.get(start..end).unwrap_or(&[]);
        match give_packets(device, now, &exchange.device, request, transfer) {
            Given::Whole => exchange.sending = None,
            Given::Blocked => {}
            Given::Refused(status) => {
                exchange.sending = None;
                exchange.cause = Some(Cause::RequestRefused(status));
            }
        }
    }

    pub(crate) fn set_exchange_sending(&mut self, slot: usize, sending: Option<OpenTransfer>) {
        if let Some(Some(Exchange { sending: held, .. })) = self.tables.exchanges.get_mut(slot) {
            *held = sending;
        }
    }

    fn go_on_with_messages<D: LogicalDevice>(&mut self, device: &mut D, now: u64) {
        for slot in 0..self.tables.outgoing.len() {
            let Some(Some(message)) = self.tables.outgoing.get(slot) else { continue };
            match message.stage {
                OutgoingStage::Waiting => match self.open_for_message(device, now, slot) {
                    Ok(()) | Err(Hold::Wait) => {}
                    Err(Hold::NoRoom) => {
                        // The logical device begins a new session once its transfer numbers are used.
                        self.follow(now, &device.state());
                        return;
                    }
                    Err(Hold::Never(status)) => self.not_sent(now, slot, Some(status)),
                },
                OutgoingStage::Sending(_) => self.give_message(device, now, slot),
                OutgoingStage::Reserved | OutgoingStage::Sent => {}
            }
        }
    }

    /// Begins the transfer of the waiting message `slot` and gives its packets.
    fn open_for_message<D: LogicalDevice>(&mut self, device: &mut D, now: u64, slot: usize) -> Result<(), Hold> {
        let Some(Some(message)) = self.tables.outgoing.get(slot) else { return Ok(()) };
        // What the logical device would refuse for now is not asked of it: each refusal is a record
        // in its log.
        if device.state().suspended || device.peer(&message.device).is_none_or(|peer| !peer.ready) {
            return Err(Hold::Wait);
        }
        let number = device
            .open_transfer(now, &message.device, packets_of(message.length), message.protocol)
            .map_err(Hold::of_status)?;
        self.own_transfers.add(number);
        if let Some(Some(message)) = self.tables.outgoing.get_mut(slot) {
            message.stage = OutgoingStage::Sending(OpenTransfer { number, next_packet: MIN_PACKET_NUMBER.get() });
        }
        self.give_message(device, now, slot);
        Ok(())
    }

    fn give_message<D: LogicalDevice>(&mut self, device: &mut D, now: u64, slot: usize) {
        let start = slot.saturating_mul(self.lengths.outgoing);
        let Some(Some(message)) = self.tables.outgoing.get_mut(slot) else { return };
        let OutgoingStage::Sending(transfer) = &mut message.stage else { return };
        let bytes = self.tables.outgoing_messages.get(start..start.saturating_add(message.length)).unwrap_or(&[]);
        let given = give_packets(device, now, &message.device, bytes, transfer);
        if given == Given::Whole || transfer.next_packet > MIN_PACKET_NUMBER.get() {
            message.transfer = Some(TransferName {
                boot_count: self.numbering.boot_count,
                group_state_number: self.numbering.group_state_number,
                transfer_number: transfer.number,
            });
        }
        match given {
            Given::Whole => self.sending_ended(slot),
            Given::Blocked => {}
            Given::Refused(status) => self.not_sent(now, slot, Some(status)),
        }
    }

    /// Sets the length of the outgoing message `slot`, whose bytes lie there.
    pub(crate) fn set_outgoing_length(&mut self, slot: usize, length: usize) {
        if let Some(Some(message)) = self.tables.outgoing.get_mut(slot) {
            message.length = length;
        }
    }

    pub(crate) fn set_stage(&mut self, slot: usize, stage: OutgoingStage) {
        if let Some(Some(message)) = self.tables.outgoing.get_mut(slot) {
            message.stage = stage;
        }
    }

    /// The message at `slot` is sent, or will not be: it stays only if another copy can be asked for.
    pub(crate) fn sending_ended(&mut self, slot: usize) {
        let is_notification = matches!(self.tables.outgoing.get(slot), Some(Some(message)) if message.is_notification);
        if is_notification || self.records().keep(slot) {
            self.set_stage(slot, OutgoingStage::Sent);
        } else {
            self.free_outgoing(slot);
        }
    }

    /// Forgets the transfers of discarded messages that have not ended by themselves
    /// (`application-protocols.md` 7.3). The transfer of a message taken whole is left to the logical
    /// device, which uses its place again as soon as another transfer needs it: to forget it at once
    /// would refuse an earlier transfer of the same sender that the network has delayed.
    fn forget_discarded<D: LogicalDevice>(&mut self, device: &mut D, now: u64) {
        // While events wait, a transfer can be one of an earlier session or group state, and its number
        // that of another one. The logical device hashes its key for each answer, so it is asked only if
        // there is something to forget.
        if next_to_forget(self.tables.transfers).is_none() || device.state().state_version > self.last_event {
            return;
        }
        while let Some(place) = next_to_forget(self.tables.transfers) {
            let Some(Some(transfer)) = self.tables.transfers.get_mut(place) else { return };
            transfer.released = true;
            let (sender, number, protocol) = (transfer.sender, transfer.number, transfer.protocol);
            if let Err(status) = device.forget_transfers(&sender, number) {
                self.log_message(LogRecord {
                    cause: LogCause::TransferNotForgotten,
                    device: sender,
                    protocol,
                    exchange: None,
                    code: None,
                    status: Some(status),
                    time: now,
                    dropped_before: 0,
                });
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Places of outgoing messages.

    /// A place for one more outgoing message: a free one, or that of the oldest message kept for
    /// another copy, or that of the oldest one that waits for a device without a session.
    pub(crate) fn find_outgoing_place<D: LogicalDevice>(&self, device: &D) -> Option<usize> {
        let oldest = |wanted: &dyn Fn(&Outgoing) -> bool| {
            self.tables
                .outgoing
                .iter()
                .enumerate()
                .filter_map(|(slot, entry)| entry.as_ref().map(|message| (slot, message)))
                .filter(|(_, message)| wanted(message))
                .min_by_key(|(_, message)| message.order)
                .map(|(slot, _)| slot)
        };
        free_place(self.tables.outgoing).or_else(|| oldest(&|message| message.stage == OutgoingStage::Sent)).or_else(
            || oldest(&|message| message.stage == OutgoingStage::Waiting && device.peer(&message.device).is_none()),
        )
    }

    /// Takes the place `slot` for a message whose bytes, `length` of them, lie there already.
    pub(crate) fn place_message(&mut self, slot: usize, message: Outgoing) {
        if let Some(entry) = self.tables.outgoing.get_mut(slot) {
            *entry = Some(message);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Own identifiers and what every new message of this device checks.

    /// The identifier of the next exchange or notification. It is used only once
    /// [`Self::last_exchange`] is set to it.
    pub(crate) fn next_exchange(&self) -> Result<ExchangeId, Refusal> {
        let boot_count = self.numbering.boot_count;
        if self.began_in_this_session() {
            return Err(Refusal::SessionBeganBefore);
        }
        match self.last_exchange {
            Some(last) if last.boot_count > boot_count => Err(Refusal::SessionBeganBefore),
            Some(ExchangeId { boot_count: last, exchange_number }) if last == boot_count => {
                if exchange_number == MAX_EXCHANGE_NUMBER {
                    return Err(Refusal::ExchangeNumbersUsed);
                }
                Ok(ExchangeId { boot_count, exchange_number: exchange_number.saturating_add(1) })
            }
            _ => Ok(ExchangeId { boot_count, exchange_number: 0 }),
        }
    }

    /// Checks that this device can send to `receiver` now.
    pub(crate) fn check_receiver<D: LogicalDevice>(device: &D, receiver: &KeyReference) -> Result<PeerDevice, Refusal> {
        let peer = device.peer(receiver).ok_or(Refusal::NoPeerSession)?;
        let refusals = [
            (peer.marks.key_copied, Refusal::PeerKeyCopied),
            (peer.marks.key_revoked, Refusal::PeerKeyRevoked),
            (!peer.link.may_send_to, Refusal::NotPermitted),
            (device.state().suspended, Refusal::Suspended),
            (!peer.ready, Refusal::NotReady),
        ];
        match refusals.into_iter().find(|(refused, _)| *refused) {
            Some((_, refusal)) => Err(refusal),
            None => Ok(peer),
        }
    }

    // ---------------------------------------------------------------------------------------
    // Notifications (`application-protocols.md` 3.8).

    /// Sends a notification to `receiver` and gives its identifier. The sender does not learn whether
    /// it arrives.
    ///
    /// # Errors
    ///
    /// Why it was not sent.
    pub fn send_notification<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        receiver: &KeyReference,
        protocol: u16,
        body: &[u8],
    ) -> Result<ExchangeId, Refusal> {
        if has_own_functions(protocol) {
            return Err(Refusal::UnknownProtocol);
        }
        let length = crate::EXCHANGE_HEADER_LENGTH.saturating_add(body.len());
        self.begin_notification(device, now, receiver, protocol, length, |protocols, slot, exchange| {
            write_notification(protocols.outgoing_bytes_mut(slot), exchange, body)
        })
    }

    /// Sends a notification of `length` bytes that `write` puts into the outgoing message of the
    /// place it is given.
    pub(crate) fn begin_notification<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        receiver: &KeyReference,
        protocol: u16,
        length: usize,
        write: impl FnOnce(&mut Self, usize, ExchangeId) -> Option<usize>,
    ) -> Result<ExchangeId, Refusal> {
        self.follow(now, &device.state());
        if self.form(protocol).is_none() {
            return Err(Refusal::UnknownProtocol);
        }
        let exchange = self.next_exchange()?;
        Self::check_receiver(device, receiver)?;
        let slot = self.find_outgoing_place(device).ok_or(Refusal::NoRoom)?;
        // Before a kept response gives way for it.
        if length > self.lengths.outgoing {
            return Err(Refusal::TooLong);
        }
        self.free_outgoing(slot);
        let length = write(self, slot, exchange).ok_or(Refusal::TooLong)?;
        let order = self.next_order();
        self.place_message(
            slot,
            Outgoing {
                order,
                device: *receiver,
                protocol,
                exchange,
                is_notification: true,
                length,
                stage: OutgoingStage::Waiting,
                transfer: None,
            },
        );
        self.last_exchange = Some(exchange);
        self.go_on(device, now);
        Ok(exchange)
    }

    /// Sends a notification again: the same bytes in a new transfer.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHeld`] once another message has taken its place; [`Refusal::StillSending`] while
    /// it is being sent; why it cannot be sent.
    pub fn repeat_notification<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        notification: ExchangeId,
    ) -> Result<(), Refusal> {
        self.follow(now, &device.state());
        let held = self.tables.outgoing.iter().enumerate().find_map(|(slot, entry)| {
            entry
                .as_ref()
                .filter(|message| message.is_notification && message.exchange == notification)
                .map(|message| (slot, message.stage, message.device))
        });
        let (slot, stage, receiver) = held.ok_or(Refusal::NotHeld)?;
        if stage != OutgoingStage::Sent {
            return Err(Refusal::StillSending);
        }
        Self::check_receiver(device, &receiver)?;
        self.set_stage(slot, OutgoingStage::Waiting);
        self.go_on(device, now);
        Ok(())
    }
}
