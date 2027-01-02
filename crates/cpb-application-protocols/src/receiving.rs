// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Taking the events of the logical device: the transfers are counted, the messages of Request and
//! Response are put together (`application-protocols.md` 3.2), and the application polls what came of
//! them.

use cpb::codec::{MAX_PAYLOAD_LENGTH, MIN_PACKET_NUMBER};
use cpb::device::events::Event;
use cpb::device::log::KeyReference;
use cpb::device::transfers::{Direction, EndReason, TransferId};

use crate::description::DeviceDescription;
use crate::limits::{free_place, slot_range};
use crate::log::LogCause;
use crate::logical_device::LogicalDevice;
use crate::message::{EXCHANGE_HEADER_LENGTH, Execution, FirstPacket, offset_of, read_first_packet};
use crate::message::{ErrorCode, REQUEST_HEADER_LENGTH};
use crate::object_transfer::{self, OBJECT_TRANSFER};
use crate::refusal::Cause;
use crate::slots::{BodyPlace, Decision, Exchange, Incoming, IncomingStage, OutgoingStage};
use crate::transfers::{IncomingTransfer, TransferName, find_open, insert};
use crate::window::{Window, window_length};
use crate::{ApplicationProtocols, DEVICE_DESCRIPTION, Handled, Lent, Outcome, ProtocolEvent, RequestHandle};

/// What to do with a message after its packet 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// It is dealt with.
    Done,
    /// Its packets are put together until it is whole.
    Store,
    /// It is not wanted, and its further packets are ignored.
    Discard,
}

impl Next {
    /// After an answer that was given a place, or was not.
    pub(crate) const fn of_answer(place: Option<usize>) -> Self {
        if place.is_some() { Self::Done } else { Self::Discard }
    }
}

impl ApplicationProtocols<'_> {
    /// Takes one event that the logical device gave, with the number of the event (`state_version` of
    /// `poll_event`), before the logical device is given any further input.
    ///
    /// The logical device lends the bytes of an event until its next call (`api.md` 2.6), and this
    /// function calls it. An application that wants the bytes of an event for itself therefore copies
    /// them before it passes the event on.
    pub fn handle_event<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        event: &Event,
        state_version: u64,
    ) -> Handled {
        // Before any other call.
        let mut packet = [0; MAX_PAYLOAD_LENGTH];
        let length = self.read_payload(device, event, &mut packet);
        self.last_event = self.last_event.max(state_version);
        self.follow(now, &device.state());
        let handled = match *event {
            Event::TransferOpened { transfer, max_transfer_length, receive_limit, application_protocol } => {
                self.transfer_opened(
                    device,
                    state_version,
                    transfer,
                    max_transfer_length,
                    receive_limit,
                    application_protocol,
                );
                self.whose(application_protocol)
            }
            Event::PacketAccepted { transfer, packet_number, end_of_transfer, .. } => {
                let payload = packet.get(..length).unwrap_or(&[]);
                self.packet_accepted(device, now, transfer, packet_number.get(), end_of_transfer, payload)
            }
            Event::TransferEnded { transfer, reason } if transfer.direction == Direction::Incoming => {
                self.incoming_ended(transfer, reason)
            }
            Event::TransferEnded { transfer, reason } => self.outgoing_ended(now, transfer, reason),
            Event::TransferWritable { transfer, .. } if self.own_transfers.contains(transfer.transfer_number.get()) => {
                Handled::Taken
            }
            _ => {
                self.device_changed(device, event, state_version);
                Handled::ForApplication
            }
        };
        cpb::device::erase(&mut packet);
        self.go_on(device, now);
        handled
    }

    /// Copies the payload of a packet of a message that is wanted, and gives its length.
    fn read_payload<D: LogicalDevice>(
        &self,
        device: &D,
        event: &Event,
        packet: &mut [u8; MAX_PAYLOAD_LENGTH],
    ) -> usize {
        let Event::PacketAccepted { transfer: id, payload, .. } = event else { return 0 };
        let place = find_open(self.tables.transfers, &id.device, id.transfer_number.get());
        let Some(transfer) = place.and_then(|place| self.tables.transfers.get(place)?.as_ref()) else { return 0 };
        if transfer.discarded || self.form(transfer.protocol).is_none() {
            return 0;
        }
        let payload = device.event_bytes(*payload);
        let Some(copy) = packet.get_mut(..payload.len()) else { return 0 };
        copy.copy_from_slice(payload);
        payload.len()
    }

    /// Whose a transfer of `protocol` is.
    fn whose(&self, protocol: u16) -> Handled {
        if self.form(protocol).is_some() { Handled::Taken } else { Handled::ForApplication }
    }

    fn sending_message(&self, transfer: TransferId) -> Option<usize> {
        self.tables.outgoing.iter().position(|entry| {
            entry.as_ref().is_some_and(|message| {
                message.device == transfer.device
                    && matches!(message.stage, OutgoingStage::Sending(open) if open.number == transfer.transfer_number.get())
            })
        })
    }

    // ---------------------------------------------------------------------------------------
    // Transfers.

    fn transfer_opened<D: LogicalDevice>(
        &mut self,
        device: &D,
        opened_at: u64,
        id: TransferId,
        max_length: u32,
        receive_limit: u32,
        protocol: u16,
    ) {
        // After a new session or group state a transfer number comes again, and the end of the
        // transfer that had it may be reported later than this one.
        let replaced = find_open(self.tables.transfers, &id.device, id.transfer_number.get());
        if let Some(place) = replaced {
            self.remove_transfer(place);
        }
        let state = device.state();
        let name = device.peer(&id.device).map(|peer| TransferName {
            boot_count: peer.boot_count,
            group_state_number: state.group_state_number,
            transfer_number: id.transfer_number.get(),
        });
        let order = self.next_order();
        let place = insert(
            self.tables.transfers,
            IncomingTransfer {
                order,
                sender: id.device,
                number: id.transfer_number.get(),
                name,
                opened_at,
                named_at: state.state_version,
                protocol,
                max_length,
                receive_limit,
                taken: 0,
                passed: 0,
                last: None,
                discarded: false,
                released: false,
                replaced_open: replaced.is_some(),
            },
        );
        if let Some(place) = place {
            self.window_bits(place).fill(0);
        }
    }

    /// The bits of the window of the transfer at `place`.
    fn window_bits(&mut self, place: usize) -> &mut [u8] {
        window_length(self.receive_window)
            .and_then(|length| slot_range(place, length))
            .and_then(|range| self.tables.windows.get_mut(range))
            .unwrap_or(&mut [])
    }

    /// Forgets the transfer at `place` and what was put together of its message.
    fn remove_transfer(&mut self, place: usize) {
        let removed = self.tables.transfers.get_mut(place).and_then(Option::take);
        if let Some(slot) = removed.and_then(|transfer| self.assembling(transfer.order)) {
            self.free_incoming(slot);
        }
    }

    /// The incoming message that is being put together from the transfer `order`.
    pub(crate) fn assembling(&self, order: u64) -> Option<usize> {
        self.tables.incoming.iter().position(|entry| {
            entry
                .as_ref()
                .is_some_and(|message| message.transfer == order && message.stage == IncomingStage::Assembling)
        })
    }

    fn incoming_ended(&mut self, id: TransferId, reason: EndReason) -> Handled {
        let Some(place) = find_open(self.tables.transfers, &id.device, id.transfer_number.get()) else {
            return Handled::ForApplication;
        };
        let Some(Some(transfer)) = self.tables.transfers.get_mut(place) else { return Handled::ForApplication };
        let protocol = transfer.protocol;
        if core::mem::take(&mut transfer.replaced_open) {
            // The end of the earlier transfer with this number.
            return self.whose(protocol);
        }
        let order = transfer.order;
        let answered = self
            .assembling(order)
            .and_then(|slot| self.tables.incoming.get(slot))
            .and_then(|entry| entry.as_ref().filter(|message| message.is_answer)?.exchange);
        for own in self.tables.exchanges.iter_mut().flatten() {
            if own.device == id.device && own.protocol == protocol && Some(own.id) == answered && own.outcome.is_none()
            {
                own.cause = Some(Cause::ResponseCut(reason));
            }
        }
        self.remove_transfer(place);
        self.whose(protocol)
    }

    fn outgoing_ended(&mut self, now: u64, id: TransferId, reason: EndReason) -> Handled {
        if !self.own_transfers.contains(id.transfer_number.get()) {
            return Handled::ForApplication;
        }
        // An end by a new session or group state of this device was followed already with its state:
        // a transfer that is open since then has the number of the one that ended.
        if matches!(reason, EndReason::SessionEnded | EndReason::GroupStateChanged) {
            return Handled::Taken;
        }
        for exchange in self.tables.exchanges.iter_mut().flatten() {
            if exchange.device == id.device && exchange.transfer == Some(id.transfer_number.get()) {
                exchange.transfer = None;
                exchange.sending = None;
                if exchange.outcome.is_none() {
                    exchange.cause = Some(Cause::RequestCut(reason));
                }
            }
        }
        if let Some(slot) = self.sending_message(id) {
            self.not_sent(now, slot, None);
        }
        Handled::Taken
    }

    /// Takes from an event that is for the application what the protocols need of it.
    fn device_changed<D: LogicalDevice>(&mut self, logical_device: &D, event: &Event, at: u64) {
        let (changed, cause) = match *event {
            Event::PeerSessionStarted { device } => (Some(device), Cause::PeerRestarted),
            Event::KeyRevocationChanged { device, revoked: true } => (Some(device), Cause::PeerKeyRevoked),
            Event::CopiedKeyEvidence { device } => (Some(device), Cause::PeerKeyCopied),
            // The event names this device too, which is no peer of its own.
            Event::SuspensionChanged { device, suspended: true }
                if logical_device.state().suspended && logical_device.peer(&device).is_none() =>
            {
                (None, Cause::Suspended)
            }
            Event::SuspensionChanged { device, suspended: true } => (Some(device), Cause::PeerSuspended),
            Event::Stopped { .. } => (None, Cause::Stopped),
            Event::GroupStateAccepted { .. } | Event::EpochChanged { .. } | Event::SessionStarted => {
                self.numbers_begin_again(None, at);
                return;
            }
            _ => return,
        };
        if cause == Cause::PeerRestarted {
            self.numbers_begin_again(changed, at);
        }
        for exchange in self.tables.exchanges.iter_mut().flatten() {
            if exchange.outcome.is_none() && changed.is_none_or(|device| device == exchange.device) {
                exchange.cause = Some(cause);
            }
        }
    }

    /// With the event numbered `at` the transfer numbers of `sender`, or of every device, begin again.
    /// A transfer opened before it is over. If it was named after it, its name may not be its own, and
    /// it is reported to nobody.
    fn numbers_begin_again(&mut self, sender: Option<KeyReference>, at: u64) {
        for transfer in self.tables.transfers.iter_mut().flatten() {
            if sender.is_none_or(|sender| sender == transfer.sender) && transfer.opened_at < at {
                transfer.released = true;
                if transfer.named_at >= at {
                    transfer.name = None;
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Packets.

    fn packet_accepted<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        id: TransferId,
        number: u32,
        last: bool,
        payload: &[u8],
    ) -> Handled {
        let Some(place) = find_open(self.tables.transfers, &id.device, id.transfer_number.get()) else {
            return Handled::ForApplication;
        };
        let Some(Some(IncomingTransfer { passed, .. })) = self.tables.transfers.get(place) else {
            return Handled::ForApplication;
        };
        let (passed, width) = (*passed, self.receive_window);
        let mut window = Window { passed, bits: self.window_bits(place), width };
        window.take(number);
        let passed = window.passed;
        let Some(Some(entry)) = self.tables.transfers.get_mut(place) else { return Handled::ForApplication };
        entry.passed = passed;
        entry.taken = entry.taken.saturating_add(1);
        if last {
            entry.last = Some(number);
        }
        let transfer = *entry;
        if self.form(transfer.protocol).is_none() {
            return Handled::ForApplication;
        }
        if transfer.discarded {
            return Handled::Taken;
        }
        let next = if number == MIN_PACKET_NUMBER.get() {
            self.first_packet(device, now, &transfer, payload)
        } else if self.fits(&transfer) {
            Next::Store
        } else {
            // Too long to be put together: packet 1 will say what to answer.
            return Handled::Taken;
        };
        let stored = next == Next::Store && self.store_packet(now, &transfer, number, last, payload);
        if stored && transfer.is_whole() {
            self.message_whole(device, now, &transfer);
        } else if next == Next::Discard || (next == Next::Store && (!stored || !transfer.is_open())) {
            self.discard(&transfer);
        }
        Handled::Taken
    }

    fn fits(&self, transfer: &IncomingTransfer) -> bool {
        transfer.max_length <= self.limits.longest_message_taken
    }

    fn first_packet<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        transfer: &IncomingTransfer,
        payload: &[u8],
    ) -> Next {
        let whole = transfer.has_one_packet();
        let Some(first) = read_first_packet(payload) else {
            self.log_discarded(now, transfer, None, LogCause::UnreadableMessage);
            return Next::Discard;
        };
        match first {
            FirstPacket::Request { header, body } => self.take_request(device, now, transfer, &header, body, whole),
            FirstPacket::ShortRequest { exchange } => {
                self.log_discarded(now, transfer, Some(exchange), LogCause::UnreadableRequest);
                Next::Discard
            }
            FirstPacket::Response { exchange, .. }
            | FirstPacket::Error { exchange, .. }
            | FirstPacket::ShortError { exchange } => self.take_answer(now, transfer, exchange, first, whole),
            FirstPacket::Notification { exchange, .. } => self.take_notification(now, transfer, exchange),
        }
    }

    /// The message of `transfer` is not wanted. What was put together of it goes, and the transfer is
    /// forgotten unless its remaining packets come by themselves.
    pub(crate) fn discard(&mut self, transfer: &IncomingTransfer) {
        if let Some(slot) = self.assembling(transfer.order) {
            self.free_incoming(slot);
        }
        self.mark_discarded(transfer.order);
    }

    fn mark_discarded(&mut self, order: u64) {
        for entry in self.tables.transfers.iter_mut().flatten() {
            if entry.order == order {
                entry.discarded = true;
            }
        }
    }

    /// Stores a packet of a message that takes more than one step; `false` without room for it, or if
    /// not every packet before it was stored.
    fn store_packet(&mut self, now: u64, transfer: &IncomingTransfer, number: u32, last: bool, payload: &[u8]) -> bool {
        let begun = self.assembling(transfer.order);
        let stored = begun.and_then(|slot| self.tables.incoming.get(slot)?.as_ref()).map_or(0, |held| held.packets);
        if stored.saturating_add(1) != transfer.taken {
            // Packets came while the protocol was not defined in this form, and went to the application.
            self.log_discarded(now, transfer, None, LogCause::ProtocolNotTaken);
            return false;
        }
        let Some(slot) = begun.or_else(|| self.begin_message(now, transfer)) else {
            self.log_discarded(now, transfer, None, LogCause::NoRoomForMessage);
            return false;
        };
        let Some(start) = offset_of(number) else { return false };
        let end = start.saturating_add(payload.len());
        let Some(place) = self.incoming_bytes_mut(slot).get_mut(start..end) else { return false };
        place.copy_from_slice(payload);
        let step = self.next_order();
        let Some(Some(message)) = self.tables.incoming.get_mut(slot) else { return false };
        message.last_step = step;
        message.packets = message.packets.saturating_add(1);
        message.written = message.written.max(end);
        if number == MIN_PACKET_NUMBER.get() {
            let first = read_first_packet(payload);
            message.exchange = first.map(FirstPacket::exchange);
            message.is_answer = first.is_some_and(FirstPacket::is_answer);
            message.first_length = payload.len();
        }
        if last {
            message.length = end;
        } else if payload.len() < MAX_PAYLOAD_LENGTH {
            message.has_short_packet = true;
        }
        true
    }

    /// Takes a place for the message of `transfer`, if there is one.
    fn begin_message(&mut self, now: u64, transfer: &IncomingTransfer) -> Option<usize> {
        let slot = self.find_incoming_place(&transfer.sender)?;
        self.give_up(now, slot);
        let last_step = self.next_order();
        *self.tables.incoming.get_mut(slot)? = Some(Incoming {
            transfer: transfer.order,
            sender: transfer.sender,
            protocol: transfer.protocol,
            exchange: None,
            is_answer: false,
            packets: 0,
            written: 0,
            first_length: 0,
            last_step,
            length: 0,
            has_short_packet: false,
            stage: IncomingStage::Assembling,
        });
        Some(slot)
    }

    /// The place for one more message from `sender`: a free one while the sender has fewer than its
    /// limit, otherwise that of its own unfinished message that has waited longest; and, when every
    /// place is taken, that of the longest waiting unfinished message of the sender that has the most
    /// places (`application-protocols.md` 9.4). There is no clock that would end a message whose
    /// packets were lost.
    pub(crate) fn find_incoming_place(&self, sender: &KeyReference) -> Option<usize> {
        let held_by = |device: &KeyReference| {
            self.tables.incoming.iter().flatten().filter(|message| message.sender == *device).count()
        };
        let unfinished = || {
            self.tables
                .incoming
                .iter()
                .enumerate()
                .filter_map(|(slot, entry)| entry.as_ref().map(|message| (slot, message)))
                .filter(|(_, message)| message.stage == IncomingStage::Assembling)
        };
        if held_by(sender) >= self.limits.max_messages_per_sender {
            return unfinished()
                .filter(|(_, message)| message.sender == *sender)
                .min_by_key(|(_, message)| message.last_step)
                .map(|(slot, _)| slot);
        }
        free_place(self.tables.incoming).or_else(|| {
            unfinished()
                .max_by_key(|(_, message)| (held_by(&message.sender), core::cmp::Reverse(message.last_step)))
                .map(|(slot, _)| slot)
        })
    }

    /// Gives up the unfinished message at `slot`, if there is one.
    fn give_up(&mut self, now: u64, slot: usize) {
        let Some(Some(message)) = self.tables.incoming.get(slot) else { return };
        let (order, exchange) = (message.transfer, message.exchange);
        let transfer = self.tables.transfers.iter().flatten().find(|transfer| transfer.order == order).copied();
        if let Some(transfer) = transfer {
            self.log_discarded(now, &transfer, exchange, LogCause::MessageGivenUp);
        }
        self.free_incoming(slot);
        self.mark_discarded(order);
    }

    /// The body of a message that lies in a place for incoming messages.
    pub(crate) fn incoming_body(&self, place: BodyPlace) -> Option<&[u8]> {
        match place {
            BodyPlace::Incoming { slot, start, end } => self.incoming_bytes(slot).get(start..end),
            BodyPlace::Exchange { .. } => None,
        }
    }

    /// Every packet of a message that was put together is there.
    fn message_whole<D: LogicalDevice>(&mut self, device: &D, now: u64, transfer: &IncomingTransfer) {
        let Some(slot) = self.assembling(transfer.order) else { return };
        let Some(Some(message)) = self.tables.incoming.get(slot) else { return };
        let (length, has_short_packet) = (message.length, message.has_short_packet);
        let bytes = self.incoming_bytes(slot).get(..length).unwrap_or(&[]);
        let stays = match read_first_packet(bytes) {
            Some(FirstPacket::Request { header, .. }) => {
                self.take_whole_request(device, now, transfer, &header, slot, has_short_packet)
            }
            Some(FirstPacket::Response { exchange, .. }) => {
                let place = BodyPlace::Incoming { slot, start: EXCHANGE_HEADER_LENGTH, end: length };
                let taken = self.take_whole_response(now, transfer, exchange, place, has_short_packet);
                self.set_incoming_stage(slot, IncomingStage::Response);
                taken
            }
            Some(FirstPacket::Notification { exchange, .. }) => {
                self.take_whole_notification(now, transfer, exchange, slot, has_short_packet)
            }
            _ => false,
        };
        if !stays {
            self.free_incoming(slot);
            self.mark_discarded(transfer.order);
        }
    }

    pub(crate) fn set_incoming_stage(&mut self, slot: usize, stage: IncomingStage) {
        if let Some(Some(message)) = self.tables.incoming.get_mut(slot) {
            message.stage = stage;
        }
    }

    // ---------------------------------------------------------------------------------------
    // Events for the application.

    /// The next event for the application, in the order they happened. What the event before lent is
    /// erased.
    pub fn poll_event(&mut self) -> Option<ProtocolEvent<'_>> {
        match self.lent.take() {
            Some(Lent::Exchange(slot)) => self.free_exchange(slot),
            Some(Lent::Incoming(slot)) => self.free_incoming(slot),
            None => {}
        }
        let ended = self
            .tables
            .exchanges
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| Some((entry.as_ref()?.outcome?.0, Lent::Exchange(slot))));
        let came = self.tables.incoming.iter().enumerate().filter_map(|(slot, entry)| {
            let order = match entry.as_ref()?.stage {
                IncomingStage::Request { handle, polled: false, .. } => handle,
                IncomingStage::Notification { event } => event,
                _ => return None,
            };
            Some((order, Lent::Incoming(slot)))
        });
        let (_, next) = ended.chain(came).min_by_key(|(order, _)| *order)?;
        match next {
            Lent::Exchange(slot) => self.poll_exchange(slot),
            Lent::Incoming(slot) => self.poll_message(slot),
        }
    }

    fn poll_exchange(&mut self, slot: usize) -> Option<ProtocolEvent<'_>> {
        self.lent = Some(Lent::Exchange(slot));
        let Exchange { id, device, protocol, cause, copies, resumed, outcome, .. } =
            self.tables.exchanges.get(slot)?.as_ref()?.clone();
        let (_, decision) = outcome?;
        let start = slot.checked_mul(self.lengths.request)?;
        // The place of a long response goes with the event: the exchange itself has nothing to lend.
        if let Decision::Response(BodyPlace::Incoming { slot: place, .. }) = decision {
            self.free_exchange(slot);
            self.lent = Some(Lent::Incoming(place));
        }
        let own_bytes = |length: usize| self.tables.requests.get(start..start.checked_add(length)?);
        let outcome = match decision {
            Decision::Response(place) => {
                let body = match place {
                    BodyPlace::Exchange { length } => own_bytes(length)?,
                    BodyPlace::Incoming { .. } => self.incoming_body(place)?,
                };
                if protocol == DEVICE_DESCRIPTION {
                    Outcome::Description(DeviceDescription::read(body)?)
                } else {
                    Outcome::Response(body)
                }
            }
            Decision::Receipt(receipt) => Outcome::Receipt(receipt),
            Decision::Echo { round_trip_time } => Outcome::Echo { round_trip_time },
            Decision::Error { code, diagnostic_length } => Outcome::Error {
                code,
                // The only copy belongs to an earlier session or is old: it was not executed
                // (`application-protocols.md` 3.9).
                execution: if code == ErrorCode::OUTCOME_UNKNOWN && copies == 1 && !resumed {
                    Execution::NotExecuted
                } else if protocol == OBJECT_TRANSFER {
                    object_transfer::execution(code)
                } else {
                    code.execution()
                },
                diagnostic: core::str::from_utf8(own_bytes(diagnostic_length)?).unwrap_or(""),
            },
            Decision::NotUnderstood => Outcome::NotUnderstood,
        };
        Some(ProtocolEvent::ExchangeEnded { exchange: id, device, protocol, outcome, cause })
    }

    fn poll_message(&mut self, slot: usize) -> Option<ProtocolEvent<'_>> {
        let message = self.tables.incoming.get_mut(slot)?.as_mut()?;
        let (device, protocol, exchange, length) =
            (message.sender, message.protocol, message.exchange?, message.length);
        if let IncomingStage::Request { handle, mode, max_response_length, polled, .. } = &mut message.stage {
            *polled = true;
            let (request, mode, max_response_length) = (RequestHandle(*handle), *mode, *max_response_length);
            let body = self.incoming_bytes(slot).get(REQUEST_HEADER_LENGTH..length)?;
            return Some(ProtocolEvent::Request {
                request,
                device,
                protocol,
                exchange,
                mode,
                max_response_length,
                body,
            });
        }
        self.lent = Some(Lent::Incoming(slot));
        let body = self.incoming_bytes(slot).get(EXCHANGE_HEADER_LENGTH..length)?;
        if protocol == DEVICE_DESCRIPTION {
            let description = DeviceDescription::read(body)?;
            return Some(ProtocolEvent::Description { device, exchange, description });
        }
        Some(ProtocolEvent::Notification { device, protocol, exchange, body })
    }
}
