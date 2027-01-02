// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The requester (`application-protocols.md` 3.5).

use cpb::codec::MIN_PACKET_NUMBER;
use cpb::device::log::KeyReference;

use crate::description::DeviceDescription;
use crate::limits::{free_place, slot_length};
use crate::log::{LogCause, LogRecord};
use crate::logical_device::LogicalDevice;
use crate::membership_request::{self, MEMBERSHIP_REQUEST};
use crate::message::{
    ErrorCode, ExchangeId, FirstPacket, MIN_RESPONSE_LENGTH, REQUEST_HEADER_LENGTH, RequestHeader, packets_of,
    read_first_packet, usable_diagnostic, write_request,
};
use crate::object_transfer::{self, OBJECT_TRANSFER};
use crate::protocols::{RequestResponse, has_own_functions};
use crate::receipt::TransferReceipt;
use crate::receiving::Next;
use crate::refusal::Refusal;
use crate::slots::{BodyPlace, Decision, Exchange, OpenTransfer};
use crate::transfers::IncomingTransfer;
use crate::{ApplicationProtocols, DEVICE_DESCRIPTION, ECHO, TRANSFER_RECEIPT, Unknown};

impl ApplicationProtocols<'_> {
    /// Sends a request of a protocol of the application and gives the identifier of its exchange,
    /// which ends with [`crate::ProtocolEvent::ExchangeEnded`] or with [`Self::stop_waiting`].
    /// `max_response_length` is the most data packets of the response.
    ///
    /// # Errors
    ///
    /// Why it was not sent: nothing was then sent, and no identifier was used.
    pub fn send_request<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        responder: &KeyReference,
        protocol: u16,
        max_response_length: u32,
        body: &[u8],
    ) -> Result<ExchangeId, Refusal> {
        if has_own_functions(protocol) {
            return Err(Refusal::UnknownProtocol);
        }
        self.begin_exchange(device, now, responder, protocol, max_response_length, body)
    }

    /// Begins an exchange of any protocol.
    pub(crate) fn begin_exchange<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        responder: &KeyReference,
        protocol: u16,
        max_response_length: u32,
        body: &[u8],
    ) -> Result<ExchangeId, Refusal> {
        self.begin_exchange_in_parts(device, now, responder, protocol, max_response_length, [body, &[]])
    }

    /// Begins an exchange whose request has a body of two parts, one behind the other. No other copy of
    /// them is made than the request itself.
    pub(crate) fn begin_exchange_in_parts<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        responder: &KeyReference,
        protocol: u16,
        max_response_length: u32,
        body: [&[u8]; 2],
    ) -> Result<ExchangeId, Refusal> {
        self.follow(now, &device.state());
        let form = self.form(protocol).ok_or(Refusal::UnknownProtocol)?;
        Self::check_response_length(form, max_response_length)?;
        let length = body.iter().fold(REQUEST_HEADER_LENGTH, |length, part| length.saturating_add(part.len()));
        if length > self.lengths.request {
            return Err(Refusal::TooLong);
        }
        let id = self.next_exchange()?;
        let peer = Self::check_responder(device, responder)?;
        let slot = free_place(self.tables.exchanges).ok_or(Refusal::NoRoom)?;
        let number = device.open_transfer(now, responder, packets_of(length), protocol).map_err(Refusal::of_status)?;
        self.own_transfers.add(number);
        // The boot count is the one the pipe of this transfer belongs to: nothing reached the logical
        // device in between.
        let header = RequestHeader { exchange: id, responder_boot_count: peer, max_response_length };
        write_request(self.request_bytes_mut(slot), &header, body).ok_or(Refusal::TooLong)?;
        self.last_exchange = Some(id);
        self.place_exchange(
            slot,
            Exchange {
                id,
                device: *responder,
                protocol,
                max_response_length,
                length,
                written: length,
                copies: 1,
                resumed: false,
                first_sent: now,
                sending: Some(OpenTransfer { number, next_packet: MIN_PACKET_NUMBER.get() }),
                transfer: Some(number),
                cause: None,
                outcome: None,
            },
        );
        self.go_on(device, now);
        Ok(id)
    }

    /// The device is ready to take a response of the length that the request states
    /// (`application-protocols.md` 3.5, item 1).
    fn check_response_length(form: RequestResponse<'_>, max_response_length: u32) -> Result<(), Refusal> {
        if (MIN_RESPONSE_LENGTH..=form.longest_response).contains(&max_response_length) {
            Ok(())
        } else {
            Err(Refusal::InvalidArgument)
        }
    }

    /// Checks that a request can go to `responder` and its response come back; gives the boot count
    /// of the session of the responder.
    fn check_responder<D: LogicalDevice>(device: &D, responder: &KeyReference) -> Result<u32, Refusal> {
        let peer = Self::check_receiver(device, responder)?;
        if !peer.link.may_receive_from {
            return Err(Refusal::ResponseNotPermitted);
        }
        if peer.marks.suspended {
            return Err(Refusal::PeerSuspended);
        }
        Ok(peer.boot_count)
    }

    fn place_exchange(&mut self, slot: usize, exchange: Exchange) {
        if let Some(entry) = self.tables.exchanges.get_mut(slot) {
            *entry = Some(exchange);
        }
    }

    fn find_exchange(&self, id: ExchangeId) -> Option<usize> {
        self.tables.exchanges.iter().position(|entry| entry.as_ref().is_some_and(|exchange| exchange.id == id))
    }

    /// Sends another copy of the request of an exchange: the same bytes in a new transfer. Gives the
    /// number of copies sent. An application that repeats requests takes the lack of a response for
    /// congestion and lengthens the time between copies.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHeld`] for an exchange that has ended; [`Refusal::StillSending`] while the last
    /// copy is being sent; why no request can be sent now. The exchange goes on in every case.
    pub fn repeat_request<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        exchange: ExchangeId,
    ) -> Result<u32, Refusal> {
        self.follow(now, &device.state());
        let slot = self.find_exchange(exchange).ok_or(Refusal::NotHeld)?;
        let Some(Some(held)) = self.tables.exchanges.get_mut(slot) else { return Err(Refusal::NotHeld) };
        if held.outcome.is_some() {
            return Err(Refusal::AlreadyDecided);
        }
        if held.sending.is_some() {
            return Err(Refusal::StillSending);
        }
        Self::check_responder(device, &held.device)?;
        let number = device
            .open_transfer(now, &held.device, packets_of(held.length), held.protocol)
            .map_err(Refusal::of_status)?;
        self.own_transfers.add(number);
        held.sending = Some(OpenTransfer { number, next_packet: MIN_PACKET_NUMBER.get() });
        held.transfer = Some(number);
        held.copies = held.copies.saturating_add(1);
        let copies = held.copies;
        self.go_on(device, now);
        Ok(copies)
    }

    /// Ends an exchange without a response. Its outcome is unknown: the request may have been
    /// executed. A response that still comes is discarded.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHeld`] for an exchange that has ended; [`Refusal::AlreadyDecided`] if its
    /// outcome waits to be polled.
    pub fn stop_waiting<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        exchange: ExchangeId,
    ) -> Result<Unknown, Refusal> {
        self.follow(now, &device.state());
        let slot = self.find_exchange(exchange).ok_or(Refusal::NotHeld)?;
        let Some(Some(held)) = self.tables.exchanges.get(slot) else { return Err(Refusal::NotHeld) };
        if held.outcome.is_some() {
            return Err(Refusal::AlreadyDecided);
        }
        if let Some(transfer) = held.sending {
            // It may have ended by itself, which is as good.
            let _ = device.cancel_transfer(now, &held.device, transfer.number);
        }
        let unknown = Unknown { copies: held.copies, cause: held.cause };
        self.free_exchange(slot);
        self.go_on(device, now);
        Ok(unknown)
    }

    /// The whole request of an exchange, which an application can store in nonvolatile memory to go on
    /// with the exchange after a restart ([`Self::resume_request`]). `None` once the exchange has an
    /// outcome, and for a request that conveys a short bootstrapping code, which is never stored.
    #[must_use]
    pub fn request_message(&self, exchange: ExchangeId) -> Option<&[u8]> {
        let slot = self.find_exchange(exchange)?;
        let held = self.tables.exchanges.get(slot)?.as_ref().filter(|held| held.outcome.is_none())?;
        let start = slot.checked_mul(self.lengths.request)?;
        let message = self.tables.requests.get(start..start.checked_add(held.length)?)?;
        let conveys_short_code = held.protocol == MEMBERSHIP_REQUEST
            && membership_request::conveys_short_code(message.get(REQUEST_HEADER_LENGTH..)?);
        (!conveys_short_code).then_some(message)
    }

    /// Goes on with an exchange of an earlier session from its request, as [`Self::request_message`]
    /// gave it, and sends another copy. A request of the mode at most once is not executed again:
    /// the copy brings the response that is kept, or an error that says what the responder knows.
    /// Unlike a new request, it can be sent in the session in which the protocols were made: no
    /// identifier of that session is needed.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgument`] for bytes that are not a request of an earlier session of this
    /// device, or of an exchange that is held; why it was not sent.
    pub fn resume_request<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        responder: &KeyReference,
        protocol: u16,
        message: &[u8],
    ) -> Result<ExchangeId, Refusal> {
        self.follow(now, &device.state());
        let form = self.form(protocol).ok_or(Refusal::UnknownProtocol)?;
        let Some(FirstPacket::Request { header, body }) = read_first_packet(message) else {
            return Err(Refusal::InvalidArgument);
        };
        // An identifier of this session could be one that another request has or will have.
        let id = header.exchange;
        if id.boot_count >= self.numbering.boot_count || self.find_exchange(id).is_some() {
            return Err(Refusal::InvalidArgument);
        }
        Self::check_response_length(form, header.max_response_length)?;
        let is_refused = match protocol {
            OBJECT_TRANSFER => object_transfer::refused_request(body, responder.as_bytes().len()).is_some(),
            // A request with a short code is made only from the digits that a person enters.
            MEMBERSHIP_REQUEST => {
                membership_request::conveys_short_code(body)
                    || membership_request::refused_request(body, device.group().cipher_suite, true).is_some()
            }
            _ => false,
        };
        if is_refused {
            return Err(Refusal::InvalidArgument);
        }
        if message.len() > self.lengths.request {
            return Err(Refusal::TooLong);
        }
        Self::check_responder(device, responder)?;
        let slot = free_place(self.tables.exchanges).ok_or(Refusal::NoRoom)?;
        let number =
            device.open_transfer(now, responder, packets_of(message.len()), protocol).map_err(Refusal::of_status)?;
        self.own_transfers.add(number);
        if let Some(bytes) = self.request_bytes_mut(slot).get_mut(..message.len()) {
            bytes.copy_from_slice(message);
        }
        self.place_exchange(
            slot,
            Exchange {
                id,
                device: *responder,
                protocol,
                max_response_length: header.max_response_length,
                length: message.len(),
                written: message.len(),
                copies: 1,
                resumed: true,
                first_sent: now,
                sending: Some(OpenTransfer { number, next_packet: MIN_PACKET_NUMBER.get() }),
                transfer: Some(number),
                cause: None,
                outcome: None,
            },
        );
        self.go_on(device, now);
        Ok(id)
    }

    // ---------------------------------------------------------------------------------------
    // Answers.

    /// The exchange without an outcome that an answer from `sender` belongs to.
    fn waiting_exchange(&self, sender: &KeyReference, protocol: u16, id: ExchangeId) -> Option<usize> {
        self.tables.exchanges.iter().position(|entry| {
            entry.as_ref().is_some_and(|exchange| {
                exchange.id == id
                    && exchange.device == *sender
                    && exchange.protocol == protocol
                    && exchange.outcome.is_none()
            })
        })
    }

    /// Takes packet 1 of a response or an error, which is the whole message if `whole`.
    pub(crate) fn take_answer(
        &mut self,
        now: u64,
        transfer: &IncomingTransfer,
        exchange: ExchangeId,
        first: FirstPacket<'_>,
        whole: bool,
    ) -> Next {
        let Some(slot) = self.waiting_exchange(&transfer.sender, transfer.protocol, exchange) else {
            self.log_discarded(now, transfer, Some(exchange), LogCause::NoSuchExchange);
            return Next::Discard;
        };
        let longest =
            self.tables.exchanges.get(slot).and_then(Option::as_ref).map_or(0, |held| held.max_response_length);
        // An answer that is too long never becomes whole, and an error always lies in one packet
        // (`application-protocols.md` 3.2 and 3.6): neither is waited for.
        let decision = match first {
            _ if transfer.max_length > longest => Decision::NotUnderstood,
            FirstPacket::Response { body, .. } if whole => self.read_response(now, slot, body),
            FirstPacket::Response { .. } => return Next::Store,
            FirstPacket::Error { code, diagnostic, .. } if whole => self.read_error(slot, code, diagnostic),
            _ => Decision::NotUnderstood,
        };
        self.decide(now, transfer, slot, decision);
        if decision == Decision::NotUnderstood { Next::Discard } else { Next::Done }
    }

    /// The decision of a response that came whole in one packet.
    fn read_response(&mut self, now: u64, slot: usize, body: &[u8]) -> Decision {
        let Some(Some(exchange)) = self.tables.exchanges.get(slot) else { return Decision::NotUnderstood };
        match exchange.protocol {
            ECHO => return self.read_echo_response(now, slot, body),
            TRANSFER_RECEIPT => return TransferReceipt::read(body).map_or(Decision::NotUnderstood, Decision::Receipt),
            DEVICE_DESCRIPTION if DeviceDescription::read(body).is_none() => return Decision::NotUnderstood,
            _ if !self.follows_request(slot, body) => return Decision::NotUnderstood,
            _ => {}
        }
        self.keep_in_exchange(slot, body)
            .map_or(Decision::NotUnderstood, |length| Decision::Response(BodyPlace::Exchange { length }))
    }

    /// Whether `body` can be the response to the request of exchange `slot`, as far as this crate knows the
    /// protocol. Until the exchange is decided the request lies in its place.
    fn follows_request(&self, slot: usize, body: &[u8]) -> bool {
        let Some(Some(exchange)) = self.tables.exchanges.get(slot) else { return false };
        let hash_length = exchange.device.as_bytes().len();
        let request = || {
            let start = slot.checked_mul(self.lengths.request)?;
            let end = start.checked_add(exchange.length)?;
            self.tables.requests.get(start.checked_add(REQUEST_HEADER_LENGTH)?..end)
        };
        match exchange.protocol {
            OBJECT_TRANSFER => {
                request().is_some_and(|request| object_transfer::follows_request(request, body, hash_length))
            }
            MEMBERSHIP_REQUEST => request().is_some_and(|request| membership_request::follows_request(request, body)),
            _ => true,
        }
    }

    /// Copies what came of the answer to exchange `slot` over its request, which is not sent any more;
    /// its length, or `None` if it does not fit.
    fn keep_in_exchange(&mut self, slot: usize, bytes: &[u8]) -> Option<usize> {
        self.request_bytes_mut(slot).get_mut(..bytes.len())?.copy_from_slice(bytes);
        let exchange = self.tables.exchanges.get_mut(slot)?.as_mut()?;
        exchange.written = exchange.written.max(bytes.len());
        Some(bytes.len())
    }

    fn read_error(&mut self, slot: usize, code: ErrorCode, diagnostic: &[u8]) -> Decision {
        let diagnostic = usable_diagnostic(diagnostic).as_bytes();
        let diagnostic_length = self.keep_in_exchange(slot, diagnostic).unwrap_or(0);
        Decision::Error { code, diagnostic_length }
    }

    /// Takes a response of several packets that was put together in incoming message `slot`; gives
    /// whether the message stays there for the application.
    pub(crate) fn take_whole_response(
        &mut self,
        now: u64,
        transfer: &IncomingTransfer,
        exchange: ExchangeId,
        place: BodyPlace,
        has_short_packet: bool,
    ) -> bool {
        let Some(slot) = self.waiting_exchange(&transfer.sender, transfer.protocol, exchange) else {
            self.log_discarded(now, transfer, Some(exchange), LogCause::NoSuchExchange);
            return false;
        };
        let follows = |body| match transfer.protocol {
            DEVICE_DESCRIPTION => DeviceDescription::read(body).is_some(),
            _ => self.follows_request(slot, body),
        };
        let understood = !has_short_packet && self.incoming_body(place).is_some_and(follows);
        let decision = if understood { Decision::Response(place) } else { Decision::NotUnderstood };
        self.decide(now, transfer, slot, decision);
        understood
    }

    fn decide(&mut self, now: u64, transfer: &IncomingTransfer, slot: usize, decision: Decision) {
        let order = self.next_order();
        let Some(Some(exchange)) = self.tables.exchanges.get_mut(slot) else { return };
        exchange.outcome = Some((order, decision));
        let id = exchange.id;
        if exchange.protocol == MEMBERSHIP_REQUEST {
            // The request may hold the secret of a bootstrapping code (`membership-request.md` 4.4). What
            // came of the answer lies at the start of its place.
            let kept = match decision {
                Decision::Response(BodyPlace::Exchange { length }) => length,
                Decision::Error { diagnostic_length, .. } => diagnostic_length,
                _ => 0,
            };
            let written = exchange.written;
            if let Some(rest) = self.request_bytes_mut(slot).get_mut(kept..written) {
                cpb::device::erase(rest);
            }
        }
        if decision == Decision::NotUnderstood {
            self.log_discarded(now, transfer, Some(id), LogCause::ResponseNotUnderstood);
        }
    }

    /// Logs why a message was discarded.
    pub(crate) fn log_discarded(
        &mut self,
        now: u64,
        transfer: &IncomingTransfer,
        exchange: Option<ExchangeId>,
        cause: LogCause,
    ) {
        self.log_message(LogRecord {
            cause,
            device: transfer.sender,
            protocol: transfer.protocol,
            exchange,
            code: None,
            status: None,
            time: now,
            dropped_before: 0,
        });
    }

    /// The most bytes a request body of this device can have.
    #[must_use]
    pub fn longest_request_body(&self) -> usize {
        slot_length(self.limits.longest_request_sent).unwrap_or(0).saturating_sub(REQUEST_HEADER_LENGTH)
    }
}
