// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The responder (`application-protocols.md` 3.6 to 3.8): the table of 3.6 is
//! [`ApplicationProtocols::judge`], line by line and in its order.

use cpb::status::Status;

use crate::description::DeviceDescription;
use crate::log::{LogCause, LogRecord};
use crate::logical_device::LogicalDevice;
use crate::membership_request::{self, MEMBERSHIP_REQUEST};
use crate::message::{
    ErrorCode, ExchangeId, MIN_RESPONSE_LENGTH, REQUEST_HEADER_LENGTH, RequestHeader, packets_of, write_error,
    write_response,
};
use crate::object_transfer::{self, OBJECT_TRANSFER};
use crate::protocols::{Notifications, RequestMode, RequestModes, has_own_functions, is_standard};
use crate::receiving::Next;
use crate::records::{Progress, Remembered, SourceKind};
use crate::refusal::Refusal;
use crate::slots::{BodyPlace, Incoming, IncomingStage, Outgoing, OutgoingStage};
use crate::transfers::IncomingTransfer;
use crate::{
    ApplicationProtocols, DEVICE_DESCRIPTION, DiagnosticsMode, ECHO, EXCHANGE_HEADER_LENGTH, RequestHandle,
    TRANSFER_RECEIPT,
};

/// Why a whole request of a protocol of this crate does not reach the application. Only the application
/// knows whether the body of a request of another protocol follows its specification.
fn refused_request<D: LogicalDevice>(
    device: &D,
    protocol: u16,
    body: &[u8],
    hash_length: usize,
) -> Option<(ErrorCode, LogCause)> {
    match protocol {
        // One of a single packet was answered at once, and the protocol has no other.
        _ if is_standard(protocol) => Some((ErrorCode::REQUEST_TOO_LONG, LogCause::RequestTooLong)),
        OBJECT_TRANSFER => object_transfer::refused_request(body, hash_length),
        MEMBERSHIP_REQUEST => {
            let group = device.group();
            membership_request::refused_request(body, group.cipher_suite, group.is_host)
        }
        _ => None,
    }
}

/// Whether `protocol` has requests that only the host answers, and this device is not the host. Such a request
/// gets its answer at once and takes no place for incoming messages (`membership-request.md` 3).
fn is_for_the_host<D: LogicalDevice>(device: &D, protocol: u16) -> bool {
    protocol == MEMBERSHIP_REQUEST && !device.group().is_host
}

/// What the responder does with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// Discards it without an answer.
    Discard(LogCause),
    /// Sends the outgoing message at this place again.
    AnswerAgain(usize),
    /// Sends an error.
    Refuse(Refused),
    /// Goes on: no line up to 8 holds.
    Execute(RequestMode),
}

/// An error in answer to a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Refused {
    code: ErrorCode,
    cause: LogCause,
    /// The request is of the mode at most once and is remembered as refused (lines 7 to 9).
    remembered: bool,
}

/// An error in answer to a request that reached the application, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Answered {
    pub(crate) code: ErrorCode,
    pub(crate) cause: LogCause,
    pub(crate) status: Option<Status>,
}

impl ApplicationProtocols<'_> {
    /// Takes packet 1 of a request, which is the whole request if `whole`.
    pub(crate) fn take_request<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        transfer: &IncomingTransfer,
        header: &RequestHeader,
        body: &[u8],
        whole: bool,
    ) -> Next {
        let mode = self.mode_of(transfer.protocol, body);
        let verdict = self.judge(device, transfer, header, mode);
        let Verdict::Execute(mode) = verdict else {
            self.carry_out(device, now, transfer, header, verdict);
            return Next::Discard;
        };
        if is_for_the_host(device, transfer.protocol) {
            let remembered = mode == RequestMode::AtMostOnce;
            let refused = Refused { code: ErrorCode::NOT_SUPPORTED, cause: LogCause::NotHost, remembered };
            self.refuse(device, now, transfer, header.exchange, refused);
            return Next::Discard;
        }
        // The requests of the standard protocols have one packet and are answered at once.
        if !whole {
            return Next::Store;
        }
        let exchange = header.exchange;
        match transfer.protocol {
            ECHO => {
                let write = |place: &mut [u8]| write_response(place, exchange, body);
                Next::of_answer(self.answer(device, now, transfer, exchange, write))
            }
            DEVICE_DESCRIPTION => {
                self.answer_description(device, now, transfer, exchange, header.max_response_length, body)
            }
            TRANSFER_RECEIPT => self.answer_receipt(device, now, transfer, exchange, body),
            _ => Next::Store,
        }
    }

    /// The mode of a request, by the part of its body in packet 1.
    fn mode_of(&self, protocol: u16, body: &[u8]) -> Option<RequestMode> {
        match self.form(protocol)?.modes {
            RequestModes::All(mode) => Some(mode),
            RequestModes::ByBody(modes) => modes.mode_of(body),
        }
    }

    /// The lines of the table of `application-protocols.md` 3.6 up to 8.
    fn judge<D: LogicalDevice>(
        &mut self,
        device: &D,
        transfer: &IncomingTransfer,
        header: &RequestHeader,
        mode: Option<RequestMode>,
    ) -> Verdict {
        let (sender, protocol) = (&transfer.sender, transfer.protocol);
        // Line 1. A payload shorter than the header is no request at all (`read_first_packet`).
        if header.max_response_length < MIN_RESPONSE_LENGTH {
            return Verdict::Discard(LogCause::UnreadableRequest);
        }
        let Some(form) = self.form(protocol).filter(|form| form.longest_request > 0) else {
            return Verdict::Discard(LogCause::ProtocolNotTaken);
        };
        if !self.takes_from(protocol, sender) {
            return Verdict::Discard(LogCause::ProtocolNotTaken);
        }
        // Line 2.
        let can_answer = !device.state().suspended
            && device
                .peer(sender)
                .is_some_and(|peer| peer.link.may_send_to && !peer.marks.key_revoked && !peer.marks.key_copied);
        if !can_answer {
            return Verdict::Discard(LogCause::CannotAnswer);
        }
        let refuse = |code, cause, remembered| Verdict::Refuse(Refused { code, cause, remembered });
        let Some(mode) = mode else {
            // Every copy has the same bytes and is refused the same way (3.10).
            return refuse(ErrorCode::MALFORMED_REQUEST, LogCause::ModeNotTold, false);
        };
        let once = mode == RequestMode::AtMostOnce;
        if once {
            if let Some(verdict) = self.judge_exchange(sender, protocol, header) {
                return verdict;
            }
            // Before a refusal that has to be remembered there has to be room for a threshold (3.7).
            if self.records().source(sender, protocol, SourceKind::Requests).is_none() {
                return Verdict::Discard(LogCause::NoRoomForSource);
            }
        }
        // Line 7.
        if transfer.max_length > form.longest_request {
            return refuse(ErrorCode::REQUEST_TOO_LONG, LogCause::RequestTooLong, once);
        }
        // Line 8. The standard protocols are answered at once and take no place for the request.
        let has_place = is_standard(protocol)
            || self.find_incoming_place(&transfer.sender).is_some()
            || is_for_the_host(device, protocol);
        let has_record = !once || self.records().have_room();
        if !has_place || !has_record {
            return refuse(ErrorCode::BUSY, LogCause::NoRoomForRequest, once);
        }
        Verdict::Execute(mode)
    }

    /// Lines 3 to 6, for a request of the mode at most once.
    fn judge_exchange(
        &mut self,
        sender: &cpb::device::log::KeyReference,
        protocol: u16,
        header: &RequestHeader,
    ) -> Option<Verdict> {
        let refuse = |code, cause| Some(Verdict::Refuse(Refused { code, cause, remembered: false }));
        let remembered = self.records().remembered(sender, protocol, SourceKind::Requests, header.exchange);
        match remembered {
            // Line 3.
            Remembered::Record(Progress::Executing) => Some(Verdict::Discard(LogCause::AlreadyExecuting)),
            // Line 4.
            Remembered::Record(Progress::Done { kept: Some(slot), .. }) => Some(Verdict::AnswerAgain(slot)),
            Remembered::Record(Progress::Done { kept: None, code: Some(code) }) => {
                refuse(code, LogCause::AnsweredWithError)
            }
            // Line 5.
            Remembered::Record(Progress::Done { kept: None, code: None }) => {
                refuse(ErrorCode::RESPONSE_NOT_KEPT, LogCause::ResponseNotKept)
            }
            // What was executed earlier in this session is not known.
            _ if self.began_in_this_session() => Some(Verdict::Discard(LogCause::SessionBeganBefore)),
            // Line 6.
            Remembered::AtOrBelowThreshold => refuse(ErrorCode::OUTCOME_UNKNOWN, LogCause::OldRequest),
            Remembered::New if header.responder_boot_count != self.numbering.boot_count => {
                refuse(ErrorCode::OUTCOME_UNKNOWN, LogCause::OldRequest)
            }
            Remembered::New => None,
        }
    }

    fn carry_out<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        transfer: &IncomingTransfer,
        header: &RequestHeader,
        verdict: Verdict,
    ) {
        match verdict {
            Verdict::Discard(cause) => self.log_discarded(now, transfer, Some(header.exchange), cause),
            Verdict::AnswerAgain(slot) => {
                let sent = matches!(self.tables.outgoing.get(slot),
                    Some(Some(message)) if message.stage == OutgoingStage::Sent);
                if sent {
                    self.set_stage(slot, OutgoingStage::Waiting);
                } else {
                    self.log_discarded(now, transfer, Some(header.exchange), LogCause::ResponseStillSending);
                }
            }
            Verdict::Refuse(refused) => self.refuse(device, now, transfer, header.exchange, refused),
            Verdict::Execute(_) => {}
        }
    }

    /// Sends an error. A request that is refused without room for the error is discarded instead, and
    /// a later copy of it is judged anew.
    fn refuse<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        transfer: &IncomingTransfer,
        exchange: ExchangeId,
        refused: Refused,
    ) {
        let Refused { code, cause, remembered } = refused;
        let diagnostic = self.diagnostic(cause.text());
        let Some(slot) =
            self.answer(device, now, transfer, exchange, |place| write_error(place, exchange, code, diagnostic))
        else {
            return;
        };
        if remembered {
            let source = self.records().source(&transfer.sender, transfer.protocol, SourceKind::Requests);
            if let Some(source) = source {
                let order = self.next_order();
                let progress = Progress::Done { kept: Some(slot), code: Some(code) };
                self.records().insert(source, exchange, progress, order);
            }
        }
        self.log_message(LogRecord {
            cause,
            device: transfer.sender,
            protocol: transfer.protocol,
            exchange: Some(exchange),
            code: Some(code),
            status: None,
            time: now,
            dropped_before: 0,
        });
    }

    /// Sends an error in answer to an idempotent request.
    pub(crate) fn refuse_with<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        transfer: &IncomingTransfer,
        exchange: ExchangeId,
        code: ErrorCode,
        cause: LogCause,
    ) {
        self.refuse(device, now, transfer, exchange, Refused { code, cause, remembered: false });
    }

    /// The diagnostic of an error: the cause in debug mode, nothing in release mode (3.9).
    pub(crate) fn diagnostic<'t>(&self, cause: &'t str) -> &'t str {
        if self.effective_diagnostics() == DiagnosticsMode::Debug { cause } else { "" }
    }

    /// Puts an answer to `transfer` among the outgoing messages and gives its place; without a place
    /// or if it does not fit, nothing is sent.
    pub(crate) fn answer<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        transfer: &IncomingTransfer,
        exchange: ExchangeId,
        write: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Option<usize> {
        let place = self.find_outgoing_place(device);
        let written = place.and_then(|slot| {
            self.free_outgoing(slot);
            write(self.outgoing_bytes_mut(slot)).map(|length| (slot, length))
        });
        let Some((slot, length)) = written else {
            self.log_discarded(now, transfer, Some(exchange), LogCause::NoRoomForAnswer);
            return None;
        };
        let order = self.next_order();
        self.place_message(
            slot,
            Outgoing {
                order,
                device: transfer.sender,
                protocol: transfer.protocol,
                exchange,
                is_notification: false,
                length,
                stage: OutgoingStage::Waiting,
                transfer: None,
            },
        );
        Some(slot)
    }

    /// Takes a request that was put together in incoming message `slot`; gives whether it stays there
    /// for the application.
    pub(crate) fn take_whole_request<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        transfer: &IncomingTransfer,
        header: &RequestHeader,
        slot: usize,
        has_short_packet: bool,
    ) -> bool {
        // What packet 1 was judged by may have changed since. Behind a packet 1 that is not full lies
        // nothing that the requester sent.
        let (first_length, whole_length) = self
            .tables
            .incoming
            .get(slot)
            .and_then(Option::as_ref)
            .map_or((0, 0), |message| (message.first_length, message.length));
        let first_packet = self.incoming_bytes(slot).get(..first_length).unwrap_or(&[]);
        let mode = self.mode_of(transfer.protocol, first_packet.get(REQUEST_HEADER_LENGTH..).unwrap_or(&[]));
        let verdict = self.judge(device, transfer, header, mode);
        let Verdict::Execute(mode) = verdict else {
            self.carry_out(device, now, transfer, header, verdict);
            return false;
        };
        let once = mode == RequestMode::AtMostOnce;
        // Line 9.
        let body = self.incoming_bytes(slot).get(REQUEST_HEADER_LENGTH..whole_length).unwrap_or(&[]);
        let refused = if has_short_packet {
            Some((ErrorCode::MALFORMED_REQUEST, LogCause::PacketNotFull))
        } else {
            refused_request(device, transfer.protocol, body, transfer.sender.as_bytes().len())
        };
        if let Some((code, cause)) = refused {
            self.refuse(device, now, transfer, header.exchange, Refused { code, cause, remembered: once });
            return false;
        }
        // Line 10. The place of the answer is taken now, so that the application can always answer.
        let exchange = header.exchange;
        let Some(answer) = self.answer(device, now, transfer, exchange, |_| Some(0)) else { return false };
        self.set_stage(answer, OutgoingStage::Reserved);
        if once {
            let source = self.records().source(&transfer.sender, transfer.protocol, SourceKind::Requests);
            let order = self.next_order();
            let remembered =
                source.is_some_and(|source| self.records().insert(source, exchange, Progress::Executing, order));
            if !remembered {
                self.free_outgoing(answer);
                return false;
            }
        }
        let handle = self.next_order();
        self.set_incoming_stage(
            slot,
            IncomingStage::Request {
                handle,
                mode,
                max_response_length: header.max_response_length,
                answer,
                polled: false,
            },
        );
        true
    }

    // ---------------------------------------------------------------------------------------
    // Answers of the application.

    pub(crate) fn find_request(&self, request: RequestHandle) -> Option<usize> {
        self.tables.incoming.iter().position(|entry| {
            matches!(entry, Some(Incoming { stage: IncomingStage::Request { handle, polled: true, .. }, .. })
                if *handle == request.0)
        })
    }

    /// The body of a request that the application executes; `None` once it is answered.
    #[must_use]
    pub fn request_body(&self, request: RequestHandle) -> Option<&[u8]> {
        let slot = self.find_request(request)?;
        let length = self.tables.incoming.get(slot)?.as_ref()?.length;
        self.incoming_bytes(slot).get(REQUEST_HEADER_LENGTH..length)
    }

    /// Answers a request with a response. A body longer than the requester takes is not sent: the
    /// requester gets the error `response_too_long` in its place (`application-protocols.md` 3.6),
    /// and the call gives `false`.
    ///
    /// # Errors
    ///
    /// [`Refusal::UnknownProtocol`] for a request of a protocol that has functions of its own for its
    /// responses, such as [`Self::send_object_range`];
    /// [`Refusal::NotHeld`] for a request that has been answered; [`Refusal::TooLong`] for a response
    /// that the requester would take but [`crate::Limits::longest_message_sent`] does not allow; the
    /// request then still waits for its answer.
    pub fn send_response<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        request: RequestHandle,
        body: &[u8],
    ) -> Result<bool, Refusal> {
        self.follow(now, &device.state());
        let slot = self.find_request(request).ok_or(Refusal::NotHeld)?;
        let Some(Some(Incoming { protocol, stage: IncomingStage::Request { max_response_length, .. }, .. })) =
            self.tables.incoming.get(slot)
        else {
            return Err(Refusal::NotHeld);
        };
        if has_own_functions(*protocol) {
            return Err(Refusal::UnknownProtocol);
        }
        let length = EXCHANGE_HEADER_LENGTH.saturating_add(body.len());
        if packets_of(length) > *max_response_length {
            let diagnostic = self.diagnostic(LogCause::ResponseTooLong.text());
            self.answer_request(now, slot, Some(ErrorCode::RESPONSE_TOO_LONG), |place, exchange| {
                write_error(place, exchange, ErrorCode::RESPONSE_TOO_LONG, diagnostic)
            })?;
            self.go_on(device, now);
            return Ok(false);
        }
        self.answer_request(now, slot, None, |place, exchange| write_response(place, exchange, body))?;
        self.go_on(device, now);
        Ok(true)
    }

    /// Answers a request with an error. `cause` goes to the requester in debug mode only
    /// ([`Self::set_diagnostics_mode`]), cut to 255 bytes; the application writes it to a log of its
    /// own in either mode. With [`ErrorCode::OBJECT_NOT_AVAILABLE`] of Object Transfer it never goes to the
    /// requester, which would learn from it whether this device holds the object.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgument`] for a code that is not assigned ([`ErrorCode::is_assigned`]): nothing
    /// is sent, and the request still waits for its answer; [`Refusal::NotHeld`] for a request that has
    /// been answered.
    pub fn send_error<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        request: RequestHandle,
        code: ErrorCode,
        cause: &str,
    ) -> Result<(), Refusal> {
        self.follow(now, &device.state());
        if !code.is_assigned() {
            return Err(Refusal::InvalidArgument);
        }
        let slot = self.find_request(request).ok_or(Refusal::NotHeld)?;
        let protocol = self.tables.incoming.get(slot).and_then(Option::as_ref).map_or(0, |message| message.protocol);
        let hides_cause = protocol == OBJECT_TRANSFER && code == ErrorCode::OBJECT_NOT_AVAILABLE;
        let diagnostic = if hides_cause { "" } else { self.diagnostic(cause) };
        self.answer_request(now, slot, Some(code), |place, exchange| write_error(place, exchange, code, diagnostic))?;
        self.go_on(device, now);
        Ok(())
    }

    /// Answers a request of a protocol of this crate with a short response.
    pub(crate) fn respond(&mut self, now: u64, request: RequestHandle, body: &[u8]) -> Result<(), Refusal> {
        let slot = self.find_request(request).ok_or(Refusal::NotHeld)?;
        self.answer_request(now, slot, None, |place, exchange| write_response(place, exchange, body))
    }

    /// Writes the answer of the request at `slot` into the place kept for it, and ends the request.
    pub(crate) fn answer_request(
        &mut self,
        now: u64,
        slot: usize,
        code: Option<ErrorCode>,
        write: impl FnOnce(&mut [u8], ExchangeId) -> Option<usize>,
    ) -> Result<(), Refusal> {
        let error = code.map(|code| Answered { code, cause: LogCause::AnsweredWithError, status: None });
        self.answer_request_because(now, slot, error, write)
    }

    /// Answers a request of a protocol of this crate with an error, whose cause is logged and goes to the
    /// requester in debug mode.
    pub(crate) fn refuse_request(&mut self, now: u64, request: RequestHandle, error: Answered) -> Result<(), Refusal> {
        let slot = self.find_request(request).ok_or(Refusal::NotHeld)?;
        let diagnostic = self.diagnostic(error.cause.text());
        self.answer_request_because(now, slot, Some(error), |place, exchange| {
            write_error(place, exchange, error.code, diagnostic)
        })
    }

    /// Writes the response to a request into its place before it is sent: `write` writes its body and gives its
    /// length. [`Self::send_prepared_response`] sends it. What was prepared is erased with any other answer.
    pub(crate) fn prepare_response<E>(
        &mut self,
        request: RequestHandle,
        write: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Option<Result<usize, E>> {
        let answer = self.place_of_answer(request)?;
        let Some(Some(Outgoing { exchange, .. })) = self.tables.outgoing.get(answer) else { return None };
        let exchange = *exchange;
        let place = self.outgoing_bytes_mut(answer);
        write_response(place, exchange, &[])?;
        let written = write(place.get_mut(EXCHANGE_HEADER_LENGTH..)?);
        if let Ok(length) = written {
            self.set_outgoing_length(answer, EXCHANGE_HEADER_LENGTH.saturating_add(length));
        }
        Some(written)
    }

    /// Sends the response that [`Self::prepare_response`] wrote.
    pub(crate) fn send_prepared_response(&mut self, now: u64, request: RequestHandle) -> Result<(), Refusal> {
        let slot = self.find_request(request).ok_or(Refusal::NotHeld)?;
        let prepared = self
            .place_of_answer(request)
            .and_then(|answer| self.tables.outgoing.get(answer)?.as_ref())
            .map(|message| message.length);
        self.answer_request_because(now, slot, None, |_, _| prepared)
    }

    /// The outgoing message kept for the answer of `request`.
    fn place_of_answer(&self, request: RequestHandle) -> Option<usize> {
        match self.tables.incoming.get(self.find_request(request)?)?.as_ref()?.stage {
            IncomingStage::Request { answer, .. } => Some(answer),
            _ => None,
        }
    }

    /// Gives up an idempotent request without an answer, because a later copy of it takes its place.
    pub(crate) fn drop_request(&mut self, request: RequestHandle) {
        let Some(slot) = self.find_request(request) else { return };
        if let Some(answer) = self.place_of_answer(request) {
            self.free_outgoing(answer);
        }
        self.free_incoming(slot);
    }

    fn answer_request_because(
        &mut self,
        now: u64,
        slot: usize,
        error: Option<Answered>,
        write: impl FnOnce(&mut [u8], ExchangeId) -> Option<usize>,
    ) -> Result<(), Refusal> {
        let Some(Some(message)) = self.tables.incoming.get(slot) else { return Err(Refusal::NotHeld) };
        let IncomingStage::Request { mode, answer, .. } = message.stage else { return Err(Refusal::NotHeld) };
        let (sender, protocol) = (message.sender, message.protocol);
        let exchange = message.exchange.ok_or(Refusal::NotHeld)?;
        if error.is_some() {
            // Another answer may have been prepared there.
            let prepared = self.tables.outgoing.get(answer).and_then(Option::as_ref).map_or(0, |held| held.length);
            crate::erase_start(self.outgoing_bytes_mut(answer), prepared);
        }
        let length = write(self.outgoing_bytes_mut(answer), exchange).ok_or(Refusal::TooLong)?;
        if let Some(Some(outgoing)) = self.tables.outgoing.get_mut(answer) {
            outgoing.length = length;
            outgoing.stage = OutgoingStage::Waiting;
        }
        if mode == RequestMode::AtMostOnce {
            let progress = Progress::Done { kept: Some(answer), code: error.map(|error| error.code) };
            self.records().set_progress(&sender, protocol, exchange, progress);
        }
        self.free_incoming(slot);
        if let Some(Answered { code, cause, status }) = error {
            self.log_message(LogRecord {
                cause,
                device: sender,
                protocol,
                exchange: Some(exchange),
                code: Some(code),
                status,
                time: now,
                dropped_before: 0,
            });
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // Notifications (3.8).

    /// Takes packet 1 of a notification.
    pub(crate) fn take_notification(&mut self, now: u64, transfer: &IncomingTransfer, exchange: ExchangeId) -> Next {
        match self.notification_refused(transfer, exchange) {
            Some(cause) => {
                self.log_discarded(now, transfer, Some(exchange), cause);
                Next::Discard
            }
            None => Next::Store,
        }
    }

    /// Why this device does not take a notification.
    fn notification_refused(&mut self, transfer: &IncomingTransfer, exchange: ExchangeId) -> Option<LogCause> {
        let notifications = self.form(transfer.protocol)?.notifications;
        if !self.takes_from(transfer.protocol, &transfer.sender) {
            return Some(LogCause::ProtocolNotTaken);
        }
        if notifications == Notifications::NotTaken {
            return Some(LogCause::NotificationNotTaken);
        }
        if transfer.max_length > notifications.longest() {
            return Some(LogCause::NotificationTooLong);
        }
        let once = matches!(notifications, Notifications::OnceEach { .. });
        let kind = SourceKind::Notifications;
        let remembered = self.records().remembered(&transfer.sender, transfer.protocol, kind, exchange);
        if once && remembered != Remembered::New {
            return Some(LogCause::NotificationTakenBefore);
        }
        if once && self.records().source(&transfer.sender, transfer.protocol, kind).is_none() {
            return Some(LogCause::NoRoomForSource);
        }
        None
    }

    /// Takes a notification that was put together in incoming message `slot`; gives whether it stays
    /// there for the application.
    pub(crate) fn take_whole_notification(
        &mut self,
        now: u64,
        transfer: &IncomingTransfer,
        exchange: ExchangeId,
        slot: usize,
        has_short_packet: bool,
    ) -> bool {
        let refused = if has_short_packet {
            Some(LogCause::PacketNotFull)
        } else {
            self.notification_refused(transfer, exchange)
        };
        let length = self.tables.incoming.get(slot).and_then(Option::as_ref).map_or(0, |message| message.length);
        let malformed = || {
            transfer.protocol == DEVICE_DESCRIPTION
                && self
                    .incoming_body(BodyPlace::Incoming { slot, start: EXCHANGE_HEADER_LENGTH, end: length })
                    .and_then(DeviceDescription::read)
                    .is_none()
        };
        if let Some(cause) = refused.or_else(|| malformed().then_some(LogCause::MalformedBody)) {
            self.log_discarded(now, transfer, Some(exchange), cause);
            return false;
        }
        let once = self
            .form(transfer.protocol)
            .is_some_and(|form| matches!(form.notifications, Notifications::OnceEach { .. }));
        if once {
            let kind = SourceKind::Notifications;
            let source = self.records().source(&transfer.sender, transfer.protocol, kind);
            let Some(source) = source else { return false };
            let order = self.next_order();
            self.records().insert(source, exchange, Progress::Done { kept: None, code: None }, order);
        }
        let event = self.next_order();
        self.set_incoming_stage(slot, IncomingStage::Notification { event });
        true
    }
}
