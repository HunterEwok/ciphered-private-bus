// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The standard application protocols of **Ciphered Private Bus**, as specified in
//! `docs/spec/application-protocols.md`: the form **Request and Response**, with which an application
//! builds protocols of its own, and the protocols **Echo**, **Device Description** and **Transfer
//! Receipt**; and the protocols **Object Transfer** of `docs/spec/object-transfer.md` and **Membership
//! Request** of `docs/spec/membership-request.md`.
//!
//! The crate stands between the core of the bus (the crate `cpb`) and an application, and uses the
//! core only through its public interface. It is a state machine without input or output, without a
//! clock, without the standard library and without allocation: the application gives it the memory
//! ([`Tables`]), the events of the core and the time, and polls what happened.
//!
//! # Use
//!
//! 1. Make one [`ApplicationProtocols`] for the core before [`cpb::device::Core::start_session`], and
//!    define each protocol with [`ApplicationProtocols::define_protocol`].
//! 2. After every call that gives the core input, poll its events until there are none, and pass each
//!    to [`ApplicationProtocols::handle_event`]. An event that comes back as
//!    [`Handled::ForApplication`] is one the application deals with itself. The bytes that an event
//!    lends are copied first: the core lends them until its next call, and `handle_event` calls it.
//! 3. Poll [`ApplicationProtocols::poll_event`] and [`ApplicationProtocols::poll_log`] until they are
//!    empty, and then what the core has to send.
//! 4. Call [`ApplicationProtocols::advance`] once the core has given everything it had to send, and go on
//!    with step 3 while that gives it more: no event says that the core has room again for the rest of
//!    a message.
//!
//! The crate sets no time to wait and sends no copy by itself: the application decides when to call
//! [`ApplicationProtocols::repeat_request`] and [`ApplicationProtocols::stop_waiting`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod application_data;
mod description;
mod echo;
mod event;
mod hash;
mod host_device;
mod limits;
mod log;
mod logical_device;
mod membership_host;
mod membership_note;
mod membership_record;
mod membership_request;
mod message;
mod object_hash;
mod object_reading;
mod object_transfer;
mod protocols;
mod receipt;
mod receiving;
mod records;
mod refusal;
mod requester;
mod responder;
mod sending;
mod slots;
mod transfers;
mod window;

#[cfg(test)]
mod unit_any_input;
#[cfg(test)]
mod unit_application_data;
#[cfg(test)]
mod unit_description;
#[cfg(test)]
mod unit_echo;
#[cfg(test)]
mod unit_exchange;
#[cfg(test)]
mod unit_forgetting;
#[cfg(test)]
mod unit_logical_device;
#[cfg(test)]
mod unit_membership_host;
#[cfg(test)]
mod unit_membership_network;
#[cfg(test)]
mod unit_membership_request;
#[cfg(test)]
mod unit_message;
#[cfg(test)]
mod unit_object_reading;
#[cfg(test)]
mod unit_object_transfer;
#[cfg(test)]
mod unit_receipt;
#[cfg(test)]
mod unit_requester;
#[cfg(test)]
mod unit_responder;
#[cfg(test)]
mod unit_scripted;
#[cfg(test)]
mod unit_setup;
#[cfg(test)]
mod unit_support;
#[cfg(test)]
mod unit_unwritten_memory;
#[cfg(test)]
mod unit_window;

use cpb::device::log::KeyReference;
use cpb::device::names::DiagnosticsMode;
use cpb::status::Status;

pub use application_data::{
    APPLICATION_DATA_SALT_LENGTH, ApplicationData, ApplicationDataEntries, ApplicationDataEntry, ApplicationDataState,
    ApplicationDataWriter, MAX_APPLICATION_DATA_LENGTH, MAX_ENTRY_NAME_LENGTH, change_application_data,
};
pub use description::{
    DescriptionTexts, DeviceDescription, DeviceKind, MAX_ASKED_PROTOCOLS, MAX_DESCRIPTION_TEXT_LENGTH,
    MAX_OS_NAME_LENGTH, MAX_OS_VERSION_LENGTH, ProtocolEntries, ProtocolEntry,
};
pub use echo::MAX_ECHO_DATA_LENGTH;
pub use event::{Handled, Outcome, ProtocolEvent, RequestHandle, Unknown};
pub use host_device::{CodeNotOpened, HostDevice, WaitingDevice};
pub use limits::{Exception, Limits, Plan, Tables};
pub use log::{LogCause, LogRecord};
pub use logical_device::{DeviceState, GroupData, LogicalDevice, PeerDevice};
pub use membership_host::{HostedMember, MembershipHost, MembershipNotice, MembershipSettings};
pub use membership_note::{CodeMeans, CodeNote, CodeOrigin};
pub use membership_record::MAX_MEMBERSHIP_RECORD_LENGTH;
pub use membership_request::{CodeState, MEMBERSHIP_REQUEST};
pub use message::{
    EXCHANGE_HEADER_LENGTH, ErrorCode, ExchangeId, Execution, MAX_DIAGNOSTIC_LENGTH, MAX_EXCHANGE_NUMBER,
    REQUEST_HEADER_LENGTH,
};
pub use object_hash::{ObjectHash, ObjectHasher};
pub use object_reading::{ObjectReading, ReadingStep};
pub use object_transfer::{
    MAX_OBJECT_TEXT_LENGTH, NotedOffer, OBJECT_TRANSFER, ObjectOffer, ObjectRequest, ObjectResult, OfferAnswer,
    READ_RESPONSE_HEADER_LENGTH, object_range_length,
};
pub use protocols::{
    DEVICE_DESCRIPTION, ECHO, Form, MAX_PRIVATE_NAME_LENGTH, ModeOfRequest, Notifications, PRIVATE_USE_FIRST,
    ProtocolDefinition, RequestMode, RequestModes, RequestResponse, TRANSFER_RECEIPT,
};
pub use receipt::TransferReceipt;
pub use records::{RequestRecord, Source};
pub use refusal::{Cause, Refusal};
pub use slots::{Exchange, Incoming, Outgoing};
use transfers::OwnTransfers;
pub use transfers::{IncomingTransfer, TransferName};

use limits::{slot_length, slot_range};
use log::LogQueue;
use records::Records;

/// The group state and session of the logical device, in which its transfer numbers grow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Numbering {
    boot_count: u32,
    epoch: u16,
    group_state_number: u32,
}

impl Numbering {
    const fn of(state: &DeviceState) -> Self {
        Self { boot_count: state.boot_count, epoch: state.epoch, group_state_number: state.group_state_number }
    }
}

/// What the event polled last lends, freed by the next call that polls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lent {
    Exchange(usize),
    Incoming(usize),
}

/// Bytes of one message in each area of messages.
#[derive(Clone, Copy, Debug)]
struct MessageLengths {
    request: usize,
    outgoing: usize,
    incoming: usize,
}

/// The application protocols of one device over its logical device. See the documentation of the
/// crate for the order of the calls.
#[derive(Debug)]
pub struct ApplicationProtocols<'m> {
    limits: Limits,
    /// The packet numbers per transfer that the logical device remembers.
    receive_window: u32,
    lengths: MessageLengths,
    tables: Tables<'m>,
    log: LogQueue,
    diagnostics: DiagnosticsMode,
    /// What the description of this device says to people.
    texts: DescriptionTexts<'m>,
    kind: DeviceKind<'m>,
    /// The next number of what is ordered by time: events, messages, transfers.
    order: u64,
    /// The boot count the logical device had when the protocols were made. What was sent and
    /// executed in that session is not known, so exchanges and requests of the mode at most once
    /// wait for a later one.
    made_in: u32,
    numbering: Numbering,
    /// The identifier used last.
    last_exchange: Option<ExchangeId>,
    lent: Option<Lent>,
    /// The transfers of this session and group state that carry messages.
    own_transfers: OwnTransfers,
    /// The number of the last event of the logical device that was handled.
    last_event: u64,
}

impl<'m> ApplicationProtocols<'m> {
    /// Makes the protocols of `device` in the memory of `tables`. No protocol is defined yet.
    ///
    /// It empties the tables, but neither reads nor writes the memory for messages
    /// ([`Tables::requests`], [`Tables::outgoing_messages`] and [`Tables::incoming_messages`]), which can
    /// have any contents. None of them is ever sent or given to the application. The protocols write
    /// there only the messages themselves, and erase each of them once it is no longer needed. Memory
    /// that the system provides with the first write is therefore used only as far as messages need it.
    ///
    /// If the logical device is in a session already, exchanges and requests of the mode at most once
    /// wait until it begins another one ([`Refusal::SessionBeganBefore`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::NoRoom`] if a table has fewer entries than [`Limits::plan`] says.
    pub fn new<D: LogicalDevice>(limits: Limits, tables: Tables<'m>, device: &D) -> Result<Self, Refusal> {
        let plan = limits.plan(device.max_open_transfers(), device.receive_window()).ok_or(Refusal::NoRoom)?;
        if !tables.hold(&plan) {
            return Err(Refusal::NoRoom);
        }
        let length = |packets| slot_length(packets).ok_or(Refusal::NoRoom);
        let state = device.state();
        let mut protocols = Self {
            limits,
            receive_window: device.receive_window(),
            lengths: MessageLengths {
                request: length(limits.longest_request_sent)?,
                outgoing: length(limits.longest_message_sent)?,
                incoming: length(limits.longest_message_taken)?,
            },
            tables: tables.cut_to(&plan),
            log: LogQueue::default(),
            diagnostics: DiagnosticsMode::FollowBuild,
            texts: DescriptionTexts::default(),
            kind: DeviceKind::default(),
            order: 0,
            made_in: state.boot_count,
            numbering: Numbering::of(&state),
            last_exchange: None,
            lent: None,
            own_transfers: OwnTransfers::default(),
            last_event: 0,
        };
        protocols.tables.empty();
        protocols.tables.protocols.fill(None);
        protocols.tables.exceptions.fill(None);
        Ok(protocols)
    }

    /// Defines a protocol, or defines it anew, and sets its receive limit in the logical device.
    /// Messages of a protocol that is not defined are not answered. While an exchange of the protocol
    /// is open, the receive limit is no smaller than the longest response its request asks for.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidDefinition`] for a definition that breaks the specification, whose messages
    /// are longer than [`Limits::longest_message_taken`], or whose messages or answers have no place
    /// under these [`Limits`]; [`Refusal::NoRoom`] for one protocol too many; the refusal of the logical
    /// device, which holds receive limits for [`cpb::device::transfers::RECEIVE_LIMIT_ENTRIES`]
    /// protocols and refuses one more with [`Status::Capacity`].
    pub fn define_protocol<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        definition: ProtocolDefinition<'m>,
    ) -> Result<(), Refusal> {
        if !definition.is_valid(&self.limits) {
            return Err(Refusal::InvalidDefinition);
        }
        let held = self
            .tables
            .protocols
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|entry| entry.number == definition.number));
        let place = held.or_else(|| limits::free_place(self.tables.protocols)).ok_or(Refusal::NoRoom)?;
        // Every copy of a request says how long a response this device takes.
        let promised = self
            .tables
            .exchanges
            .iter()
            .flatten()
            .filter(|exchange| exchange.protocol == definition.number && exchange.outcome.is_none())
            .map(|exchange| exchange.max_response_length);
        let receive_limit = promised.fold(definition.receive_limit(), u32::max);
        // No refusal of a limit passes by itself, not even that for want of room.
        device.set_receive_limit(definition.number, receive_limit).map_err(Refusal::LogicalDevice)?;
        if let Some(entry) = self.tables.protocols.get_mut(place) {
            *entry = Some(definition);
        }
        Ok(())
    }

    /// Says whether this device takes the protocol from `device`; it takes every defined protocol
    /// from every device at first. A request or notification it does not take is discarded without an
    /// answer, as one of a protocol the device does not implement.
    ///
    /// # Errors
    ///
    /// [`Refusal::UnknownProtocol`] for a protocol that is not defined; [`Refusal::NoRoom`] for one
    /// exception too many.
    pub fn set_taken_from(&mut self, protocol: u16, device: &KeyReference, taken: bool) -> Result<(), Refusal> {
        if self.definition(protocol).is_none() {
            return Err(Refusal::UnknownProtocol);
        }
        let exception = Exception { device: *device, protocol };
        let held = self.tables.exceptions.iter().position(|entry| *entry == Some(exception));
        match (held, taken) {
            (Some(place), true) => {
                if let Some(entry) = self.tables.exceptions.get_mut(place) {
                    *entry = None;
                }
            }
            (None, false) => {
                let place = limits::free_place(self.tables.exceptions).ok_or(Refusal::NoRoom)?;
                if let Some(entry) = self.tables.exceptions.get_mut(place) {
                    *entry = Some(exception);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Chooses whether the errors this device sends carry the cause as their diagnostic: in debug mode
    /// they do, in release mode the diagnostic is empty (`application-protocols.md` 3.9). At first the
    /// mode follows the build. The log has the cause in both modes. An error that is kept for another
    /// copy of its request loses its diagnostic with the change to release mode.
    pub fn set_diagnostics_mode(&mut self, mode: DiagnosticsMode) {
        self.diagnostics = mode;
        if self.effective_diagnostics() == DiagnosticsMode::Release {
            for slot in 0..self.tables.outgoing.len() {
                self.drop_diagnostic(slot);
            }
        }
    }

    /// Takes the diagnostic out of the outgoing message `slot`, if it is an error.
    fn drop_diagnostic(&mut self, slot: usize) {
        let Some(Some(Outgoing { length, exchange, .. })) = self.tables.outgoing.get(slot) else { return };
        let (length, exchange) = (*length, *exchange);
        let Some(bytes) = self.outgoing_bytes_mut(slot).get_mut(..length) else { return };
        let Some(message::FirstPacket::Error { code, .. }) = message::read_first_packet(bytes) else { return };
        cpb::device::erase(bytes);
        if let Some(length) = message::write_error(bytes, exchange, code, "") {
            self.set_outgoing_length(slot, length);
        }
    }

    /// The next log record, the oldest first.
    pub fn poll_log(&mut self) -> Option<LogRecord> {
        self.log.pop(self.tables.log)
    }

    /// Forgets which notifications were taken from `device` and what
    /// [`ApplicationProtocols::set_taken_from`] said about it. Only for a device that has left the group
    /// for good: its key does not come back, and what was remembered of it would keep its place until
    /// a restart.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgument`] while the logical device holds a session of `device`.
    pub fn forget_device<D: LogicalDevice>(
        &mut self,
        logical_device: &D,
        device: &KeyReference,
    ) -> Result<(), Refusal> {
        if logical_device.peer(device).is_some() {
            return Err(Refusal::InvalidArgument);
        }
        self.records().forget_notifications(device);
        for entry in self.tables.exceptions.iter_mut() {
            if entry.as_ref().is_some_and(|exception| exception.device == *device) {
                *entry = None;
            }
        }
        Ok(())
    }

    /// Forgets every exchange, message and record, erases every byte of a message, and refuses exchanges until the
    /// logical device begins another session. The definitions of the protocols stay, and so does what
    /// [`ApplicationProtocols::set_taken_from`] said.
    pub fn wipe(&mut self) {
        self.erase();
        self.log = LogQueue::default();
        self.lent = None;
        self.made_in = self.made_in.max(self.numbering.boot_count);
    }

    // ---------------------------------------------------------------------------------------
    // What the parts share.

    fn definition(&self, protocol: u16) -> Option<&ProtocolDefinition<'m>> {
        self.tables.protocols.iter().flatten().find(|entry| entry.number == protocol)
    }

    /// The definition of a protocol that uses Request and Response.
    fn form(&self, protocol: u16) -> Option<RequestResponse<'m>> {
        match self.definition(protocol)?.form {
            Form::RequestResponse(form) => Some(form),
            Form::Other { .. } => None,
        }
    }

    /// Whether this device takes `protocol` from `device`.
    fn takes_from(&self, protocol: u16, device: &KeyReference) -> bool {
        !self
            .tables
            .exceptions
            .iter()
            .flatten()
            .any(|exception| exception.protocol == protocol && exception.device == *device)
    }

    fn next_order(&mut self) -> u64 {
        let order = self.order;
        self.order = order.saturating_add(1);
        order
    }

    fn records(&mut self) -> Records<'_> {
        Records { sources: self.tables.sources, records: self.tables.records }
    }

    /// The protocols do not know what happened earlier in this session.
    fn began_in_this_session(&self) -> bool {
        self.numbering.boot_count <= self.made_in
    }

    fn effective_diagnostics(&self) -> DiagnosticsMode {
        match self.diagnostics {
            DiagnosticsMode::FollowBuild if cfg!(debug_assertions) => DiagnosticsMode::Debug,
            DiagnosticsMode::FollowBuild => DiagnosticsMode::Release,
            mode => mode,
        }
    }

    /// The memory of the request of exchange `slot`.
    fn request_bytes_mut(&mut self, slot: usize) -> &mut [u8] {
        slot_range(slot, self.lengths.request).and_then(|range| self.tables.requests.get_mut(range)).unwrap_or(&mut [])
    }

    /// The memory of outgoing message `slot`.
    fn outgoing_bytes_mut(&mut self, slot: usize) -> &mut [u8] {
        slot_range(slot, self.lengths.outgoing)
            .and_then(|range| self.tables.outgoing_messages.get_mut(range))
            .unwrap_or(&mut [])
    }

    /// The memory of incoming message `slot`.
    fn incoming_bytes(&self, slot: usize) -> &[u8] {
        slot_range(slot, self.lengths.incoming)
            .and_then(|range| self.tables.incoming_messages.get(range))
            .unwrap_or(&[])
    }

    fn incoming_bytes_mut(&mut self, slot: usize) -> &mut [u8] {
        slot_range(slot, self.lengths.incoming)
            .and_then(|range| self.tables.incoming_messages.get_mut(range))
            .unwrap_or(&mut [])
    }

    /// Erases every message and empties the tables. Only the places of messages hold any of their bytes:
    /// each place was erased when it was freed.
    fn erase(&mut self) {
        for slot in 0..self.tables.exchanges.len() {
            self.free_exchange(slot);
        }
        for slot in 0..self.tables.outgoing.len() {
            self.free_outgoing(slot);
        }
        for slot in 0..self.tables.incoming.len() {
            self.free_incoming(slot);
        }
        self.tables.empty();
    }

    /// Frees exchange `slot` and erases what was written in its place.
    fn free_exchange(&mut self, slot: usize) {
        let held = self.tables.exchanges.get(slot).and_then(Option::as_ref);
        let written = held.map_or(0, |exchange| exchange.written);
        erase_start(self.request_bytes_mut(slot), written);
        if let Some(entry) = self.tables.exchanges.get_mut(slot) {
            *entry = None;
        }
    }

    /// Frees incoming message `slot` and erases it as far as it came.
    fn free_incoming(&mut self, slot: usize) {
        let held = self.tables.incoming.get(slot).and_then(Option::as_ref);
        let written = held.map_or(0, |message| message.written);
        erase_start(self.incoming_bytes_mut(slot), written);
        if let Some(entry) = self.tables.incoming.get_mut(slot) {
            *entry = None;
        }
    }

    /// Frees outgoing message `slot` and erases it.
    fn free_outgoing(&mut self, slot: usize) {
        let held = self.tables.outgoing.get(slot).and_then(Option::as_ref);
        let written = held.map_or(0, |message| message.length);
        erase_start(self.outgoing_bytes_mut(slot), written);
        self.records().not_kept(slot);
        if let Some(entry) = self.tables.outgoing.get_mut(slot) {
            *entry = None;
        }
    }

    /// Follows the state of the logical device. A new session or group state of its own has ended
    /// every transfer, and its transfer numbers begin again: no packet of a message begun before may
    /// go into a transfer that has the same number by chance.
    fn follow(&mut self, now: u64, state: &DeviceState) {
        let numbering = Numbering::of(state);
        if numbering == self.numbering {
            return;
        }
        let new_session = numbering.boot_count != self.numbering.boot_count;
        self.numbering = numbering;
        self.own_transfers = OwnTransfers::default();
        for exchange in self.tables.exchanges.iter_mut().flatten() {
            if exchange.transfer.take().is_some() && exchange.outcome.is_none() {
                exchange.cause = Some(Cause::TransfersRestarted);
            }
            exchange.sending = None;
        }
        for slot in 0..self.tables.outgoing.len() {
            let sending = matches!(self.tables.outgoing.get(slot), Some(Some(Outgoing { stage, .. }))
                if matches!(stage, slots::OutgoingStage::Sending(_)));
            if sending {
                self.not_sent(now, slot, None);
            }
        }
        if new_session {
            self.records().session_ended();
            // The transfer numbers of the other devices begin again in their pipes to this session.
            for transfer in self.tables.transfers.iter_mut().flatten() {
                transfer.name = None;
            }
        }
    }

    fn log_message(&mut self, record: LogRecord) {
        self.log.push(self.tables.log, record);
    }

    /// Logs that outgoing message `slot` was not sent whole, and ends its sending.
    fn not_sent(&mut self, now: u64, slot: usize, status: Option<Status>) {
        if let Some(message) = self.tables.outgoing.get(slot).and_then(Option::as_ref) {
            let record = LogRecord {
                cause: LogCause::NotSent,
                device: message.device,
                protocol: message.protocol,
                exchange: Some(message.exchange),
                code: None,
                status,
                time: now,
                dropped_before: 0,
            };
            self.log_message(record);
        }
        self.sending_ended(slot);
    }
}

/// Erases the first `written` bytes of a place for a message, and touches none behind them.
fn erase_start(place: &mut [u8], written: usize) {
    if let Some(bytes) = place.get_mut(..written) {
        cpb::device::erase(bytes);
    }
}

impl Drop for ApplicationProtocols<'_> {
    /// Erases the messages.
    fn drop(&mut self) {
        self.erase();
    }
}
