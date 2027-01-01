// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How much the protocols hold, and the memory for it, which the application gives.

use cpb::codec::MAX_PAYLOAD_LENGTH;
use cpb::device::log::KeyReference;

use crate::log::LogRecord;
use crate::protocols::ProtocolDefinition;
use crate::records::{RequestRecord, Source};
use crate::slots::{Exchange, Incoming, Outgoing};
use crate::transfers::IncomingTransfer;
use crate::window::window_length;

/// How much the protocols hold. Lengths of messages are in data packets of 1024 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Exchanges of this device that wait for their outcome or whose outcome the application has
    /// not polled yet.
    pub max_exchanges: usize,
    /// The longest request the device sends.
    pub longest_request_sent: u32,
    /// Responses, errors and notifications that are being sent or are kept for another copy. Each
    /// request the application executes has one of these places from the start.
    pub max_outgoing_messages: usize,
    /// The longest response or notification the device sends.
    pub longest_message_sent: u32,
    /// Messages that are being put together, that wait to be polled, and requests the application
    /// executes.
    pub max_incoming_messages: usize,
    /// The longest message of Request and Response the device takes.
    pub longest_message_taken: u32,
    /// The most of these that come from one device, so that no device can take the places of all
    /// (`application-protocols.md` 9.4).
    pub max_messages_per_sender: usize,
    /// Exchange identifiers remembered as executed or refused, and as taken in notifications.
    pub max_request_records: usize,
    /// Pairs of a device and a protocol for which such identifiers are remembered. A request of the
    /// mode at most once is discarded without a place for its pair (`application-protocols.md` 3.7).
    pub max_request_sources: usize,
    /// Whole transfers remembered for Transfer Receipt beside those the logical device has open.
    pub max_remembered_transfers: usize,
    /// Application protocols defined.
    pub max_protocols: usize,
    /// Pairs of a device and a protocol that the device does not take from that device.
    pub max_exceptions: usize,
    /// Log records waiting to be polled; the oldest are dropped first.
    pub max_log_records: usize,
}

/// The sizes of the tables that [`Limits`] need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Entries of [`Tables::exchanges`].
    pub exchanges: usize,
    /// Entries of [`Tables::outgoing`].
    pub outgoing: usize,
    /// Entries of [`Tables::incoming`].
    pub incoming: usize,
    /// Entries of [`Tables::records`].
    pub records: usize,
    /// Entries of [`Tables::sources`].
    pub sources: usize,
    /// Entries of [`Tables::transfers`].
    pub transfers: usize,
    /// Entries of [`Tables::protocols`].
    pub protocols: usize,
    /// Entries of [`Tables::exceptions`].
    pub exceptions: usize,
    /// Entries of [`Tables::log`].
    pub log: usize,
    /// Bytes of [`Tables::requests`].
    pub request_bytes: usize,
    /// Bytes of [`Tables::outgoing_messages`].
    pub outgoing_bytes: usize,
    /// Bytes of [`Tables::incoming_messages`].
    pub incoming_bytes: usize,
    /// Bytes of [`Tables::windows`].
    pub window_bytes: usize,
}

/// A pair of a device and a protocol that this device does not take from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exception {
    pub(crate) device: KeyReference,
    pub(crate) protocol: u16,
}

/// The memory of the protocols, each table with at least as many entries as [`Plan`] says and every
/// entry `None`. The bytes of the messages and windows may have any value.
#[derive(Debug)]
#[allow(missing_docs, reason = "each field is described by the field of the same table in `Plan`")]
pub struct Tables<'m> {
    pub exchanges: &'m mut [Option<Exchange>],
    pub outgoing: &'m mut [Option<Outgoing>],
    pub incoming: &'m mut [Option<Incoming>],
    pub records: &'m mut [Option<RequestRecord>],
    pub sources: &'m mut [Option<Source>],
    pub transfers: &'m mut [Option<IncomingTransfer>],
    pub protocols: &'m mut [Option<ProtocolDefinition<'m>>],
    pub exceptions: &'m mut [Option<Exception>],
    pub log: &'m mut [Option<LogRecord>],
    pub requests: &'m mut [u8],
    pub outgoing_messages: &'m mut [u8],
    pub incoming_messages: &'m mut [u8],
    pub windows: &'m mut [u8],
}

/// Bytes of `slots` messages of `packets` data packets each.
fn message_bytes(slots: usize, packets: u32) -> Option<usize> {
    slots.checked_mul(slot_length(packets)?)
}

/// Bytes of a message of `packets` data packets.
pub(crate) fn slot_length(packets: u32) -> Option<usize> {
    usize::try_from(packets).ok()?.checked_mul(MAX_PAYLOAD_LENGTH)
}

impl Limits {
    /// The sizes these limits need over a logical device with `max_open_transfers` and
    /// `receive_window`; `None` if the memory would exceed the address space.
    #[must_use]
    pub fn plan(&self, max_open_transfers: u32, receive_window: u32) -> Option<Plan> {
        let transfers = usize::try_from(max_open_transfers).ok()?.checked_add(self.max_remembered_transfers)?;
        Some(Plan {
            exchanges: self.max_exchanges,
            outgoing: self.max_outgoing_messages,
            incoming: self.max_incoming_messages,
            records: self.max_request_records,
            sources: self.max_request_sources,
            transfers,
            protocols: self.max_protocols,
            exceptions: self.max_exceptions,
            log: self.max_log_records,
            request_bytes: message_bytes(self.max_exchanges, self.longest_request_sent)?,
            outgoing_bytes: message_bytes(self.max_outgoing_messages, self.longest_message_sent)?,
            incoming_bytes: message_bytes(self.max_incoming_messages, self.longest_message_taken)?,
            window_bytes: transfers.checked_mul(window_length(receive_window)?)?,
        })
    }
}

impl Tables<'_> {
    /// Whether every table has the entries of `plan`.
    pub(crate) fn hold(&self, plan: &Plan) -> bool {
        self.exchanges.len() >= plan.exchanges
            && self.outgoing.len() >= plan.outgoing
            && self.incoming.len() >= plan.incoming
            && self.records.len() >= plan.records
            && self.sources.len() >= plan.sources
            && self.transfers.len() >= plan.transfers
            && self.protocols.len() >= plan.protocols
            && self.exceptions.len() >= plan.exceptions
            && self.log.len() >= plan.log
            && self.requests.len() >= plan.request_bytes
            && self.outgoing_messages.len() >= plan.outgoing_bytes
            && self.incoming_messages.len() >= plan.incoming_bytes
            && self.windows.len() >= plan.window_bytes
    }

    /// Leaves as many entries for messages as `plan` has places for their bytes.
    pub(crate) fn cut_to(self, plan: &Plan) -> Self {
        Self {
            exchanges: first_entries(self.exchanges, plan.exchanges),
            outgoing: first_entries(self.outgoing, plan.outgoing),
            incoming: first_entries(self.incoming, plan.incoming),
            ..self
        }
    }

    /// Empties every table but the definitions and exceptions of the application. The bytes of the
    /// messages stay as they are.
    pub(crate) fn empty(&mut self) {
        self.exchanges.fill_with(|| None);
        self.outgoing.fill_with(|| None);
        self.incoming.fill_with(|| None);
        self.records.fill(None);
        self.sources.fill(None);
        self.transfers.fill(None);
        self.log.fill(None);
        self.windows.fill(0);
    }
}

/// The first `length` entries of `table`, which has at least as many.
fn first_entries<T>(table: &mut [T], length: usize) -> &mut [T] {
    table.get_mut(..length).unwrap_or(&mut [])
}

/// The place of the first free entry of `table`.
pub(crate) fn free_place<T>(table: &[Option<T>]) -> Option<usize> {
    table.iter().position(Option::is_none)
}

/// The bytes of slot `slot` of an area of messages of `length` bytes each.
pub(crate) fn slot_range(slot: usize, length: usize) -> Option<core::ops::Range<usize>> {
    let start = slot.checked_mul(length)?;
    Some(start..start.checked_add(length)?)
}
