// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The entries of the tables of messages: the own exchanges, the messages being sent and the
//! messages being taken.

use cpb::codec::MAX_PAYLOAD_LENGTH;
use cpb::device::log::KeyReference;
use cpb::status::Status;

use crate::logical_device::LogicalDevice;
use crate::message::{ErrorCode, ExchangeId, offset_of, packets_of};
use crate::protocols::RequestMode;
use crate::receipt::TransferReceipt;
use crate::refusal::Cause;
use crate::transfers::TransferName;

/// The transfer of a message that is being given to the logical device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OpenTransfer {
    /// Its transfer number.
    pub(crate) number: u32,
    /// The number of the next data packet to give.
    pub(crate) next_packet: u32,
}

/// How far [`give_packets`] came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Given {
    /// Every packet is given.
    Whole,
    /// The logical device has no room for the next packet now.
    Blocked,
    /// The logical device refused the next packet.
    Refused(Status),
}

/// Gives the packets of `message` to the logical device as long as it takes them. Every packet but
/// the last is full (`application-protocols.md` 3.2).
pub(crate) fn give_packets<D: LogicalDevice>(
    core: &mut D,
    now: u64,
    receiver: &KeyReference,
    message: &[u8],
    transfer: &mut OpenTransfer,
) -> Given {
    let last = packets_of(message.len());
    loop {
        let number = transfer.next_packet;
        let rest = offset_of(number).and_then(|start| message.get(start..)).unwrap_or(&[]);
        let payload = rest.get(..rest.len().min(MAX_PAYLOAD_LENGTH)).unwrap_or(&[]);
        match core.send_data(now, receiver, transfer.number, number, number >= last, payload) {
            Ok(()) if number >= last => return Given::Whole,
            Ok(()) => transfer.next_packet = number.saturating_add(1),
            Err(Status::Blocked) => return Given::Blocked,
            Err(status) => return Given::Refused(status),
        }
    }
}

/// Where the body of a response lies until the application has polled it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BodyPlace {
    /// In the memory of the request of the exchange, from its start.
    Exchange { length: usize },
    /// In a place for incoming messages.
    Incoming { slot: usize, start: usize, end: usize },
}

/// The outcome of an exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    /// A response.
    Response(BodyPlace),
    /// A response of Echo with the data of the request.
    Echo { round_trip_time: Option<u64> },
    /// A response of Transfer Receipt.
    Receipt(TransferReceipt),
    /// An error; its diagnostic lies in the memory of the request.
    Error { code: ErrorCode, diagnostic_length: usize },
    /// An answer that breaks the specification.
    NotUnderstood,
}

/// An exchange this device began.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    pub(crate) id: ExchangeId,
    pub(crate) device: KeyReference,
    pub(crate) protocol: u16,
    pub(crate) max_response_length: u32,
    /// Bytes of the request, which stay as they are until the outcome: every copy is the same.
    pub(crate) length: usize,
    /// Bytes written in its place from the start: the request, and the answer where it is longer.
    pub(crate) written: usize,
    /// Copies sent, those before a restart not counted.
    pub(crate) copies: u32,
    /// Copies may have been sent before a restart.
    pub(crate) resumed: bool,
    /// When the first copy was sent.
    pub(crate) first_sent: u64,
    /// The transfer of the last copy, until its last packet is given.
    pub(crate) sending: Option<OpenTransfer>,
    /// The number of the transfer of the last copy, while no later session or group state began.
    pub(crate) transfer: Option<u32>,
    pub(crate) cause: Option<Cause>,
    /// The outcome and its place among the events.
    pub(crate) outcome: Option<(u64, Decision)>,
}

/// How far a message this device sends has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutgoingStage {
    /// The place is kept for the response of a request that the application executes.
    Reserved,
    /// No transfer has begun yet.
    Waiting,
    /// Its packets are being given to the logical device.
    Sending(OpenTransfer),
    /// It was given whole and is kept for another copy as long as nothing else needs the place.
    Sent,
}

/// A response, error or notification of this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    /// Increases from message to message.
    pub(crate) order: u64,
    pub(crate) device: KeyReference,
    pub(crate) protocol: u16,
    pub(crate) exchange: ExchangeId,
    pub(crate) is_notification: bool,
    /// Bytes of the message, the only ones written in its place.
    pub(crate) length: usize,
    pub(crate) stage: OutgoingStage,
    /// The transfer in which it was sent last.
    pub(crate) transfer: Option<TransferName>,
}

/// How far a message this device takes has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IncomingStage {
    /// Its packets are being put together.
    Assembling,
    /// A request for the application, which has polled it if `polled`.
    Request { handle: u64, mode: RequestMode, max_response_length: u32, answer: usize, polled: bool },
    /// A notification that waits to be polled.
    Notification { event: u64 },
    /// A response that waits to be polled with the outcome of its exchange.
    Response,
}

/// A message this device takes in more than one step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    /// The transfer it came in ([`crate::transfers::IncomingTransfer::order`]).
    pub(crate) transfer: u64,
    pub(crate) sender: KeyReference,
    pub(crate) protocol: u16,
    /// The exchange, once packet 1 was taken.
    pub(crate) exchange: Option<ExchangeId>,
    /// Packet 1 is that of a response or an error.
    pub(crate) is_answer: bool,
    /// Packets put into its place.
    pub(crate) packets: u32,
    /// Where the furthest of them ends: nothing is written behind it.
    pub(crate) written: usize,
    /// Bytes of packet 1, once it was taken.
    pub(crate) first_length: usize,
    /// Increases with every packet taken: the message with the lowest has waited longest.
    pub(crate) last_step: u64,
    /// Bytes of the message, once its last packet was taken.
    pub(crate) length: usize,
    /// A packet other than the last was not full.
    pub(crate) has_short_packet: bool,
    pub(crate) stage: IncomingStage,
}
