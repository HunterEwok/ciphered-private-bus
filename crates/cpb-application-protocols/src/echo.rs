// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Echo (`application-protocols.md` 4): the responder returns the bytes of the request. The
//! responder is in [`crate::responder`], since the answer is the request with another header.

use cpb::codec::MAX_PAYLOAD_LENGTH;
use cpb::device::log::KeyReference;

use crate::logical_device::LogicalDevice;
use crate::message::{ExchangeId, REQUEST_HEADER_LENGTH};
use crate::protocols::ONE_PACKET;
use crate::refusal::Refusal;
use crate::slots::Decision;
use crate::{ApplicationProtocols, ECHO};

/// `max_echo_data_length`: the longest data of an echo, in bytes.
pub const MAX_ECHO_DATA_LENGTH: usize = MAX_PAYLOAD_LENGTH.saturating_sub(REQUEST_HEADER_LENGTH);

impl ApplicationProtocols<'_> {
    /// Asks `responder` to return `data`, at most [`MAX_ECHO_DATA_LENGTH`] bytes. The exchange ends
    /// with [`crate::Outcome::Echo`] if the same data come back. Before a probe, an application looks
    /// at the time of the last message from the device, which the logical device has.
    ///
    /// # Errors
    ///
    /// Why it was not sent.
    pub fn send_echo<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        responder: &KeyReference,
        data: &[u8],
    ) -> Result<ExchangeId, Refusal> {
        if data.len() > MAX_ECHO_DATA_LENGTH {
            return Err(Refusal::TooLong);
        }
        self.begin_exchange(device, now, responder, ECHO, ONE_PACKET, data)
    }

    /// The decision of a response to the echo of exchange `slot`.
    pub(crate) fn read_echo_response(&self, now: u64, slot: usize, data: &[u8]) -> Decision {
        let Some(Some(exchange)) = self.tables.exchanges.get(slot) else { return Decision::NotUnderstood };
        let request = self.request_message(exchange.id).and_then(|request| request.get(REQUEST_HEADER_LENGTH..));
        if request != Some(data) {
            return Decision::NotUnderstood;
        }
        let only_copy = exchange.copies == 1 && !exchange.resumed;
        Decision::Echo { round_trip_time: only_copy.then(|| now.saturating_sub(exchange.first_sent)) }
    }
}
