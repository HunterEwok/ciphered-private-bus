// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Transfer Receipt (`application-protocols.md` 6): the sender of a transfer asks its receiver
//! whether the transfer has arrived whole.

use cpb::device::log::KeyReference;

use crate::log::LogCause;
use crate::logical_device::LogicalDevice;
use crate::message::{ErrorCode, ExchangeId, Reader, Writer, write_response};
use crate::protocols::{ONE_PACKET, has_own_functions};
use crate::receiving::Next;
use crate::refusal::Refusal;
use crate::transfers::{IncomingTransfer, TransferName, find_open};
use crate::{ApplicationProtocols, TRANSFER_RECEIPT};

/// `TransferReceipt`: `complete`.
const RECEIPT_COMPLETE: u8 = 0x01;
/// `TransferReceipt`: `incomplete`.
const RECEIPT_INCOMPLETE: u8 = 0x02;
/// `TransferReceipt`: `unknown`.
const RECEIPT_UNKNOWN: u8 = 0x03;
/// Bytes of a `TransferName`.
const TRANSFER_NAME_LENGTH: usize = 12;

/// `TransferReceipt`: what a receiver knows of a transfer (`application-protocols.md` 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferReceipt {
    /// Every packet of the transfer was taken. It does not mean that the data are stored, processed
    /// or correct.
    Complete,
    /// The transfer is open, and packets of it are missing. They may be on their way.
    Incomplete,
    /// The receiver knows nothing of the transfer. That is no proof that the transfer did not
    /// arrive.
    Unknown,
}

impl TransferReceipt {
    const fn value(self) -> u8 {
        match self {
            Self::Complete => RECEIPT_COMPLETE,
            Self::Incomplete => RECEIPT_INCOMPLETE,
            Self::Unknown => RECEIPT_UNKNOWN,
        }
    }

    /// Reads the body of a response; `None` if it is not one byte. A value that is not assigned
    /// means `unknown`.
    pub(crate) const fn read(body: &[u8]) -> Option<Self> {
        match body {
            [RECEIPT_COMPLETE, ..] => Some(Self::Complete),
            [RECEIPT_INCOMPLETE, ..] => Some(Self::Incomplete),
            [_, ..] => Some(Self::Unknown),
            [] => None,
        }
    }
}

impl TransferName {
    fn write(self) -> Option<[u8; TRANSFER_NAME_LENGTH]> {
        let mut bytes = [0; TRANSFER_NAME_LENGTH];
        let mut writer = Writer::new(&mut bytes);
        writer.u32(self.boot_count)?;
        writer.u32(self.group_state_number)?;
        writer.u32(self.transfer_number)?;
        Some(bytes)
    }

    fn read(body: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(body);
        Some(Self { boot_count: reader.u32()?, group_state_number: reader.u32()?, transfer_number: reader.u32()? })
    }
}

impl ApplicationProtocols<'_> {
    /// Begins a transfer of a protocol that is not of Request and Response, as
    /// [`cpb::device::Core::open_transfer`] does, and gives the name by which
    /// [`Self::request_receipt`] asks about it. The application sends its packets itself.
    ///
    /// # Errors
    ///
    /// [`Refusal::UnknownProtocol`] for a protocol of Request and Response, also for a standard one
    /// that is not defined; the refusal of the logical device.
    pub fn open_transfer<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        receiver: &KeyReference,
        max_transfer_length: u32,
        protocol: u16,
    ) -> Result<TransferName, Refusal> {
        if has_own_functions(protocol) || self.form(protocol).is_some() {
            return Err(Refusal::UnknownProtocol);
        }
        let state = device.state();
        let transfer_number =
            device.open_transfer(now, receiver, max_transfer_length, protocol).map_err(Refusal::of_status)?;
        Ok(TransferName { boot_count: state.boot_count, group_state_number: state.group_state_number, transfer_number })
    }

    /// The transfer in which a notification was sent last, for [`Self::request_receipt`]. `None`
    /// before the logical device has taken a packet of it, and once another message has taken its
    /// place.
    #[must_use]
    pub fn notification_transfer(&self, notification: ExchangeId) -> Option<TransferName> {
        self.tables
            .outgoing
            .iter()
            .flatten()
            .find(|message| message.is_notification && message.exchange == notification)?
            .transfer
    }

    /// Asks `receiver` whether a transfer of this device has arrived whole. The exchange ends with
    /// [`crate::Outcome::Receipt`]. The answer changes with time: an application that wants to know
    /// again asks anew, and does not repeat a request that has been answered.
    ///
    /// # Errors
    ///
    /// Why it was not sent.
    pub fn request_receipt<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        receiver: &KeyReference,
        transfer: TransferName,
    ) -> Result<ExchangeId, Refusal> {
        let body = transfer.write().ok_or(Refusal::TooLong)?;
        self.begin_exchange(device, now, receiver, TRANSFER_RECEIPT, ONE_PACKET, &body)
    }

    /// Says that the application does not want an open incoming transfer that it reads itself. The
    /// logical device forgets it as soon as no earlier transfer of the same sender is wanted, and a
    /// question about it is answered with `unknown`.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHeld`] if the transfer is not open, or is one of a message of the protocols.
    pub fn discard_transfer<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        sender: &KeyReference,
        transfer_number: u32,
    ) -> Result<(), Refusal> {
        let place = find_open(self.tables.transfers, sender, transfer_number).ok_or(Refusal::NotHeld)?;
        let transfer = self.tables.transfers.get(place).copied().flatten().ok_or(Refusal::NotHeld)?;
        if self.form(transfer.protocol).is_some() {
            return Err(Refusal::NotHeld);
        }
        self.discard(&transfer);
        self.go_on(device, now);
        Ok(())
    }

    /// Answers a question about a transfer of the requester.
    pub(crate) fn answer_receipt<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        transfer: &IncomingTransfer,
        exchange: ExchangeId,
        body: &[u8],
    ) -> Next {
        let Some(name) = TransferName::read(body) else {
            let code = ErrorCode::MALFORMED_REQUEST;
            self.refuse_with(device, now, transfer, exchange, code, LogCause::MalformedBody);
            return Next::Discard;
        };
        let asked = self.tables.transfers.iter().flatten();
        let receipt = asked
            .filter(|held| held.sender == transfer.sender && held.name == Some(name) && !held.discarded)
            .find_map(|held| {
                if held.is_whole() {
                    Some(TransferReceipt::Complete)
                } else {
                    held.is_open().then_some(TransferReceipt::Incomplete)
                }
            })
            .unwrap_or(TransferReceipt::Unknown);
        let write = |place: &mut [u8]| write_response(place, exchange, &[receipt.value()]);
        Next::of_answer(self.answer(device, now, transfer, exchange, write))
    }
}
