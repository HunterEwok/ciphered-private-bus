// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The transfers this device takes, of every application protocol. They are counted once, for three
//! uses: to know when a message is whole, to answer Transfer Receipt, and to know which transfers
//! are still wanted before others are forgotten (`application-protocols.md` 3.2, 6.2 and 7.3).
//!
//! The logical device takes each packet number of a transfer once and none after the packet marked
//! last ([format 9.5]). A transfer is therefore whole when as many packets were taken as the number
//! of the last one says. Which packets can still come, its window tells ([`crate::window`]).
//!
//! [format 9.5]: https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/format.md

use cpb::codec::MIN_PACKET_NUMBER;
use cpb::device::log::KeyReference;

use crate::limits::free_place;

/// `TransferName`: a transfer as both its sender and its receiver name it
/// (`application-protocols.md` 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransferName {
    /// The boot count of the sender when it opened the transfer.
    pub boot_count: u32,
    /// The number of the group state in which it opened it.
    pub group_state_number: u32,
    /// The transfer number.
    pub transfer_number: u32,
}

/// The transfers that carry messages of the protocols, the latest ones: the logical device reports
/// events about them too, which are not for the application. Transfer numbers only increase, so the
/// latest are the last number and a bit for each of those before it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OwnTransfers {
    last: u32,
    /// Bit `n` stands for the number `last - n`.
    opened: u64,
}

impl OwnTransfers {
    /// The transfer `number`, which is higher than those before it, carries a message.
    pub(crate) fn add(&mut self, number: u32) {
        let further = number.saturating_sub(self.last);
        self.opened = self.opened.checked_shl(further).unwrap_or(0) | 1;
        self.last = number;
    }

    /// Whether the transfer `number` carries a message.
    pub(crate) fn contains(&self, number: u32) -> bool {
        let before = self.last.checked_sub(number);
        before.and_then(|before| self.opened.checked_shr(before)).is_some_and(|opened| opened & 1 == 1)
    }
}

/// One transfer this device takes or has taken whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IncomingTransfer {
    /// Increases from transfer to transfer, and names this one in the other tables.
    pub(crate) order: u64,
    pub(crate) sender: KeyReference,
    /// Its transfer number.
    pub(crate) number: u32,
    /// Its name; `None` if the state it was made from may already have been a later one.
    pub(crate) name: Option<TransferName>,
    /// The numbers of the event that opened it and of the last event in the state that named it.
    pub(crate) opened_at: u64,
    pub(crate) named_at: u64,
    pub(crate) protocol: u16,
    /// The most data packets its setup packet declares.
    pub(crate) max_length: u32,
    /// The most data packets the logical device takes in it.
    pub(crate) receive_limit: u32,
    /// Data packets taken.
    pub(crate) taken: u32,
    /// Every packet number up to it was taken, or left the window of the logical device.
    pub(crate) passed: u32,
    /// The number of the packet marked last, once taken.
    pub(crate) last: Option<u32>,
    /// Its message is not wanted: the transfer is forgotten if it does not end by itself.
    pub(crate) discarded: bool,
    /// The logical device was told to forget it, or a new session or group state has ended it since and
    /// its number belongs to other transfers now: the logical device is told nothing of it any more.
    pub(crate) released: bool,
    /// It took the place of an open transfer with the same number, whose end is still to be reported.
    pub(crate) replaced_open: bool,
}

impl IncomingTransfer {
    /// Every packet from 1 to the one marked last was taken.
    pub(crate) fn is_whole(&self) -> bool {
        self.last == Some(self.taken)
    }

    /// Packet 1 is the last one, and so holds the whole message. A transfer can be whole when packet 1
    /// is taken without this: its packets come in any order.
    pub(crate) fn has_one_packet(&self) -> bool {
        self.last == Some(MIN_PACKET_NUMBER.get())
    }

    /// The logical device can take a further packet of it.
    pub(crate) fn is_open(&self) -> bool {
        self.passed < self.last.unwrap_or(self.max_length).min(self.receive_limit)
    }
}

/// The place of the open transfer `number` from `sender`.
pub(crate) fn find_open(table: &[Option<IncomingTransfer>], sender: &KeyReference, number: u32) -> Option<usize> {
    table.iter().position(|entry| {
        entry.as_ref().is_some_and(|entry| entry.is_open() && entry.number == number && entry.sender == *sender)
    })
}

/// Puts `transfer` into the table: in a free place, or that of the oldest transfer whose packets are
/// all taken, or, in a table with too few places, of the oldest one. Gives the place.
pub(crate) fn insert(table: &mut [Option<IncomingTransfer>], transfer: IncomingTransfer) -> Option<usize> {
    let place = free_place(table).or_else(|| {
        table
            .iter()
            .enumerate()
            .filter_map(|(place, entry)| entry.as_ref().map(|entry| (place, entry)))
            .min_by_key(|(_, entry)| (entry.is_open(), entry.order))
            .map(|(place, _)| place)
    })?;
    *table.get_mut(place)? = Some(transfer);
    Some(place)
}

/// The next discarded transfer to forget: one that is still open, while no transfer of the same
/// sender with a lower number is open and wanted, in whatever protocol
/// (`application-protocols.md` 7.3).
pub(crate) fn next_to_forget(table: &[Option<IncomingTransfer>]) -> Option<usize> {
    table.iter().position(|entry| {
        entry.as_ref().is_some_and(|entry| {
            entry.discarded
                && !entry.released
                && entry.is_open()
                && !table.iter().flatten().any(|other| {
                    other.sender == entry.sender
                        && other.number < entry.number
                        && other.is_open()
                        && !other.discarded
                        && !other.released
                })
        })
    })
}
