// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Transfers (format 9.5; `api.md` 6; goals 3, 4 and 9).
//!
//! A transfer is a setup packet and up to `max_transfer_length` data packets from one session to
//! another. Every transfer the core holds, sent or received, takes a place of its table of
//! transfers, `max_open_transfers` places (`api.md` 6.1). An outgoing transfer holds its place
//! until the application cancels it or it ends, and an incoming one until it ends or the application
//! forgets it; once its packet marked last is sent, or once it is taken whole, it holds the place
//! only until another transfer needs it.
//!
//! The sender queues the data packets the application gives, at most `max_queued_packets`, and
//! sends them in the order given after the setup packet of their transfer. The receiver remembers
//! the packet numbers it took in a window of `receive_window` numbers above a threshold, and for
//! each sender a threshold of transfer numbers (goal 4). A transfer taken whole stays remembered,
//! so that its setup packet is not taken again, while a transfer of the same sender with a lower
//! number is still taken (goal 3). A transfer sent whole stays remembered, so that a further packet of
//! it is refused as one after the last. When a new transfer needs a place and none is free, the core
//! forgets the transfer sent whole with the lowest transfer number, or, if there is none, the one
//! taken whole with the lowest, and raises the threshold of its sender to that number.
//!
//! A transfer that ends before its last packet, because the own session ends, the other side
//! begins a new session, the group state certificate revokes the other side's key or the receiver
//! forgets it, is reported with `CPB_EVENT_TRANSFER_ENDED` as the table of events has room, and
//! holds its place until then (goal 3).

use super::events::{Event, PayloadPlace, lay_in_event_place};
use super::failure::{Failure, here};
use super::log::{CommandSubject, KeyReference};
use super::names::Rule;
use super::packets::seal_into;
use super::peers::Peer;
use super::receive::{Discard, Refusal};
use super::transmit::Destination;
use super::window::{Mark, Window, bits_length};
use super::{Core, Phase};
use crate::codec::{
    DataPacketContent, MAX_PAYLOAD_LENGTH, MIN_PACKET_NUMBER, MIN_TRANSFER_LENGTH, Number, PacketContent,
    SetupPacketContent,
};
use crate::limits::next_transfer_number;
use crate::status::Status;

/// The section of setup and data packets.
const SECTION_TRANSFERS: &core::ffi::CStr = c"format 9.5";
/// The section of sending.
const SECTION_SENDING: &core::ffi::CStr = c"api 6.1";
/// The section of receiving.
const SECTION_RECEIVING: &core::ffi::CStr = c"api 6.2";
/// The section of the lines a receiver holds.
const SECTION_LINE: &core::ffi::CStr = c"format 9.13";
/// The section of the limits of the tables of the core.
const SECTION_TABLES: &core::ffi::CStr = c"api 10";

/// Entries of the table of receive limits the application sets for application protocols; an
/// application protocol without an entry has `default_receive_limit`.
pub const RECEIVE_LIMIT_ENTRIES: usize = 16;

/// `CPB_TRANSFER_OUTGOING`.
const TRANSFER_OUTGOING: u32 = 0;
/// `CPB_TRANSFER_INCOMING`.
const TRANSFER_INCOMING: u32 = 1;
/// `CPB_TRANSFER_END_GROUP_STATE_CHANGED`.
const END_GROUP_STATE_CHANGED: u32 = 0;
/// `CPB_TRANSFER_END_SESSION_ENDED`.
const END_SESSION_ENDED: u32 = 1;
/// `CPB_TRANSFER_END_PEER_RESTARTED`.
const END_PEER_RESTARTED: u32 = 2;
/// `CPB_TRANSFER_END_PEER_KEY_COPIED`.
const END_PEER_KEY_COPIED: u32 = 3;
/// `CPB_TRANSFER_END_FORGOTTEN`.
const END_FORGOTTEN: u32 = 4;
/// `CPB_TRANSFER_END_PEER_KEY_REVOKED`.
const END_PEER_KEY_REVOKED: u32 = 5;

/// Which side of a transfer the core is (`cpb_transfer_direction`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The core sends it.
    Outgoing,
    /// The core receives it.
    Incoming,
}

impl Direction {
    /// Its value of `cpb_transfer_direction`.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Outgoing => TRANSFER_OUTGOING,
            Self::Incoming => TRANSFER_INCOMING,
        }
    }
}

/// Why a transfer ended before its last packet (`cpb_transfer_end_reason`; goal 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// The device took a new group state.
    GroupStateChanged,
    /// The own session ended.
    SessionEnded,
    /// The other side began a new session.
    PeerRestarted,
    /// The core checked evidence that the other side's key is copied.
    PeerKeyCopied,
    /// The receiver raised its threshold over the transfer (goal 4).
    Forgotten,
    /// The group state certificate the core took revokes the other side's key.
    PeerKeyRevoked,
}

impl EndReason {
    /// Whether the transfer number can come again after this end: a new session or group state
    /// restarts the numbers (format 13.2).
    const fn numbers_restart(self) -> bool {
        matches!(self, Self::GroupStateChanged | Self::SessionEnded | Self::PeerRestarted)
    }

    /// Its value of `cpb_transfer_end_reason`.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::GroupStateChanged => END_GROUP_STATE_CHANGED,
            Self::SessionEnded => END_SESSION_ENDED,
            Self::PeerRestarted => END_PEER_RESTARTED,
            Self::PeerKeyCopied => END_PEER_KEY_COPIED,
            Self::Forgotten => END_FORGOTTEN,
            Self::PeerKeyRevoked => END_PEER_KEY_REVOKED,
        }
    }
}

/// A transfer, named by the other side, the direction and the transfer number (`cpb_transfer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferId {
    /// The receiver of an outgoing transfer, or the sender of an incoming one.
    pub device: KeyReference,
    /// Which side the core is.
    pub direction: Direction,
    /// The transfer number of the setup packet.
    pub transfer_number: Number,
}

/// What one side keeps of a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Side {
    /// The core sends it.
    Outgoing {
        /// Its setup packet is sent.
        setup_sent: bool,
        /// `cpb_core_send_data` returned `CPB_STATUS_BLOCKED` since the last
        /// `CPB_EVENT_TRANSFER_WRITABLE`.
        blocked: bool,
        /// The number of the packet the application marked last.
        end_given: Option<Number>,
        /// The highest packet number the application gave.
        highest_given: Option<Number>,
        /// The packet marked last is sent: the transfer has ended for the sender (`api.md` 6.1).
        whole: bool,
    },
    /// The core receives it.
    Incoming {
        /// The most data packets the core accepts in it, fixed at its setup packet (goal 4).
        receive_limit: u32,
        /// The number of the packet the sender marked last, once taken.
        end: Option<Number>,
        /// The highest packet number taken.
        highest_taken: Option<Number>,
        /// Every packet it can take is taken or forgotten.
        whole: bool,
    },
}

/// A transfer the core holds.
#[derive(Debug)]
pub(super) struct Transfer {
    /// The transfer.
    pub(super) id: TransferId,
    /// The most data packets its setup packet declares.
    pub(super) max_transfer_length: u32,
    /// Its application protocol.
    pub(super) application_protocol: u16,
    /// What its side keeps.
    pub(super) side: Side,
    /// The packet numbers given (sender) or taken (receiver); its bits lie in the area of
    /// windows at the place of the transfer.
    pub(super) window: Window,
    /// It ended for this reason, which waits for room in the table of events.
    pub(super) ending: Option<EndReason>,
}

impl Transfer {
    /// It is sent or taken whole.
    pub(super) const fn is_whole(&self) -> bool {
        matches!(self.side, Side::Incoming { whole: true, .. } | Side::Outgoing { whole: true, .. })
    }
}

/// One place of the table of transfers.
#[derive(Debug, Default)]
pub struct TransferSlot {
    pub(super) transfer: Option<Transfer>,
}

/// An outgoing data packet the core holds until the application polls it; its payload lies in
/// the area of queued payloads at the place of its entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Queued {
    /// The place of its transfer.
    transfer_slot: usize,
    /// Its packet number.
    packet_number: Number,
    /// It is marked last.
    end_of_transfer: bool,
    /// Bytes of its payload.
    length: usize,
    /// When it was given: the lowest goes first.
    order: u64,
}

/// One entry of the queue of outgoing data packets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueSlot {
    entry: Option<Queued>,
}

/// The receive limit the application set for one application protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReceiveLimit {
    application_protocol: u16,
    max_packets: u32,
}

/// What the core keeps of its transfers apart from its tables.
#[derive(Debug, Default)]
pub(super) struct TransferState {
    /// The last transfer number used in the own session and group state (format 9.5, 13.2).
    pub(super) last_number: Option<Number>,
    /// The order of the next data packet given.
    next_order: u64,
    /// The receive limits set.
    limits: [Option<ReceiveLimit>; RECEIVE_LIMIT_ENTRIES],
}

/// The bits of the window of the transfer at place `slot`, in `area`.
fn window_bits(area: &mut [u8], width: u32, slot: usize) -> Option<&mut [u8]> {
    let length = bits_length(width);
    let start = length.checked_mul(slot)?;
    area.get_mut(start..start.checked_add(length)?)
}

/// The place of payload `index` of `MAX_PAYLOAD_LENGTH` bytes in an area, its first `length`
/// bytes.
fn payload_range(index: usize, length: usize) -> Option<core::ops::Range<usize>> {
    let start = index.checked_mul(MAX_PAYLOAD_LENGTH)?;
    Some(start..start.checked_add(length.min(MAX_PAYLOAD_LENGTH))?)
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // Commands (`api.md` 6.1, 6.2).

    /// Begins a transfer to `receiver` (`cpb_core_open_transfer`): its setup packet waits to be
    /// sent; gives the transfer number.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for a length of 0 or a key reference of a wrong length;
    /// `CPB_STATUS_NOT_READY` without a group state certificate taken in the session;
    /// `CPB_STATUS_SUSPENDED` while the group state certificate the device holds suspends it, taken
    /// in the session or in one before; `CPB_STATUS_NO_PEER_SESSION` without a pipe to a session of
    /// `receiver`; `CPB_STATUS_PEER_KEY_REVOKED` or
    /// `CPB_STATUS_PEER_KEY_COPIED` for such a key; `CPB_STATUS_NOT_PERMITTED` if the group state
    /// gives no permission; `CPB_STATUS_CAPACITY` without a free place or room for the event;
    /// `CPB_STATUS_NUMBER_EXHAUSTED` after transfer number 2^32 - 1, when a new session begins;
    /// `CPB_STATUS_STOPPED` or `CPB_STATUS_WRONG_STATE` outside a started session.
    pub fn open_transfer(
        &mut self,
        now: u64,
        receiver: &[u8],
        max_transfer_length: u32,
        application_protocol: u16,
    ) -> Result<Number, Status> {
        self.frequent_call(|core| {
            core.take_time(now);
            let result = core.open_transfer_checked(receiver, max_transfer_length, application_protocol);
            let result = core.finish_about(result, core.transfer_subject(receiver, None, None));
            core.advance_and_log();
            result
        })
    }

    /// A key reference the application gives: `Nh` bytes of the suite of the group held
    /// (`cpb_key_reference`).
    fn reference_given(&self, bytes: &[u8]) -> Option<KeyReference> {
        let hash_length = self.group.map(|held| held.suite.lengths().hash);
        KeyReference::new(bytes).filter(|_| hash_length.is_none_or(|length| bytes.len() == length))
    }

    /// What a command about a transfer names, for the log record of its refusal (`api.md` 9.2).
    fn transfer_subject(
        &self,
        device: &[u8],
        transfer_number: Option<Number>,
        packet_number: Option<Number>,
    ) -> CommandSubject {
        let device = self.reference_given(device).unwrap_or(KeyReference::NONE);
        CommandSubject { device, transfer_number, packet_number }
    }

    /// The peer whose session is held as that of `device`.
    fn peer_held(&self, device: &KeyReference) -> Option<&Peer> {
        self.peer_table.get(self.peer_slot(device.as_bytes())?)?.peer.as_ref()
    }

    /// Whether `device` is the host of the group state held, by the host's line a member holds.
    fn names_the_host(&self, device: KeyReference) -> Result<bool, Failure> {
        let Some(bytes) = self.group_records.host_line.and_then(|length| length.record_in(self.areas.host_line)) else {
            return Ok(false);
        };
        let host = super::group::decode_host_line(bytes, &self.config)
            .map_err(|_| Failure::new(Status::Internal, SECTION_SENDING, here!()))?
            .line;
        Ok(self.reference(crate::codec::label::KEY_REFERENCE, host.line.line.member_key)? == device)
    }

    /// Refuses a transfer to `device`, whose session is `peer`'s if one is held, until this device may send it.
    fn check_ready_to_send_to(&self, device: KeyReference, peer: Option<&Peer>) -> Result<(), Failure> {
        // A transfer is under a group state of the epoch of the pipe (format 9.5): none begins with a
        // group member between two epochs, nor for the host with one of another epoch than that of
        // its group state.
        if self.group.is_some_and(|held| peer.map_or(held.epoch, |peer| peer.epoch) != held.state_epoch) {
            return Err(Failure::new(Status::NotReady, SECTION_SENDING, here!()));
        }
        // Before a group state certificate is taken in the session, a member sends only to the
        // host (format 9.5; goal 9); the host is known by its line before its session is. The host
        // sends once it issued one.
        let may_send = self.is_ready()
            || match peer {
                Some(peer) => peer.link.is_host,
                None => self.names_the_host(device)?,
            };
        if may_send { Ok(()) } else { Err(Failure::new(Status::NotReady, SECTION_SENDING, here!())) }
    }

    fn open_transfer_checked(
        &mut self,
        receiver: &[u8],
        max_transfer_length: u32,
        application_protocol: u16,
    ) -> Result<Number, Failure> {
        let refuse = |status, location| Failure::new(status, SECTION_SENDING, location);
        self.check_sending_phase()?;
        if max_transfer_length < MIN_TRANSFER_LENGTH {
            return Err(refuse(Status::InvalidArgument, here!()));
        }
        let device = self.reference_given(receiver).ok_or_else(|| refuse(Status::InvalidArgument, here!()))?;
        let peer = self.peer_held(&device);
        self.check_own_state()?;
        // A device whose key the core keeps as copied is refused for good, with or without a
        // session held (`api.md` 5.3).
        if self.is_copied(device) || peer.is_some_and(|peer| peer.marks.key_copied) {
            return Err(refuse(Status::PeerKeyCopied, here!()));
        }
        if peer.is_some_and(|peer| peer.marks.key_revoked) {
            return Err(refuse(Status::PeerKeyRevoked, here!()));
        }
        self.check_ready_to_send_to(device, peer)?;
        // After a new group state, nothing goes to a device before its line in it is taken
        // (format 9.13).
        if peer.is_some_and(|peer| peer.place_unknown) {
            return Err(refuse(Status::NotReady, here!()));
        }
        let Ok(transfer_number) = next_transfer_number(self.transfers.last_number) else {
            // Every transfer number of the session is used: a new session begins, whether or not this transfer
            // could be opened otherwise (format 13.2).
            self.begin_session_if_possible()?;
            return Err(refuse(Status::NumberExhausted, here!()));
        };
        let peer =
            peer.filter(|peer| peer.pipe.keys.is_some()).ok_or_else(|| refuse(Status::NoPeerSession, here!()))?;
        if !peer.link.may_send_to {
            return Err(refuse(Status::NotPermitted, here!()));
        }
        // The numbers begin again with a group state and with a session: the end of a transfer is reported
        // before another takes its number.
        let ends_reported = self.report_ended_transfers()?;
        let Some(place) = self.find_place().filter(|_| ends_reported && self.events.has_room(self.event_table)) else {
            return Err(refuse(Status::Capacity, here!()));
        };
        self.make_place(place);
        let id = TransferId { device, direction: Direction::Outgoing, transfer_number };
        self.place_transfer(
            place,
            Transfer {
                id,
                max_transfer_length,
                application_protocol,
                side: Side::Outgoing {
                    setup_sent: false,
                    blocked: false,
                    end_given: None,
                    highest_given: None,
                    whole: false,
                },
                window: Window::default(),
                ending: None,
            },
        )?;
        self.transfers.last_number = Some(transfer_number);
        let writable_packets = u32::try_from(self.queue_room()).unwrap_or(u32::MAX);
        self.report(Event::TransferWritable { transfer: id, writable_packets, next_packet_number: MIN_PACKET_NUMBER })?;
        self.step(SECTION_SENDING, here!());
        Ok(transfer_number)
    }

    /// Queues one data packet of a transfer the core opened (`cpb_core_send_data`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_BLOCKED` when the queue is full, not an error: the core reports
    /// `CPB_EVENT_TRANSFER_WRITABLE` once it has room; `CPB_STATUS_INVALID_ARGUMENT` for a packet
    /// number of 0, a payload longer than `CPB_MAX_PAYLOAD_LENGTH` or a last packet not above every
    /// number given; `CPB_STATUS_UNKNOWN_TRANSFER` for a transfer the core does not hold;
    /// `CPB_STATUS_TRANSFER_LIMIT` beyond the declared length or after the packet marked last;
    /// `CPB_STATUS_SUSPENDED` while the group state certificate the device holds suspends it;
    /// `CPB_STATUS_NOT_READY` instead of `CPB_STATUS_UNKNOWN_TRANSFER` while this device may send no transfer
    /// to `receiver` yet, as [`Self::open_transfer`] says.
    pub fn send_data(
        &mut self,
        now: u64,
        receiver: &[u8],
        transfer_number: impl TryInto<Number>,
        packet_number: impl TryInto<Number>,
        end_of_transfer: bool,
        payload: &[u8],
    ) -> Result<(), Status> {
        self.frequent_call(|core| {
            let numbers = (transfer_number.try_into().ok(), packet_number.try_into().ok());
            let subject = core.transfer_subject(receiver, numbers.0, numbers.1);
            core.take_time(now);
            let result = core.send_data_checked(receiver, numbers, end_of_transfer, payload);
            let result = match result {
                Ok(true) => Ok(()),
                // A full queue is no error of the transfer (`api.md` 6.1).
                Ok(false) => Err(Status::Blocked),
                Err(failure) => core.finish_about(Err(failure), subject),
            };
            core.advance_and_log();
            result
        })
    }

    /// Queues the packet; `false` if the queue is full.
    fn send_data_checked(
        &mut self,
        receiver: &[u8],
        (transfer_number, packet_number): (Option<Number>, Option<Number>),
        end_of_transfer: bool,
        payload: &[u8],
    ) -> Result<bool, Failure> {
        let refuse = |status, location| Failure::new(status, SECTION_SENDING, location);
        self.check_sending_phase()?;
        let packet_number = packet_number
            .filter(|_| payload.len() <= MAX_PAYLOAD_LENGTH)
            .ok_or_else(|| refuse(Status::InvalidArgument, here!()))?;
        let device = self.reference_given(receiver).ok_or_else(|| refuse(Status::InvalidArgument, here!()))?;
        self.check_own_state()?;
        let Some(slot) = self.find_transfer(&device, Direction::Outgoing, transfer_number) else {
            // That this device may not send yet comes first (`api.md` 4.3).
            self.check_ready_to_send_to(device, self.peer_held(&device))?;
            return Err(refuse(Status::UnknownTransfer, here!()));
        };
        let transfer = self
            .transfer_table
            .get_mut(slot)
            .and_then(|entry| entry.transfer.as_mut())
            .ok_or_else(|| refuse(Status::Internal, here!()))?;
        let Side::Outgoing { end_given, highest_given, .. } = transfer.side else {
            return Err(refuse(Status::Internal, here!()));
        };
        if end_given.is_some() || packet_number.get() > transfer.max_transfer_length {
            return Err(refuse(Status::TransferLimit, here!()));
        }
        if end_of_transfer && Some(packet_number) <= highest_given {
            return Err(refuse(Status::InvalidArgument, here!()));
        }
        let Some(index) = self.queue_table.iter().position(|entry| entry.entry.is_none()) else {
            if let Some(Transfer { side: Side::Outgoing { blocked, .. }, .. }) =
                self.transfer_table.get_mut(slot).and_then(|entry| entry.transfer.as_mut())
            {
                *blocked = true;
            }
            return Ok(false);
        };
        let range = payload_range(index, payload.len()).ok_or_else(|| refuse(Status::Internal, here!()))?;
        self.areas
            .queued_payloads
            .get_mut(range)
            .ok_or_else(|| refuse(Status::Internal, here!()))?
            .copy_from_slice(payload);
        let order = self.transfers.next_order;
        self.transfers.next_order = order.saturating_add(1);
        let queued = Queued { transfer_slot: slot, packet_number, end_of_transfer, length: payload.len(), order };
        if let Some(entry) = self.queue_table.get_mut(index) {
            entry.entry = Some(queued);
        }
        let width = self.config.limits().receive_window;
        let transfer = self
            .transfer_table
            .get_mut(slot)
            .and_then(|entry| entry.transfer.as_mut())
            .ok_or_else(|| refuse(Status::Internal, here!()))?;
        let bits = window_bits(self.areas.windows, width, slot).ok_or_else(|| refuse(Status::Internal, here!()))?;
        transfer.window.mark(bits, width, packet_number);
        if let Side::Outgoing { end_given, highest_given, blocked, .. } = &mut transfer.side {
            *highest_given = (*highest_given).max(Some(packet_number));
            if end_of_transfer {
                // The last packet is given: room in the queue makes nothing more writable.
                *end_given = Some(packet_number);
                *blocked = false;
            }
        }
        self.step(SECTION_SENDING, here!());
        Ok(true)
    }

    /// Forgets a transfer the core opened, with its queued data packets
    /// (`cpb_core_cancel_transfer`). Nothing is sent.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_UNKNOWN_TRANSFER` for a transfer the core does not hold;
    /// `CPB_STATUS_INVALID_ARGUMENT` for a key reference of a wrong length;
    /// `CPB_STATUS_STOPPED` on a stopped core; `CPB_STATUS_WRONG_STATE` after
    /// [`Self::wipe`] or a refused record, and while records are given back to the core.
    pub fn cancel_transfer(
        &mut self,
        now: u64,
        receiver: &[u8],
        transfer_number: impl TryInto<Number>,
    ) -> Result<(), Status> {
        self.frequent_call(|core| {
            let transfer_number = transfer_number.try_into().ok();
            let subject = core.transfer_subject(receiver, transfer_number, None);
            core.take_time(now);
            let result = core.check_going(SECTION_SENDING).and_then(|()| {
                let refuse = |status, location| Failure::new(status, SECTION_SENDING, location);
                let device = core.reference_given(receiver).ok_or_else(|| refuse(Status::InvalidArgument, here!()))?;
                let slot = core
                    .find_transfer(&device, Direction::Outgoing, transfer_number)
                    .filter(|slot| {
                        // One whose packet marked last is sent has ended: there is nothing to cancel.
                        let transfer = core.transfer_table.get(*slot).and_then(|entry| entry.transfer.as_ref());
                        transfer.is_some_and(|transfer| !transfer.is_whole())
                    })
                    .ok_or_else(|| refuse(Status::UnknownTransfer, here!()))?;
                core.free_transfer(slot);
                core.step(SECTION_SENDING, here!());
                Ok(())
            });
            let result = core.finish_about(result, subject);
            core.advance_and_log();
            result
        })
    }

    /// Sets how many data packets the core accepts in a transfer of `application_protocol`
    /// (`cpb_core_set_receive_limit`); the default limit frees its entry.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_CAPACITY` when [`RECEIVE_LIMIT_ENTRIES`] other application protocols have a
    /// limit; `CPB_STATUS_STOPPED` on a stopped core; `CPB_STATUS_WRONG_STATE` after
    /// [`Self::wipe`] or a refused record.
    pub fn set_receive_limit(&mut self, application_protocol: u16, max_packets: u32) -> Result<(), Status> {
        let result = self.check_not_ended(SECTION_RECEIVING).and_then(|()| {
            let limits = &mut self.transfers.limits;
            let held =
                limits.iter().position(|limit| limit.is_some_and(|l| l.application_protocol == application_protocol));
            if max_packets == self.config.default_receive_limit() {
                if let Some(entry) = held.and_then(|place| limits.get_mut(place)) {
                    *entry = None;
                }
                return Ok(());
            }
            let place = held
                .or_else(|| limits.iter().position(Option::is_none))
                .ok_or_else(|| Failure::new(Status::Capacity, SECTION_TABLES, here!()))?;
            if let Some(entry) = limits.get_mut(place) {
                *entry = Some(ReceiveLimit { application_protocol, max_packets });
            }
            Ok(())
        });
        self.finish(result)
    }

    /// Raises the threshold of transfer numbers of `sender` to `threshold` and ends its
    /// transfers at or below it (`cpb_core_forget_transfers`). A device that takes no transfer has
    /// none to forget, and nothing changes: one that no group state names, and the host after the
    /// group closure (format 6.6, 9.5).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_NO_PEER_SESSION` if the core holds no session of `sender`;
    /// `CPB_STATUS_INVALID_ARGUMENT` for a key reference of a wrong length;
    /// `CPB_STATUS_STOPPED` on a stopped core; `CPB_STATUS_WRONG_STATE` after
    /// [`Self::wipe`] or a refused record, and while records are given back to the core.
    pub fn forget_transfers(&mut self, sender: &[u8], threshold: u32) -> Result<(), Status> {
        self.frequent_call(|core| {
            let result = core.check_going(SECTION_RECEIVING).and_then(|()| {
                let refuse = |status, location| Failure::new(status, SECTION_RECEIVING, location);
                let device = core.reference_given(sender).ok_or_else(|| refuse(Status::InvalidArgument, here!()))?;
                let takes_transfers = core.group.is_some() && !core.is_bootstrapped() && !core.is_closed();
                let peer = core
                    .peer_slot(device.as_bytes())
                    .and_then(|slot| core.peer_table.get_mut(slot))
                    .and_then(|entry| entry.peer.as_mut())
                    .ok_or_else(|| refuse(Status::NoPeerSession, here!()))?;
                if !takes_transfers {
                    return Ok(());
                }
                peer.pipe.transfer_threshold = peer.pipe.transfer_threshold.max(threshold);
                for slot in 0..core.transfer_table.len() {
                    let Some(transfer) = core.transfer_table.get_mut(slot).and_then(|entry| entry.transfer.as_mut())
                    else {
                        continue;
                    };
                    if transfer.id.device != device
                        || transfer.id.direction != Direction::Incoming
                        || transfer.id.transfer_number.get() > threshold
                        || transfer.ending.is_some()
                    {
                        continue;
                    }
                    // A transfer taken whole goes without an event; another ends.
                    if transfer.is_whole() {
                        core.free_transfer(slot);
                    } else {
                        transfer.ending = Some(EndReason::Forgotten);
                    }
                }
                core.step(SECTION_RECEIVING, here!());
                Ok(())
            });
            let result = core.finish_about(result, core.transfer_subject(sender, None, None));
            core.advance_and_log();
            result
        })
    }

    /// Raises the threshold of packet numbers of one transfer from `sender` to `threshold`
    /// (`cpb_core_forget_packets`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_UNKNOWN_TRANSFER` for a transfer the core does not hold;
    /// `CPB_STATUS_INVALID_ARGUMENT` for a key reference of a wrong length;
    /// `CPB_STATUS_STOPPED` on a stopped core; `CPB_STATUS_WRONG_STATE` after
    /// [`Self::wipe`] or a refused record, and while records are given back to the core.
    pub fn forget_packets(
        &mut self,
        sender: &[u8],
        transfer_number: impl TryInto<Number>,
        threshold: u32,
    ) -> Result<(), Status> {
        self.frequent_call(|core| {
            let transfer_number = transfer_number.try_into().ok();
            let result = core.check_going(SECTION_RECEIVING).and_then(|()| {
                let refuse = |status, location| Failure::new(status, SECTION_RECEIVING, location);
                let device = core.reference_given(sender).ok_or_else(|| refuse(Status::InvalidArgument, here!()))?;
                let slot = core
                    .find_transfer(&device, Direction::Incoming, transfer_number)
                    .ok_or_else(|| refuse(Status::UnknownTransfer, here!()))?;
                let width = core.config.limits().receive_window;
                let transfer = core
                    .transfer_table
                    .get_mut(slot)
                    .and_then(|entry| entry.transfer.as_mut())
                    .ok_or_else(|| refuse(Status::Internal, here!()))?;
                let bits =
                    window_bits(core.areas.windows, width, slot).ok_or_else(|| refuse(Status::Internal, here!()))?;
                transfer.window.forget(bits, width, threshold);
                core.mark_if_whole(slot);
                core.step(SECTION_RECEIVING, here!());
                Ok(())
            });
            let result = core.finish_about(result, core.transfer_subject(sender, transfer_number, None));
            core.advance_and_log();
            result
        })
    }

    /// The bytes an event lends at `place`, a payload or a display name, until the next call into
    /// the core.
    #[must_use]
    pub fn event_bytes(&self, place: PayloadPlace) -> &[u8] {
        place.range().and_then(|range| self.areas.event_payloads.get(range)).unwrap_or(&[])
    }

    // ---------------------------------------------------------------------------------------
    // Receiving (format 9.5, 9.13).

    /// Takes the setup packet `setup` from the session of slot `peer_slot`.
    pub(super) fn take_setup(
        &mut self,
        peer_slot: usize,
        device: KeyReference,
        setup: &SetupPacketContent,
    ) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_TRANSFERS, location);
        let number = setup.transfer_number;
        let discard = |rule, section, location| {
            Refusal::Discard(Discard::new(rule, section, location).of(device).numbers(number, None))
        };
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let peer =
            self.peer_table.get(peer_slot).and_then(|entry| entry.peer.as_ref()).ok_or_else(|| internal(here!()))?;
        // The packet is of the group state of its number in the epoch of its key (format 9.5). A member
        // between two epochs holds no group state of its epoch, which every transfer needs, also one
        // with the host (format 6.5, 9.6).
        if setup.group_state_number != held.group_state_number || peer.epoch != held.state_epoch {
            return Err(discard(Rule::GroupStateNumber, SECTION_TRANSFERS, here!()));
        }
        // A group member takes it from a device other than the host only once a group state
        // certificate is taken in the session (format 9.5; goal 9); the host takes it as without.
        if !held.is_host() && !peer.link.is_host && !self.certificate.in_session {
            return Err(discard(Rule::CertificateFirst, SECTION_TRANSFERS, here!()));
        }
        // The host's line is held with the group state, and the host holds every line of the group state
        // it hosts (format 7.5); to a group member another sender's line comes beside its announcement or in
        // its line packet (format 7.5, 9.13).
        let holds_line =
            if held.is_host() { !peer.is_bootstrapped() } else { peer.link.is_host || !peer.place_unknown };
        if !holds_line {
            return Err(discard(Rule::LineNotHeld, SECTION_LINE, here!()));
        }
        if !peer.link.may_receive_from {
            return Err(discard(Rule::Permission, SECTION_LINE, here!()));
        }
        // Suspension stops what a member sends, not what it takes (goal 9; format 6.7).
        if peer.marks.suspended {
            return Err(discard(Rule::Suspension, SECTION_TRANSFERS, here!()));
        }
        if number.get() <= peer.pipe.transfer_threshold {
            return Err(discard(Rule::Threshold, SECTION_TRANSFERS, here!()));
        }
        if self.holds_transfer(&device, Direction::Incoming, number) {
            return Err(discard(Rule::Once, SECTION_TRANSFERS, here!()));
        }
        // The end of a transfer is reported before another takes its number.
        let ends_reported = self.report_ended_transfers()?;
        let Some(place) = self.find_place().filter(|_| ends_reported && self.events.has_room(self.event_table)) else {
            return Err(discard(Rule::Capacity, SECTION_TABLES, here!()));
        };
        self.make_place(place);
        let receive_limit = self.receive_limit_for(setup.application_protocol);
        let id = TransferId { device, direction: Direction::Incoming, transfer_number: number };
        self.place_transfer(
            place,
            Transfer {
                id,
                max_transfer_length: setup.max_transfer_length,
                application_protocol: setup.application_protocol,
                side: Side::Incoming { receive_limit, end: None, highest_taken: None, whole: false },
                window: Window::default(),
                ending: None,
            },
        )?;
        self.report(Event::TransferOpened {
            transfer: id,
            max_transfer_length: setup.max_transfer_length,
            receive_limit,
            application_protocol: setup.application_protocol,
        })?;
        self.mark_if_whole(place);
        self.step(SECTION_TRANSFERS, here!());
        Ok(())
    }

    /// Takes the data packet `data` from the session of slot `peer_slot`.
    pub(super) fn take_data(
        &mut self,
        peer_slot: usize,
        device: KeyReference,
        data: &DataPacketContent<'_>,
    ) -> Result<(), Refusal> {
        let internal = |location| Failure::new(Status::Internal, SECTION_TRANSFERS, location);
        let (number, packet_number) = (data.transfer_number, data.packet_number);
        let discard = |rule, section, location| {
            Refusal::Discard(Discard::new(rule, section, location).of(device).numbers(number, Some(packet_number)))
        };
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let peer =
            self.peer_table.get(peer_slot).and_then(|entry| entry.peer.as_ref()).ok_or_else(|| internal(here!()))?;
        if data.group_state_number != held.group_state_number || peer.epoch != held.state_epoch {
            return Err(discard(Rule::GroupStateNumber, SECTION_TRANSFERS, here!()));
        }
        // The line and the permission checked with the setup packet hold while the transfer does:
        // a new group state or a new session of the sender ends it.
        if peer.marks.suspended {
            return Err(discard(Rule::Suspension, SECTION_TRANSFERS, here!()));
        }
        let Some(slot) = self.find_transfer(&device, Direction::Incoming, number) else {
            // A data packet comes only after the setup packet of its transfer.
            let rule = if number.get() <= peer.pipe.transfer_threshold { Rule::Threshold } else { Rule::None };
            return Err(discard(rule, SECTION_TRANSFERS, here!()));
        };
        let transfer =
            self.transfer_table.get(slot).and_then(|entry| entry.transfer.as_ref()).ok_or_else(|| internal(here!()))?;
        let Side::Incoming { receive_limit, end, highest_taken, .. } = transfer.side else {
            return Err(internal(here!()).into());
        };
        // Beyond the declared length, the receiver's limit or the packet marked last; or marked
        // last below a packet taken. The packet marked last is itself taken, so marked last again
        // it is either below a packet taken or taken before.
        if packet_number.get() > transfer.max_transfer_length
            || packet_number.get() > receive_limit
            || end.is_some_and(|end| packet_number > end)
            || (data.end_of_transfer && highest_taken > Some(packet_number))
        {
            return Err(discard(Rule::TransferLength, SECTION_TRANSFERS, here!()));
        }
        let Some(event_slot) = self.events.next_slot(self.event_table) else {
            return Err(discard(Rule::Capacity, SECTION_TABLES, here!()));
        };
        let width = self.config.limits().receive_window;
        let transfer = self
            .transfer_table
            .get_mut(slot)
            .and_then(|entry| entry.transfer.as_mut())
            .ok_or_else(|| internal(here!()))?;
        let bits = window_bits(self.areas.windows, width, slot).ok_or_else(|| internal(here!()))?;
        match transfer.window.mark(bits, width, packet_number) {
            Mark::New => {}
            Mark::Again => return Err(discard(Rule::Once, SECTION_TRANSFERS, here!())),
            Mark::Forgotten => return Err(discard(Rule::Threshold, SECTION_TRANSFERS, here!())),
        }
        if let Side::Incoming { end, highest_taken, .. } = &mut transfer.side {
            *highest_taken = (*highest_taken).max(Some(packet_number));
            if data.end_of_transfer {
                *end = Some(packet_number);
            }
        }
        let id = transfer.id;
        let [payload] = lay_in_event_place(self.areas.event_payloads, event_slot, [data.payload])
            .ok_or_else(|| internal(here!()))?;
        self.report(Event::PacketAccepted {
            transfer: id,
            packet_number,
            end_of_transfer: data.end_of_transfer,
            payload,
        })?;
        self.mark_if_whole(slot);
        self.step(SECTION_TRANSFERS, here!());
        Ok(())
    }

    /// Marks the incoming transfer at place `slot` taken whole once it can take no further
    /// packet: every number up to the packet marked last, or else up to the declared length or the
    /// receiver's limit, is taken or forgotten. It keeps its place until the place is needed
    /// (format 9.5; goals 3 and 4).
    fn mark_if_whole(&mut self, slot: usize) {
        let Some(transfer) = self.transfer_table.get_mut(slot).and_then(|entry| entry.transfer.as_mut()) else {
            return;
        };
        let prefix = transfer.window.prefix();
        let max_transfer_length = transfer.max_transfer_length;
        if let Side::Incoming { receive_limit, end, whole, .. } = &mut transfer.side
            && prefix >= end.map_or(max_transfer_length, Number::get).min(*receive_limit)
        {
            *whole = true;
        }
    }

    // ---------------------------------------------------------------------------------------
    // Sending (format 9.5; `api.md` 6.1).

    /// Writes the next setup packet, or else the next data packet given, into the area of
    /// messages lent: to the host always, to another receiver once a group state certificate is
    /// taken in the session; nothing while the certificate the device holds suspends it (format
    /// 9.5; goal 9).
    pub(super) fn write_next_transfer_packet(&mut self) -> Result<Option<(Destination, usize)>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_TRANSFERS, location);
        let Some(held) = self.group else { return Ok(None) };
        if self.sends_suspended() {
            return Ok(None);
        }
        let (suite, crypto) = self.group_crypto()?;
        if let Some((slot, peer_slot)) = self.next_setup() {
            let transfer = self
                .transfer_table
                .get_mut(slot)
                .and_then(|entry| entry.transfer.as_mut())
                .ok_or_else(|| internal(here!()))?;
            let content = PacketContent::Setup(SetupPacketContent {
                group_state_number: held.group_state_number,
                transfer_number: transfer.id.transfer_number,
                max_transfer_length: transfer.max_transfer_length,
                application_protocol: transfer.application_protocol,
            });
            let address = self.latest_address(peer_slot);
            let (device, sealed) =
                self.seal_for(peer_slot, |keys, out| seal_into(crypto, suite, keys, &content, out))?;
            // Sent once sealed: a key that seals no further packet leaves it waiting.
            if sealed.is_some()
                && let Some(Side::Outgoing { setup_sent, .. }) = self
                    .transfer_table
                    .get_mut(slot)
                    .and_then(|entry| entry.transfer.as_mut())
                    .map(|transfer| &mut transfer.side)
            {
                *setup_sent = true;
            }
            return self.sent_or_renewed(sealed, device, address, SECTION_TRANSFERS);
        }
        let Some((index, peer_slot)) = self.next_queued() else { return Ok(None) };
        let queued = self.queue_table.get(index).and_then(|entry| entry.entry).ok_or_else(|| internal(here!()))?;
        let transfer_number = self
            .transfer_table
            .get(queued.transfer_slot)
            .and_then(|entry| entry.transfer.as_ref())
            .map(|transfer| transfer.id.transfer_number)
            .ok_or_else(|| internal(here!()))?;
        let address = self.latest_address(peer_slot);
        let range = payload_range(index, queued.length).ok_or_else(|| internal(here!()))?;
        // The payload is read from the queue while the packet is written into the area of
        // messages lent: two areas of the core, borrowed apart.
        let payload = self.areas.queued_payloads.get(range.clone()).ok_or_else(|| internal(here!()))?;
        let content = PacketContent::Data(DataPacketContent {
            group_state_number: held.group_state_number,
            transfer_number,
            packet_number: queued.packet_number,
            end_of_transfer: queued.end_of_transfer,
            payload,
        });
        let peer = self
            .peer_table
            .get_mut(peer_slot)
            .and_then(|entry| entry.peer.as_mut())
            .ok_or_else(|| internal(here!()))?;
        let device = peer.device;
        let keys = peer.pipe.keys.as_mut().ok_or_else(|| internal(here!()))?;
        let sealed = seal_into(crypto, suite, keys, &content, self.areas.message_out).map_err(|_| internal(here!()))?;
        // Sent once sealed: a key that seals no further packet leaves it queued.
        if sealed.is_some() {
            self.areas.queued_payloads.get_mut(range).ok_or_else(|| internal(here!()))?.fill(0);
            if let Some(entry) = self.queue_table.get_mut(index) {
                entry.entry = None;
            }
            // The packet marked last is sent: the transfer ends for the sender (`api.md` 6.1). It
            // stays remembered, so that a further packet of it is refused as one after the last.
            if queued.end_of_transfer
                && let Some(Side::Outgoing { whole, .. }) = self
                    .transfer_table
                    .get_mut(queued.transfer_slot)
                    .and_then(|entry| entry.transfer.as_mut())
                    .map(|transfer| &mut transfer.side)
            {
                *whole = true;
            }
        }
        self.sent_or_renewed(sealed, device, address, SECTION_TRANSFERS)
    }

    /// Whether a packet of a transfer can be given now: [`Self::write_next_transfer_packet`] finds one.
    pub(super) fn has_transfer_packet_to_give(&self) -> bool {
        self.phase == Phase::Started
            && !self.sends_suspended()
            && (self.next_setup().is_some() || self.next_queued().is_some())
    }

    /// The first outgoing transfer whose setup packet waits, with the slot of its receiver,
    /// whose pipe has keys and whose key is not revoked.
    fn next_setup(&self) -> Option<(usize, usize)> {
        self.transfer_table.iter().enumerate().find_map(|(slot, entry)| {
            let transfer = entry.transfer.as_ref().filter(|transfer| transfer.ending.is_none())?;
            match transfer.side {
                Side::Outgoing { setup_sent: false, .. } => Some((slot, self.sending_peer(&transfer.id.device)?)),
                _ => None,
            }
        })
    }

    /// The queued data packet given first, with the slot of its receiver. Its setup packet is
    /// sent: [`Self::next_setup`] goes first, for the same receivers; and a transfer that ends
    /// drops its queued packets.
    fn next_queued(&self) -> Option<(usize, usize)> {
        let mut next: Option<(usize, usize, u64)> = None;
        for (index, entry) in self.queue_table.iter().enumerate() {
            let Some(queued) = entry.entry else { continue };
            let Some(transfer) =
                self.transfer_table.get(queued.transfer_slot).and_then(|entry| entry.transfer.as_ref())
            else {
                continue;
            };
            let Some(peer_slot) = self.sending_peer(&transfer.id.device) else { continue };
            if next.is_none_or(|(_, _, order)| queued.order < order) {
                next = Some((index, peer_slot, queued.order));
            }
        }
        next.map(|(index, peer_slot, _)| (index, peer_slot))
    }

    /// The slot of `device` if the core may send to it now: its pipe has keys, its key is not
    /// revoked, and it is the host or a group state certificate is taken in the session.
    fn sending_peer(&self, device: &KeyReference) -> Option<usize> {
        let slot = self.peer_slot(device.as_bytes())?;
        let peer = self.peer_table.get(slot)?.peer.as_ref()?;
        let ready = self.sends_to_any_member() || peer.link.is_host;
        (ready && peer.pipe.keys.is_some() && !peer.marks.key_revoked).then_some(slot)
    }

    /// The group state certificate the device holds suspends it: it sends no setup or data packet,
    /// to the host neither (format 6.7, 9.5), whether it took that certificate in the session or in
    /// one before. A later certificate ends it, or a new group state, with which the device holds
    /// that certificate no more. A device started again holds none before it takes one: it does not
    /// know it is suspended and sends to the host, which knows (goal 9).
    const fn sends_suspended(&self) -> bool {
        self.certificate.own_suspended
    }

    // ---------------------------------------------------------------------------------------
    // The table of transfers.

    /// Ends every transfer with `device`, or every transfer, for `reason`: its queued packets are
    /// dropped and `CPB_EVENT_TRANSFER_ENDED` waits for room (goal 3). A transfer sent or taken whole is
    /// forgotten without an event when its transfer number can come again (a new session or
    /// group state), and kept otherwise. A transfer that was being taken and whose number cannot come
    /// again leaves that number at or below the threshold of its sender: its packets, which the keys of
    /// the pipe still open, are not taken a second time once its place is free (format 9.5; goal 4).
    pub(super) fn end_transfers(&mut self, device: Option<KeyReference>, reason: EndReason) {
        let numbers_restart = reason.numbers_restart();
        for slot in 0..self.transfer_table.len() {
            let Some(transfer) = self.transfer_table.get_mut(slot).and_then(|entry| entry.transfer.as_mut()) else {
                continue;
            };
            if transfer.ending.is_some() || device.is_some_and(|device| device != transfer.id.device) {
                continue;
            }
            if !transfer.is_whole() {
                transfer.ending = Some(reason);
                let id = transfer.id;
                self.drop_queued(slot);
                if !numbers_restart && id.direction == Direction::Incoming {
                    self.raise_threshold(&id);
                }
            } else if numbers_restart {
                self.free_transfer(slot);
            }
        }
    }

    /// Raises the threshold of the sender of the incoming transfer `id` to its transfer number, if the
    /// core holds a session of that sender; it is never lowered here.
    fn raise_threshold(&mut self, id: &TransferId) {
        if let Some(peer) = self
            .peer_slot(id.device.as_bytes())
            .and_then(|peer| self.peer_table.get_mut(peer))
            .and_then(|entry| entry.peer.as_mut())
        {
            peer.pipe.transfer_threshold = peer.pipe.transfer_threshold.max(id.transfer_number.get());
        }
    }

    /// Reports the transfers that ended, as far as the table of events has room; whether it reported all.
    pub(super) fn report_ended_transfers(&mut self) -> Result<bool, Failure> {
        for slot in 0..self.transfer_table.len() {
            let Some(transfer) = self.transfer_table.get(slot).and_then(|entry| entry.transfer.as_ref()) else {
                continue;
            };
            let Some(reason) = transfer.ending else { continue };
            if !self.events.has_room(self.event_table) {
                return Ok(false);
            }
            let id = transfer.id;
            self.report(Event::TransferEnded { transfer: id, reason })?;
            self.free_transfer(slot);
        }
        Ok(true)
    }

    /// Reports the transfers that ended, and that the queue has room again to each blocked
    /// transfer, as far as the table of events has room.
    pub(super) fn report_transfers(&mut self) -> Result<(), Failure> {
        if !self.report_ended_transfers()? {
            return Ok(());
        }
        let room = self.queue_room();
        if room == 0 {
            return Ok(());
        }
        let writable_packets = u32::try_from(room).unwrap_or(u32::MAX);
        for slot in 0..self.transfer_table.len() {
            let Some(transfer) = self.transfer_table.get_mut(slot).and_then(|entry| entry.transfer.as_mut()) else {
                continue;
            };
            let Side::Outgoing { blocked: true, .. } = transfer.side else { continue };
            if transfer.ending.is_some() || !self.events.has_room(self.event_table) {
                continue;
            }
            if let Side::Outgoing { blocked, .. } = &mut transfer.side {
                *blocked = false;
            }
            let (id, next_packet_number) = (transfer.id, transfer.window.lowest_unmarked());
            self.report(Event::TransferWritable { transfer: id, writable_packets, next_packet_number })?;
        }
        Ok(())
    }

    /// Restarts the transfer numbers of a new group state: the own ones begin again at the
    /// lowest, and every peer's threshold is lowered to none (format 9.5, 13.2).
    pub(super) fn restart_transfer_numbers(&mut self) {
        self.transfers.last_number = None;
        for entry in self.peer_table.iter_mut() {
            if let Some(peer) = entry.peer.as_mut() {
                peer.pipe.transfer_threshold = 0;
            }
        }
    }

    /// Puts `transfer` at place `slot`, its window empty.
    fn place_transfer(&mut self, slot: usize, transfer: Transfer) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_TRANSFERS, location);
        let width = self.config.limits().receive_window;
        window_bits(self.areas.windows, width, slot).ok_or_else(|| internal(here!()))?.fill(0);
        let entry = self.transfer_table.get_mut(slot).ok_or_else(|| internal(here!()))?;
        entry.transfer = Some(transfer);
        Ok(())
    }

    /// Frees the place `slot`: the transfer and its queued packets. Its window is emptied when
    /// the place is taken again.
    fn free_transfer(&mut self, slot: usize) {
        self.drop_queued(slot);
        if let Some(entry) = self.transfer_table.get_mut(slot) {
            entry.transfer = None;
        }
    }

    /// Drops the queued data packets of the transfer at place `slot`.
    fn drop_queued(&mut self, slot: usize) {
        for index in 0..self.queue_table.len() {
            let Some(entry) = self.queue_table.get_mut(index) else { continue };
            if entry.entry.is_some_and(|queued| queued.transfer_slot == slot) {
                entry.entry = None;
                if let Some(payload) =
                    payload_range(index, MAX_PAYLOAD_LENGTH).and_then(|range| self.areas.queued_payloads.get_mut(range))
                {
                    payload.fill(0);
                }
            }
        }
    }

    /// A place for a new transfer: a free one, or else that of the transfer sent whole with the lowest
    /// transfer number, or else that of the transfer taken whole with the lowest, which
    /// [`Self::make_place`] forgets (format 9.5; goal 4).
    fn find_place(&self) -> Option<usize> {
        let free = self.transfer_table.iter().position(|entry| entry.transfer.is_none());
        free.or_else(|| {
            let whole = self.transfer_table.iter().enumerate().filter_map(|(slot, entry)| {
                entry.transfer.as_ref().filter(|transfer| transfer.is_whole()).map(|transfer| (slot, transfer))
            });
            whole
                .min_by_key(|(_, transfer)| (transfer.id.direction == Direction::Incoming, transfer.id.transfer_number))
                .map(|(slot, _)| slot)
        })
    }

    /// Frees place `slot` given by [`Self::find_place`]: a transfer taken whole there is forgotten,
    /// and the threshold of its sender rises to its number, so that its setup packet is not taken
    /// again; open transfers of that sender go on. No other transfer taken whole of that sender
    /// lies at or below the new threshold, since the one forgotten has the lowest number.
    fn make_place(&mut self, slot: usize) {
        let Some(transfer) = self.transfer_table.get(slot).and_then(|entry| entry.transfer.as_ref()) else { return };
        let id = transfer.id;
        if id.direction == Direction::Incoming {
            self.raise_threshold(&id);
        }
        self.free_transfer(slot);
    }

    /// The free entries of the queue of outgoing data packets.
    pub(super) fn queue_room(&self) -> usize {
        self.queue_table.iter().filter(|entry| entry.entry.is_none()).count()
    }

    /// The place of the transfer `transfer_number` with `device` in `direction` that has not
    /// ended.
    fn find_transfer(
        &self,
        device: &KeyReference,
        direction: Direction,
        transfer_number: impl Into<Option<Number>>,
    ) -> Option<usize> {
        let transfer_number = transfer_number.into()?;
        self.transfer_table.iter().position(|entry| {
            entry.transfer.as_ref().is_some_and(|transfer| {
                transfer.ending.is_none() && transfer.id == TransferId { device: *device, direction, transfer_number }
            })
        })
    }

    /// Whether the core holds the transfer, ended or not; one that ended because its number can
    /// come again (a new session or group state) no longer holds its number.
    fn holds_transfer(&self, device: &KeyReference, direction: Direction, transfer_number: Number) -> bool {
        let id = TransferId { device: *device, direction, transfer_number };
        self.transfer_table.iter().any(|entry| {
            entry
                .transfer
                .as_ref()
                .is_some_and(|transfer| transfer.id == id && !transfer.ending.is_some_and(EndReason::numbers_restart))
        })
    }

    /// The receive limit of `application_protocol`.
    fn receive_limit_for(&self, application_protocol: u16) -> u32 {
        self.transfers
            .limits
            .iter()
            .flatten()
            .find(|limit| limit.application_protocol == application_protocol)
            .map_or(self.config.default_receive_limit(), |limit| limit.max_packets)
    }

    /// Refuses a command of sending for the state of this device, before what the other device or the transfer
    /// refuses (`api.md` 4.3): one that no group state names yet, or that holds none of its epoch, sends no
    /// transfer (format 6.5, 9.5), nor does one without a session (`api.md` 4.2) or one that the host suspends.
    fn check_own_state(&self) -> Result<(), Failure> {
        let between_epochs = |held: super::HeldGroup| !held.is_host() && held.epoch != held.state_epoch;
        if self.session.is_none() || self.is_bootstrapped() || self.group.is_some_and(between_epochs) {
            return Err(Failure::new(Status::NotReady, SECTION_SENDING, here!()));
        }
        if self.sends_suspended() {
            return Err(Failure::new(Status::Suspended, SECTION_SENDING, here!()));
        }
        Ok(())
    }

    /// Refuses a command of sending outside a started session.
    fn check_sending_phase(&self) -> Result<(), Failure> {
        self.check_serves()?;
        match self.phase {
            // The host sends no transfer after the group closure (format 6.6).
            Phase::Started if self.is_closed() => Err(Failure::new(Status::GroupClosed, SECTION_SENDING, here!())),
            Phase::Started if self.group.is_some() => Ok(()),
            Phase::Stopped(_) => Err(Failure::new(Status::Stopped, SECTION_SENDING, here!())),
            _ => Err(Failure::new(Status::WrongState, SECTION_SENDING, here!())),
        }
    }
}
