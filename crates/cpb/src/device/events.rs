// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Events for the application (`api.md` 5.3 and Appendix A.2), in the order they happen. Each
//! event carries the `state_version` of the state snapshot after it.

use super::log::KeyReference;
use super::names::StopReason;
use super::short_code_device::WindowCloseReason;
use super::short_code_records::ShortCodeFailures;
use super::transfers::{EndReason, TransferId};
use crate::codec::{MAX_PAYLOAD_LENGTH, Number};

/// `CPB_EVENT_SESSION_STARTED`, the value of `cpb_event_kind` of [`Event::SessionStarted`].
pub const EVENT_KIND_SESSION_STARTED: u32 = 0;
/// `CPB_EVENT_STOPPED`, the value of `cpb_event_kind` of [`Event::Stopped`].
pub const EVENT_KIND_STOPPED: u32 = 11;
/// `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED`.
pub const EVENT_KIND_SHORT_CODE_ATTEMPT_FAILED: u32 = 19;
/// `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED`.
pub const EVENT_KIND_SHORT_CODE_WINDOW_CLOSED: u32 = 20;
/// `CPB_EVENT_HOST_LOST`.
pub const EVENT_KIND_HOST_LOST: u32 = 21;
/// `CPB_EVENT_GROUP_CLOSED`.
pub const EVENT_KIND_GROUP_CLOSED: u32 = 22;
/// `CPB_EVENT_UPDATE_UNAVAILABLE`.
pub const EVENT_KIND_UPDATE_UNAVAILABLE: u32 = 23;
/// `CPB_EVENT_BOOTSTRAPPED`.
pub const EVENT_KIND_BOOTSTRAPPED: u32 = 13;
/// `CPB_EVENT_ADMISSION_REQUEST_HELD`.
pub const EVENT_KIND_ADMISSION_REQUEST_HELD: u32 = 14;
/// `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED`.
pub const EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED: u32 = 15;
/// `CPB_EVENT_PEER_SESSION_STARTED`.
pub const EVENT_KIND_PEER_SESSION_STARTED: u32 = 4;
/// `CPB_EVENT_EPOCH_CHANGED`.
pub const EVENT_KIND_EPOCH_CHANGED: u32 = 3;
/// `CPB_EVENT_READY`.
pub const EVENT_KIND_READY: u32 = 1;
/// `CPB_EVENT_GROUP_STATE_ACCEPTED`.
pub const EVENT_KIND_GROUP_STATE_ACCEPTED: u32 = 2;
/// `CPB_EVENT_PEER_DISPLAY_NAME`.
pub const EVENT_KIND_PEER_DISPLAY_NAME: u32 = 5;
/// `CPB_EVENT_SUSPENSION_CHANGED`.
pub const EVENT_KIND_SUSPENSION_CHANGED: u32 = 9;
/// `CPB_EVENT_KEY_DROPPED`.
pub const EVENT_KIND_KEY_DROPPED: u32 = 12;
/// `CPB_EVENT_COPIED_KEY_EVIDENCE`.
pub const EVENT_KIND_COPIED_KEY_EVIDENCE: u32 = 10;
/// `CPB_EVENT_KEY_REVOCATION_CHANGED`.
pub const EVENT_KIND_KEY_REVOCATION_CHANGED: u32 = 18;
/// `CPB_EVENT_GROUP_DISPLAY_NAMES`.
pub const EVENT_KIND_GROUP_DISPLAY_NAMES: u32 = 25;
/// `CPB_EVENT_CONFLICTING_GROUP_STATE`.
pub const EVENT_KIND_CONFLICTING_GROUP_STATE: u32 = 24;

/// `CPB_EVENT_TRANSFER_OPENED`.
pub const EVENT_KIND_TRANSFER_OPENED: u32 = 6;
/// `CPB_EVENT_PACKET_ACCEPTED`.
pub const EVENT_KIND_PACKET_ACCEPTED: u32 = 7;
/// `CPB_EVENT_TRANSFER_ENDED`.
pub const EVENT_KIND_TRANSFER_ENDED: u32 = 8;
/// `CPB_EVENT_TRANSFER_WRITABLE`.
pub const EVENT_KIND_TRANSFER_WRITABLE: u32 = 17;

/// Where bytes an event lends lie until the next call into the core: the payload of an accepted
/// data packet, or a display name as it was when the event happened, at the place of its event in
/// the table of events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PayloadPlace {
    pub(super) event_slot: usize,
    pub(super) offset: usize,
    pub(super) length: usize,
}

impl PayloadPlace {
    /// The payload of `length` bytes at the place of entry `event_slot` of the table of events.
    #[must_use]
    pub const fn new(event_slot: usize, length: usize) -> Self {
        Self { event_slot, offset: 0, length }
    }

    /// `length` bytes at `offset` in the place of entry `event_slot` of the table of events.
    #[must_use]
    pub const fn at(event_slot: usize, offset: usize, length: usize) -> Self {
        Self { event_slot, offset, length }
    }

    /// Bytes of the payload.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.length
    }

    /// Its bytes in the area of the bytes events lend, which has `MAX_PAYLOAD_LENGTH` bytes for each
    /// entry of the table of events; `None` past the place of its entry.
    pub(super) fn range(&self) -> Option<core::ops::Range<usize>> {
        let end_in_place = self.offset.checked_add(self.length).filter(|end| *end <= MAX_PAYLOAD_LENGTH)?;
        let place = self.event_slot.checked_mul(MAX_PAYLOAD_LENGTH)?;
        Some(place.checked_add(self.offset)?..place.checked_add(end_in_place)?)
    }
}

/// Lays `parts` one after another in the place of entry `event_slot` of the table of events, in
/// `area`, so that the event there lends them as they are now; `None` if they do not fit.
pub(super) fn lay_in_event_place<const N: usize>(
    area: &mut [u8],
    event_slot: usize,
    parts: [&[u8]; N],
) -> Option<[PayloadPlace; N]> {
    let mut places = [PayloadPlace::new(event_slot, 0); N];
    let mut offset = 0_usize;
    for (place, part) in places.iter_mut().zip(parts) {
        *place = PayloadPlace::at(event_slot, offset, part.len());
        area.get_mut(place.range()?)?.copy_from_slice(part);
        offset = offset.checked_add(part.len())?;
    }
    Some(places)
}

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// `CPB_EVENT_SESSION_STARTED`: a new session began and was announced (format 7.1).
    SessionStarted,
    /// `CPB_EVENT_PEER_SESSION_STARTED`: the keys of a pipe with a session of `device` are
    /// derived; transfers with it can begin (format 7.2, 10.2).
    PeerSessionStarted {
        /// The device.
        device: KeyReference,
    },
    /// `CPB_EVENT_READY`: the core took a group state certificate in this session (format 6.7,
    /// 9.6).
    Ready,
    /// `CPB_EVENT_GROUP_STATE_ACCEPTED`: the core took a later group state (format 7.4, 9.7), with
    /// the display names and the application data hash of that group state
    /// ([`super::Core::event_bytes`]).
    GroupStateAccepted {
        /// The epoch.
        epoch: u16,
        /// The group state number.
        group_state_number: Number,
        /// What the core is in it.
        role: super::names::Role,
        /// Its own display name in that group state; empty if the core holds none.
        own_name: PayloadPlace,
        /// The group's display name in that group state; empty if the core holds none.
        group_name: PayloadPlace,
        /// The application data hash of that group state; empty if the core holds none.
        application_data_hash: PayloadPlace,
    },
    /// `CPB_EVENT_EPOCH_CHANGED`: the core moved to the next epoch by an owner key update taken on its
    /// own and keeps the group state of the epoch before (format 6.5), with its display names and
    /// its application data hash ([`super::Core::event_bytes`]).
    EpochChanged {
        /// The epoch it holds now.
        epoch: u16,
        /// The number of the group state it keeps; `None` for a host that holds none.
        group_state_number: Option<Number>,
        /// What the core is in it.
        role: super::names::Role,
        /// Its own display name in that group state; empty if the core holds none.
        own_name: PayloadPlace,
        /// The group's display name in that group state; empty if the core holds none.
        group_name: PayloadPlace,
        /// The application data hash of that group state; empty if the core holds none.
        application_data_hash: PayloadPlace,
    },
    /// `CPB_EVENT_GROUP_DISPLAY_NAMES`: the display names of the group state the core holds, with its
    /// application data hash ([`super::Core::event_bytes`]): the host gave them for a group state whose
    /// `CPB_EVENT_GROUP_STATE_ACCEPTED` had none (format 7.4, 9.7), or the core took them from the records
    /// given back after a restart.
    GroupDisplayNames {
        /// The epoch of the group state held.
        epoch: u16,
        /// Its number.
        group_state_number: Number,
        /// What the core is in it.
        role: super::names::Role,
        /// Its own display name in that group state.
        own_name: PayloadPlace,
        /// The group's display name in that group state.
        group_name: PayloadPlace,
        /// The application data hash of that group state; empty if the core holds none.
        application_data_hash: PayloadPlace,
    },
    /// `CPB_EVENT_CONFLICTING_GROUP_STATE`: the core saw a group state signed with the owner key of the
    /// epoch that differs from the one it holds under the same number, and did not take it (goal 2). The
    /// event describes the group state the core holds, with its display names and its application data hash
    /// ([`super::Core::event_bytes`]).
    ConflictingGroupState {
        /// The epoch of the group state held.
        epoch: u16,
        /// Its number.
        group_state_number: Number,
        /// What the core is in it.
        role: super::names::Role,
        /// Its own display name in that group state; empty if the core holds none.
        own_name: PayloadPlace,
        /// The group's display name in that group state; empty if the core holds none.
        group_name: PayloadPlace,
        /// The application data hash of that group state; empty if the core holds none.
        application_data_hash: PayloadPlace,
    },
    /// `CPB_EVENT_PEER_DISPLAY_NAME`: the display name of `device` came in its display name packet
    /// and matches the hash in its line (format 9.15).
    PeerDisplayName {
        /// The device.
        device: KeyReference,
        /// The display name ([`super::Core::event_bytes`]).
        name: PayloadPlace,
    },
    /// `CPB_EVENT_SUSPENSION_CHANGED`: a group state certificate suspended or released `device`,
    /// this device included (format 6.7).
    SuspensionChanged {
        /// The device.
        device: KeyReference,
        /// Whether it is suspended now.
        suspended: bool,
    },
    /// `CPB_EVENT_KEY_REVOCATION_CHANGED`: a group state certificate revoked the key of `device`
    /// or no longer revokes it (format 6.7).
    KeyRevocationChanged {
        /// The device.
        device: KeyReference,
        /// Whether its key is revoked now.
        revoked: bool,
    },
    /// `CPB_EVENT_COPIED_KEY_EVIDENCE`: the core took and checked evidence that the key of
    /// `device` is copied, and deals with that device no more (format 7.3).
    CopiedKeyEvidence {
        /// The device.
        device: KeyReference,
    },
    /// `CPB_EVENT_KEY_DROPPED`: the key of the pipe from `device` reached its limit of failed
    /// packets and was dropped (format 9.10).
    KeyDropped {
        /// The device.
        device: KeyReference,
    },
    /// `CPB_EVENT_TRANSFER_OPENED`: a setup packet was accepted (format 9.5; goal 3).
    TransferOpened {
        /// The transfer.
        transfer: TransferId,
        /// The most data packets the sender declared.
        max_transfer_length: u32,
        /// The most data packets the core accepts in it (goal 4).
        receive_limit: u32,
        /// The application protocol number.
        application_protocol: u16,
    },
    /// `CPB_EVENT_PACKET_ACCEPTED`: a data packet was accepted (format 9.5; goal 3).
    PacketAccepted {
        /// The transfer.
        transfer: TransferId,
        /// The packet number.
        packet_number: Number,
        /// The sender marked it the last one.
        end_of_transfer: bool,
        /// Where its payload lies ([`super::Core::event_bytes`]).
        payload: PayloadPlace,
    },
    /// `CPB_EVENT_TRANSFER_WRITABLE`: the core takes more data packets of an outgoing transfer
    /// (`api.md` 6.1).
    TransferWritable {
        /// The transfer.
        transfer: TransferId,
        /// Data packets the core takes now.
        writable_packets: u32,
        /// The lowest packet number not yet given.
        next_packet_number: Number,
    },
    /// `CPB_EVENT_TRANSFER_ENDED`: a transfer ended before its last packet (goal 3).
    TransferEnded {
        /// The transfer.
        transfer: TransferId,
        /// Why.
        reason: EndReason,
    },
    /// `CPB_EVENT_HOST_LOST`: the core took a group state that names another host and is the host no
    /// longer (format 7.4, 11.6).
    HostLost,
    /// `CPB_EVENT_GROUP_CLOSED`: the host took the group closure and goes on only for the group
    /// members behind (format 6.6).
    GroupClosed,
    /// `CPB_EVENT_UPDATE_UNAVAILABLE`: the host told that it no longer keeps the owner key updates
    /// the core needs to reach the current epoch, and the core waits for them (format 9.8).
    UpdateUnavailable,
    /// `CPB_EVENT_BOOTSTRAPPED`: the new device was bootstrapped: it knows the group and waits for a group
    /// state that names it (goal 2).
    Bootstrapped {
        /// The host.
        device: KeyReference,
        /// The code number of its bootstrapping code.
        code_number: KeyReference,
    },
    /// `CPB_EVENT_ADMISSION_REQUEST_HELD`: a new device was bootstrapped and waits for the decision of the
    /// group owner (format 8.5).
    AdmissionRequestHeld {
        /// The new device.
        device: KeyReference,
        /// The code number of its bootstrapping code.
        code_number: KeyReference,
        /// The display name it proposed ([`super::Core::event_bytes`]).
        name: PayloadPlace,
    },
    /// `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED`: a bootstrapping code of the host closed (format 8.1).
    BootstrappingCodeClosed {
        /// The new device that was answered with it; none if none was.
        device: KeyReference,
        /// Its code number.
        code_number: KeyReference,
        /// The number the host gave it.
        code_id: u32,
        /// Why.
        reason: super::bootstrap_codes::CodeCloseReason,
    },
    /// `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED`: an attempt with the short code of the new device failed (format
    /// 8.6).
    ShortCodeAttemptFailed {
        /// The failed attempts, this one included.
        counts: ShortCodeFailures,
    },
    /// `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED`: the window for the short code of the new device closed (format
    /// 8.6).
    ShortCodeWindowClosed {
        /// The failed attempts, one in progress included.
        counts: ShortCodeFailures,
        /// Why.
        reason: WindowCloseReason,
    },
    /// `CPB_EVENT_STOPPED`: the core takes no step in its group from now on (`api.md` 3.3).
    Stopped {
        /// Why.
        reason: StopReason,
    },
}

impl Event {
    /// Its value of `cpb_event_kind`.
    #[must_use]
    pub const fn kind(&self) -> u32 {
        match self {
            Self::SessionStarted => EVENT_KIND_SESSION_STARTED,
            Self::PeerSessionStarted { .. } => EVENT_KIND_PEER_SESSION_STARTED,
            Self::Ready => EVENT_KIND_READY,
            Self::GroupStateAccepted { .. } => EVENT_KIND_GROUP_STATE_ACCEPTED,
            Self::EpochChanged { .. } => EVENT_KIND_EPOCH_CHANGED,
            Self::GroupDisplayNames { .. } => EVENT_KIND_GROUP_DISPLAY_NAMES,
            Self::ConflictingGroupState { .. } => EVENT_KIND_CONFLICTING_GROUP_STATE,
            Self::PeerDisplayName { .. } => EVENT_KIND_PEER_DISPLAY_NAME,
            Self::SuspensionChanged { .. } => EVENT_KIND_SUSPENSION_CHANGED,
            Self::KeyRevocationChanged { .. } => EVENT_KIND_KEY_REVOCATION_CHANGED,
            Self::CopiedKeyEvidence { .. } => EVENT_KIND_COPIED_KEY_EVIDENCE,
            Self::KeyDropped { .. } => EVENT_KIND_KEY_DROPPED,
            Self::TransferOpened { .. } => EVENT_KIND_TRANSFER_OPENED,
            Self::PacketAccepted { .. } => EVENT_KIND_PACKET_ACCEPTED,
            Self::TransferWritable { .. } => EVENT_KIND_TRANSFER_WRITABLE,
            Self::TransferEnded { .. } => EVENT_KIND_TRANSFER_ENDED,
            Self::HostLost => EVENT_KIND_HOST_LOST,
            Self::GroupClosed => EVENT_KIND_GROUP_CLOSED,
            Self::UpdateUnavailable => EVENT_KIND_UPDATE_UNAVAILABLE,
            Self::Bootstrapped { .. } => EVENT_KIND_BOOTSTRAPPED,
            Self::AdmissionRequestHeld { .. } => EVENT_KIND_ADMISSION_REQUEST_HELD,
            Self::BootstrappingCodeClosed { .. } => EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED,
            Self::ShortCodeAttemptFailed { .. } => EVENT_KIND_SHORT_CODE_ATTEMPT_FAILED,
            Self::ShortCodeWindowClosed { .. } => EVENT_KIND_SHORT_CODE_WINDOW_CLOSED,
            Self::Stopped { .. } => EVENT_KIND_STOPPED,
        }
    }
}

/// One entry of the table of events: an event and the `state_version` after it, or nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventSlot {
    entry: Option<(Event, u64)>,
}

impl EventSlot {
    /// The event of the entry and the `state_version` after it, where they lie.
    pub(crate) const fn event(&self) -> Option<(&Event, u64)> {
        match &self.entry {
            Some((event, state_version)) => Some((event, *state_version)),
            None => None,
        }
    }
}

/// The queue of events over its table, the oldest first.
#[derive(Debug, Default)]
pub(crate) struct EventQueue {
    first: usize,
    length: usize,
    /// The entry of the table whose event was taken last.
    taken: Option<usize>,
}

impl EventQueue {
    /// Whether the table has room for one more event.
    #[must_use]
    pub(crate) const fn has_room(&self, table: &[EventSlot]) -> bool {
        self.length < table.len()
    }

    /// Whether no event waits.
    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// The number of events the table has room for.
    #[must_use]
    pub(crate) const fn room(&self, table: &[EventSlot]) -> usize {
        table.len().saturating_sub(self.length)
    }

    /// Queues `event` with `state_version`; `false` if the table is full.
    pub(crate) fn push(&mut self, table: &mut [EventSlot], event: Event, state_version: u64) -> bool {
        if !self.has_room(table) {
            return false;
        }
        let slot = self.first.checked_add(self.length).and_then(|end| end.checked_rem(table.len()));
        let Some(entry) = slot.and_then(|slot| table.get_mut(slot)) else {
            return false;
        };
        entry.entry = Some((event, state_version));
        self.length = self.length.saturating_add(1);
        true
    }

    /// The entry of the table the next event goes into, if it has room.
    #[must_use]
    pub(crate) fn next_slot(&self, table: &[EventSlot]) -> Option<usize> {
        if !self.has_room(table) {
            return None;
        }
        self.first.checked_add(self.length).and_then(|end| end.checked_rem(table.len()))
    }

    /// Takes the oldest event off the queue, `false` if there is none: its entry of the table holds it until the next
    /// event goes there.
    pub(crate) fn pop(&mut self, table: &[EventSlot]) -> bool {
        self.taken = None;
        if self.length == 0 {
            return false;
        }
        self.taken = Some(self.first);
        self.first = self.first.checked_add(1).and_then(|next| next.checked_rem(table.len())).unwrap_or(0);
        self.length = self.length.saturating_sub(1);
        true
    }

    /// The event that [`Self::pop`] took last and its `state_version`, where they lie.
    pub(crate) fn taken<'t>(&self, table: &'t [EventSlot]) -> Option<(&'t Event, u64)> {
        self.taken.and_then(|entry| table.get(entry)).and_then(EventSlot::event)
    }
}
