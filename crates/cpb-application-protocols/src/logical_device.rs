// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the protocols need of the CPB logical device below them, and [`Core`] as one.

use cpb::codec::{CipherSuite, Number};
use cpb::device::Core;
use cpb::device::events::PayloadPlace;
use cpb::device::log::KeyReference;
use cpb::device::names::Role;
use cpb::device::peers::{PeerLink, PeerMarks};
use cpb::status::Status;

use crate::object_hash::ObjectHash;

/// What a logical device says of itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceState {
    /// The boot count of its session.
    pub boot_count: u32,
    /// The epoch of its group.
    pub epoch: u16,
    /// The number of the group state it holds.
    pub group_state_number: u32,
    /// The group state certificate of its session suspends it.
    pub suspended: bool,
    /// The number of the last event this state includes.
    pub state_version: u64,
}

/// What the group state that a logical device holds says of the group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupData {
    /// The cipher suite of the group; `None` without a group.
    pub cipher_suite: Option<CipherSuite>,
    /// The device is the host of this group state.
    pub is_host: bool,
    /// The application data hash; empty without a group state.
    pub application_data_hash: ObjectHash,
}

/// What a logical device says of another device whose session it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerDevice {
    /// Transfers to it can begin: the group state certificate of this session was taken, or it is the
    /// host.
    pub ready: bool,
    /// The boot count of the session.
    pub boot_count: u32,
    /// What the group state permits between the two devices.
    pub link: PeerLink,
    /// Whether it is suspended, and whether its key is revoked or known to be copied.
    pub marks: PeerMarks,
}

/// A CPB logical device as the protocols use it: its state and its functions for transfers (`api.md`
/// 5.3 and 6). [`Core`] is one; a program that reaches the core another way, or a test, brings its
/// own.
pub trait LogicalDevice {
    /// Its state now.
    fn state(&self) -> DeviceState;

    /// What its group state says. Asked only where a protocol needs it.
    fn group(&self) -> GroupData;

    /// What it says of `device`; `None` if it holds no session of it.
    fn peer(&self, device: &KeyReference) -> Option<PeerDevice>;

    /// The payload that the event polled last lends. The protocols read it before they call any other
    /// function, since the core lends it until the next call (`api.md` 2.6).
    fn event_bytes(&self, place: PayloadPlace) -> &[u8];

    /// The most transfers open at once, sent and received together (`max_open_transfers`).
    fn max_open_transfers(&self) -> u32;

    /// The packet numbers it remembers of each transfer it receives (`receive_window`).
    fn receive_window(&self) -> u32;

    /// Begins a transfer and gives its number.
    ///
    /// # Errors
    ///
    /// The status of the logical device.
    fn open_transfer(
        &mut self,
        now: u64,
        receiver: &KeyReference,
        max_transfer_length: u32,
        application_protocol: u16,
    ) -> Result<u32, Status>;

    /// Gives one data packet of a transfer.
    ///
    /// # Errors
    ///
    /// The status of the logical device; [`Status::Blocked`] while it has no room.
    fn send_data(
        &mut self,
        now: u64,
        receiver: &KeyReference,
        transfer_number: u32,
        packet_number: u32,
        end_of_transfer: bool,
        payload: &[u8],
    ) -> Result<(), Status>;

    /// Gives up a transfer it sends.
    ///
    /// # Errors
    ///
    /// The status of the logical device.
    fn cancel_transfer(&mut self, now: u64, receiver: &KeyReference, transfer_number: u32) -> Result<(), Status>;

    /// Sets the most data packets it takes in a transfer of a protocol.
    ///
    /// # Errors
    ///
    /// The status of the logical device.
    fn set_receive_limit(&mut self, application_protocol: u16, max_packets: u32) -> Result<(), Status>;

    /// Forgets the transfers from `sender` up to `threshold`.
    ///
    /// # Errors
    ///
    /// The status of the logical device.
    fn forget_transfers(&mut self, sender: &KeyReference, threshold: u32) -> Result<(), Status>;
}

impl LogicalDevice for Core<'_> {
    fn state(&self) -> DeviceState {
        let state = Core::state(self);
        DeviceState {
            boot_count: state.boot_count.map_or(0, Number::get),
            epoch: state.epoch,
            group_state_number: state.group_state_number.map_or(0, Number::get),
            // The certificate of an earlier session does not stop it from sending (format 6.7).
            suspended: state.suspended && state.ready,
            state_version: state.state_version,
        }
    }

    fn group(&self) -> GroupData {
        let state = Core::state(self);
        GroupData {
            cipher_suite: state.cipher_suite,
            is_host: state.role == Role::Host,
            application_data_hash: ObjectHash::new(state.application_data_hash.as_bytes()).unwrap_or_default(),
        }
    }

    fn peer(&self, device: &KeyReference) -> Option<PeerDevice> {
        let certificate_taken = Core::state(self).ready;
        (0..self.peer_count()).filter_map(|position| Core::peer(self, position).ok()).find_map(|peer| {
            (peer.device == *device).then_some(PeerDevice {
                ready: certificate_taken || peer.link.is_host,
                boot_count: peer.boot_count.map_or(0, Number::get),
                link: peer.link,
                marks: peer.marks,
            })
        })
    }

    fn event_bytes(&self, place: PayloadPlace) -> &[u8] {
        Core::event_bytes(self, place)
    }

    fn max_open_transfers(&self) -> u32 {
        self.config().limits().max_open_transfers
    }

    fn receive_window(&self) -> u32 {
        self.config().limits().receive_window
    }

    fn open_transfer(
        &mut self,
        now: u64,
        receiver: &KeyReference,
        max_transfer_length: u32,
        application_protocol: u16,
    ) -> Result<u32, Status> {
        Core::open_transfer(self, now, receiver.as_bytes(), max_transfer_length, application_protocol).map(Number::get)
    }

    fn send_data(
        &mut self,
        now: u64,
        receiver: &KeyReference,
        transfer_number: u32,
        packet_number: u32,
        end_of_transfer: bool,
        payload: &[u8],
    ) -> Result<(), Status> {
        Core::send_data(self, now, receiver.as_bytes(), transfer_number, packet_number, end_of_transfer, payload)
    }

    fn cancel_transfer(&mut self, now: u64, receiver: &KeyReference, transfer_number: u32) -> Result<(), Status> {
        Core::cancel_transfer(self, now, receiver.as_bytes(), transfer_number)
    }

    fn set_receive_limit(&mut self, application_protocol: u16, max_packets: u32) -> Result<(), Status> {
        Core::set_receive_limit(self, application_protocol, max_packets)
    }

    fn forget_transfers(&mut self, sender: &KeyReference, threshold: u32) -> Result<(), Status> {
        Core::forget_transfers(self, sender.as_bytes(), threshold)
    }
}
