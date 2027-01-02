// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The core behind a `cpb_core *`, as the protocols use it: through the functions of `include/cpb.h`.

use core::mem::MaybeUninit;

use cpb::codec::{CipherSuite, MAX_PAYLOAD_LENGTH, Number};
use cpb::device::events as kinds;
use cpb::device::events::{Event, PayloadPlace};
use cpb::device::log::KeyReference;
use cpb::device::names::{Role, StopReason};
use cpb::device::peers::{PeerLink, PeerMarks};
use cpb::device::transfers::TransferId;
use cpb::status::Status;
use cpb_application_protocols::{DeviceState, GroupData, LogicalDevice, ObjectHash, PeerDevice, Refusal};
use cpb_ffi::core_api::{
    CoreHandle, CoreStateFields, EventFields, KeyReferenceFields, TransferFields, cpb_core_get_state,
};
use cpb_ffi::peer_api::{PeerStateFields, cpb_core_get_peer};
use cpb_ffi::transfer_api as transfers;

use crate::memory::{reference, struct_size_of, values};
use crate::status::{Failure, direction_of, end_reason_of};

/// What the configuration of the protocols says of the limits of the core.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CoreLimits {
    pub(crate) max_open_transfers: u32,
    pub(crate) receive_window: u32,
}

/// The payload of the event of one call. The core lends it until its next call (`cpb_core_poll_event`),
/// so it is copied before the first one.
pub(crate) struct EventPayload {
    bytes: [u8; MAX_PAYLOAD_LENGTH],
    length: usize,
}

impl EventPayload {
    pub(crate) const fn new() -> Self {
        Self { bytes: [0; MAX_PAYLOAD_LENGTH], length: 0 }
    }

    fn copy(&mut self, payload: &[u8]) -> Result<(), Failure> {
        self.bytes.get_mut(..payload.len()).ok_or(Failure::ARGUMENT)?.copy_from_slice(payload);
        self.length = payload.len();
        Ok(())
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }
}

impl Drop for EventPayload {
    fn drop(&mut self) {
        cpb::device::erase(&mut self.bytes);
    }
}

/// A live core for the time of one call, and the payload of the event of the call.
#[derive(Debug)]
pub(crate) struct CoreDevice<'c> {
    core: *mut CoreHandle,
    limits: CoreLimits,
    payload: &'c [u8],
}

/// The status a function of the core gave.
fn result_of(value: u32) -> Result<(), Status> {
    match Status::from_value(value) {
        Some(Status::Ok) => Ok(()),
        Some(status) => Err(status),
        None => Err(Status::Internal),
    }
}

/// Lets a function of the core fill a structure with a `struct_size`.
///
/// # Safety
///
/// `T` is a structure of the header whose first field is `struct_size`, and of which zeros are a value;
/// `fill` writes only inside the structure it is given.
#[allow(unsafe_code, reason = "makes a structure for a function of the core to fill")]
unsafe fn filled<T>(fill: impl FnOnce(*mut T) -> u32) -> Result<T, Status> {
    let mut structure = MaybeUninit::<T>::zeroed();
    let struct_size = u32::try_from(size_of::<T>()).map_err(|_| Status::Internal)?;
    // SAFETY: the caller keeps the contract of `# Safety`: the first field is a `u32`, and what the
    // function does not fill holds zeros.
    unsafe {
        structure.as_mut_ptr().cast::<u32>().write(struct_size);
        result_of(fill(structure.as_mut_ptr()))?;
        Ok(structure.assume_init())
    }
}

/// The event of the core that the caller passes, with its number; its payload is copied to `copy`.
/// Nothing calls the core here.
///
/// # Safety
///
/// `event` is null or points to an event that `cpb_core_poll_event` filled, and no core was called since.
#[allow(unsafe_code, reason = "reads the event the caller passes")]
pub(crate) unsafe fn read_event(event: *const EventFields, copy: &mut EventPayload) -> Result<(Event, u64), Failure> {
    // SAFETY: the caller keeps the contract of `# Safety`: the member of the detail that the kind
    // names is the one the core wrote.
    unsafe {
        struct_size_of(event)?;
        let detail = &raw const (*event).detail;
        let device = |place: *const cpb_ffi::core_api::EventDevice| {
            Ok::<_, Failure>((reference(&raw const (*place).device)?, (*place).suspended))
        };
        let taken = match (*event).kind {
            kinds::EVENT_KIND_SESSION_STARTED => Event::SessionStarted,
            kinds::EVENT_KIND_STOPPED => {
                Event::Stopped { reason: StopReason::from_value((*detail).stopped.reason).ok_or(Failure::ARGUMENT)? }
            }
            kind @ (kinds::EVENT_KIND_GROUP_STATE_ACCEPTED | kinds::EVENT_KIND_EPOCH_CHANGED) => {
                let place = &raw const (*detail).group_state;
                let (epoch, group_state_number) = ((*place).epoch, Number::new((*place).group_state_number));
                let role = Role::from_value((*place).role).ok_or(Failure::ARGUMENT)?;
                // The protocols read neither the display names nor the application data hash.
                let nothing = PayloadPlace::default();
                let (own_name, group_name, application_data_hash) = (nothing, nothing, nothing);
                if kind == kinds::EVENT_KIND_EPOCH_CHANGED {
                    Event::EpochChanged { epoch, group_state_number, role, own_name, group_name, application_data_hash }
                } else {
                    Event::GroupStateAccepted {
                        epoch,
                        group_state_number: group_state_number.ok_or(Failure::ARGUMENT)?,
                        role,
                        own_name,
                        group_name,
                        application_data_hash,
                    }
                }
            }
            kinds::EVENT_KIND_PEER_SESSION_STARTED => {
                Event::PeerSessionStarted { device: device(&raw const (*detail).device)?.0 }
            }
            kinds::EVENT_KIND_COPIED_KEY_EVIDENCE => {
                Event::CopiedKeyEvidence { device: device(&raw const (*detail).device)?.0 }
            }
            kinds::EVENT_KIND_SUSPENSION_CHANGED => {
                let (device, suspended) = device(&raw const (*detail).device)?;
                Event::SuspensionChanged { device, suspended }
            }
            kinds::EVENT_KIND_KEY_REVOCATION_CHANGED => {
                let (device, revoked) = device(&raw const (*detail).device)?;
                Event::KeyRevocationChanged { device, revoked }
            }
            kinds::EVENT_KIND_TRANSFER_OPENED => {
                let place = &raw const (*detail).transfer_opened;
                Event::TransferOpened {
                    transfer: transfer(&raw const (*place).transfer)?,
                    max_transfer_length: (*place).max_transfer_length,
                    receive_limit: (*place).receive_limit,
                    application_protocol: (*place).application_protocol,
                }
            }
            kinds::EVENT_KIND_PACKET_ACCEPTED => {
                let place = &raw const (*detail).packet_accepted;
                let payload = (&raw const (*place).payload).read();
                copy.copy(values(payload.bytes, payload.length)?)?;
                Event::PacketAccepted {
                    transfer: transfer(&raw const (*place).transfer)?,
                    packet_number: number_of((*place).packet_number)?,
                    end_of_transfer: (*place).end_of_transfer,
                    payload: PayloadPlace::new(0, payload.length),
                }
            }
            kinds::EVENT_KIND_TRANSFER_WRITABLE => {
                let place = &raw const (*detail).transfer_writable;
                Event::TransferWritable {
                    transfer: transfer(&raw const (*place).transfer)?,
                    writable_packets: (*place).writable_packets,
                    next_packet_number: number_of((*place).next_packet_number)?,
                }
            }
            kinds::EVENT_KIND_TRANSFER_ENDED => {
                let place = &raw const (*detail).transfer_ended;
                Event::TransferEnded {
                    transfer: transfer(&raw const (*place).transfer)?,
                    reason: end_reason_of((*place).reason).ok_or(Failure::ARGUMENT)?,
                }
            }
            // Any other says nothing to the protocols but that the core has gone on.
            _ => Event::Ready,
        };
        Ok((taken, (*event).state_version))
    }
}

impl<'c> CoreDevice<'c> {
    /// The core behind `core`, if it is live, with the payload of the event of the call.
    ///
    /// # Safety
    ///
    /// `core` is null or a handle of `cpb_core_init`, and nothing else uses it as long as this value.
    #[allow(unsafe_code, reason = "borrows the core behind a handle for one call")]
    pub(crate) unsafe fn new(core: *mut CoreHandle, limits: CoreLimits, payload: &'c [u8]) -> Result<Self, Failure> {
        if core.is_null() {
            return Err(Failure::ARGUMENT);
        }
        let device = Self { core, limits, payload };
        device.read_state().map_err(Refusal::LogicalDevice)?;
        Ok(device)
    }

    #[allow(unsafe_code, reason = "calls a function of the core")]
    fn read_state(&self) -> Result<CoreStateFields, Status> {
        // SAFETY: the handle is as `new` demands, and the function fills the structure it is given.
        unsafe { filled(|state| cpb_core_get_state(self.core, state)) }
    }

    #[allow(unsafe_code, reason = "calls a function of the core")]
    fn read_peer(&self, position: u32) -> Result<PeerStateFields, Status> {
        // SAFETY: as in `read_state`.
        unsafe { filled(|peer| cpb_core_get_peer(self.core, position, peer)) }
    }
}

/// A number that an event always has, as the core counts it: from 1 on.
fn number_of(value: u32) -> Result<Number, Failure> {
    Number::new(value).ok_or(Failure::ARGUMENT)
}

/// The transfer that an event names.
///
/// # Safety
///
/// `place` points to a `cpb_transfer` that the core wrote.
#[allow(unsafe_code, reason = "reads the event the caller passes")]
unsafe fn transfer(place: *const TransferFields) -> Result<TransferId, Failure> {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        Ok(TransferId {
            device: reference(&raw const (*place).peer)?,
            direction: direction_of((*place).direction).ok_or(Failure::ARGUMENT)?,
            transfer_number: number_of((*place).transfer_number)?,
        })
    }
}

impl LogicalDevice for CoreDevice<'_> {
    fn state(&self) -> DeviceState {
        self.read_state().map_or_else(
            |_| DeviceState::default(),
            |state| DeviceState {
                boot_count: state.boot_count,
                epoch: state.epoch,
                group_state_number: state.group_state_number,
                // The certificate of an earlier session does not stop it from sending (format 6.7).
                suspended: state.suspended && state.ready,
                state_version: state.state_version,
            },
        )
    }

    fn group(&self) -> GroupData {
        self.read_state().map_or_else(
            |_| GroupData::default(),
            |state| {
                let hash = &state.application_data_hash;
                let hash = hash.bytes.get(..usize::from(hash.length)).and_then(ObjectHash::new);
                GroupData {
                    cipher_suite: u16::try_from(state.cipher_suite).ok().and_then(CipherSuite::from_value),
                    is_host: Role::from_value(state.role) == Some(Role::Host),
                    application_data_hash: hash.unwrap_or_default(),
                }
            },
        )
    }

    fn peer(&self, device: &KeyReference) -> Option<PeerDevice> {
        let state = self.read_state().ok()?;
        (0..state.peer_count).filter_map(|position| self.read_peer(position).ok()).find_map(|peer| {
            let held = peer.device.bytes.get(..usize::from(peer.device.length))?;
            (held == device.as_bytes()).then_some(PeerDevice {
                ready: state.ready || peer.is_host,
                boot_count: peer.boot_count,
                link: PeerLink {
                    is_host: peer.is_host,
                    may_send_to: peer.may_send_to,
                    may_receive_from: peer.may_receive_from,
                },
                marks: PeerMarks {
                    suspended: peer.suspended,
                    key_revoked: peer.key_revoked,
                    key_copied: peer.key_copied,
                },
            })
        })
    }

    fn event_bytes(&self, _place: PayloadPlace) -> &[u8] {
        self.payload
    }

    fn max_open_transfers(&self) -> u32 {
        self.limits.max_open_transfers
    }

    fn receive_window(&self) -> u32 {
        self.limits.receive_window
    }

    #[allow(unsafe_code, reason = "calls a function of the core")]
    fn open_transfer(
        &mut self,
        now: u64,
        receiver: &KeyReference,
        max_transfer_length: u32,
        application_protocol: u16,
    ) -> Result<u32, Status> {
        let receiver = KeyReferenceFields::from(receiver);
        let mut number = 0;
        // SAFETY: the handle is as `new` demands, and the pointers are to values of this function.
        result_of(unsafe {
            transfers::cpb_core_open_transfer(
                self.core,
                now,
                &raw const receiver,
                max_transfer_length,
                application_protocol,
                &raw mut number,
            )
        })?;
        Ok(number)
    }

    #[allow(unsafe_code, reason = "calls a function of the core")]
    fn send_data(
        &mut self,
        now: u64,
        receiver: &KeyReference,
        transfer_number: u32,
        packet_number: u32,
        end_of_transfer: bool,
        payload: &[u8],
    ) -> Result<(), Status> {
        let receiver = KeyReferenceFields::from(receiver);
        // SAFETY: as in `open_transfer`; the payload is a slice.
        result_of(unsafe {
            transfers::cpb_core_send_data(
                self.core,
                now,
                &raw const receiver,
                transfer_number,
                packet_number,
                end_of_transfer,
                payload.as_ptr(),
                payload.len(),
            )
        })
    }

    #[allow(unsafe_code, reason = "calls a function of the core")]
    fn cancel_transfer(&mut self, now: u64, receiver: &KeyReference, transfer_number: u32) -> Result<(), Status> {
        let receiver = KeyReferenceFields::from(receiver);
        // SAFETY: as in `open_transfer`.
        result_of(unsafe { transfers::cpb_core_cancel_transfer(self.core, now, &raw const receiver, transfer_number) })
    }

    #[allow(unsafe_code, reason = "calls a function of the core")]
    fn set_receive_limit(&mut self, application_protocol: u16, max_packets: u32) -> Result<(), Status> {
        // SAFETY: the handle is as `new` demands.
        result_of(unsafe { transfers::cpb_core_set_receive_limit(self.core, application_protocol, max_packets) })
    }

    #[allow(unsafe_code, reason = "calls a function of the core")]
    fn forget_transfers(&mut self, sender: &KeyReference, threshold: u32) -> Result<(), Status> {
        let sender = KeyReferenceFields::from(sender);
        // SAFETY: as in `open_transfer`.
        result_of(unsafe { transfers::cpb_core_forget_transfers(self.core, &raw const sender, threshold) })
    }
}
