// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for the messages a core takes and the devices whose sessions it
//! holds (`api.md` 2.6, 4.1, 5.3).

use core::ffi::CStr;

use cpb::device::peers::PeerState;
use cpb::device::transmit::{MAX_TRANSPORT_ADDRESS_LENGTH, TransportAddress};
use cpb::status::Status;

use crate::core_api::{
    CoreHandle, KeyReferenceFields, LentBytes, TransportAddressFields, boundary, given_bytes, struct_size_of,
    with_core, with_core_read,
};
use crate::fields::{put, write_fields};

/// The place in this file, as `cpb` names its own.
macro_rules! here {
    () => {
        const {
            match CStr::from_bytes_with_nul(concat!(file!(), ":", line!(), "\0").as_bytes()) {
                Ok(text) => text,
                Err(_) => c"",
            }
        }
    };
}

/// `cpb_peer_state` of the first minor version, field for field.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct PeerStateFields {
    /// `struct_size`.
    pub struct_size: u32,
    /// `device`.
    pub device: KeyReferenceFields,
    /// `is_host`.
    pub is_host: bool,
    /// `may_send_to`.
    pub may_send_to: bool,
    /// `may_receive_from`.
    pub may_receive_from: bool,
    /// `suspended`.
    pub suspended: bool,
    /// `key_revoked`.
    pub key_revoked: bool,
    /// `key_copied`.
    pub key_copied: bool,
    /// `display_name`.
    pub display_name: LentBytes,
    /// `boot_count`.
    pub boot_count: u32,
    /// `last_received`.
    pub last_received: u64,
    /// `address_count`.
    pub address_count: u32,
}

/// The bytes the library lends, null when there are none.
const fn lent(bytes: &[u8]) -> LentBytes {
    LentBytes { bytes: if bytes.is_empty() { core::ptr::null() } else { bytes.as_ptr() }, length: bytes.len() }
}

/// Writes a device whose session the core holds into `out`, with the caller's `struct_size`.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a whole `cpb_peer_state` of this version.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
unsafe fn write_peer(out: *mut PeerStateFields, peer: &PeerState<'_>, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            out,
            PeerStateFields {
                struct_size: struct_size,
                device: KeyReferenceFields::from(&peer.device),
                is_host: peer.link.is_host,
                may_send_to: peer.link.may_send_to,
                may_receive_from: peer.link.may_receive_from,
                suspended: peer.marks.suspended,
                key_revoked: peer.marks.key_revoked,
                key_copied: peer.marks.key_copied,
                display_name: lent(peer.display_name),
                boot_count: peer.boot_count,
                last_received: peer.last_received,
                address_count: peer.address_count,
            }
        );
    }
}

/// The address of `fields`; `None` if its length is past the bytes it has.
fn address_of(fields: &TransportAddressFields) -> Option<TransportAddress> {
    TransportAddress::new(fields.bytes.get(..usize::from(fields.length))?)
}

/// `cpb_core_receive`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `from` is
/// null or points to a `cpb_transport_address`; `bytes` is null with `length` 0, or points to
/// `length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_receive(
    core: *mut CoreHandle,
    now: u64,
    from: *const TransportAddressFields,
    message_length: u64,
    offset: u64,
    bytes: *const u8,
    length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        with_core(core, |core| {
            if from.is_null() || !from.is_aligned() {
                return Err(core.refuse_at(now, boundary(Status::InvalidArgument, here!())));
            }
            let address = address_of(&from.read())
                .ok_or_else(|| core.refuse_at(now, boundary(Status::InvalidArgument, here!())))?;
            let part = given_bytes(bytes, length).map_err(|status| core.refuse_at(now, boundary(status, here!())))?;
            core.receive(now, &address, message_length, offset, part)
        })
    }
}

/// `cpb_core_get_peer`. The core is `const` here, so a failure queues no log record.
///
/// # Safety
///
/// As [`cpb_core_receive`] for `core`; `peer` is null or points to a `cpb_peer_state` whose
/// `struct_size` is set. The display name it lends stays valid until the next call into the core.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_get_peer(core: *const CoreHandle, position: u32, peer: *mut PeerStateFields) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        with_core_read(core, |core| {
            let struct_size = struct_size_of(peer)?;
            let state = core.peer(position)?;
            write_peer(peer, &state, struct_size);
            Ok(())
        })
    }
}

/// `cpb_core_get_peer_address`. The core is `const` here, so a failure queues no log record.
///
/// # Safety
///
/// As [`cpb_core_receive`] for `core`; `device` is null or points to a `cpb_key_reference`;
/// `address` is null or points to a `cpb_transport_address`; `last_received` is null or points to
/// a `uint64_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_get_peer_address(
    core: *const CoreHandle,
    device: *const KeyReferenceFields,
    position: u32,
    address: *mut TransportAddressFields,
    last_received: *mut u64,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        with_core_read(core, |core| {
            let pointers_given = !device.is_null() && !address.is_null() && !last_received.is_null();
            if !pointers_given || !device.is_aligned() || !address.is_aligned() || !last_received.is_aligned() {
                return Err(Status::InvalidArgument);
            }
            let reference = device.read();
            let hash = reference.bytes.get(..usize::from(reference.length)).ok_or(Status::InvalidArgument)?;
            let (found, when) = core.peer_address(hash, position)?;
            put(address, TransportAddressFields { length: found.length(), bytes: *found.padded_bytes() });
            last_received.write(when);
            Ok(())
        })
    }
}

/// The longest address `cpb_transport_address` holds is the one the core keeps.
const _: () = assert!(MAX_TRANSPORT_ADDRESS_LENGTH == crate::core_api::MAX_TRANSPORT_ADDRESS_LENGTH);

#[cfg(test)]
mod tests;
