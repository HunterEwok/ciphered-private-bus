// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for the session of a core and the messages it sends (`api.md` 4.2,
//! 5.1, 5.4).

use core::ffi::{CStr, c_char};

use cpb::device::session::SignatureRequest;
use cpb::device::transmit::{Destination, TransmitPart, TransportAddress};
use cpb::status::Status;

use crate::core_api::{
    CoreHandle, KeyReferenceFields, LentBytes, TransportAddressFields, boundary, given_bytes, memory_of,
    outputs_given_twice, struct_size_of, structure_size, with_core, with_core_read,
};
use crate::fields::{lent, write_fields};
use crate::spans::Span;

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

/// `cpb_destination`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct DestinationFields {
    /// `kind`.
    pub kind: u32,
    /// `device`.
    pub device: KeyReferenceFields,
    /// `transport_address`.
    pub transport_address: TransportAddressFields,
}

/// `cpb_transmit` of the first minor version, field for field.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Transmit {
    /// `struct_size`.
    pub struct_size: u32,
    /// `destination`.
    pub destination: DestinationFields,
    /// `message_length`.
    pub message_length: u64,
    /// `offset`.
    pub offset: u64,
    /// `part`.
    pub part: LentBytes,
}

/// `cpb_signature_request` of the first minor version, field for field.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct SignatureRequestFields {
    /// `struct_size`.
    pub struct_size: u32,
    /// `request_id`.
    pub request_id: u32,
    /// `cipher_suite`.
    pub cipher_suite: u32,
    /// `signing_key`.
    pub signing_key: u32,
    /// `public_key`.
    pub public_key: LentBytes,
    /// `message_kind`.
    pub message_kind: u32,
    /// `purpose`.
    pub purpose: *const c_char,
    /// `signed_content`.
    pub signed_content: LentBytes,
}

/// The fields of a transport address.
const fn address_fields(address: &TransportAddress) -> TransportAddressFields {
    TransportAddressFields { length: address.length(), bytes: *address.padded_bytes() }
}

/// The fields of a destination: the device and the address its kind uses, and zeros in the rest.
/// Writes a destination into `out`, field by field.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a `cpb_destination`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
unsafe fn write_destination(out: *mut DestinationFields, destination: &Destination) {
    let none = KeyReferenceFields::from(&cpb::device::log::KeyReference::NONE);
    let (device, address) = match destination {
        Destination::AllDevices | Destination::Application => (none, TransportAddress::EMPTY),
        Destination::Device { device, address } => (KeyReferenceFields::from(device), *address),
        Destination::Reply { address } => (none, *address),
    };
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            out,
            DestinationFields { kind: destination.kind(), device: device, transport_address: address_fields(&address) }
        );
    }
}

/// Writes a part of a message into `out`, with the caller's `struct_size`.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a whole `cpb_transmit` of this version.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
unsafe fn write_transmit(out: *mut Transmit, part: &TransmitPart<'_>, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(out, Transmit {
            struct_size: struct_size,
            message_length: part.message_length,
            offset: part.offset,
            part: lent(part.part),
        } then { destination });
        write_destination(&raw mut (*out).destination, &part.destination);
    }
}

/// Writes a signature request into `out`, with the caller's `struct_size`.
///
/// # Safety
///
/// `out` is aligned and valid for writes of a whole `cpb_signature_request` of this version.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_request(out: *mut SignatureRequestFields, request: &SignatureRequest<'_>, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            out,
            SignatureRequestFields {
                struct_size: struct_size,
                request_id: request.request_id,
                cipher_suite: u32::from(request.cipher_suite.value()),
                signing_key: request.signing_key,
                public_key: lent(request.public_key),
                message_kind: u32::from(request.message_kind.value()),
                purpose: request.purpose.as_ptr(),
                signed_content: lent(request.signed_content),
            }
        );
    }
}

/// `cpb_core_set_session_lifetime`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_set_session_lifetime(core: *mut CoreHandle, seconds: u32) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { with_core(core, |core| core.set_session_lifetime(seconds)) }
}

/// `cpb_core_handle_timeout`.
///
/// # Safety
///
/// As [`cpb_core_set_session_lifetime`].
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_handle_timeout(core: *mut CoreHandle, now: u64) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { with_core(core, |core| core.handle_timeout(now)) }
}

/// `cpb_core_poll_deadline`. The core is `const` here, so a failure queues no log record.
///
/// # Safety
///
/// As [`cpb_core_set_session_lifetime`]; `deadline` is null or points to a `uint64_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_poll_deadline(core: *const CoreHandle, deadline: *mut u64) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let given_twice = outputs_given_twice(core, &[Span::value(deadline.cast_const())], &[]);
        with_core_read(core, |core| {
            if deadline.is_null() || !deadline.is_aligned() || given_twice {
                return Err(Status::InvalidArgument);
            }
            let time = core.poll_deadline()?.ok_or(Status::Empty)?;
            deadline.write(time);
            Ok(())
        })
    }
}

/// `cpb_core_poll_transmit`: the bytes it lends stay valid until the next call into the core.
///
/// # Safety
///
/// As [`cpb_core_set_session_lifetime`]; `transmit` is null or points to a `cpb_transmit` whose
/// `struct_size` is set.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_poll_transmit(core: *mut CoreHandle, transmit: *mut Transmit) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let given_twice = outputs_given_twice(core, &[Span::value(transmit.cast_const())], &[]);
        with_core(core, |core| {
            if given_twice {
                return Err(core.refuse(boundary(Status::InvalidArgument, here!())));
            }
            let struct_size =
                struct_size_of(transmit).map_err(|status| core.refuse(structure_size(status, here!())))?;
            let part = core.poll_transmit()?.ok_or(Status::Empty)?;
            write_transmit(transmit, &part, struct_size);
            Ok(())
        })
    }
}

/// `cpb_core_poll_signature_request`: the bytes it lends stay valid until the next call into the
/// core.
///
/// # Safety
///
/// As [`cpb_core_set_session_lifetime`]; `request` is null or points to a
/// `cpb_signature_request` whose `struct_size` is set.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_poll_signature_request(
    core: *mut CoreHandle,
    request: *mut SignatureRequestFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let given_twice = outputs_given_twice(core, &[Span::value(request.cast_const())], &[]);
        with_core(core, |core| {
            if given_twice {
                return Err(core.refuse(boundary(Status::InvalidArgument, here!())));
            }
            let struct_size = struct_size_of(request).map_err(|status| core.refuse(structure_size(status, here!())))?;
            let polled = core.poll_signature_request()?.ok_or(Status::Empty)?;
            write_request(request, &polled, struct_size);
            Ok(())
        })
    }
}

/// `cpb_core_supply_signature`.
///
/// # Safety
///
/// As [`cpb_core_set_session_lifetime`]; `signature` is null with `length` 0, or points to
/// `length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_supply_signature(
    core: *mut CoreHandle,
    request_id: u32,
    signature: *const u8,
    length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let memory = memory_of(core);
        with_core(core, |core| {
            let bytes =
                given_bytes(memory, signature, length).map_err(|status| core.refuse(boundary(status, here!())))?;
            core.supply_signature(request_id, bytes)
        })
    }
}

/// `cpb_core_cancel_signature_request`.
///
/// # Safety
///
/// As [`cpb_core_set_session_lifetime`].
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_cancel_signature_request(core: *mut CoreHandle, request_id: u32) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { with_core(core, |core| core.cancel_signature_request(request_id)) }
}

#[cfg(test)]
mod tests;
