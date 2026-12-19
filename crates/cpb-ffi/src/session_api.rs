// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for the session of a core and the messages it sends (`api.md` 4.2,
//! 5.1, 5.4).

use core::ffi::{CStr, c_char};

use cpb::device::session::SignatureRequest;
use cpb::device::transmit::{Destination, TransmitPart, TransportAddress};
use cpb::status::Status;

use crate::core_api::{
    CoreHandle, KeyReferenceFields, LentBytes, TransportAddressFields, boundary, given_bytes, struct_size_of,
    with_core, with_core_read,
};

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

/// The bytes the library lends, null when there are none.
const fn lent(bytes: &[u8]) -> LentBytes {
    LentBytes { bytes: if bytes.is_empty() { core::ptr::null() } else { bytes.as_ptr() }, length: bytes.len() }
}

/// The fields of a transport address.
const fn address_fields(address: &TransportAddress) -> TransportAddressFields {
    TransportAddressFields { length: address.length(), bytes: *address.padded_bytes() }
}

/// The fields of a destination: the device and the address its kind uses, and zeros in the rest.
fn destination_fields(destination: &Destination) -> DestinationFields {
    let none = KeyReferenceFields::from(&cpb::device::log::KeyReference::NONE);
    let (device, address) = match destination {
        Destination::AllDevices => (none, TransportAddress::EMPTY),
        Destination::Device { device, address } => (KeyReferenceFields::from(device), *address),
        Destination::Reply { address } => (none, *address),
    };
    DestinationFields { kind: destination.kind(), device, transport_address: address_fields(&address) }
}

/// The fields of a part of a message, with the caller's `struct_size`.
fn transmit_fields(part: &TransmitPart<'_>, struct_size: u32) -> Transmit {
    Transmit {
        struct_size,
        destination: destination_fields(&part.destination),
        message_length: part.message_length,
        offset: part.offset,
        part: lent(part.part),
    }
}

/// The fields of a signature request, with the caller's `struct_size`.
fn request_fields(request: &SignatureRequest<'_>, struct_size: u32) -> SignatureRequestFields {
    SignatureRequestFields {
        struct_size,
        request_id: request.request_id,
        cipher_suite: u32::from(request.cipher_suite.value()),
        signing_key: request.signing_key,
        public_key: lent(request.public_key),
        message_kind: u32::from(request.message_kind.value()),
        purpose: request.purpose.as_ptr(),
        signed_content: lent(request.signed_content),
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
        with_core_read(core, |core| {
            if deadline.is_null() || !deadline.is_aligned() {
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
        with_core(core, |core| {
            let struct_size = struct_size_of(transmit).map_err(|status| core.refuse(boundary(status, here!())))?;
            let part = core.poll_transmit()?.ok_or(Status::Empty)?;
            transmit.write(transmit_fields(&part, struct_size));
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
        with_core(core, |core| {
            let struct_size = struct_size_of(request).map_err(|status| core.refuse(boundary(status, here!())))?;
            let polled = core.poll_signature_request()?.ok_or(Status::Empty)?;
            request.write(request_fields(&polled, struct_size));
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
        with_core(core, |core| {
            let bytes = given_bytes(signature, length).map_err(|status| core.refuse(boundary(status, here!())))?;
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
mod tests {
    use super::*;
    use cpb::device::log::KeyReference;
    use cpb::device::transmit::{DESTINATION_ALL_DEVICES, DESTINATION_DEVICE, DESTINATION_REPLY};

    /// A key reference of the test.
    const REFERENCE: [u8; 32] = [0x42; 32];
    /// A transport address of the test.
    const ADDRESS: &[u8] = b"udp 192.0.2.1:4000";
    /// Bytes of a part of the test.
    const PART: &[u8] = b"part";
    /// The length of the whole message of the test.
    const MESSAGE_LENGTH: u64 = 40;
    /// The offset of the part of the test.
    const OFFSET: u64 = 16;
    /// The `struct_size` of the caller.
    const STRUCT_SIZE: u32 = 1000;

    #[test]
    fn a_part_carries_its_destination_and_bytes_field_for_field() {
        let device = KeyReference::new(&REFERENCE).unwrap();
        let address = TransportAddress::new(ADDRESS).unwrap();
        let part = TransmitPart {
            destination: Destination::Device { device, address },
            message_length: MESSAGE_LENGTH,
            offset: OFFSET,
            part: PART,
        };
        let fields = transmit_fields(&part, STRUCT_SIZE);
        assert_eq!(fields.struct_size, STRUCT_SIZE);
        assert_eq!(fields.destination.kind, DESTINATION_DEVICE);
        assert_eq!(&fields.destination.device.bytes[..REFERENCE.len()], &REFERENCE);
        assert_eq!(usize::from(fields.destination.device.length), REFERENCE.len());
        let address_fields = fields.destination.transport_address;
        assert_eq!(&address_fields.bytes[..ADDRESS.len()], ADDRESS);
        assert_eq!(usize::from(address_fields.length), ADDRESS.len());
        assert_eq!((fields.message_length, fields.offset), (MESSAGE_LENGTH, OFFSET));
        assert_eq!((fields.part.bytes, fields.part.length), (PART.as_ptr(), PART.len()));

        let all = TransmitPart { destination: Destination::AllDevices, ..part };
        let fields = transmit_fields(&all, STRUCT_SIZE);
        assert_eq!(fields.destination.kind, DESTINATION_ALL_DEVICES);
        assert_eq!((fields.destination.device.length, fields.destination.transport_address.length), (0, 0));
        let reply = TransmitPart { destination: Destination::Reply { address }, ..part };
        let fields = transmit_fields(&reply, STRUCT_SIZE);
        assert_eq!(fields.destination.kind, DESTINATION_REPLY);
        assert_eq!(fields.destination.device.length, 0);
        assert_eq!(usize::from(fields.destination.transport_address.length), ADDRESS.len());
    }

    #[test]
    fn an_address_longer_than_the_header_allows_is_not_one() {
        assert!(TransportAddress::new(&[0; cpb::device::transmit::MAX_TRANSPORT_ADDRESS_LENGTH + 1]).is_none());
    }
}
