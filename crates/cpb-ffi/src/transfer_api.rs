// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for transfers (`api.md` 6).

use core::ffi::CStr;

use cpb::status::Status;

use crate::core_api::{
    CoreHandle, KeyReferenceFields, boundary, given_bytes, memory_of, outputs_given_twice, with_core,
};
use crate::fields::given_reference;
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

/// `cpb_core_open_transfer`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `receiver`
/// is null or points to a `cpb_key_reference`; `transfer_number` is null or points to a
/// `uint32_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_open_transfer(
    core: *mut CoreHandle,
    now: u64,
    receiver: *const KeyReferenceFields,
    max_transfer_length: u32,
    application_protocol: u16,
    transfer_number: *mut u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let number = Span::value(transfer_number.cast_const());
        let memory = memory_of(core);
        let given_twice = outputs_given_twice(core, &[number], &[Span::value(receiver)]);
        with_core(core, |core| {
            let taken = !transfer_number.is_null() && transfer_number.is_aligned() && !given_twice;
            let device = taken.then(|| given_reference(memory, receiver)).flatten();
            let device = device.ok_or_else(|| core.refuse_at(now, boundary(Status::InvalidArgument, here!())))?;
            let number = core.open_transfer(now, device, max_transfer_length, application_protocol)?;
            transfer_number.write(number);
            Ok(())
        })
    }
}

/// `cpb_core_send_data`.
///
/// # Safety
///
/// As [`cpb_core_open_transfer`] for `core` and `receiver`; `payload` is null with `length` 0, or
/// points to `length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_send_data(
    core: *mut CoreHandle,
    now: u64,
    receiver: *const KeyReferenceFields,
    transfer_number: u32,
    packet_number: u32,
    end_of_transfer: bool,
    payload: *const u8,
    length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let memory = memory_of(core);
        with_core(core, |core| {
            let device = given_reference(memory, receiver)
                .ok_or_else(|| core.refuse_at(now, boundary(Status::InvalidArgument, here!())))?;
            let payload = given_bytes(memory, payload, length)
                .map_err(|status| core.refuse_at(now, boundary(status, here!())))?;
            core.send_data(now, device, transfer_number, packet_number, end_of_transfer, payload)
        })
    }
}

/// `cpb_core_cancel_transfer`.
///
/// # Safety
///
/// As [`cpb_core_open_transfer`] for `core` and `receiver`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_cancel_transfer(
    core: *mut CoreHandle,
    now: u64,
    receiver: *const KeyReferenceFields,
    transfer_number: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let memory = memory_of(core);
        with_core(core, |core| {
            let device = given_reference(memory, receiver)
                .ok_or_else(|| core.refuse_at(now, boundary(Status::InvalidArgument, here!())))?;
            core.cancel_transfer(now, device, transfer_number)
        })
    }
}

/// `cpb_core_set_receive_limit`.
///
/// # Safety
///
/// As [`cpb_core_open_transfer`] for `core`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_set_receive_limit(
    core: *mut CoreHandle,
    application_protocol: u16,
    max_packets: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { with_core(core, |core| core.set_receive_limit(application_protocol, max_packets)) }
}

/// `cpb_core_forget_transfers`.
///
/// # Safety
///
/// As [`cpb_core_open_transfer`] for `core`; `sender` is null or points to a `cpb_key_reference`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_forget_transfers(
    core: *mut CoreHandle,
    sender: *const KeyReferenceFields,
    threshold: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let memory = memory_of(core);
        with_core(core, |core| {
            let device = given_reference(memory, sender)
                .ok_or_else(|| core.refuse(boundary(Status::InvalidArgument, here!())))?;
            core.forget_transfers(device, threshold)
        })
    }
}

/// `cpb_core_forget_packets`.
///
/// # Safety
///
/// As [`cpb_core_forget_transfers`].
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_forget_packets(
    core: *mut CoreHandle,
    sender: *const KeyReferenceFields,
    transfer_number: u32,
    threshold: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let memory = memory_of(core);
        with_core(core, |core| {
            let device = given_reference(memory, sender)
                .ok_or_else(|| core.refuse(boundary(Status::InvalidArgument, here!())))?;
            core.forget_packets(device, transfer_number, threshold)
        })
    }
}
