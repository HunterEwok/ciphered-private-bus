// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for requests, answers and notifications (`application-protocols.md` 3).

use core::ffi::c_char;

use cpb_application_protocols::{ErrorCode, Refusal, RequestHandle};
use cpb_ffi::core_api::{CoreHandle, KeyReferenceFields, LentBytes};

use crate::memory::{
    ProtocolsHandle, checked, given, reference, struct_size_of, text, values, with_core, with_protocols_read,
};
use crate::structures::{ExchangeIdFields, UnknownFields, lent, write_unknown};

/// `cpb_protocols_send_request`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_request(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    responder: *const KeyReferenceFields,
    protocol: u16,
    max_response_length: u32,
    body: *const u8,
    length: usize,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let (responder, body) = (reference(responder)?, values(body, length)?);
            let begun = protocols.send_request(core, now, &responder, protocol, max_response_length, body)?;
            exchange.write(begun.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_repeat_request`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_repeat_request(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    exchange: *const ExchangeIdFields,
    copies: *mut u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let copies = checked(copies)?;
            copies.write(protocols.repeat_request(core, now, given(exchange)?.into())?);
            Ok(())
        })
    }
}

/// `cpb_protocols_stop_waiting`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_stop_waiting(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    exchange: *const ExchangeIdFields,
    unknown: *mut UnknownFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let struct_size = struct_size_of(unknown)?;
            write_unknown(unknown, &protocols.stop_waiting(core, now, given(exchange)?.into())?, struct_size);
            Ok(())
        })
    }
}

/// `cpb_protocols_get_request_message`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_get_request_message(
    protocols: *const ProtocolsHandle,
    exchange: *const ExchangeIdFields,
    message: *mut LentBytes,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols_read(protocols, |protocols| {
            let held = protocols.request_message(given(exchange)?.into()).ok_or(Refusal::NotHeld)?;
            checked(message)?.write(lent(held));
            Ok(())
        })
    }
}

/// `cpb_protocols_resume_request`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_resume_request(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    responder: *const KeyReferenceFields,
    protocol: u16,
    message: *const u8,
    length: usize,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let (responder, message) = (reference(responder)?, values(message, length)?);
            exchange.write(protocols.resume_request(core, now, &responder, protocol, message)?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_get_longest_request_body`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_get_longest_request_body(
    protocols: *const ProtocolsHandle,
    length: *mut usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols_read(protocols, |protocols| {
            checked(length)?.write(protocols.longest_request_body());
            Ok(())
        })
    }
}

/// `cpb_protocols_get_request_body`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_get_request_body(
    protocols: *const ProtocolsHandle,
    request: u64,
    body: *mut LentBytes,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols_read(protocols, |protocols| {
            let held = protocols.request_body(RequestHandle::new(request)).ok_or(Refusal::NotHeld)?;
            checked(body)?.write(lent(held));
            Ok(())
        })
    }
}

/// `cpb_protocols_send_response`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_response(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    request: u64,
    body: *const u8,
    length: usize,
    taken: *mut bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let taken = checked(taken)?;
            let body = values(body, length)?;
            taken.write(protocols.send_response(core, now, RequestHandle::new(request), body)?);
            Ok(())
        })
    }
}

/// `cpb_protocols_send_error`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_error(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    request: u64,
    error_code: u16,
    cause: *const c_char,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let cause = text(cause)?;
            Ok(protocols.send_error(core, now, RequestHandle::new(request), ErrorCode::new(error_code), cause)?)
        })
    }
}

/// `cpb_protocols_send_notification`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_notification(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    receiver: *const KeyReferenceFields,
    protocol: u16,
    body: *const u8,
    length: usize,
    notification: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let notification = checked(notification)?;
            let (receiver, body) = (reference(receiver)?, values(body, length)?);
            notification.write(protocols.send_notification(core, now, &receiver, protocol, body)?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_repeat_notification`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_repeat_notification(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    notification: *const ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            Ok(protocols.repeat_notification(core, now, given(notification)?.into())?)
        })
    }
}
