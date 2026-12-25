// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for Echo, Device Description and Transfer Receipt
//! (`application-protocols.md` 4 to 6).

use core::ffi::c_char;
use core::num::NonZeroU16;

use cpb_application_protocols::{DescriptionTexts, DeviceKind, ProtocolDefinition, ProtocolEntries, Refusal};
use cpb_ffi::core_api::{CoreHandle, KeyReferenceFields};

use crate::memory::{
    ProtocolsHandle, checked, given, reference, struct_size_of, text, value_of, values, with_core, with_protocols,
    with_protocols_read,
};
use crate::status::{Failure, notifications_of};
use crate::structures::{DescriptionFields, EntryFields, ExchangeIdFields, TransferNameFields, write_entry};

/// The work of [`cpb_get_protocol_entry`].
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "reads and writes the memory the caller passes")]
unsafe fn read_entry(
    description: *const DescriptionFields,
    position: u32,
    entry: *mut EntryFields,
) -> Result<(), Failure> {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        let struct_size = struct_size_of(entry)?;
        let entries = (&raw const (*checked(description.cast_mut())?).entries).read();
        let position = usize::try_from(position).map_err(|_| Failure::EMPTY)?;
        let found = ProtocolEntries::new(values(entries.bytes, entries.length)?).nth(position);
        write_entry(entry, &found.ok_or(Failure::EMPTY)?, struct_size);
    }
    Ok(())
}

/// `cpb_protocols_define_echo`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_define_echo(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    answers: bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            Ok(protocols.define_protocol(core, ProtocolDefinition::echo(answers))?)
        })
    }
}

/// `cpb_protocols_send_echo`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_echo(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    responder: *const KeyReferenceFields,
    data: *const u8,
    length: usize,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let (responder, data) = (reference(responder)?, values(data, length)?);
            exchange.write(protocols.send_echo(core, now, &responder, data)?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_define_device_description`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_define_device_description(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    answers: bool,
    longest_response: u32,
    notifications: u32,
    longest_notification: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let notifications = notifications_of(notifications, || longest_notification).ok_or(Failure::ARGUMENT)?;
            let definition = ProtocolDefinition::device_description(answers, notifications, longest_response);
            Ok(protocols.define_protocol(core, definition)?)
        })
    }
}

/// `cpb_protocols_set_description_texts`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_set_description_texts(
    protocols: *mut ProtocolsHandle,
    manufacturer: *const c_char,
    model: *const c_char,
    software_version: *const c_char,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols(protocols, |protocols| {
            let texts = DescriptionTexts {
                manufacturer: text(manufacturer)?,
                model: text(model)?,
                software_version: text(software_version)?,
            };
            Ok(protocols.set_description_texts(texts)?)
        })
    }
}

/// `cpb_protocols_set_device_kind`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_set_device_kind(
    protocols: *mut ProtocolsHandle,
    appearance: u16,
    os_name: *const c_char,
    os_version: *const c_char,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols(protocols, |protocols| {
            let kind = DeviceKind {
                appearance: NonZeroU16::new(appearance),
                os_name: text(os_name)?,
                os_version: text(os_version)?,
            };
            Ok(protocols.set_device_kind(kind)?)
        })
    }
}

/// `cpb_protocols_request_description`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_request_description(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    responder: *const KeyReferenceFields,
    max_response_length: u32,
    asked: *const u16,
    asked_count: usize,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let (responder, asked) = (reference(responder)?, values(asked, asked_count)?);
            exchange.write(protocols.request_description(core, now, &responder, max_response_length, asked)?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_send_description`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_description(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    receiver: *const KeyReferenceFields,
    notification: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let notification = checked(notification)?;
            notification.write(protocols.send_description(core, now, &reference(receiver)?)?.into());
            Ok(())
        })
    }
}

/// `cpb_get_protocol_entry`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_get_protocol_entry(
    description: *const DescriptionFields,
    position: u32,
    entry: *mut EntryFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe { value_of(read_entry(description, position, entry)) }
}

/// `cpb_protocols_define_transfer_receipt`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_define_transfer_receipt(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    answers: bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            Ok(protocols.define_protocol(core, ProtocolDefinition::transfer_receipt(answers))?)
        })
    }
}

/// `cpb_protocols_open_transfer`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_open_transfer(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    receiver: *const KeyReferenceFields,
    max_transfer_length: u32,
    protocol: u16,
    transfer: *mut TransferNameFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let transfer = checked(transfer)?;
            let receiver = reference(receiver)?;
            transfer.write(protocols.open_transfer(core, now, &receiver, max_transfer_length, protocol)?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_get_notification_transfer`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_get_notification_transfer(
    protocols: *const ProtocolsHandle,
    notification: *const ExchangeIdFields,
    transfer: *mut TransferNameFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols_read(protocols, |protocols| {
            let held = protocols.notification_transfer(given(notification)?.into()).ok_or(Refusal::NotHeld)?;
            checked(transfer)?.write(held.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_request_receipt`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_request_receipt(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    receiver: *const KeyReferenceFields,
    transfer: *const TransferNameFields,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let (receiver, transfer) = (reference(receiver)?, given(transfer)?);
            exchange.write(protocols.request_receipt(core, now, &receiver, transfer.into())?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_discard_transfer`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_discard_transfer(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    sender: *const KeyReferenceFields,
    transfer_number: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            Ok(protocols.discard_transfer(core, now, &reference(sender)?, transfer_number)?)
        })
    }
}
