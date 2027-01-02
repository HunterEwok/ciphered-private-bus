// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for Membership Request (`membership-request.md` 3 to 5).

use core::ffi::{c_char, c_void};

use cpb::device::log::KeyReference;
use cpb_application_protocols::{
    ApplicationProtocols, CodeState, Handled, HostedMember, MAX_MEMBERSHIP_RECORD_LENGTH, MembershipHost,
    MembershipSettings, ProtocolDefinition, RequestHandle,
};
use cpb_ffi::core_api::{CoreHandle, EventFields, KeyReferenceFields};

use crate::caller_memory::{InCallerMemory, object_of, place_with_table, read_object_of, size_with_table, wiped};
use crate::core_device::CoreDevice;
use crate::memory::{
    ProtocolsHandle, checked, given, reference, status_of, struct_size_of, values, with_core, with_event,
};
use crate::status::{Failure, ProtocolsStatus};
use crate::structures::{
    CodeOriginFields, ExchangeIdFields, MembershipHostConfigFields, MembershipNoticeFields, write_code_origin,
    write_notice,
};

/// `cpb_membership_host`: the handle, the address of the memory. It has no fields of its own.
#[derive(Debug)]
#[repr(C)]
pub struct MembershipHostHandle {
    _opaque: [u8; 0],
}

/// The host of Membership Request with what its configuration says of the core.
struct HostObject {
    host: MembershipHost<'static>,
    max_admission_requests: u32,
}

impl InCallerMemory for HostObject {
    /// The bytes "CPMH".
    const LIVE_MARK: u32 = 0x4350_4D48;
}

/// An entry of the table behind a [`HostObject`].
type Entry = Option<HostedMember>;

/// The entries that `max_members` asks for, if the address space can have them.
fn count_of(max_members: u32) -> Option<usize> {
    usize::try_from(max_members).ok()
}

/// Runs `work` on the host behind `host`, the protocols and their core.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "borrows what the handles name for one call")]
unsafe fn with_host(
    host: *mut MembershipHostHandle,
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    work: impl FnOnce(
        &mut MembershipHost<'static>,
        &mut ApplicationProtocols<'static>,
        &mut CoreDevice<'_>,
    ) -> Result<(), Failure>,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate. The two objects lie in memories of their own.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let object = object_of::<HostObject, _>(host)?;
            core.max_admission_requests = object.max_admission_requests;
            work(&mut object.host, protocols, core)
        })
    }
}

/// `cpb_membership_host_size`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_membership_host_size(max_members: u32) -> usize {
    count_of(max_members).and_then(size_with_table::<HostObject, Entry>).unwrap_or(0)
}

/// `cpb_membership_host_init`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_init(
    host: *mut *mut MembershipHostHandle,
    memory: *mut c_void,
    memory_size: usize,
    config: *const MembershipHostConfigFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let host = checked(host)?;
            struct_size_of(config)?;
            let settings = MembershipSettings {
                code_seconds: (*config).code_seconds,
                suspend_leaving_members: (*config).suspend_leaving_members,
            };
            let max_admission_requests = (*config).max_admission_requests;
            let too_large = Failure::Status(ProtocolsStatus::MemoryTooSmall);
            let count = count_of((*config).max_members).ok_or(too_large)?;
            let made = place_with_table(memory, memory_size, count, |members| {
                Ok(HostObject { host: MembershipHost::new(settings, members)?, max_admission_requests })
            })?;
            host.write(made);
            Ok(())
        })
    }
}

/// `cpb_membership_host_load_record`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_load_record(
    host: *mut MembershipHostHandle,
    member: *const KeyReferenceFields,
    record: *const u8,
    length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let object = object_of::<HostObject, _>(host)?;
            Ok(object.host.load_record(&reference(member)?, values(record, length)?)?)
        })
    }
}

/// `cpb_membership_host_allow`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_allow(
    host: *mut MembershipHostHandle,
    member: *const KeyReferenceFields,
    may_convey: bool,
    may_obtain: bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let object = object_of::<HostObject, _>(host)?;
            Ok(object.host.allow(&reference(member)?, may_convey, may_obtain)?)
        })
    }
}

/// `cpb_membership_host_handle_event`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_handle_event(
    host: *mut MembershipHostHandle,
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    event: *const EventFields,
    taken: *mut bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_event(protocols, core, event, |protocols, core, event, state_version| {
            let taken = checked(taken)?;
            let object = object_of::<HostObject, _>(host)?;
            core.max_admission_requests = object.max_admission_requests;
            let handled = protocols.handle_event(core, now, event, state_version);
            if handled != Handled::Taken {
                object.host.handle_event(protocols, core, now, event);
            }
            taken.write(handled == Handled::Taken);
            Ok(())
        })
    }
}

/// `cpb_membership_host_take_request`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_take_request(
    host: *mut MembershipHostHandle,
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    request: u64,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_host(host, protocols, core, |host, protocols, core| {
            Ok(host.take_request(protocols, core, now, RequestHandle::new(request))?)
        })
    }
}

/// `cpb_membership_host_poll_record`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_poll_record(
    host: *mut MembershipHostHandle,
    member: *mut KeyReferenceFields,
    record: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let (member, record, length) = (checked(member)?, checked(record)?, checked(length)?);
            let object = object_of::<HostObject, _>(host)?;
            if capacity < MAX_MEMBERSHIP_RECORD_LENGTH {
                return Err(Failure::Status(ProtocolsStatus::BufferTooSmall));
            }
            let mut written = [0; MAX_MEMBERSHIP_RECORD_LENGTH];
            let (of, used) = object.host.poll_record(&mut written).ok_or(Failure::EMPTY)?;
            member.write(KeyReferenceFields::from(&of));
            // The record has no more bytes than there is room for.
            record.copy_from_nonoverlapping(written.as_ptr(), used.min(capacity));
            length.write(used);
            Ok(())
        })
    }
}

/// `cpb_membership_host_record_stored`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_record_stored(
    host: *mut MembershipHostHandle,
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    member: *const KeyReferenceFields,
    stored: bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_host(host, protocols, core, |host, protocols, core| {
            Ok(host.record_stored(protocols, core, now, &reference(member)?, stored)?)
        })
    }
}

/// `cpb_membership_host_get_origin`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_get_origin(
    host: *const MembershipHostHandle,
    code_number: *const u8,
    length: usize,
    origin: *mut CodeOriginFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let struct_size = struct_size_of(origin)?;
            let object = read_object_of::<HostObject, _>(host)?;
            let number = KeyReference::new(values(code_number, length)?).ok_or(Failure::ARGUMENT)?;
            write_code_origin(origin, &object.host.origin_of(&number).ok_or(Failure::EMPTY)?, struct_size);
            Ok(())
        })
    }
}

/// `cpb_membership_host_poll_notice`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_poll_notice(
    host: *mut MembershipHostHandle,
    notice: *mut MembershipNoticeFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let struct_size = struct_size_of(notice)?;
            let object = object_of::<HostObject, _>(host)?;
            write_notice(notice, &object.host.poll_notice().ok_or(Failure::EMPTY)?, struct_size);
            Ok(())
        })
    }
}

/// `cpb_membership_host_keep_member`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_keep_member(
    host: *mut MembershipHostHandle,
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    member: *const KeyReferenceFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_host(host, protocols, core, |host, protocols, core| {
            Ok(host.keep_member(protocols, core, now, &reference(member)?)?)
        })
    }
}

/// `cpb_membership_host_wipe`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_membership_host_wipe(host: *mut MembershipHostHandle) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe { wiped::<HostObject, _>(host) }
}

/// `cpb_protocols_define_membership_request`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_define_membership_request(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    longest_response: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            Ok(protocols.define_protocol(core, ProtocolDefinition::membership_request(longest_response))?)
        })
    }
}

/// `cpb_protocols_send_device_code`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_device_code(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    host: *const KeyReferenceFields,
    device_code: *const u8,
    length: usize,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let device_code = values(device_code, length)?;
            exchange.write(protocols.send_device_code(core, now, &reference(host)?, device_code)?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_send_short_code`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_short_code(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    host: *const KeyReferenceFields,
    digits: *const c_char,
    length: usize,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let digits = values(digits.cast::<u8>(), length)?;
            exchange.write(protocols.send_short_code(core, now, &reference(host)?, digits)?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_request_code`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_request_code(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    host: *const KeyReferenceFields,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            exchange.write(protocols.request_code(core, now, &reference(host)?)?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_request_code_state`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_request_code_state(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    host: *const KeyReferenceFields,
    code_exchange: *const ExchangeIdFields,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let code_exchange = given(code_exchange)?.into();
            exchange.write(protocols.request_code_state(core, now, &reference(host)?, code_exchange)?.into());
            Ok(())
        })
    }
}

/// `cpb_protocols_send_leave`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_leave(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    host: *const KeyReferenceFields,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            exchange.write(protocols.send_leave(core, now, &reference(host)?)?.into());
            Ok(())
        })
    }
}

/// `cpb_read_code_state`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_read_code_state(body: *const u8, length: usize, state: *mut u32) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let state = checked(state)?;
            state.write(u32::from(CodeState::read(values(body, length)?).ok_or(Failure::ARGUMENT)?.value()));
            Ok(())
        })
    }
}
