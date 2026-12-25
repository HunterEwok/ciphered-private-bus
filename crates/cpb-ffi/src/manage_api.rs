// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header with which the group owner manages the group on the host (`api.md`
//! 8.2 to 8.5). A build without the host part gives `CPB_STATUS_NOT_BUILT` for each (`api.md` 2.7).

use core::ffi::CStr;

use cpb::device::Core;
use cpb::device::failure::Failure;
use cpb::status::Status;

use crate::core_api::{
    CoreHandle, KeyReferenceFields, LentBytes, boundary, given_bytes, left_out, struct_size_of, with_core,
    with_core_read,
};
use crate::fields::{given_reference, lent, write_fields};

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

/// The section of the functions for the group owner.
const SECTION_MANAGEMENT: &CStr = c"api 8";

/// `cpb_admission_request`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct AdmissionRequestFields {
    /// `struct_size`.
    pub struct_size: u32,
    /// `device`.
    pub device: KeyReferenceFields,
    /// `device_key`.
    pub device_key: LentBytes,
    /// `proposed_display_name`.
    pub proposed_display_name: LentBytes,
    /// `code_number`.
    pub code_number: LentBytes,
}

/// `function` on the core, in a build with the host part.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "uses the core behind a handle for one call")]
unsafe fn manage(
    core: *mut CoreHandle,
    now: Option<u64>,
    function: impl FnOnce(&mut Core<'static>) -> Result<(), Status>,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        if cfg!(feature = "host") {
            with_core(core, function)
        } else {
            left_out(core, now, Failure::new(Status::NotBuilt, SECTION_MANAGEMENT, here!()))
        }
    }
}

/// The refusal of an argument at the boundary, with the time of the call if it has one.
fn refused(core: &mut Core<'static>, now: Option<u64>, status: Status, location: &'static CStr) -> Status {
    let failure = boundary(status, location);
    match now {
        Some(now) => core.refuse_at(now, failure),
        None => core.refuse(failure),
    }
}

/// Whether `place`, where a call writes a line index, is one the call takes.
fn takes_index(place: *mut u16) -> bool {
    !place.is_null() && place.is_aligned()
}

/// `cpb_core_create_group`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; each key is
/// null or points to as many bytes as its length says.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_create_group(
    core: *mut CoreHandle,
    cipher_suite: u32,
    owner_key: *const u8,
    owner_key_length: usize,
    next_owner_key: *const u8,
    next_owner_key_length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, None, |core| {
            let keys = given_bytes(owner_key, owner_key_length)
                .and_then(|owner| Ok((owner, given_bytes(next_owner_key, next_owner_key_length)?)));
            let (owner, next) = keys.map_err(|status| refused(core, None, status, here!()))?;
            core.create_group(cipher_suite, owner, next)
        })
    }
}

/// `cpb_core_take_group_copy`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `bytes` and
/// `next_owner_key` are null or point to as many bytes as their lengths say.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_take_group_copy(
    core: *mut CoreHandle,
    now: u64,
    copy_length: u64,
    offset: u64,
    bytes: *const u8,
    length: usize,
    next_owner_key: *const u8,
    next_owner_key_length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, Some(now), |core| {
            let given = given_bytes(bytes, length)
                .and_then(|part| Ok((part, given_bytes(next_owner_key, next_owner_key_length)?)));
            let (part, next) = given.map_err(|status| refused(core, Some(now), status, here!()))?;
            core.take_group_copy(now, copy_length, offset, part, next)
        })
    }
}

/// `cpb_core_get_admission_request`. The core is `const` here, so a failure queues no log record.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call changes it meanwhile; `request`
/// is null or points to a `cpb_admission_request` whose `struct_size` is set.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_get_admission_request(
    core: *const CoreHandle,
    position: u32,
    request: *mut AdmissionRequestFields,
) -> u32 {
    if !cfg!(feature = "host") {
        return Status::NotBuilt.value();
    }
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        with_core_read(core, |core| {
            let struct_size = struct_size_of(request)?;
            let held = core.admission_request(position)?;
            write_fields!(
                request,
                AdmissionRequestFields {
                    struct_size: struct_size,
                    device: KeyReferenceFields::from(&held.device),
                    device_key: lent(held.device_key),
                    proposed_display_name: lent(held.proposed_display_name),
                    code_number: lent(held.code_number),
                }
            );
            Ok(())
        })
    }
}

/// `cpb_core_drop_admission_request`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile;
/// `code_number` is null or points to `length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_drop_admission_request(
    core: *mut CoreHandle,
    code_number: *const u8,
    length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, None, |core| {
            let number = given_bytes(code_number, length);
            let number = number.map_err(|status| refused(core, None, status, here!()))?;
            core.drop_admission_request(number)
        })
    }
}

/// `cpb_core_draft_begin`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_draft_begin(core: *mut CoreHandle) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { manage(core, None, Core::draft_begin) }
}

/// `cpb_core_draft_add_member`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile;
/// `code_number` and `display_name` are null or point to as many bytes as their lengths say;
/// `line_index` is null or points to a `uint16_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_draft_add_member(
    core: *mut CoreHandle,
    code_number: *const u8,
    code_number_length: usize,
    display_name: *const u8,
    name_length: usize,
    line_index: *mut u16,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, None, |core| {
            if !takes_index(line_index) {
                return Err(refused(core, None, Status::InvalidArgument, here!()));
            }
            let given = given_bytes(code_number, code_number_length)
                .and_then(|number| Ok((number, given_bytes(display_name, name_length)?)));
            let (number, name) = given.map_err(|status| refused(core, None, status, here!()))?;
            // NULL names this device itself.
            let line = core.draft_add_member((!code_number.is_null()).then_some(number), name)?;
            line_index.write(line);
            Ok(())
        })
    }
}

/// `cpb_core_draft_remove_member`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `device` is
/// null or points to a `cpb_key_reference`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_draft_remove_member(core: *mut CoreHandle, device: *const KeyReferenceFields) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, None, |core| {
            let given = given_reference(device);
            let device = given.ok_or_else(|| refused(core, None, Status::InvalidArgument, here!()))?;
            core.draft_remove_member(device)
        })
    }
}

/// `cpb_core_draft_find_member`. The core is `const` here, so a failure queues no log record.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call changes it meanwhile; `device`
/// is null or points to a `cpb_key_reference`; `line_index` is null or points to a `uint16_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_draft_find_member(
    core: *const CoreHandle,
    device: *const KeyReferenceFields,
    line_index: *mut u16,
) -> u32 {
    if !cfg!(feature = "host") {
        return Status::NotBuilt.value();
    }
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        with_core_read(core, |core| {
            let device = given_reference(device).filter(|_| takes_index(line_index)).ok_or(Status::InvalidArgument)?;
            line_index.write(core.draft_find_member(device)?);
            Ok(())
        })
    }
}

/// `cpb_core_draft_set_permissions`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_draft_set_permissions(
    core: *mut CoreHandle,
    sender_line: u16,
    first_receiver_line: u16,
    receiver_count: u16,
    allowed: bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, None, |core| core.draft_set_permissions(sender_line, first_receiver_line, receiver_count, allowed))
    }
}

/// `cpb_core_draft_set_session_lifetime`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_draft_set_session_lifetime(core: *mut CoreHandle, seconds: u32) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { manage(core, None, |core| core.draft_set_session_lifetime(seconds)) }
}

/// `cpb_core_draft_set_group_name`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile;
/// `display_name` is null or points to `name_length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_draft_set_group_name(
    core: *mut CoreHandle,
    display_name: *const u8,
    name_length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, None, |core| {
            let name = given_bytes(display_name, name_length);
            let name = name.map_err(|status| refused(core, None, status, here!()))?;
            core.draft_set_group_name(name)
        })
    }
}

/// `cpb_core_draft_set_application_data_hash`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile;
/// `hash` is null or points to `hash_length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_draft_set_application_data_hash(
    core: *mut CoreHandle,
    hash: *const u8,
    hash_length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, None, |core| {
            let hash = given_bytes(hash, hash_length);
            let hash = hash.map_err(|status| refused(core, None, status, here!()))?;
            core.draft_set_application_data_hash(hash)
        })
    }
}

/// `cpb_core_approve_draft`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_approve_draft(core: *mut CoreHandle, now: u64) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { manage(core, Some(now), |core| core.approve_draft(now)) }
}

/// `cpb_core_update_owner_key`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; each key is
/// null or points to as many bytes as its length says.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_update_owner_key(
    core: *mut CoreHandle,
    now: u64,
    next_owner_key: *const u8,
    next_owner_key_length: usize,
    new_next_owner_key: *const u8,
    new_next_owner_key_length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, Some(now), |core| {
            let keys = given_bytes(next_owner_key, next_owner_key_length)
                .and_then(|next| Ok((next, given_bytes(new_next_owner_key, new_next_owner_key_length)?)));
            let (next, new_next) = keys.map_err(|status| refused(core, Some(now), status, here!()))?;
            core.update_owner_key(now, next, new_next)
        })
    }
}

/// `cpb_core_sign_group_closure`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile;
/// `next_owner_key` is null or points to `next_owner_key_length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_sign_group_closure(
    core: *mut CoreHandle,
    next_owner_key: *const u8,
    next_owner_key_length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        manage(core, None, |core| {
            let next = given_bytes(next_owner_key, next_owner_key_length);
            let next = next.map_err(|status| refused(core, None, status, here!()))?;
            core.sign_group_closure(next)
        })
    }
}
