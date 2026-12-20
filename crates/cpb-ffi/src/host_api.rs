// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for the host (`api.md` 7.1). A build without the host part gives
//! `CPB_STATUS_NOT_BUILT` for each (`api.md` 2.7).

use core::ffi::CStr;

use cpb::device::Core;
use cpb::device::failure::Failure;
use cpb::status::Status;

use crate::core_api::{CoreHandle, KeyReferenceFields, boundary, left_out, with_core};
use crate::transfer_api::{bytes_of, reference_of};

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

/// The section of the host functions.
const SECTION_HOST: &CStr = c"api 7.1";

/// `function` on the core with the key reference `member`, in a build with the host part.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `member` is
/// null or points to a `cpb_key_reference`.
#[allow(unsafe_code, reason = "reads caller memory")]
unsafe fn on_member(
    core: *mut CoreHandle,
    now: u64,
    member: *const KeyReferenceFields,
    function: impl FnOnce(&mut Core<'static>, &[u8]) -> Result<(), Status>,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        if !cfg!(feature = "host") {
            return left_out(core, Some(now), Failure::new(Status::NotBuilt, SECTION_HOST, here!()));
        }
        with_core(core, |core| {
            let reference =
                reference_of(member).ok_or_else(|| core.refuse_at(now, boundary(Status::InvalidArgument, here!())))?;
            let device =
                bytes_of(&reference).ok_or_else(|| core.refuse_at(now, boundary(Status::InvalidArgument, here!())))?;
            function(core, device)
        })
    }
}

/// `cpb_core_suspend_member`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `member` is
/// null or points to a `cpb_key_reference`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_suspend_member(
    core: *mut CoreHandle,
    now: u64,
    member: *const KeyReferenceFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { on_member(core, now, member, |core, device| core.suspend_member(now, device)) }
}

/// `cpb_core_cancel_suspension`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `member` is
/// null or points to a `cpb_key_reference`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_cancel_suspension(
    core: *mut CoreHandle,
    now: u64,
    member: *const KeyReferenceFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { on_member(core, now, member, |core, device| core.cancel_suspension(now, device)) }
}

/// `cpb_core_certify_group_state`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_certify_group_state(core: *mut CoreHandle, now: u64) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        if cfg!(feature = "host") {
            with_core(core, |core| core.certify_group_state(now))
        } else {
            left_out(core, Some(now), Failure::new(Status::NotBuilt, SECTION_HOST, here!()))
        }
    }
}
