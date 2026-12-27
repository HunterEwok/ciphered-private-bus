// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for the bootstrapping of a new device with a short bootstrapping code, the
//! decimal digits a person reads and types (`api.md` 7.3). A build without the host part gives
//! `CPB_STATUS_NOT_BUILT` for that of a host (`api.md` 2.7).

use core::ffi::{CStr, c_char};

use cpb::device::failure::Failure;
use cpb::status::Status;

use crate::bootstrap_api::{CodeIdOutput, fill_code};
use crate::core_api::{CoreHandle, boundary, given_bytes, left_out, memory_of, outputs_given_twice, with_core};
use crate::owner_key_api::Output;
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

/// The section of the functions of the short bootstrapping code.
const SECTION_SHORT_CODE: &CStr = c"api 7.3";

/// `cpb_core_issue_short_code`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `digits` is null or
/// points to `capacity` writable bytes; `length` is null or points to a `size_t`. None of these overlap.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_issue_short_code(
    core: *mut CoreHandle,
    pbkdf_iterations: u32,
    digits: *mut c_char,
    capacity: usize,
    length: *mut usize,
) -> u32 {
    let output = Output { bytes: digits.cast(), capacity, length };
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let given_twice = outputs_given_twice(core, &output.spans(), &[]);
        with_core(core, |core| {
            if !output.is_valid() || given_twice {
                return Err(core.refuse(boundary(Status::InvalidArgument, here!())));
            }
            let needed = core.short_code_length();
            fill_code(output, needed, |out| core.issue_short_code(pbkdf_iterations, out)).map(|_| ())
        })
    }
}

/// `cpb_core_open_short_code_window`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile;
/// `proposed_display_name` is null with `name_length` 0, or points to `name_length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_open_short_code_window(
    core: *mut CoreHandle,
    now: u64,
    window_seconds: u32,
    proposed_display_name: *const u8,
    name_length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let memory = memory_of(core);
        with_core(core, |core| {
            let name = given_bytes(memory, proposed_display_name, name_length)
                .map_err(|status| core.refuse_at(now, boundary(status, here!())))?;
            core.open_short_code_window(now, window_seconds, name)
        })
    }
}

/// `cpb_core_close_short_code_window`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_close_short_code_window(core: *mut CoreHandle, now: u64) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { with_core(core, |core| core.close_short_code_window(now)) }
}

/// `cpb_core_enter_short_code`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `digits` is null with
/// `length` 0, or points to `length` bytes; `code_id` is null or points to a `uint32_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_enter_short_code(
    core: *mut CoreHandle,
    now: u64,
    valid_seconds: u32,
    digits: *const c_char,
    length: usize,
    code_id: *mut u32,
) -> u32 {
    let number = CodeIdOutput(code_id);
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        if !cfg!(feature = "host") {
            return left_out(core, Some(now), Failure::new(Status::NotBuilt, SECTION_SHORT_CODE, here!()));
        }
        let memory = memory_of(core);
        let given_twice = outputs_given_twice(core, &[number.span()], &[Span::bytes(digits, length)]);
        with_core(core, |core| {
            if !number.is_valid() || given_twice {
                return Err(core.refuse_at(now, boundary(Status::InvalidArgument, here!())));
            }
            let typed = given_bytes(memory, digits.cast(), length)
                .map_err(|status| core.refuse_at(now, boundary(status, here!())))?;
            number.give(core.enter_short_code(now, valid_seconds, typed)?);
            Ok(())
        })
    }
}
