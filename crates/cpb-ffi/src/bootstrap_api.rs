// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for the bootstrapping of a new device with a bootstrapping code, and
//! for the admission requests a host holds (`api.md` 7.2, 8.3). A build without the host part gives
//! `CPB_STATUS_NOT_BUILT` for those of a host (`api.md` 2.7).

use core::ffi::CStr;

use cpb::device::Core;
use cpb::device::bootstrap_admission::AdmissionRequestState;
use cpb::device::failure::Failure;
use cpb::status::Status;

use crate::core_api::{
    CoreHandle, KeyReferenceFields, LentBytes, boundary, given_bytes, left_out, lent, struct_size_of, with_core,
    with_core_read,
};
use crate::fields::{given_reference, write_fields};
use crate::owner_key_api::Output;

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

/// The section of the functions of the bootstrapping codes.
const SECTION_BOOTSTRAPPING: &CStr = c"api 7.2";
/// The section of the functions of the admission requests.
const SECTION_REQUESTS: &CStr = c"api 8.3";

/// `cpb_admission_request` of the first minor version, field for field.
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

/// Where the number of a code goes: a `uint32_t` of the caller, or nowhere.
#[derive(Clone, Copy)]
struct CodeIdOutput(*mut u32);

impl CodeIdOutput {
    /// Whether the pointer is one the call takes: null or aligned.
    fn is_valid(self) -> bool {
        self.0.is_null() || self.0.is_aligned()
    }

    /// Writes `code_id`, unless the caller asks for none.
    ///
    /// # Safety
    ///
    /// The pointer is valid ([`Self::is_valid`]), and null or points to a `uint32_t` nothing else
    /// uses.
    #[allow(unsafe_code, reason = "writes a number the caller asks for")]
    unsafe fn give(self, code_id: u32) {
        if !self.0.is_null() {
            // SAFETY: not null and aligned; the caller keeps the rest.
            unsafe { self.0.write(code_id) };
        }
    }
}

/// Fills `output` with the code `make` writes, which has `needed` bytes: the length is given for a code
/// written and for a buffer too small (`api.md` 2.3). A core that makes no code has no length to give,
/// and `make` refuses the call.
///
/// # Safety
///
/// `output` is valid ([`Output::is_valid`]), and nothing else uses its memory during the call.
#[allow(unsafe_code, reason = "writes a code into the buffer the caller passes")]
unsafe fn fill_code<T>(
    output: Output,
    needed: Option<usize>,
    make: impl FnOnce(&mut [u8]) -> Result<T, Status>,
) -> Result<T, Status> {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let result = make(needed.and_then(|length| output.first(length)).unwrap_or(&mut []));
        if let Some(length) = needed
            && matches!(result, Ok(_) | Err(Status::BufferTooSmall))
        {
            output.give_length(length);
        }
        result
    }
}

/// `cpb_core_issue_bootstrapping_code`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `new_device` is
/// null or points to a `cpb_key_reference`; `code_bytes` is null or points to `capacity` writable bytes;
/// `length` is null or points to a `size_t`; `code_id` is null or points to a `uint32_t`. None of
/// these overlap.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_issue_bootstrapping_code(
    core: *mut CoreHandle,
    now: u64,
    valid_seconds: u32,
    new_device: *const KeyReferenceFields,
    code_bytes: *mut u8,
    capacity: usize,
    length: *mut usize,
    code_id: *mut u32,
) -> u32 {
    let (output, number) = (Output { bytes: code_bytes, capacity, length }, CodeIdOutput(code_id));
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        if !cfg!(feature = "host") {
            return left_out(core, Some(now), Failure::new(Status::NotBuilt, SECTION_BOOTSTRAPPING, here!()));
        }
        with_core(core, |core| {
            let named = given_reference(new_device);
            if !output.is_valid() || !number.is_valid() || named.is_none() && !new_device.is_null() {
                return Err(core.refuse_at(now, boundary(Status::InvalidArgument, here!())));
            }
            let needed = core.issued_code_length(named.is_some());
            let (_, made) =
                fill_code(output, needed, |out| core.issue_bootstrapping_code(now, valid_seconds, named, out))?;
            number.give(made);
            Ok(())
        })
    }
}

/// `cpb_core_accept_bootstrapping_code`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `code_bytes` is null
/// with `length` 0, or points to `length` bytes; `code_id` is null or points to a `uint32_t`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_accept_bootstrapping_code(
    core: *mut CoreHandle,
    now: u64,
    valid_seconds: u32,
    code_bytes: *const u8,
    length: usize,
    code_id: *mut u32,
) -> u32 {
    let number = CodeIdOutput(code_id);
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        if !cfg!(feature = "host") {
            return left_out(core, Some(now), Failure::new(Status::NotBuilt, SECTION_BOOTSTRAPPING, here!()));
        }
        with_core(core, |core| {
            if !number.is_valid() {
                return Err(core.refuse_at(now, boundary(Status::InvalidArgument, here!())));
            }
            let given =
                given_bytes(code_bytes, length).map_err(|status| core.refuse_at(now, boundary(status, here!())))?;
            number.give(core.accept_bootstrapping_code(now, valid_seconds, given)?);
            Ok(())
        })
    }
}

/// `cpb_core_issue_device_bootstrapping_code`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `code_bytes` is null
/// or points to `capacity` writable bytes; `length` is null or points to a `size_t`. None of these
/// overlap.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_issue_device_bootstrapping_code(
    core: *mut CoreHandle,
    code_bytes: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> u32 {
    let output = Output { bytes: code_bytes, capacity, length };
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        with_core(core, |core| {
            if !output.is_valid() {
                return Err(core.refuse(boundary(Status::InvalidArgument, here!())));
            }
            let needed = core.device_code_length();
            fill_code(output, needed, |out| core.issue_device_bootstrapping_code(out)).map(|_| ())
        })
    }
}

/// `cpb_core_start_bootstrapping`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `code_bytes` and
/// `proposed_display_name` are each null with a length of 0, or point to as many bytes as the length
/// after each says.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_start_bootstrapping(
    core: *mut CoreHandle,
    now: u64,
    code_bytes: *const u8,
    code_length: usize,
    proposed_display_name: *const u8,
    name_length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        with_core(core, |core| {
            let given = given_bytes(code_bytes, code_length)
                .and_then(|taken| Ok((taken, given_bytes(proposed_display_name, name_length)?)));
            let (taken, name) = given.map_err(|status| core.refuse_at(now, boundary(status, here!())))?;
            core.start_bootstrapping(now, taken, name)
        })
    }
}

/// `cpb_core_revoke_bootstrapping_code`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses the core behind a handle")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_revoke_bootstrapping_code(core: *mut CoreHandle, now: u64, code_id: u32) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        if cfg!(feature = "host") {
            with_core(core, |core| core.revoke_bootstrapping_code(now, code_id))
        } else {
            left_out(core, Some(now), Failure::new(Status::NotBuilt, SECTION_BOOTSTRAPPING, here!()))
        }
    }
}

/// Writes an admission request into `out`, with the caller's `struct_size`: zeros first, then each
/// field, so that its padding carries no byte of the library's stack.
///
/// # Safety
///
/// `out` is aligned and valid for writes of an `AdmissionRequestFields`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_admission_request(
    out: *mut AdmissionRequestFields,
    request: &AdmissionRequestState<'_>,
    struct_size: u32,
) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        write_fields!(
            out,
            AdmissionRequestFields {
                struct_size: struct_size,
                device: KeyReferenceFields::from(&request.device),
                device_key: lent(request.device_key),
                proposed_display_name: lent(request.proposed_display_name),
                code_number: lent(request.code_number),
            }
        );
    }
}

/// `cpb_core_get_admission_request`. The core is `const` here, so a failure queues no log record.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `request` is
/// null or points to a `cpb_admission_request` whose `struct_size` is set. The bytes it lends stay
/// valid until the next call into the core.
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
        with_core_read(core, |core: &Core<'static>| {
            let struct_size = struct_size_of(request)?;
            write_admission_request(request, &core.admission_request(position)?, struct_size);
            Ok(())
        })
    }
}

/// `cpb_core_drop_admission_request`.
///
/// # Safety
///
/// `core` is null or a handle of `cpb_core_init`, and no other call uses it meanwhile; `code_number` is
/// null with `length` 0, or points to `length` bytes.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_core_drop_admission_request(
    core: *mut CoreHandle,
    code_number: *const u8,
    length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        if !cfg!(feature = "host") {
            return left_out(core, None, Failure::new(Status::NotBuilt, SECTION_REQUESTS, here!()));
        }
        with_core(core, |core| {
            let number = given_bytes(code_number, length).map_err(|status| core.refuse(boundary(status, here!())))?;
            core.drop_admission_request(number)
        })
    }
}
