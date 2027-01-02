// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The C interface of **Ciphered Private Bus**: the static library behind `include/cpb.h`.
//!
//! An application in C meets the bus only here. The crate turns the arguments of each function of
//! the header into values of the core (crate `cpb`), calls the core, and turns the result back. It
//! holds no state of its own (`api.md` 2.4).
//!
//! # Unsafe code
//!
//! Unsafe code is denied here as everywhere; each place that needs it allows it alone and says
//! why it is sound. There are two kinds: the exported names of the header (`no_mangle`), and
//! reading or writing a structure that the caller passes by pointer, after the pointer is checked
//! for null and alignment. A structure is written as zeros first and then field by field, so that
//! no byte of its padding carries a byte of the library's stack.
//!
//! # Panics
//!
//! No panic crosses the interface (`api.md` 2.7). The library is built without the standard
//! library and stops on a panic rather than unwinding, so a panic cannot be turned into a status;
//! the promise is kept by construction instead. The core and this crate deny every construct that
//! can panic (unwrap, expect, panic, unchecked indexing, overflowing arithmetic, lossy `as`), and
//! a defect that is found is returned as `CPB_STATUS_INTERNAL`. Were a panic still to happen, the
//! panic handler stops the process or the device at once, so that a core in an unknown state
//! sends nothing more.
//!
//! With an operating system the process aborts. Without one the processor waits in a loop until
//! the device resets; on a device without a watchdog timer, that is until its power is cycled.
//!
//! All this is the library built with `panic = "abort"`, as both profiles of the workspace build it.
//! With unwinding it is built only for the tests of a crate above it, and then with the standard
//! library, whose panic handler serves; a panic still ends the process at an exported function.

#![cfg_attr(all(not(test), panic = "abort"), no_std)]
// The lints of the workspace (root `Cargo.toml`, copied into this crate's manifest but for
// unsafe code) are errors: no panic,
// unchecked index, overflowing arithmetic or lossy conversion can be built in. Unit tests
// may stop at the first unexpected value through the test exceptions of `clippy.toml`.

use core::ffi::c_char;

use cpb::codec::CipherSuite;
use cpb::status::{ErrorClass, Status};

pub mod bootstrap_api;
pub mod core_api;
mod fields;
pub mod host_api;
pub mod manage_api;
pub mod owner_key_api;
pub mod peer_api;
pub mod session_api;
pub mod short_code_api;
mod spans;
pub mod transfer_api;

/// `CPB_API_VERSION_MAJOR`.
pub const API_VERSION_MAJOR: u32 = 0;
/// `CPB_API_VERSION_MINOR`.
pub const API_VERSION_MINOR: u32 = 1;
/// `CPB_API_VERSION_PATCH`.
pub const API_VERSION_PATCH: u32 = 0;
/// `CPB_API_VERSION_MAJOR_SHIFT`.
pub const API_VERSION_MAJOR_SHIFT: u32 = 16;
/// `CPB_API_VERSION_MINOR_SHIFT`.
pub const API_VERSION_MINOR_SHIFT: u32 = 8;
/// `CPB_API_VERSION`: the version of the header this library is built from (`api.md` 2.3).
pub const API_VERSION: u32 =
    (API_VERSION_MAJOR << API_VERSION_MAJOR_SHIFT) | (API_VERSION_MINOR << API_VERSION_MINOR_SHIFT) | API_VERSION_PATCH;

/// `CPB_BUILD_FEATURE_HOST`.
pub const BUILD_FEATURE_HOST: u32 = 1;
/// `CPB_BUILD_FEATURE_KEY_IN_LIBRARY`.
pub const BUILD_FEATURE_KEY_IN_LIBRARY: u32 = 4;

/// The parts of the interface this build has (`api.md` 2.7).
const BUILD_FEATURES: u32 = feature_bit(cfg!(feature = "host"), BUILD_FEATURE_HOST)
    | feature_bit(cfg!(feature = "key-in-library"), BUILD_FEATURE_KEY_IN_LIBRARY);

const fn feature_bit(present: bool, bit: u32) -> u32 {
    if present { bit } else { 0 }
}

/// `cpb_suite_lengths` of the first minor version of the interface, field for field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct SuiteLengths {
    /// `struct_size`, set by the caller.
    pub struct_size: u32,
    /// Nkd.
    pub device_public_key: u32,
    /// Nsd.
    pub device_signature: u32,
    /// Nko.
    pub owner_public_key: u32,
    /// Nso.
    pub owner_signature: u32,
    /// Nh.
    pub hash: u32,
    /// Decimal digits of a short bootstrapping code; 0 where the suite defines none.
    pub short_code_digits: u32,
    /// Bytes of the seed of an owner key pair.
    pub owner_key_seed: u32,
}

/// The size of [`SuiteLengths`] in the first minor version: the least `struct_size` taken.
const SUITE_LENGTHS_SIZE: usize = size_of::<SuiteLengths>();

/// `cpb_api_version`: the version of the interface the library was built with.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_api_version() -> u32 {
    API_VERSION
}

/// `cpb_build_features`: the parts of the interface this build has.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_build_features() -> u32 {
    BUILD_FEATURES
}

/// `cpb_status_class`: what the application can do about a status.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_status_class(status: u32) -> u32 {
    status_class(status).value()
}

/// The class of a status value; a value that names no status is a defect of the caller.
fn status_class(status: u32) -> ErrorClass {
    Status::from_value(status).map_or(ErrorClass::Unrecoverable, Status::class)
}

/// The text for a value that names no status.
const UNKNOWN_STATUS_TEXT: &core::ffi::CStr = c"Unknown status.";

/// `cpb_status_text`: a short polite English message for a status, as static text.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_status_text(status: u32) -> *const c_char {
    Status::from_value(status).map_or(UNKNOWN_STATUS_TEXT, Status::text).as_ptr()
}

/// `cpb_get_suite_lengths`: copies the lengths of a cipher suite this build supports.
///
/// # Safety
///
/// `lengths` is null, or points to a `cpb_suite_lengths` of `include/cpb.h` whose `struct_size`
/// is set and which has at least `struct_size` bytes that nothing else reads or writes during the
/// call. A null or misaligned pointer, or a `struct_size` too small, gives
/// `CPB_STATUS_INVALID_ARGUMENT`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it reads and writes caller memory")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpb_get_suite_lengths(cipher_suite: u32, lengths: *mut SuiteLengths) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`, the one `get_suite_lengths` needs.
    unsafe { get_suite_lengths(cipher_suite, lengths) }.unwrap_or_else(Status::value)
}

/// The work of [`cpb_get_suite_lengths`].
///
/// # Safety
///
/// As [`cpb_get_suite_lengths`].
#[allow(unsafe_code, reason = "reads and writes the structure the caller passes")]
unsafe fn get_suite_lengths(cipher_suite: u32, lengths: *mut SuiteLengths) -> Result<u32, Status> {
    if lengths.is_null() || !lengths.is_aligned() {
        return Err(Status::InvalidArgument);
    }
    #[allow(unsafe_code, reason = "reads the first field of a structure the caller passes")]
    // SAFETY: `lengths` is not null and is aligned for `SuiteLengths`; the header makes it a
    // `cpb_suite_lengths`, whose first field `struct_size` is a `uint32_t` in every minor version.
    let struct_size = unsafe { core::ptr::addr_of!((*lengths).struct_size).read() };
    let struct_size = usize::try_from(struct_size).map_err(|_| Status::InvalidArgument)?;
    if struct_size < SUITE_LENGTHS_SIZE {
        return Err(Status::InvalidArgument);
    }
    // A suite this build carries no provider of is not supported, though its number is known.
    let suite = u16::try_from(cipher_suite)
        .ok()
        .and_then(CipherSuite::from_value)
        .filter(|suite| suite.is_built())
        .ok_or(Status::UnsupportedCipherSuite)?;
    let filled = suite_lengths(suite, struct_size)?;
    #[allow(unsafe_code, reason = "writes the fields of the first minor version into the caller's structure")]
    // SAFETY: `lengths` is not null and aligned, and the caller states by `struct_size` that the
    // structure behind it has at least `SUITE_LENGTHS_SIZE` bytes; the write keeps `struct_size`.
    unsafe {
        lengths.write(filled);
    }
    Ok(Status::Ok.value())
}

/// The lengths of `suite` as the interface gives them, with the caller's `struct_size`.
fn suite_lengths(suite: CipherSuite, struct_size: usize) -> Result<SuiteLengths, Status> {
    let lengths = suite.lengths();
    let field = |value: usize| u32::try_from(value).map_err(|_| Status::Internal);
    Ok(SuiteLengths {
        struct_size: field(struct_size)?,
        device_public_key: field(lengths.device_key)?,
        device_signature: field(lengths.device_signature)?,
        owner_public_key: field(lengths.owner_key)?,
        owner_signature: field(lengths.owner_signature)?,
        hash: field(lengths.hash)?,
        short_code_digits: field(lengths.short_code_digits.unwrap_or(0))?,
        owner_key_seed: field(cpb::owner_key::owner_key_seed_length(u32::from(suite.value()))?)?,
    })
}

/// The C library's `abort`, which never returns (ISO C, 7.22.4.1).
#[cfg(all(not(test), panic = "abort", any(unix, windows)))]
fn abort_process() -> ! {
    #[allow(unsafe_code, reason = "declares abort of the C library that every hosted target links")]
    unsafe extern "C" {
        fn abort() -> !;
    }
    #[allow(unsafe_code, reason = "calls abort of the C library, which takes no argument")]
    // SAFETY: `abort` takes no argument and never returns.
    unsafe {
        abort()
    }
}

/// The unwinding personality that the precompiled `core` of a hosted target refers to. The
/// library never unwinds (`panic = "abort"`), so nothing calls it; were it called, it stops the
/// process as a panic does.
#[cfg(all(not(test), panic = "abort", any(unix, windows)))]
#[allow(unsafe_code, reason = "the name is the one the precompiled core refers to, and this library defines it once")]
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {
    abort_process()
}

/// Stops at once on a panic, which the construction of the library leaves no path to
/// (`api.md` 2.7): with an operating system the process aborts; on a device without one, the
/// processor waits in a loop until the device's watchdog or a person resets it.
#[cfg(all(not(test), panic = "abort"))]
#[panic_handler]
fn stop_on_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    #[cfg(any(unix, windows))]
    abort_process();
    #[cfg(not(any(unix, windows)))]
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod bootstrap_tests;
#[cfg(test)]
mod core_input_tests;
#[cfg(test)]
mod core_overlap_tests;
#[cfg(test)]
mod core_tests;
#[cfg(test)]
mod device_tests;
#[cfg(test)]
mod group_copy_tests;
#[cfg(test)]
mod group_tests;
#[cfg(test)]
mod layout_tests;
#[cfg(test)]
mod made_group_tests;
#[cfg(test)]
mod manage_tests;
#[cfg(test)]
mod overlap_tests;
#[cfg(test)]
mod owner_key_tests;
#[cfg(test)]
mod refused_record_tests;
#[cfg(test)]
mod repeated_announcement_tests;
#[cfg(test)]
mod short_code_tests;
#[cfg(test)]
mod stack_tests;
