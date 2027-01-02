// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The C interface of the application protocols of **Ciphered Private Bus**: the static library behind
//! `include/cpb_application_protocols.h`. It holds the library behind `include/cpb.h` too, so that a
//! program links one library and uses both headers.
//!
//! The crate turns the arguments of each function of the header into values of the protocols (crate
//! `cpb-application-protocols`), calls them, and turns the result back. The protocols reach the core
//! through the functions of `include/cpb.h`.
//!
//! # Safety
//!
//! Every function that takes a pointer has the same contract, which is that of the header. Each
//! pointer is null or points to a value of the type the header declares, which nothing else reads or
//! writes during the call; where the header allows no null pointer, one gives
//! `CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT`, and so does a misaligned one. A `cpb_protocols *` is one
//! that `cpb_protocols_init` gave and a `cpb_core *` one that `cpb_core_init` gave, live or wiped.
//! An array has as many elements as the length beside it says, and a text ends in a NUL. A structure
//! with a `struct_size` has at least that many bytes. What the header says the application keeps, it
//! keeps unchanged for as long as the header says.
//!
//! # Unsafe code
//!
//! Unsafe code is denied here as everywhere; each place that needs it allows it alone and says why
//! it is sound. There are three kinds: the exported names of the header (`no_mangle`), reading or
//! writing what the caller passes by pointer, after the pointer is checked for null and alignment,
//! and calling the functions of `include/cpb.h`.
//!
//! # Panics
//!
//! No panic crosses the interface: the protocols, the core and this crate deny every construct that
//! can panic. The crate `cpb-ffi` says what a library built from them does were one still to happen.

#![cfg_attr(not(test), no_std)]
// The lints of the workspace (root `Cargo.toml`, copied into this crate's manifest but for unsafe
// code) are errors: no panic, unchecked index, overflowing arithmetic or lossy conversion can be
// built in. Unit tests may stop at the first unexpected value through the test exceptions of
// `clippy.toml`.

use core::ffi::{CStr, c_char};

use cpb_application_protocols::ErrorCode;
use cpb_ffi::{API_VERSION_MAJOR_SHIFT, API_VERSION_MINOR_SHIFT};

mod application_data_api;
mod caller_memory;
mod core_device;
mod exchange_api;
mod membership_api;
mod memory;
mod object_api;
mod setup_api;
mod standard_api;
mod status;
mod structures;

#[cfg(test)]
mod argument_tests;
#[cfg(test)]
mod device_tests;
#[cfg(test)]
mod exchange_tests;
#[cfg(test)]
mod layout_tests;
#[cfg(test)]
mod membership_tests;
#[cfg(test)]
mod object_tests;
#[cfg(test)]
mod tests;

pub use membership_api::{MembershipHostHandle, cpb_membership_host_size};
pub use memory::ProtocolsHandle;
pub use object_api::{
    ObjectHasherHandle, ObjectReadingHandle, cpb_object_hasher_size, cpb_object_range_length, cpb_object_reading_size,
};
pub use status::ProtocolsStatus;

/// `CPB_PROTOCOLS_API_VERSION_MAJOR`.
pub const API_VERSION_MAJOR: u32 = 0;
/// `CPB_PROTOCOLS_API_VERSION_MINOR`.
pub const API_VERSION_MINOR: u32 = 1;
/// `CPB_PROTOCOLS_API_VERSION_PATCH`.
pub const API_VERSION_PATCH: u32 = 0;
/// `CPB_PROTOCOLS_API_VERSION`: the version of the header this library is built from.
pub const API_VERSION: u32 =
    (API_VERSION_MAJOR << API_VERSION_MAJOR_SHIFT) | (API_VERSION_MINOR << API_VERSION_MINOR_SHIFT) | API_VERSION_PATCH;

/// The text for a value that names no status.
const UNKNOWN_STATUS_TEXT: &CStr = c"Unknown status.";

/// `cpb_protocols_api_version`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_protocols_api_version() -> u32 {
    API_VERSION
}

/// `cpb_protocols_status_text`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_protocols_status_text(status: u32) -> *const c_char {
    ProtocolsStatus::from_value(status).map_or(UNKNOWN_STATUS_TEXT, ProtocolsStatus::text).as_ptr()
}

/// `cpb_protocols_status_may_pass`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_protocols_status_may_pass(status: u32) -> bool {
    ProtocolsStatus::from_value(status).is_some_and(ProtocolsStatus::may_pass)
}

/// `cpb_exchange_error_name`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_exchange_error_name(error_code: u16) -> *const c_char {
    status::error_name(ErrorCode::new(error_code)).as_ptr()
}
