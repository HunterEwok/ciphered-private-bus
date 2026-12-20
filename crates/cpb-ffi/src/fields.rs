// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Writing a structure of the header into the caller's memory: zeros over the whole structure
//! first, then each field by itself. A field is written whole only when its type has no padding;
//! a structure with padding inside another is written field by field in its turn. So no byte the
//! caller can read is left from before or uninitialized, the padding included: a typed write of a
//! whole structure would carry the bytes of its padding from the stack of the library, where
//! secrets were.

use cpb::device::log::MAX_HASH_LENGTH;
use cpb::device::transmit::MAX_TRANSPORT_ADDRESS_LENGTH;

use crate::core_api::{KeyReferenceFields, LentBytes, TransportAddressFields};

/// A type with no padding: written whole, each byte it covers is a byte of its value.
pub(crate) trait NoPadding: Copy {}

impl NoPadding for u8 {}
impl NoPadding for u16 {}
impl NoPadding for u32 {}
impl NoPadding for u64 {}
impl NoPadding for i32 {}
impl NoPadding for bool {}
impl NoPadding for usize {}
impl<T> NoPadding for *const T {}
impl NoPadding for LentBytes {}
impl NoPadding for KeyReferenceFields {}
impl NoPadding for TransportAddressFields {}

// The structures above are their fields and nothing more.
const _: () = assert!(size_of::<LentBytes>() == size_of::<*const u8>() + size_of::<usize>());
const _: () = assert!(size_of::<KeyReferenceFields>() == size_of::<u8>() + MAX_HASH_LENGTH);
const _: () = assert!(size_of::<TransportAddressFields>() == size_of::<u8>() + MAX_TRANSPORT_ADDRESS_LENGTH);

/// Writes `value` into `place`, a field of a structure of the caller.
///
/// # Safety
///
/// `place` is aligned and valid for a write of a `T`.
#[allow(unsafe_code, reason = "writes a field of a structure the caller passes")]
pub(crate) unsafe fn put<T: NoPadding>(place: *mut T, value: T) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { place.write(value) };
}

/// `write_fields!(out, Kind { field: value, ... })` writes zeros over the whole `*out`, then each
/// value into its field. `then { nested, ... }` names the fields with padding, which the caller
/// writes afterwards with `write_fields!` of their own. The pattern of the check names every field
/// of `Kind`, so that a field left out does not build.
///
/// Used in an unsafe block, where `out` is aligned and valid for writes of a whole `Kind`.
macro_rules! write_fields {
    ($out:expr, $kind:ident { $($field:ident: $value:expr),* $(,)? } $(then { $($nested:ident),* $(,)? })?) => {{
        let out: *mut $kind = $out;
        let _names_every_field = |value: &$kind| {
            let $kind { $($field: _,)* $($($nested: _,)*)? } = value;
        };
        out.write_bytes(0, 1);
        $( $crate::fields::put(&raw mut (*out).$field, $value); )*
    }};
}

pub(crate) use write_fields;

#[cfg(test)]
pub(crate) mod tests;
