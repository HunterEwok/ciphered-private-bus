// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Reading a key reference or a transport address of the caller: its `length` first, then only
//! the bytes it uses, since the bytes past them may never have been written.
//!
//! Writing a structure of the header into the caller's memory: zeros over the whole structure
//! first, then each field by itself. A field is written whole only when its type has no padding;
//! a structure with padding inside another is written field by field in its turn. So no byte the
//! caller can read is left from before or uninitialized, the padding included: a typed write of a
//! whole structure would carry the bytes of its padding from the stack of the library, where
//! secrets were.

use cpb::device::log::MAX_HASH_LENGTH;
use cpb::device::transmit::MAX_TRANSPORT_ADDRESS_LENGTH;

use crate::core_api::{ApplicationDataHashFields, KeyReferenceFields, LentBytes, TransportAddressFields};
use crate::spans::Span;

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
impl NoPadding for ApplicationDataHashFields {}
impl NoPadding for TransportAddressFields {}

// The structures above are their fields and nothing more.
const _: () = assert!(size_of::<LentBytes>() == size_of::<*const u8>() + size_of::<usize>());
const _: () = assert!(size_of::<KeyReferenceFields>() == size_of::<u8>() + MAX_HASH_LENGTH);
const _: () = assert!(size_of::<ApplicationDataHashFields>() == size_of::<u8>() + MAX_HASH_LENGTH);
const _: () = assert!(size_of::<TransportAddressFields>() == size_of::<u8>() + MAX_TRANSPORT_ADDRESS_LENGTH);

/// The bytes the library lends, null when there are none.
pub(crate) const fn lent(bytes: &[u8]) -> LentBytes {
    LentBytes { bytes: if bytes.is_empty() { core::ptr::null() } else { bytes.as_ptr() }, length: bytes.len() }
}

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

/// The `length` bytes used of a fixed array of `capacity` bytes, the caller's: `length` is read
/// first, and no byte past it; `None` if it is past the array.
///
/// # Safety
///
/// `length` is aligned and valid for a read of a byte, and `bytes` for reads of `capacity` bytes,
/// which stay unchanged during the call; a byte past the used ones may be uninitialized.
#[allow(unsafe_code, reason = "reads a structure the caller passes")]
unsafe fn used_bytes<'a>(length: *const u8, bytes: *const u8, capacity: usize) -> Option<&'a [u8]> {
    // SAFETY: the caller keeps the contract of `# Safety`.
    let used = usize::from(unsafe { length.read() });
    if used > capacity {
        return None;
    }
    // SAFETY: the first `used` bytes of the array, inside it; a `u8` has no alignment to check.
    Some(unsafe { core::slice::from_raw_parts(bytes, used) })
}

/// The bytes of the key reference `place` points to: its `length` first, then only that many of
/// its `bytes`; `None` for a null or misaligned pointer, for one into `memory`, that of the core
/// the call is made on, or for a length past the bytes it has.
///
/// # Safety
///
/// `place` is null or points to a `cpb_key_reference` that stays unchanged during the call.
#[allow(unsafe_code, reason = "reads a structure the caller passes")]
pub(crate) unsafe fn given_reference<'a>(memory: Span, place: *const KeyReferenceFields) -> Option<&'a [u8]> {
    if place.is_null() || !place.is_aligned() || Span::value(place).overlaps(memory) {
        return None;
    }
    // SAFETY: not null and aligned; the caller keeps the rest of the contract of `# Safety`.
    unsafe { used_bytes(&raw const (*place).length, (&raw const (*place).bytes).cast(), MAX_HASH_LENGTH) }
}

/// The bytes of the transport address `place` points to, as [`given_reference`].
///
/// # Safety
///
/// `place` is null or points to a `cpb_transport_address` that stays unchanged during the call.
#[allow(unsafe_code, reason = "reads a structure the caller passes")]
pub(crate) unsafe fn given_address<'a>(memory: Span, place: *const TransportAddressFields) -> Option<&'a [u8]> {
    if place.is_null() || !place.is_aligned() || Span::value(place).overlaps(memory) {
        return None;
    }
    // SAFETY: as in `given_reference`.
    unsafe { used_bytes(&raw const (*place).length, (&raw const (*place).bytes).cast(), MAX_TRANSPORT_ADDRESS_LENGTH) }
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
