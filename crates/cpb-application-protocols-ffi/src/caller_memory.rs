// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A small object of the library in memory of its own that the application gives, such as a hash that is
//! being computed: behind its handle lies a [`Placed`] at the start of the memory, and behind that the table of
//! an object that has one.

use core::ffi::c_void;
use core::mem::MaybeUninit;

use cpb_ffi::core_api::MEMORY_ALIGNMENT;

use crate::memory::{LayoutWriter, TablePlace, WIPED_MARK, checked, place_table, value_of};
use crate::status::{Failure, ProtocolsStatus};

/// A type of which the application holds objects.
pub(crate) trait InCallerMemory: Sized {
    /// The mark of a live object of this type.
    const LIVE_MARK: u32;
}

/// An object with its mark.
#[repr(C)]
struct Placed<T> {
    mark: u32,
    /// The bytes of the object and of what lies behind it.
    length: usize,
    object: T,
}

/// The bytes that an object needs.
pub(crate) const fn size_in_memory<T: InCallerMemory>() -> usize {
    const {
        assert!(align_of::<Placed<T>>() <= MEMORY_ALIGNMENT, "the object fits the alignment of the memory");
        assert!(core::mem::offset_of!(Placed<T>, mark) == 0, "the mark is the first field");
    }
    size_of::<Placed<T>>()
}

/// Where a table of `count` entries lies behind an object, and the bytes of both; `None` if they are more than
/// the address space has.
fn layout_with_table<T: InCallerMemory, E>(count: usize) -> Option<(TablePlace, usize)> {
    let mut writer = LayoutWriter { end: size_in_memory::<T>() };
    Some((writer.table::<E>(count)?, writer.end))
}

/// The bytes that an object with a table of `count` entries needs; `None` if they are more than the address
/// space has.
pub(crate) fn size_with_table<T: InCallerMemory, E>(count: usize) -> Option<usize> {
    layout_with_table::<T, E>(count).map(|(_, length)| length)
}

/// Checks the memory of the caller for an object of `length` bytes.
fn check(memory: *mut c_void, memory_size: usize, length: usize) -> Result<(), Failure> {
    if memory.is_null() {
        return Err(Failure::ARGUMENT);
    }
    if memory.align_offset(MEMORY_ALIGNMENT) != 0 {
        return Err(Failure::Status(ProtocolsStatus::MisalignedMemory));
    }
    if memory_size < length {
        return Err(Failure::Status(ProtocolsStatus::MemoryTooSmall));
    }
    Ok(())
}

/// Writes an object into the memory of the caller and gives its handle.
///
/// # Safety
///
/// `memory` is null or points to `memory_size` bytes that nothing else uses until [`wipe`].
#[allow(unsafe_code, reason = "places an object in the memory the caller gives")]
pub(crate) unsafe fn place<T: InCallerMemory, H>(
    memory: *mut c_void,
    memory_size: usize,
    object: T,
) -> Result<*mut H, Failure> {
    let length = size_in_memory::<T>();
    check(memory, memory_size, length)?;
    // SAFETY: the memory is aligned and has room, as checked; the caller keeps the rest of the contract.
    unsafe { memory.cast::<Placed<T>>().write(Placed { mark: T::LIVE_MARK, length, object }) };
    Ok(memory.cast())
}

/// As [`place`], for an object that `make` makes with a table of `count` entries, which lies behind it.
///
/// # Safety
///
/// As [`place`]; the object that `make` gives keeps the table to itself.
#[allow(unsafe_code, reason = "places an object in the memory the caller gives")]
pub(crate) unsafe fn place_with_table<T: InCallerMemory, E: Default + 'static, H>(
    memory: *mut c_void,
    memory_size: usize,
    count: usize,
    make: impl FnOnce(&'static mut [E]) -> Result<T, Failure>,
) -> Result<*mut H, Failure> {
    let too_large = Failure::Status(ProtocolsStatus::MemoryTooSmall);
    let (table, length) = layout_with_table::<T, E>(count).ok_or(too_large)?;
    check(memory, memory_size, length)?;
    // SAFETY: the memory is aligned and has room for both, as checked; the table lies behind the object. The
    // caller keeps the rest of the contract.
    unsafe {
        let object = make(place_table(memory, table))?;
        memory.cast::<Placed<T>>().write(Placed { mark: T::LIVE_MARK, length, object });
    }
    Ok(memory.cast())
}

/// The live object behind `handle`.
///
/// # Safety
///
/// `handle` is null or one that [`place`] gave for this type, live or wiped.
#[allow(unsafe_code, reason = "reads the mark of the object behind a handle")]
unsafe fn live<T: InCallerMemory, H>(handle: *const H) -> Result<*mut Placed<T>, Failure> {
    let placed = checked(handle.cast_mut().cast::<Placed<T>>())?;
    // SAFETY: not null and aligned; the mark is a `u32` at the start of the memory in either state.
    match unsafe { (&raw const (*placed).mark).read() } {
        mark if mark == T::LIVE_MARK => Ok(placed),
        WIPED_MARK => Err(Failure::Status(ProtocolsStatus::WrongState)),
        _ => Err(Failure::ARGUMENT),
    }
}

/// Borrows the live object behind `handle` for one call.
///
/// # Safety
///
/// As [`live`]; nothing else uses the object for `'a`.
#[allow(unsafe_code, reason = "borrows the object behind a handle for one call")]
pub(crate) unsafe fn object_of<'a, T: InCallerMemory, H>(handle: *mut H) -> Result<&'a mut T, Failure> {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { live::<T, H>(handle).map(|placed| &mut (*placed).object) }
}

/// As [`object_of`], for a handle that the header passes as `const`.
///
/// # Safety
///
/// As [`live`]; nothing changes the object for `'a`.
#[allow(unsafe_code, reason = "borrows the object behind a handle for one call")]
pub(crate) unsafe fn read_object_of<'a, T: InCallerMemory, H>(handle: *const H) -> Result<&'a T, Failure> {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { live::<T, H>(handle).map(|placed| &(*placed).object) }
}

/// Ends the object behind `handle`: its bytes, and those of its table, are overwritten with zeros, and its mark says so.
///
/// # Safety
///
/// As [`object_of`].
#[allow(unsafe_code, reason = "erases the object behind a handle")]
pub(crate) unsafe fn wipe<T: InCallerMemory, H>(handle: *mut H) -> Result<(), Failure> {
    // SAFETY: the caller keeps the contract of `# Safety`; the object is dropped once, since the mark that
    // is left is not that of a live one. The length is that of the memory it was placed in, and no reference
    // into it is left once the object is dropped.
    unsafe {
        let placed = live::<T, H>(handle)?;
        let length = (*placed).length;
        core::ptr::drop_in_place(&raw mut (*placed).object);
        let bytes = core::slice::from_raw_parts_mut(placed.cast::<MaybeUninit<u8>>(), length);
        cpb::device::erase_memory(bytes);
        placed.cast::<u32>().write(WIPED_MARK);
    }
    Ok(())
}

/// [`wipe`] with its status as the header's value.
///
/// # Safety
///
/// As [`wipe`].
#[allow(unsafe_code, reason = "erases the object behind a handle")]
pub(crate) unsafe fn wiped<T: InCallerMemory, H>(handle: *mut H) -> u32 {
    // SAFETY: the caller keeps the contract of `# Safety`.
    value_of(unsafe { wipe::<T, H>(handle) })
}
