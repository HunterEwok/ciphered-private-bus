// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A small object of the library in memory of its own that the application gives, such as a hash that is
//! being computed: behind its handle lies a [`Placed`] at the start of the memory.

use core::ffi::c_void;
use core::mem::MaybeUninit;

use cpb_ffi::core_api::MEMORY_ALIGNMENT;

use crate::memory::{WIPED_MARK, checked, value_of};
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
    if memory.is_null() {
        return Err(Failure::ARGUMENT);
    }
    if memory.align_offset(MEMORY_ALIGNMENT) != 0 {
        return Err(Failure::Status(ProtocolsStatus::MisalignedMemory));
    }
    if memory_size < size_in_memory::<T>() {
        return Err(Failure::Status(ProtocolsStatus::MemoryTooSmall));
    }
    // SAFETY: the memory is aligned and has room, as checked; the caller keeps the rest of the contract.
    unsafe { memory.cast::<Placed<T>>().write(Placed { mark: T::LIVE_MARK, object }) };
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

/// Ends the object behind `handle`: its bytes are overwritten with zeros, and its mark says so.
///
/// # Safety
///
/// As [`object_of`].
#[allow(unsafe_code, reason = "erases the object behind a handle")]
pub(crate) unsafe fn wipe<T: InCallerMemory, H>(handle: *mut H) -> Result<(), Failure> {
    // SAFETY: the caller keeps the contract of `# Safety`; the object is dropped once, since the mark that
    // is left is not that of a live one.
    unsafe {
        let placed = live::<T, H>(handle)?;
        core::ptr::drop_in_place(&raw mut (*placed).object);
        let bytes = core::slice::from_raw_parts_mut(placed.cast::<MaybeUninit<u8>>(), size_of::<Placed<T>>());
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
