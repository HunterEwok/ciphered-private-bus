// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Memory the application gives the library for one object, aligned to `CPB_MEMORY_ALIGNMENT`
//! (api.md 2.2).

use std::alloc::{Layout, alloc, dealloc};
use std::ptr::NonNull;

use cpb_sys::CPB_MEMORY_ALIGNMENT;

/// The step of the bytes a new block holds, from one byte to the next.
const FILLING_STEP: usize = 31;
/// The bit that keeps each of them from being zero.
const NOT_ZERO: u8 = 1;

/// What a new block holds at `position`: memory of an allocator is not zeroed, and the library may
/// not count on it (api.md 2.2).
const fn filling(position: usize) -> u8 {
    position.wrapping_mul(FILLING_STEP).to_le_bytes()[0] | NOT_ZERO
}

/// A block of memory that holds bytes other than zero, aligned as the interface asks, zeroed and
/// freed when dropped.
#[derive(Debug)]
pub struct Memory {
    pointer: NonNull<u8>,
    layout: Layout,
}

impl Memory {
    /// `size` bytes, or None if the allocator cannot give them.
    #[must_use]
    pub fn new(size: usize) -> Option<Self> {
        let layout = Layout::from_size_align(size.max(1), CPB_MEMORY_ALIGNMENT as usize).ok()?;
        // SAFETY: the layout has a size above zero.
        let pointer = NonNull::new(unsafe { alloc(layout) })?;
        for position in 0..layout.size() {
            // SAFETY: the position is inside the block just allocated.
            unsafe { pointer.add(position).write(filling(position)) };
        }
        Some(Self { pointer, layout })
    }

    /// The first byte, to give to an init function.
    #[must_use]
    pub fn as_mut_ptr(&mut self) -> *mut core::ffi::c_void {
        self.pointer.as_ptr().cast()
    }

    /// Its size in bytes.
    #[must_use]
    pub fn size(&self) -> usize {
        self.layout.size()
    }

    /// Whether the block holds `bytes` one after another, which are not none.
    #[must_use]
    pub fn holds(&self, bytes: &[u8]) -> bool {
        // SAFETY: the block holds `size` bytes, all of which were written when it was new.
        let block = unsafe { std::slice::from_raw_parts(self.pointer.as_ptr(), self.layout.size()) };
        !bytes.is_empty() && block.windows(bytes.len()).any(|window| window == bytes)
    }

    /// The bytes the library wrote that are not zero, as `cpb_core_wipe` must leave none but for its
    /// mark (api.md 3.4). Bytes that still hold what the block held when new are not the library's.
    #[must_use]
    pub fn written_nonzero_bytes(&self) -> usize {
        // SAFETY: the block is `size` bytes the simulator owns, and no call into the library runs.
        let bytes = unsafe { std::slice::from_raw_parts(self.pointer.as_ptr(), self.layout.size()) };
        bytes.iter().enumerate().filter(|(position, byte)| **byte != 0 && **byte != filling(*position)).count()
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: the block was allocated with this layout and is freed once; zeroing it first
        // leaves no key in freed memory, as an application should (api.md 3.4).
        unsafe {
            std::ptr::write_bytes(self.pointer.as_ptr(), 0, self.layout.size());
            dealloc(self.pointer.as_ptr(), self.layout);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Memory;
    use cpb_sys::CPB_MEMORY_ALIGNMENT;

    #[test]
    fn memory_is_aligned_and_holds_no_zero_byte() {
        let mut memory = Memory::new(100).unwrap_or_else(|| unreachable!("the allocator gives 100 bytes"));
        assert_eq!(memory.as_mut_ptr() as usize % CPB_MEMORY_ALIGNMENT as usize, 0);
        assert_eq!(memory.size(), 100);
        assert_eq!(memory.written_nonzero_bytes(), 0);
        // SAFETY: the block holds 100 bytes and nothing else uses it.
        let bytes = unsafe { std::slice::from_raw_parts_mut(memory.as_mut_ptr().cast::<u8>(), 100) };
        assert!(bytes.iter().all(|byte| *byte != 0));
        if let [zeroed, written, ..] = bytes {
            *zeroed = 0;
            *written = written.wrapping_add(2);
        }
        assert_eq!(memory.written_nonzero_bytes(), 1);
    }
}
