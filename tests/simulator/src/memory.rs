// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Memory the application gives the library for one object, aligned to `CPB_MEMORY_ALIGNMENT`
//! (api.md 2.2).

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;

use cpb_sys::CPB_MEMORY_ALIGNMENT;

/// A block of zeroed memory, aligned as the interface asks, freed and zeroed again when dropped.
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
        let pointer = NonNull::new(unsafe { alloc_zeroed(layout) })?;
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

    /// Whether every byte is zero, as `cpb_core_wipe` must leave it but for its mark (api.md 3.4).
    #[must_use]
    pub fn nonzero_bytes(&self) -> usize {
        // SAFETY: the block is `size` bytes the simulator owns, and no call into the library runs.
        let bytes = unsafe { std::slice::from_raw_parts(self.pointer.as_ptr(), self.layout.size()) };
        bytes.iter().filter(|byte| **byte != 0).count()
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
    fn memory_is_aligned_and_zeroed() {
        let mut memory = Memory::new(100).unwrap_or_else(|| unreachable!("the allocator gives 100 bytes"));
        assert_eq!(memory.as_mut_ptr() as usize % CPB_MEMORY_ALIGNMENT as usize, 0);
        assert_eq!(memory.nonzero_bytes(), 0);
        assert_eq!(memory.size(), 100);
    }
}
