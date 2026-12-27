// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The comparison of the memory that the pointers of a call name.

use super::{Span, outputs_overlap};

/// An address of the tests, and the length of the memory at it.
const ADDRESS: usize = 0x1000;
const LENGTH: usize = 16;

/// `length` bytes at address `first`.
fn span(first: usize, length: usize) -> Span {
    Span::bytes(core::ptr::without_provenance::<u8>(first), length)
}

#[test]
fn memory_overlaps_what_shares_a_byte_with_it_and_nothing_else() {
    let memory = span(ADDRESS, LENGTH);
    let end = ADDRESS + LENGTH;
    for (other, overlaps) in [
        (memory, true),
        (span(ADDRESS - 1, 1), false),
        (span(ADDRESS - 1, 2), true),
        (span(end - 1, 1), true),
        (span(end, 1), false),
        (span(ADDRESS + 1, 1), true),
        (span(ADDRESS - 1, LENGTH + 2), true),
        // No memory, wherever it is said to be.
        (span(ADDRESS, 0), false),
        (Span::bytes(core::ptr::null::<u8>(), LENGTH), false),
        (Span::NONE, false),
    ] {
        assert_eq!(memory.overlaps(other), overlaps, "{other:?}");
        assert_eq!(other.overlaps(memory), overlaps, "{other:?}");
    }
    // A length past the last address names the addresses up to it.
    let high = span(usize::MAX - 1, LENGTH);
    assert!(high.overlaps(span(usize::MAX, 1)) && !high.overlaps(memory));
}

#[test]
fn values_are_as_many_bytes_as_their_type_has() {
    let pointer = core::ptr::without_provenance::<u32>(ADDRESS);
    assert_eq!(Span::value(pointer), span(ADDRESS, size_of::<u32>()));
    assert_eq!(Span::values(pointer, LENGTH), span(ADDRESS, LENGTH * size_of::<u32>()));
    assert!(Span::values(pointer, usize::MAX).overlaps(span(usize::MAX, 1)));
}

#[test]
fn an_output_is_compared_with_every_other_output_and_with_what_is_read() {
    let (first, second, read) = (span(ADDRESS, LENGTH), span(ADDRESS + LENGTH, LENGTH), span(0, ADDRESS));
    assert!(!outputs_overlap(&[first, second], &[read]));
    assert!(!outputs_overlap(&[], &[read, read]), "what is only read may be given twice");
    assert!(outputs_overlap(&[first, second], &[read, span(ADDRESS + LENGTH, 1)]));
    assert!(outputs_overlap(&[first, second, span(ADDRESS + 1, 1)], &[]));
    assert!(outputs_overlap(&[first, first], &[]));
}
