// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the window of packet numbers (goal 4).

use super::window::{Mark, Window, bits_length};
use crate::codec::MIN_PACKET_NUMBER;

/// Numbers a window of the tests remembers above its prefix.
const WIDTH: u32 = 8;
/// A number past the bits of a fresh window of [`WIDTH`].
const FAR: u32 = 20;
/// The first number.
const FIRST: u32 = MIN_PACKET_NUMBER;
/// The second number.
const SECOND: u32 = FIRST + 1;
/// The third number.
const THIRD: u32 = FIRST + 2;
/// The fifth number.
const FIFTH: u32 = FIRST + 4;
/// Bits of one byte.
const BITS_PER_BYTE: u32 = u8::BITS;
/// The threshold of a fresh window.
const NO_THRESHOLD: u32 = 0;

/// A fresh window of [`WIDTH`] and its bits.
fn fresh() -> (Window, Vec<u8>) {
    (Window::default(), vec![0; bits_length(WIDTH)])
}

#[test]
fn numbers_in_order_move_the_prefix_and_each_is_marked_once() {
    let (mut window, mut bits) = fresh();
    for number in FIRST..=THIRD {
        assert_eq!(window.mark(&mut bits, WIDTH, number), Mark::New);
        assert_eq!(window.prefix(), number);
    }
    assert_eq!(window.mark(&mut bits, WIDTH, SECOND), Mark::Again);
    assert_eq!(window.threshold(), NO_THRESHOLD);
    assert_eq!(window.lowest_unmarked(), THIRD + 1);
    assert!(bits.iter().all(|byte| *byte == 0), "the bits after the prefix are empty");
}

#[test]
fn numbers_out_of_order_are_held_in_the_bits_until_the_gap_closes() {
    let (mut window, mut bits) = fresh();
    assert_eq!(window.mark(&mut bits, WIDTH, THIRD), Mark::New);
    assert_eq!(window.mark(&mut bits, WIDTH, THIRD), Mark::Again);
    assert_eq!(window.prefix(), NO_THRESHOLD);
    assert_eq!(window.lowest_unmarked(), FIRST);
    assert_eq!(window.mark(&mut bits, WIDTH, FIRST), Mark::New);
    assert_eq!(window.prefix(), FIRST);
    assert_eq!(window.mark(&mut bits, WIDTH, SECOND), Mark::New);
    assert_eq!(window.prefix(), THIRD);
    assert_eq!(window.mark(&mut bits, WIDTH, THIRD), Mark::Again);
}

#[test]
fn a_number_past_the_bits_slides_the_window_and_raises_the_threshold() {
    let (mut window, mut bits) = fresh();
    assert_eq!(window.mark(&mut bits, WIDTH, SECOND), Mark::New);
    assert_eq!(window.mark(&mut bits, WIDTH, FAR), Mark::New);
    // The far number is the last bit: everything up to WIDTH below it is forgotten.
    assert_eq!(window.threshold(), FAR - WIDTH);
    assert_eq!(window.prefix(), FAR - WIDTH);
    for number in [FIRST, SECOND, FAR - WIDTH] {
        assert_eq!(window.mark(&mut bits, WIDTH, number), Mark::Forgotten);
    }
    assert_eq!(window.mark(&mut bits, WIDTH, FAR), Mark::Again);
    for number in FAR - WIDTH + 1..FAR {
        assert_eq!(window.mark(&mut bits, WIDTH, number), Mark::New);
    }
    assert_eq!(window.prefix(), FAR);
    assert!(bits.iter().all(|byte| *byte == 0));
}

#[test]
fn the_first_number_past_the_bits_is_remembered_as_the_last_bit() {
    let (mut window, mut bits) = fresh();
    let first_past = WIDTH + 1;
    assert_eq!(window.mark(&mut bits, WIDTH, first_past), Mark::New);
    assert_eq!(window.threshold(), FIRST);
    assert_eq!(window.prefix(), FIRST);
    assert_eq!(window.mark(&mut bits, WIDTH, first_past), Mark::Again);
    assert_eq!(window.mark(&mut bits, WIDTH, FIRST), Mark::Forgotten);
}

#[test]
fn a_window_of_no_bits_forgets_each_number_once_marked() {
    let no_width = 0;
    let mut window = Window::default();
    let mut bits = Vec::new();
    assert_eq!(bits_length(no_width), 0);
    assert_eq!(window.mark(&mut bits, no_width, THIRD), Mark::New);
    assert_eq!(window.threshold(), THIRD);
    assert_eq!(window.mark(&mut bits, no_width, THIRD), Mark::Forgotten);
    assert_eq!(window.mark(&mut bits, no_width, SECOND), Mark::Forgotten);
    assert_eq!(window.mark(&mut bits, no_width, THIRD + 1), Mark::New);
}

#[test]
fn forgetting_raises_the_threshold_and_keeps_what_lies_above_it() {
    let (mut window, mut bits) = fresh();
    let fourth = THIRD + 1;
    for number in [FIRST, SECOND, FIFTH] {
        assert_eq!(window.mark(&mut bits, WIDTH, number), Mark::New);
    }
    window.forget(&mut bits, WIDTH, THIRD);
    assert_eq!(window.threshold(), THIRD);
    assert_eq!(window.prefix(), THIRD);
    assert_eq!(window.mark(&mut bits, WIDTH, SECOND), Mark::Forgotten);
    assert_eq!(window.mark(&mut bits, WIDTH, FIFTH), Mark::Again);
    assert_eq!(window.mark(&mut bits, WIDTH, fourth), Mark::New);
    assert_eq!(window.prefix(), FIFTH);
    // A lower threshold changes nothing; one below the prefix keeps the numbers above it taken.
    window.forget(&mut bits, WIDTH, FIRST);
    assert_eq!(window.threshold(), THIRD);
    window.forget(&mut bits, WIDTH, fourth);
    assert_eq!(window.threshold(), fourth);
    assert_eq!(window.mark(&mut bits, WIDTH, FIFTH), Mark::Again);
    // A threshold past the bits clears them.
    assert_eq!(window.mark(&mut bits, WIDTH, FIFTH + 2), Mark::New);
    window.forget(&mut bits, WIDTH, FAR);
    assert_eq!((window.threshold(), window.prefix()), (FAR, FAR));
    assert!(bits.iter().all(|byte| *byte == 0));
}

#[test]
fn the_largest_number_is_marked_without_overflow() {
    let (mut window, mut bits) = fresh();
    assert_eq!(window.mark(&mut bits, WIDTH, u32::MAX), Mark::New);
    assert_eq!(window.mark(&mut bits, WIDTH, u32::MAX), Mark::Again);
    assert_eq!(window.threshold(), u32::MAX - WIDTH);
    assert_eq!(window.lowest_unmarked(), u32::MAX - WIDTH + 1);
    window.forget(&mut bits, WIDTH, u32::MAX);
    assert_eq!(window.lowest_unmarked(), u32::MAX);
}

#[test]
fn the_bits_of_a_window_take_a_byte_for_each_eight_numbers() {
    let one_byte = 1;
    assert_eq!(bits_length(FIRST), one_byte);
    assert_eq!(bits_length(BITS_PER_BYTE), one_byte);
    assert_eq!(bits_length(BITS_PER_BYTE + 1), one_byte + 1);
    assert_eq!(bits_length(u32::MAX), usize::try_from(u32::MAX.div_ceil(BITS_PER_BYTE)).unwrap());
}
