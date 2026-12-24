// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The window of packet numbers, against the rule written out: the numbers taken, and those that a
//! later one has pushed out of the window.

use std::collections::BTreeSet;

use crate::window::{Window, window_length};

const LENGTH: u32 = 5;

/// Every order in which some of the numbers up to [`LENGTH`] can come.
fn orders(taken: &mut Vec<u32>, check: &mut impl FnMut(&[u32])) {
    check(taken);
    for number in 1..=LENGTH {
        if !taken.contains(&number) {
            taken.push(number);
            orders(taken, check);
            taken.pop();
        }
    }
}

/// The last number of which it and every one before it was taken or forgotten.
fn passed(taken: &[u32], width: u32) -> u32 {
    let mut known = BTreeSet::new();
    let mut last = 0;
    for number in taken {
        known.insert(*number);
        last = last.max(number.saturating_sub(width));
        while let Some(next) = last.checked_add(1)
            && known.contains(&next)
        {
            last = next;
        }
    }
    last
}

#[test]
fn the_window_follows_every_order_of_packets() {
    for width in 0..=LENGTH + 1 {
        let mut count = 0;
        orders(&mut Vec::new(), &mut |taken| {
            let mut bits = vec![0; window_length(width).unwrap()];
            let mut window = Window { passed: 0, bits: &mut bits, width };
            for (position, number) in taken.iter().enumerate() {
                window.take(*number);
                assert_eq!(window.passed, passed(&taken[..=position], width), "{width} {taken:?}");
            }
            count += 1;
        });
        assert_eq!(count, 326);
    }
}

#[test]
fn a_window_of_more_than_one_byte_keeps_every_number() {
    const WIDTH: u32 = 20;
    let mut bits = vec![0; window_length(WIDTH).unwrap()];
    assert_eq!(bits.len(), 3);
    let mut window = Window { passed: 0, bits: &mut bits, width: WIDTH };
    for number in 2..=21 {
        window.take(number);
    }
    // The first number left the window with the last one.
    assert_eq!(window.passed, 21);
    window.take(23);
    window.take(100);
    assert_eq!(window.passed, 80);
    // Nothing of the numbers before is left.
    for number in 81..100 {
        assert_eq!(window.passed, number - 1);
        window.take(number);
    }
    assert_eq!(window.passed, 100);
    window.take(u32::MAX);
    assert_eq!(window.passed, u32::MAX - WIDTH);
}
