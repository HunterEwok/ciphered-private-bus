// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Watches in the tests of the crate that no frequent call works with a secret and does not say so.

use core::cell::Cell;

use super::LeftOnStack;

std::thread_local! {
    /// Whether the call that is on worked with a secret that it did not erase from the stack.
    static WORKED_WITH_SECRET: Cell<bool> = const { Cell::new(false) };
    /// The frequent calls that erased all the stack.
    static ERASED_ALL: Cell<usize> = const { Cell::new(0) };
}

/// A call begins.
pub(super) fn begin() {
    set(false);
}

/// Whether a secret was worked with.
pub(super) fn has_worked() -> bool {
    WORKED_WITH_SECRET.get()
}

/// Sets whether a secret was worked with.
pub(super) fn set(worked: bool) {
    WORKED_WITH_SECRET.set(worked);
}

/// A function of the cryptography works with a secret.
pub(crate) fn work_with_secret() {
    set(true);
}

/// Checks at the end of a call what it says it left.
pub(super) fn check(left: LeftOnStack) {
    if left == LeftOnStack::Secrets {
        ERASED_ALL.set(ERASED_ALL.get().saturating_add(1));
    } else {
        assert!(!has_worked(), "a call worked with a secret and does not erase it from the stack");
    }
}

/// How many frequent calls erased all the stack while `work` was done.
pub(crate) fn erasings_of_all(work: impl FnOnce()) -> usize {
    let before = ERASED_ALL.get();
    work();
    ERASED_ALL.get().saturating_sub(before)
}
