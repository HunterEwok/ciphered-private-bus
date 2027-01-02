// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a call leaves on the stack. Each call into a core runs on a stack of the test, which holds one byte
//! everywhere before the call. After a call that works with secrets all that its work used must hold zeros: this
//! shows that the erasing is there and that it reaches as deep as the work does. What any call leaves is also
//! searched for what its core holds and has not made public.
//!
//! The numbers of `crates/cpb/src/stack.rs` are those of the profiles `release` and `microcontroller`, so the tests
//! run in these only.

#[cfg(all(
    test,
    feature = "host",
    feature = "key-in-library",
    target_arch = "x86_64",
    not(miri),
    not(debug_assertions)
))]
mod unit_life;
#[cfg(all(
    test,
    feature = "host",
    feature = "key-in-library",
    target_arch = "x86_64",
    not(miri),
    not(debug_assertions)
))]
mod unit_watching;

#[cfg(all(
    feature = "host",
    feature = "key-in-library",
    target_arch = "x86_64",
    not(miri),
    not(debug_assertions)
))]
pub(crate) use unit_watching::{make_public, watched};

/// Names a part of a message or record public, which nothing asks for in this build.
#[cfg(not(all(
    feature = "host",
    feature = "key-in-library",
    target_arch = "x86_64",
    not(miri),
    not(debug_assertions)
)))]
pub(crate) const fn make_public(_: u64, _: &[u8]) {}

/// Does `work`, a call into a core, which nothing watches in this build.
#[cfg(not(all(
    feature = "host",
    feature = "key-in-library",
    target_arch = "x86_64",
    not(miri),
    not(debug_assertions)
)))]
pub(crate) fn watched<T>(_: *const crate::core_api::CoreHandle, work: impl FnOnce() -> T) -> T {
    work()
}
