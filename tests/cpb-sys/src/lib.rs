// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The declarations of `include/cpb.h`, written by `tools/make_ffi.py` from `docs/spec/api.toml`,
//! and the check, at compile time, that each structure has the size, alignment and field offsets
//! the C compiler gives it. The devices of one test can have different libraries of the header (`Library`).

mod bindings;
mod functions;
mod libraries;

pub use bindings::*;
pub use functions::*;
pub use libraries::{Library, cpb_core_init};

/// The assertions `build.rs` made from `layout.c`.
mod layout {
    #![allow(clippy::all, clippy::pedantic)]
    use super::bindings::*;
    use core::mem::offset_of;

    include!(concat!(env!("OUT_DIR"), "/layout.rs"));
}
