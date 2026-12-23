// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The declarations of `include/cpb_application_protocols.h`, written by `tools/make_ffi.py` from
//! `include/cpb_application_protocols.toml`, and the check, at compile time, that each structure has
//! the size, alignment and field offsets the C compiler gives it. The types of `include/cpb.h` are
//! those of `cpb-sys`.

mod bindings;

pub use bindings::*;

/// The assertions `build.rs` made from `layout.c`.
mod layout {
    #![allow(clippy::all, clippy::pedantic)]
    use super::bindings::*;
    use core::mem::offset_of;

    include!(concat!(env!("OUT_DIR"), "/layout.rs"));
}
