// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Reference implementation of **Ciphered Private Bus** (CPB), a bus that connects the
//! devices of a single group owner in a private group over any transport and any network.
//!
//! The crate is the core of the bus: a state machine without input or output, written without
//! the standard library and without allocation. The bus is specified in the `docs/spec/`
//! directory of the repository: the message format (`format.md`), the C interface (`api.md`),
//! the goals and the glossary. Every rule this crate applies names the place of the text it
//! comes from.
//!
//! - [`codec`] reads and writes the bytes of every message and packet of the message format.
//! - [`status`] holds the status codes of the interface and their classes.
//! - [`limits`] counts toward the limits of the format and says what follows when one is reached.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
// The lints of the workspace are warnings there; in the core they are errors, so that no
// panic, unchecked index, overflowing arithmetic or lossy conversion can be built in.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::exit,
    clippy::mem_forget,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::dbg_macro,
    clippy::alloc_instead_of_core,
    clippy::std_instead_of_core,
    missing_docs,
    unreachable_pub
)]
// Unit tests stop at the first unexpected value; the library itself is checked without them.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::as_conversions
    )
)]

pub mod codec;
pub mod limits;
pub mod status;
