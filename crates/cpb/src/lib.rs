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
//! - [`crypto`] holds the cryptography of each cipher suite behind one interface, and the
//!   generator of every key and random value.
//! - [`status`] holds the status codes of the interface and their classes.
//! - [`owner_key`] makes owner keys kept as bytes and signs with them (`api.md` 8.1).
//! - [`limits`] counts toward the limits of the format and says what follows when one is reached.
//! - [`device`] is the core of a device: its life from start to end, its records, its random
//!   seed and its log (`api.md` 3, 5.2, 2.5 and 9).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
// The lints of the workspace (root `Cargo.toml`) are errors in every crate: no panic,
// unchecked index, overflowing arithmetic or lossy conversion can be built in. Unit tests
// may stop at the first unexpected value through the test exceptions of `clippy.toml`.

// A line set of 65 535 lines has a bitmap of 65 535 bits (format 5), and the codec counts its
// bits in `usize`: a target whose `usize` is narrower than 32 bits cannot build the crate.
const _: () = assert!(usize::BITS >= 32, "the crate needs a usize of at least 32 bits");

pub mod codec;
pub mod crypto;
pub mod device;
pub mod limits;
pub mod owner_key;
pub mod signed;
pub mod status;
pub mod tree;
