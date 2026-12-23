// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The one list of the types of this crate that hold a secret. The build checks that each is
//! erased when dropped; a unit test checks that its `Debug` shows none of its bytes.

use zeroize::ZeroizeOnDrop;

use super::aead_stream::AeadStream;
use super::drbg::HmacDrbg;
use super::schedule::PacketKeys;
use super::short_code::ShortCodeKeys;
use crate::device::bootstrap_codes::CodeSecret;
use crate::device::random::RandomSource;

/// Compiles only if every listed type is erased when dropped.
const fn erased_on_drop<T: ZeroizeOnDrop>() {}

const _: () = {
    erased_on_drop::<AeadStream>();
    erased_on_drop::<HmacDrbg>();
    erased_on_drop::<PacketKeys>();
    erased_on_drop::<RandomSource>();
    erased_on_drop::<CodeSecret>();
    erased_on_drop::<ShortCodeKeys>();
};

#[cfg(test)]
mod tests;
