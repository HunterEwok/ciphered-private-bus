// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The one list of the types of this crate that hold a secret. The build checks that each is
//! erased when dropped; a unit test checks that its `Debug` shows none of its bytes.

use zeroize::ZeroizeOnDrop;

use super::drbg::HmacDrbg;
use super::hpke::HpkeContext;
use super::schedule::{HostResponseKeys, PacketKeys};
use crate::device::random::RandomSource;

/// Compiles only if every listed type is erased when dropped.
const fn erased_on_drop<T: ZeroizeOnDrop>() {}

const _: () = {
    erased_on_drop::<HmacDrbg>();
    erased_on_drop::<HpkeContext>();
    erased_on_drop::<PacketKeys>();
    erased_on_drop::<HostResponseKeys>();
    erased_on_drop::<RandomSource>();
};

#[cfg(test)]
mod tests {
    use super::super::drbg::OUTPUT_LENGTH;
    use super::*;

    /// A byte that the secrets below are filled with, to be looked for in their `Debug`.
    const MARK: u8 = 0xA7;

    fn shows_no_secret(debug: &str) {
        let mark = format!("{MARK}");
        let mark_hex = format!("{MARK:x}");
        assert!(!debug.contains(&mark) && !debug.to_lowercase().contains(&mark_hex), "{debug}");
    }

    #[test]
    fn debug_of_every_secret_type_shows_only_its_name() {
        let drbg = HmacDrbg::from_state([MARK; OUTPUT_LENGTH], [MARK; OUTPUT_LENGTH], 1);
        shows_no_secret(&format!("{drbg:?}"));
        assert_eq!(format!("{drbg:?}"), "HmacDrbg");
        let context = HpkeContext::filled_for_tests(MARK);
        shows_no_secret(&format!("{context:?}"));
        assert_eq!(format!("{context:?}"), "HpkeContext");
        let keys = PacketKeys::filled_for_tests(MARK);
        shows_no_secret(&format!("{keys:?}"));
        assert_eq!(format!("{keys:?}"), "PacketKeys");
        let response = HostResponseKeys::filled_for_tests(MARK);
        shows_no_secret(&format!("{response:?}"));
        assert_eq!(format!("{response:?}"), "HostResponseKeys");
    }
}
