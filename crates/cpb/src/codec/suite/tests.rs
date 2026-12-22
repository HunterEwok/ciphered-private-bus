// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `suite`.

use super::*;

#[test]
fn values_round_trip_and_reserved_values_are_unknown() {
    for suite in REGISTERED_SUITES {
        assert_eq!(CipherSuite::from_value(suite.value()), Some(suite));
        assert_eq!(suite.lengths().suite, suite);
    }
    for value in [0x0000, 0x0007, 0xEFFF, 0xF000, 0xFFFF] {
        assert_eq!(CipherSuite::from_value(value), None);
    }
}

/// Every Nh is at most the 64 bytes of the interface (api.md 2.3).
#[test]
fn every_hash_fits_the_interface() {
    const INTERFACE_HASH_CEILING: usize = 64;
    for suite in REGISTERED_SUITES {
        let lengths = suite.lengths();
        assert!(lengths.hash <= INTERFACE_HASH_CEILING);
    }
}
