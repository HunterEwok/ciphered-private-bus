// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The numbers of bytes that are erased, compared with one another.

use super::{LENDINGS, PACKETS, deepest, deepest_with, erased_after_call};
use crate::codec::REGISTERED_SUITES;

#[test]
fn a_packet_and_a_lending_erase_a_small_part_of_what_a_call_does() {
    let lending = deepest(&LENDINGS, None);
    for suite in REGISTERED_SUITES.into_iter().filter(|suite| suite.is_built()) {
        let (packet, call) = (deepest_with(&PACKETS, suite), erased_after_call(suite));
        assert!(0 < packet && packet < call, "{suite:?}");
        assert!(0 < lending && lending < call, "{suite:?}");
    }
}
