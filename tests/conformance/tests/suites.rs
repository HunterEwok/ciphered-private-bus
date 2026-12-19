// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The cipher suites a library supports (format 4.11), as `cpb_get_suite_lengths` states them
//! (api.toml).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::{Claim, Failure, SUITES, Strength, check, supports};
use cpb_simulator::World;

/// The seed of the run; it makes no choice here, and the results file names it.
const SEED: u64 = 0x5355_4954_4553;
/// How many suites of SUITES, from the first, a general-purpose implementation should support.
const GENERAL_PURPOSE_SUITES: usize = 4;

fn statuses() -> Vec<String> {
    SUITES.iter().map(|suite| format!("{:?}: {:?}", suite, supports(*suite).1)).collect()
}

/// The library supports at least one of the suites of the format.
///
/// Requirement: F-008
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn library_supports_at_least_one_suite() -> Result<(), Failure> {
    let world = World::new(SEED);
    let claim = Claim {
        test: "tests/conformance/tests/suites.rs::library_supports_at_least_one_suite",
        requirements: &["F-008"],
        section: "format 4.11",
        expected: "cpb_get_suite_lengths returns CPB_STATUS_OK for at least one of the suites 0x0001 to 0x0006",
        strength: Strength::Required,
    };
    let held = SUITES.iter().any(|suite| supports(*suite).0);
    check(&world, claim, &statuses().join("; "), held)
}

/// A general-purpose library supports the suites 0x0001 to 0x0004.
///
/// Requirement: F-009
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn library_supports_general_purpose_suites() -> Result<(), Failure> {
    let world = World::new(SEED);
    let claim = Claim {
        test: "tests/conformance/tests/suites.rs::library_supports_general_purpose_suites",
        requirements: &["F-009"],
        section: "format 4.11",
        expected: "a general-purpose implementation supports the suites 0x0001 to 0x0004 (SHOULD)",
        strength: Strength::Recommended,
    };
    let held = SUITES.iter().take(GENERAL_PURPOSE_SUITES).all(|suite| supports(*suite).0);
    check(&world, claim, &statuses().join("; "), held)
}
