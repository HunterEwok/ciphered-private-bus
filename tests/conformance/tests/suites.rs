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
use cpb_sys::{cpb_cipher_suite, cpb_status};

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

/// The library gives no lengths for a cipher suite it does not support: each of the suites of the
/// format it leaves out, and the value after the last suite the format assigns, give
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` (format 4.1, 4.11; api.md, `cpb_get_suite_lengths`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn library_refuses_the_lengths_of_a_suite_it_does_not_support() -> Result<(), Failure> {
    let world = World::new(SEED);
    let unassigned = cpb_cipher_suite(cpb_cipher_suite::CPB_CIPHER_SUITE_SM2_SM4GCM_SM3.0.saturating_add(1));
    let unsupported: Vec<cpb_cipher_suite> =
        SUITES.iter().copied().filter(|suite| !supports(*suite).0).chain([unassigned]).collect();
    let claim = Claim {
        test: "tests/conformance/tests/suites.rs::library_refuses_the_lengths_of_a_suite_it_does_not_support",
        requirements: &[],
        section: "format 4.1, 4.11; api.md 2.3",
        expected: "cpb_get_suite_lengths returns CPB_STATUS_UNSUPPORTED_CIPHER_SUITE for every suite of the format \
                   the library leaves out and for a value the format assigns to no suite",
        strength: Strength::Required,
    };
    let refusals: Vec<String> =
        unsupported.iter().map(|suite| format!("{:?}: {:?}", suite, supports(*suite).1)).collect();
    let held = unsupported.iter().all(|suite| supports(*suite).1 == cpb_status::CPB_STATUS_UNSUPPORTED_CIPHER_SUITE);
    check(&world, claim, &refusals.join("; "), held)
}

/// Each suite of the format that the build of the library leaves out is named among the skipped
/// checks: the tests that go over the suites run only those the build has, so every check of a
/// suite left out is skipped, and the results file says which suites those are.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn suites_the_build_leaves_out_are_named() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/suites.rs::suites_the_build_leaves_out_are_named";
    for suite in SUITES.iter().copied().filter(|suite| !supports(*suite).0) {
        cpb_conformance::skip(
            SEED,
            TEST,
            "format 4.11",
            &format!("the checks of every test that goes over the suites, in {suite:?}"),
            &format!(
                "the build of the library does not support {suite:?}: cpb_get_suite_lengths gives {:?}",
                supports(suite).1
            ),
        )?;
    }
    Ok(())
}
