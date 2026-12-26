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
use cpb_sys::{cpb_cipher_suite, cpb_status, cpb_suite_lengths};

/// The seed of the run; it makes no choice here, and the results file names it.
const SEED: u64 = 0x5355_4954_4553;
/// The value the format reserves for no cipher suite (format 4.1).
const RESERVED_SUITE: u32 = 0;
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

/// What format 4.2 and 8.6 set for the suites 0x0001 to 0x0006, in that order: Nkd, Nsd, Nko, Nso,
/// Nh, and the digits of a short bootstrapping code; and what api.md 8.1 sets, the length of the seed of an
/// owner key pair.
const LENGTHS_OF_THE_FORMAT: [Lengths; SUITES.len()] = [
    Lengths {
        device_key: 65,
        device_signature: 64,
        owner_key: 65,
        owner_signature: 64,
        hash: 32,
        digits: 8,
        owner_seed: 32,
    },
    Lengths {
        device_key: 1312,
        device_signature: 2420,
        owner_key: 48,
        owner_signature: 16_224,
        hash: 32,
        digits: 8,
        owner_seed: 72,
    },
    Lengths {
        device_key: 1952,
        device_signature: 3309,
        owner_key: 2592,
        owner_signature: 4627,
        hash: 32,
        digits: 8,
        owner_seed: 32,
    },
    Lengths {
        device_key: 2592,
        device_signature: 4627,
        owner_key: 2592,
        owner_signature: 4627,
        hash: 48,
        digits: 8,
        owner_seed: 32,
    },
    Lengths {
        device_key: 64,
        device_signature: 64,
        owner_key: 128,
        owner_signature: 128,
        hash: 32,
        digits: 11,
        owner_seed: 64,
    },
    Lengths {
        device_key: 65,
        device_signature: 64,
        owner_key: 65,
        owner_signature: 64,
        hash: 32,
        digits: 0,
        owner_seed: 32,
    },
];
/// What a field of `cpb_suite_lengths` holds before the call, so that one the library leaves
/// unwritten shows.
const UNWRITTEN_LENGTH: u32 = u32::MAX;

/// The fields of `cpb_suite_lengths`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lengths {
    device_key: u32,
    device_signature: u32,
    owner_key: u32,
    owner_signature: u32,
    hash: u32,
    digits: u32,
    owner_seed: u32,
}

/// `cpb_get_suite_lengths` for `suite` with `struct_size` as given: the status and the fields after
/// the call.
fn lengths_given(suite: cpb_cipher_suite, struct_size: u32) -> (cpb_status, Lengths) {
    let mut lengths = cpb_suite_lengths {
        struct_size,
        device_public_key: UNWRITTEN_LENGTH,
        device_signature: UNWRITTEN_LENGTH,
        owner_public_key: UNWRITTEN_LENGTH,
        owner_signature: UNWRITTEN_LENGTH,
        hash: UNWRITTEN_LENGTH,
        short_code_digits: UNWRITTEN_LENGTH,
        owner_key_seed: UNWRITTEN_LENGTH,
    };
    // SAFETY: the structure is live and as large as its declaration, whatever struct_size says.
    let status = unsafe { cpb_sys::cpb_get_suite_lengths(suite, &raw mut lengths) };
    let given = Lengths {
        device_key: lengths.device_public_key,
        device_signature: lengths.device_signature,
        owner_key: lengths.owner_public_key,
        owner_signature: lengths.owner_signature,
        hash: lengths.hash,
        digits: lengths.short_code_digits,
        owner_seed: lengths.owner_key_seed,
    };
    (status, given)
}

/// The size of `cpb_suite_lengths` as a caller sets it.
fn full_size() -> Result<u32, Failure> {
    Ok(u32::try_from(size_of::<cpb_suite_lengths>()).map_err(|_| "a structure beyond its size field")?)
}

/// The lengths the library gives for a suite it supports are those the format sets for it, the
/// digits of its short bootstrapping code too: the tests of short codes run in the suites with
/// digits, so a suite that hid them would skip those tests.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_lengths_of_a_suite_are_those_of_the_format() -> Result<(), Failure> {
    let world = World::new(SEED);
    let size = full_size()?;
    let mut observed = Vec::new();
    let mut held = SUITES.iter().any(|suite| supports(*suite).0);
    for (suite, expected) in SUITES.iter().copied().zip(LENGTHS_OF_THE_FORMAT).filter(|(suite, _)| supports(*suite).0) {
        let (status, given) = lengths_given(suite, size);
        held &= status == cpb_status::CPB_STATUS_OK && given == expected;
        observed.push(format!("{suite:?}: {status:?}, {given:?}"));
    }
    let claim = Claim {
        test: "tests/conformance/tests/suites.rs::the_lengths_of_a_suite_are_those_of_the_format",
        requirements: &[],
        section: "format 4.2, 8.6; api.md 2.3, 8.1",
        expected: "cpb_get_suite_lengths gives for each suite the library supports the Nkd, Nsd, Nko, Nso and Nh of \
                   the format and the digits of its short bootstrapping code: 8 in the suites 0x0001 to 0x0004, 11 in \
                   0x0005, 0 in 0x0006; and the length of the seed of an owner key pair: 72 bytes in 0x0002, \
                   64 in 0x0005, 32 in the others",
        strength: Strength::Required,
    };
    check(&world, claim, &observed.join("; "), held)
}

/// `cpb_get_suite_lengths` refuses a NULL structure and one whose `struct_size` is smaller than the
/// structure with `CPB_STATUS_INVALID_ARGUMENT`, and writes nothing into the small one.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_lengths_of_a_suite_need_a_structure_of_full_size() -> Result<(), Failure> {
    let world = World::new(SEED);
    let suite = SUITES.iter().copied().find(|suite| supports(*suite).0).ok_or("the library supports no suite")?;
    // SAFETY: the interface takes a NULL pointer and refuses it (api.md A.4).
    let without = unsafe { cpb_sys::cpb_get_suite_lengths(suite, std::ptr::null_mut()) };
    let mut statuses = vec![("NULL".to_owned(), without, true)];
    for size in [0, full_size()?.saturating_sub(1)] {
        let (status, given) = lengths_given(suite, size);
        let untouched = [
            given.device_key,
            given.device_signature,
            given.owner_key,
            given.owner_signature,
            given.hash,
            given.digits,
            given.owner_seed,
        ];
        statuses.push((
            format!("struct_size {size}"),
            status,
            untouched.iter().all(|field| *field == UNWRITTEN_LENGTH),
        ));
    }
    let claim = Claim {
        test: "tests/conformance/tests/suites.rs::the_lengths_of_a_suite_need_a_structure_of_full_size",
        requirements: &[],
        section: "api.md 2.2, A.4",
        expected: "cpb_get_suite_lengths returns CPB_STATUS_INVALID_ARGUMENT for a NULL pointer and for a struct_size \
                   smaller than the structure, and writes nothing into it",
        strength: Strength::Required,
    };
    let held =
        statuses.iter().all(|(_, status, untouched)| *status == cpb_status::CPB_STATUS_INVALID_ARGUMENT && *untouched);
    check(&world, claim, &format!("(case, status, nothing written) {statuses:?}"), held)
}

/// The library gives no lengths for a cipher suite it does not support: each of the suites of the
/// format it leaves out, the reserved value 0 and the value after the last suite the format assigns give
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` (format 4.1, 4.11; api.md, `cpb_get_suite_lengths`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn library_refuses_the_lengths_of_a_suite_it_does_not_support() -> Result<(), Failure> {
    let world = World::new(SEED);
    let reserved = cpb_cipher_suite(RESERVED_SUITE);
    let unassigned = cpb_cipher_suite(cpb_cipher_suite::CPB_CIPHER_SUITE_SM2_SM4GCM_SM3.0.saturating_add(1));
    let unsupported: Vec<cpb_cipher_suite> =
        SUITES.iter().copied().filter(|suite| !supports(*suite).0).chain([reserved, unassigned]).collect();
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
