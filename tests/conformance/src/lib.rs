// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Tests of the bus from the text (docs/spec/format.md and docs/spec/api.md), each through
//! `include/cpb.h` in the group simulator.
//!
//! A test that needs a library that works on the bus is marked
//! `#[ignore = "needs an implementation of include/cpb.h"]`: it is built on every change and run
//! with `cargo test -- --include-ignored` against an implementation. A test that any library of the
//! header passes, the stub included, is not marked.
//!
//! Each check of a test goes into the results file as one line (`cpb_simulator::results`): the
//! requirement and the section, what the text expects and what the library did, and the seed.

use cpb_simulator::World;
use cpb_simulator::results::{CheckResult, Outcome};

/// The suite the tests of the life cycle use unless they test the suites themselves.
pub const LIFE_CYCLE_SUITE: cpb_sys::cpb_cipher_suite =
    cpb_sys::cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256;

/// The strength of the sentence a check tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strength {
    /// MUST, MUST NOT, or a check the text states: a miss fails the test.
    Required,
    /// SHOULD or SHOULD NOT: a miss is a deviation, listed apart, and the test goes on.
    Recommended,
}

/// What one check of a test is about.
#[derive(Clone, Copy, Debug)]
pub struct Claim<'a> {
    /// The test, as `path::function`.
    pub test: &'a str,
    /// The rows of `tests/requirements.toml` it checks; empty for a sentence without a key word.
    pub requirements: &'a [&'a str],
    /// The section of the text, such as `api.md 5.2`.
    pub section: &'a str,
    /// What the text expects, at the interface.
    pub expected: &'a str,
    /// The strength of the sentence.
    pub strength: Strength,
}

/// Why a test failed: what the text expects, what the library did, and the history of the run.
/// It prints as text, line by line, where a test that returns it fails.
pub struct Failure(String);

impl std::fmt::Debug for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl From<String> for Failure {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl From<&str> for Failure {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

/// Records the outcome of one check and, for a required one that the library missed, fails with
/// what was expected, what happened and the history of the run.
///
/// # Errors
///
/// The library did not do what a required sentence says.
pub fn check(world: &World, claim: Claim<'_>, observed: &str, held: bool) -> Result<(), Failure> {
    let outcome = match (held, claim.strength) {
        (true, _) => Outcome::Passed,
        (false, Strength::Required) => Outcome::Failed,
        (false, Strength::Recommended) => Outcome::Deviation,
    };
    let result = CheckResult {
        test: claim.test.to_owned(),
        requirements: claim.requirements.iter().map(|requirement| (*requirement).to_owned()).collect(),
        section: claim.section.to_owned(),
        expected: claim.expected.to_owned(),
        observed: observed.to_owned(),
        seed: world.seed,
        outcome,
    };
    result.log().map_err(|error| Failure(format!("cannot write the result line: {error}")))?;
    if outcome == Outcome::Failed {
        return Err(Failure(format!(
            "{} ({}):\nexpected: {}\nobserved: {observed}\n\n{}",
            claim.test,
            claim.section,
            claim.expected,
            world.describe()
        )));
    }
    Ok(())
}
