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

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

pub mod account;
pub mod announcements;
pub mod at_rest;
pub mod builds;
pub mod captured;
pub mod catalog;
pub mod conflicts;
pub mod core_commands;
pub mod course;
pub mod deliveries;
pub mod ends_told;
pub mod event_orders;
pub mod failed_requests;
pub mod format_numbers;
pub mod found;
pub mod full_load;
pub mod fuzz;
pub mod group;
pub mod json;
pub mod judge;
pub mod kept_group;
pub mod largest_boot_count;
pub mod lives;
pub mod manage;
pub mod observe;
pub mod open_codes;
pub mod oracle;
pub mod owed;
pub mod pairs;
pub mod reached;
pub mod ready_told;
pub mod refused_session;
pub mod repeats;
pub mod requests_told;
pub mod runs;
pub mod schedules;
pub mod scripts;
pub mod short_codes;
pub mod states;
pub mod stops;
pub mod tally;
pub mod told_names;
pub mod unheard;
pub mod vectors;
pub mod waiting;
pub mod without_room;

use cpb_simulator::World;
use cpb_simulator::results::{CheckResult, Outcome};

/// The suite the tests of the life cycle use unless they test the suites themselves: the first
/// cipher suite of the format that the library supports, since format 4.11 asks for at least one,
/// any one; the first of the format when it supports none, so that those tests fail at the start.
#[must_use]
pub fn life_cycle_suite() -> cpb_sys::cpb_cipher_suite {
    SUITES.iter().copied().find(|suite| supports(*suite).0).unwrap_or(SUITES[0])
}

/// The cipher suites of the format, Section 4.1.
pub const SUITES: [cpb_sys::cpb_cipher_suite; 6] = [
    cpb_sys::cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256,
    cpb_sys::cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA44_SLHDSA192S_XWING,
    cpb_sys::cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING,
    cpb_sys::cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384,
    cpb_sys::cpb_cipher_suite::CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM,
    cpb_sys::cpb_cipher_suite::CPB_CIPHER_SUITE_SM2_SM4GCM_SM3,
];

/// The version of the interface the library was built with (`cpb_api_version`).
#[must_use]
pub fn library_version() -> u32 {
    // SAFETY: the function takes nothing and keeps nothing.
    unsafe { cpb_sys::cpb_api_version() }
}

/// What the application can do about a status (`cpb_status_class`, api.md 9.1).
#[must_use]
pub fn status_class(status: cpb_sys::cpb_status) -> cpb_sys::cpb_error_class {
    // SAFETY: the function takes a value and keeps nothing.
    unsafe { cpb_sys::cpb_status_class(status) }
}

/// The short English text of a status (`cpb_status_text`, api.md 9.1), empty for a null pointer.
#[must_use]
pub fn status_text(status: cpb_sys::cpb_status) -> String {
    // SAFETY: the function takes a value and gives static text or null.
    let text = unsafe { cpb_sys::cpb_status_text(status) };
    if text.is_null() {
        return String::new();
    }
    // SAFETY: the library gives static NUL-terminated text.
    unsafe { std::ffi::CStr::from_ptr(text) }.to_string_lossy().into_owned()
}

/// The parts of the interface the build of the library has, as `cpb_build_feature` bits
/// (`cpb_build_features`).
#[must_use]
pub fn build_features() -> u32 {
    // SAFETY: the function takes nothing and keeps nothing.
    unsafe { cpb_sys::cpb_build_features() }
}

/// Whether the library supports a cipher suite, as `cpb_get_suite_lengths` says, with the status
/// it returned.
#[must_use]
pub fn supports(suite: cpb_sys::cpb_cipher_suite) -> (bool, cpb_sys::cpb_status) {
    let mut lengths = cpb_sys::cpb_suite_lengths {
        struct_size: u32::try_from(size_of::<cpb_sys::cpb_suite_lengths>()).unwrap_or(u32::MAX),
        ..Default::default()
    };
    // SAFETY: the structure is valid for writing during the call; the function keeps nothing.
    let status = unsafe { cpb_sys::cpb_get_suite_lengths(suite, &raw mut lengths) };
    (status == cpb_sys::cpb_status::CPB_STATUS_OK, status)
}

/// The strength of the sentence a check tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strength {
    /// MUST, MUST NOT, or a check the text states: a miss fails the test.
    Required,
    /// SHOULD or SHOULD NOT: a miss is a deviation, listed apart, and the test goes on.
    Recommended,
    /// A reading of a sentence that the text does not settle yet, with the question asked of it: a
    /// miss is listed apart as open, and the test goes on.
    Unsettled,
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

/// The outcome of a check of a sentence of `strength`, in a run in which the library kept the rules
/// of the interface or broke one.
const fn outcome_of(kept_the_rules: bool, held: bool, strength: Strength) -> Outcome {
    match (kept_the_rules, held, strength) {
        (false, _, _) | (true, false, Strength::Required) => Outcome::Failed,
        (true, true, _) => Outcome::Passed,
        (true, false, Strength::Recommended) => Outcome::Deviation,
        (true, false, Strength::Unsettled) => Outcome::Open,
    }
}

/// Records the outcome of one check, and gives it, without failing: for the tests that make many
/// checks and fail once at the end, with `fail_if_any`. A run in which the library broke a rule of
/// the interface holds no check, whatever the test made of the error at that point.
///
/// # Errors
///
/// The result line cannot be written.
pub fn record(world: &World, claim: Claim<'_>, observed: &str, held: bool) -> Result<Outcome, Failure> {
    let broken = world.violations();
    let outcome = outcome_of(broken.is_empty(), held, claim.strength);
    let observed = if broken.is_empty() {
        observed.to_owned()
    } else {
        format!("{observed}; rules of the interface broken: {}", broken.join("; "))
    };
    let result = CheckResult {
        test: claim.test.to_owned(),
        requirements: claim.requirements.iter().map(|requirement| (*requirement).to_owned()).collect(),
        section: claim.section.to_owned(),
        expected: claim.expected.to_owned(),
        observed,
        seed: world.seed,
        outcome,
    };
    result.log().map_err(|error| Failure(format!("cannot write the result line: {error}")))?;
    if outcome == Outcome::Failed {
        world.note_a_failure();
    }
    Ok(outcome)
}

/// Records that a test checks nothing because the build of the library leaves out what it needs,
/// such as a cipher suite, with the reason in place of what the library did. The test then ends
/// without failing; the results file lists it apart from the tests that passed.
///
/// # Errors
///
/// The result line cannot be written.
pub fn skip(seed: u64, test: &str, section: &str, needs: &str, reason: &str) -> Result<(), Failure> {
    let result = CheckResult {
        test: test.to_owned(),
        requirements: Vec::new(),
        section: section.to_owned(),
        expected: needs.to_owned(),
        observed: reason.to_owned(),
        seed,
        outcome: Outcome::Skipped,
    };
    result.log().map_err(|error| Failure(format!("cannot write the result line: {error}")))
}

/// The most failed checks a test names when it fails.
const NAMED_FAILURES: usize = 20;

/// Fails a test that recorded failed checks, naming them; the result lines say the rest.
///
/// # Errors
///
/// `failed` is not empty.
pub fn fail_if_any(test: &str, seed: u64, failed: &[String]) -> Result<(), Failure> {
    if failed.is_empty() {
        return Ok(());
    }
    let shown: Vec<&str> = failed.iter().take(NAMED_FAILURES).map(String::as_str).collect();
    Err(Failure(format!("{test}: {} checks failed (seed {seed}); the first:\n{}", failed.len(), shown.join("\n"))))
}

/// Records the outcome of one check and, for a required one that the library missed, fails with
/// what was expected, what happened and the history of the run.
///
/// # Errors
///
/// The library did not do what a required sentence says.
pub fn check(world: &World, claim: Claim<'_>, observed: &str, held: bool) -> Result<(), Failure> {
    let outcome = record(world, claim, observed, held)?;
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

#[cfg(test)]
mod tests {
    use super::{Outcome, Strength, outcome_of};

    #[test]
    fn a_broken_rule_of_the_interface_fails_whatever_is_checked_next() {
        assert_eq!(outcome_of(true, true, Strength::Required), Outcome::Passed);
        assert_eq!(outcome_of(true, false, Strength::Unsettled), Outcome::Open);
        for strength in [Strength::Required, Strength::Recommended, Strength::Unsettled] {
            assert_eq!(outcome_of(false, true, strength), Outcome::Failed);
        }
    }
}
