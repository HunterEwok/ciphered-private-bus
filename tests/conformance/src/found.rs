// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a test found that plays many runs, by kind: one defect of a library shows itself in hundreds of runs that
//! differ in the place of one fault. A test names each kind once, with the number of its runs and the account of the
//! first.

use crate::Failure;

/// What stands in a kind for a number, which says where a run failed and not how.
const ANY_NUMBER: char = '#';
/// So many hexadecimal digits in a row are a value, such as a part of a key, and no word.
const DIGITS_OF_A_VALUE: usize = 8;
/// Where the description of the store request that a planned fault met begins, and its last field.
const MET_FAULT: (&str, &str) = ("MetFault {", "is_deletion: ");
/// What ends the description of a value with fields.
const END_OF_FIELDS: char = '}';
/// What stands before the history of the run in the text of a failed check.
const BEFORE_THE_HISTORY: &str = "\n\n";

/// One kind of finding.
#[derive(Debug)]
struct Kind {
    name: String,
    runs: usize,
    first: String,
}

/// The findings of a test so far.
#[derive(Debug, Default)]
pub struct Findings {
    kinds: Vec<Kind>,
}

impl Findings {
    /// Counts what the run `run` of `subject` found, without its history. Whether it is the first of its kind:
    /// `tell_more` then takes the account of the run.
    pub fn add(&mut self, subject: &str, run: &str, found: &str) -> bool {
        let name = format!("{subject}: {}", kind_of(found));
        if let Some(kind) = self.kinds.iter_mut().find(|kind| kind.name == name) {
            kind.runs = kind.runs.saturating_add(1);
            return false;
        }
        self.kinds.push(Kind { name, runs: 1, first: format!("{run}{found}") });
        true
    }

    /// Adds the account of the run to the finding that came last as the first of its kind.
    pub fn tell_more(&mut self, account: &str) {
        if let Some(kind) = self.kinds.last_mut() {
            kind.first.push('\n');
            kind.first.push_str(account);
        }
    }

    /// Fails the test `test` if there are findings, naming every kind.
    ///
    /// # Errors
    ///
    /// There is a finding.
    pub fn fail_if_any(&self, test: &str, seed: u64) -> Result<(), Failure> {
        if self.kinds.is_empty() {
            return Ok(());
        }
        let runs = self.kinds.iter().fold(0_usize, |sum, kind| sum.saturating_add(kind.runs));
        let mut told =
            format!("{test}: runs that failed: {runs}, kinds of findings: {} (seed {seed})", self.kinds.len());
        for (number, kind) in (1_usize..).zip(&self.kinds) {
            told.push_str(&format_kind(number, kind));
        }
        Err(Failure::from(told))
    }
}

fn format_kind(number: usize, kind: &Kind) -> String {
    format!("\nkind {number}, runs: {}, the first: {}", kind.runs, kind.first)
}

/// What a failed check says before the history of its run.
#[must_use]
pub fn without_history(failure: &Failure) -> String {
    let text = format!("{failure:?}");
    text.split(BEFORE_THE_HISTORY).next().unwrap_or_default().to_owned()
}

/// `found` without its numbers and its values in hexadecimal digits, and without the store request that went wrong.
#[must_use]
pub fn kind_of(found: &str) -> String {
    let mut kind = String::new();
    for word in without_met_faults(found).split_inclusive(|character: char| !character.is_ascii_alphanumeric()) {
        let value = word.trim_end_matches(|character: char| !character.is_ascii_alphanumeric());
        if value.len() >= DIGITS_OF_A_VALUE && value.chars().all(|character| character.is_ascii_hexdigit()) {
            kind.push(ANY_NUMBER);
            kind.extend(word.chars().skip(value.len()));
            continue;
        }
        for character in word.chars() {
            if !character.is_ascii_digit() {
                kind.push(character);
            } else if !kind.ends_with(ANY_NUMBER) {
                kind.push(ANY_NUMBER);
            }
        }
    }
    kind
}

/// The 64-bit FNV-1a hash of `bytes`, the same in every run.
pub fn hash_of(bytes: impl IntoIterator<Item = u8>) -> u64 {
    const OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01B3;
    bytes.into_iter().fold(OFFSET_BASIS, |hash, byte| (hash ^ u64::from(byte)).wrapping_mul(PRIME))
}

/// A short name of a kind of finding, the same in every run: the hash of its text.
#[must_use]
pub fn name_of(kind: &str) -> String {
    format!("{:016x}", hash_of(kind.bytes()))
}

fn without_met_faults(found: &str) -> String {
    let (begin, last_field) = MET_FAULT;
    let mut parts = found.split(begin);
    let mut text = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let after = part.split_once(last_field).and_then(|(_, rest)| rest.split_once(END_OF_FIELDS));
        text.push_str(after.map_or(part, |(_, rest)| rest));
    }
    text
}

#[cfg(test)]
mod tests {
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::MetFault;

    use super::{Findings, kind_of, name_of, without_history};
    use crate::Failure;

    const TEST: &str = "a test";
    const SEED: u64 = 7;
    const SCENE: &str = "a scene";
    const RUN: &str = "a run: ";

    fn found(request: u64, kind: u32, status: &str) -> String {
        let met = Some(MetFault { device: 0, name: RecordName { kind, index: 0 }, is_deletion: request % 2 == 0 });
        format!("store request {request}: device 0 did not start: {status}; what went wrong: {met:?}, and no more")
    }

    #[test]
    fn runs_that_differ_in_the_place_of_the_fault_are_of_one_kind() {
        let mut findings = Findings::default();
        assert!(findings.fail_if_any(TEST, SEED).is_ok());
        assert!(findings.add(SCENE, RUN, &found(9, 4, "INTERNAL")));
        findings.tell_more("the account");
        assert!(!findings.add(SCENE, RUN, &found(10, 15, "INTERNAL")));
        assert!(findings.add(SCENE, RUN, &found(10, 15, "INVALID_RECORD")));
        assert!(findings.add("another scene", RUN, &found(9, 4, "INTERNAL")));
        let text = findings.fail_if_any(TEST, SEED).map_or_else(|failure| format!("{failure:?}"), |()| String::new());
        for part in [
            "runs that failed: 4, kinds of findings: 3 (seed 7)",
            "kind 1, runs: 2, the first: a run: store request 9",
            "the account",
        ] {
            assert!(text.contains(part), "{part:?} is not in {text}");
        }
        assert!(!text.contains("store request 10: device 0 did not start: INTERNAL"));
    }

    #[test]
    fn values_and_numbers_are_not_of_a_kind_and_words_are() {
        let kind = kind_of("member 12: the address 0a1bC2d3, not deadbeef01, in epoch 3 of decade 0x0002");
        assert_eq!(kind, "member #: the address #, not #, in epoch # of decade #x#");
    }

    /// The published value of the hash.
    #[test]
    fn the_name_of_a_kind_is_the_hash_of_its_text() {
        assert_eq!(name_of("a"), "af63dc4c8601ec8c");
    }

    #[test]
    fn a_failed_check_is_told_without_its_history() {
        let failure = Failure::from("a check:\nexpected: one\nobserved: two\n\nseed 7\n the first call");
        assert_eq!(without_history(&failure), "a check:\nexpected: one\nobserved: two");
    }
}
