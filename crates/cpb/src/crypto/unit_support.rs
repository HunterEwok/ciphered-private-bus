// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Helpers of the unit tests of the cryptography.

#![cfg(any(
    cpb_published_vectors,
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
use serde_json::Value;

/// Characters of one byte written in hexadecimal.
const HEX_DIGITS_PER_BYTE: usize = 2;
/// The base of hexadecimal.
pub(super) const HEX_RADIX: u32 = 16;

/// The bytes of a hexadecimal string.
pub(super) fn hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    assert_eq!(text.len() % HEX_DIGITS_PER_BYTE, 0, "odd hexadecimal string");
    text.as_bytes()
        .chunks_exact(HEX_DIGITS_PER_BYTE)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), HEX_RADIX).unwrap())
        .collect()
}

#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
/// The JSON of a source file.
pub(super) fn source(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
/// The cases of a source file under `crates/cpb/testdata/vectors-c4ce412/sources/`.
pub(super) fn cases(text: &str) -> Vec<Value> {
    source(text)["cases"].as_array().unwrap().clone()
}

/// Where the tests split an input into two parts: the parts give the same output as the whole.
#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0004"))]
const SPLIT_AT: usize = 3;

/// An input in two parts, split where the tests split, or whole if it is shorter.
#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0004"))]
pub(super) fn in_two(bytes: &[u8]) -> [&[u8]; 2] {
    let (first, second) = bytes.split_at(SPLIT_AT.min(bytes.len()));
    [first, second]
}

/// The list of the published vector files: the name, the SHA-256 and the source of each.
#[cfg(cpb_published_vectors)]
const PUBLISHED_LIST: &str = include_str!("../../testdata/sources.txt");

/// The folder of the published vector files when `CPB_PUBLISHED_VECTORS` names none.
#[cfg(cpb_published_vectors)]
const PUBLISHED_FOLDER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/published-vectors");

/// The text of a published vector file that `crates/cpb/testdata/fetch-sources.sh` fetched, after
/// its SHA-256 is checked against `crates/cpb/testdata/sources.txt`.
#[cfg(cpb_published_vectors)]
pub(super) fn published(name: &str) -> String {
    use core::fmt::Write as _;
    use sha2::{Digest, Sha256};
    let expected = PUBLISHED_LIST
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some(name)).then(|| fields.next()).flatten()
        })
        .unwrap_or_else(|| panic!("{name} is not in crates/cpb/testdata/sources.txt"));
    let folder = std::env::var("CPB_PUBLISHED_VECTORS").unwrap_or_else(|_| PUBLISHED_FOLDER.to_string());
    let path = format!("{folder}/{name}");
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{path}: {error}; run crates/cpb/testdata/fetch-sources.sh first"));
    let mut actual = String::new();
    for byte in Sha256::digest(&bytes) {
        write!(actual, "{byte:02x}").unwrap();
    }
    assert_eq!(actual, expected, "{path} is not the published file: run crates/cpb/testdata/fetch-sources.sh again");
    String::from_utf8(bytes).unwrap()
}

/// What a Wycheproof test expects. Suite 0x0005 reads no file of Project Wycheproof.
#[cfg(all(
    cpb_published_vectors,
    any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0006"
    )
))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Expected {
    Valid,
    Invalid,
    Acceptable,
}

#[cfg(all(
    cpb_published_vectors,
    any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0006"
    )
))]
fn expected(test: &Value) -> Expected {
    match test["result"].as_str().unwrap() {
        "valid" => Expected::Valid,
        "invalid" => Expected::Invalid,
        other => {
            assert_eq!(other, "acceptable", "unknown result");
            Expected::Acceptable
        }
    }
}

/// Checks every test of a Wycheproof file with `passes`, and returns how many tests there were.
#[cfg(all(feature = "suite-0x0001", cpb_published_vectors))]
pub(super) fn wycheproof(name: &str, text: &str, passes: impl Fn(&Value, &Value) -> bool) -> usize {
    wycheproof_where_applicable(name, text, |group, test| Some(passes(group, test)))
}

/// As [`wycheproof`], `passes` giving `None` for a test this crate has no interface for (such as
/// a signature over a given mu); the count of those is printed and they are not counted.
#[cfg(all(
    cpb_published_vectors,
    any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0006"
    )
))]
pub(super) fn wycheproof_where_applicable(
    name: &str,
    text: &str,
    passes: impl Fn(&Value, &Value) -> Option<bool>,
) -> usize {
    let file = source(text);
    let mut count: usize = 0;
    let mut acceptable_passed: usize = 0;
    let mut not_applicable: usize = 0;
    for group in file["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            let Some(outcome) = passes(group, test) else {
                not_applicable = not_applicable.checked_add(1).unwrap();
                continue;
            };
            match expected(test) {
                Expected::Valid => assert!(outcome, "{name} test {} must pass", test["tcId"]),
                Expected::Invalid => assert!(!outcome, "{name} test {} must fail", test["tcId"]),
                Expected::Acceptable => {
                    acceptable_passed = acceptable_passed.checked_add(usize::from(outcome)).unwrap();
                }
            }
            count = count.checked_add(1).unwrap();
        }
    }
    println!("{name}: {count} tests, acceptable that passed: {acceptable_passed}, not applicable: {not_applicable}");
    count
}

#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
/// The bytes of a hexadecimal JSON string.
pub(super) fn hex_value(value: &Value) -> Vec<u8> {
    hex(value.as_str().unwrap())
}
