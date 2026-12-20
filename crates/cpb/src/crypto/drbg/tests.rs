// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `drbg`.

use super::*;

/// Bytes of the nonce in the tests of the limits.
const NONCE_LENGTH: usize = 16;

/// The tests of the published CAVP files (`crates/cpb/testdata/sources.txt`).
#[cfg(cpb_published_vectors)]
mod published {
    use super::super::super::unit_support::{hex, published};
    use super::*;

    /// One test of the CAVP file: the fields of a `COUNT` block.
    #[derive(Default)]
    struct Case {
        entropy: Vec<u8>,
        nonce: Vec<u8>,
        personalization: Vec<u8>,
        reseed_entropy: Vec<u8>,
        reseed_additional: Vec<u8>,
        additional: Vec<Vec<u8>>,
        returned: Vec<u8>,
    }

    /// Tests in each CAVP file: 15 groups of 16 for SHA-256 (CAVP DRBGVS, Section 6.2).
    const CAVP_TESTS: usize = 240;

    /// The header of the sections of SHA-256 in a CAVP file.
    const SHA_256_SECTION: &str = "[SHA-256]";
    /// The start of the header of a section of any hash.
    const HASH_SECTION: &str = "[SHA-";

    /// Reads the `[SHA-256]` sections of a CAVP `HMAC_DRBG.rsp` file.
    fn cases(file: &str) -> Vec<Case> {
        let mut cases = Vec::new();
        let mut case: Option<Case> = None;
        let mut in_sha_256 = false;
        for line in file.lines() {
            let line = line.trim_end();
            if line.starts_with(HASH_SECTION) {
                cases.extend(case.take());
                in_sha_256 = line == SHA_256_SECTION;
                continue;
            }
            if !in_sha_256 {
                continue;
            }
            let Some((name, value)) = line.split_once(" = ").or_else(|| line.strip_suffix(" =").map(|name| (name, "")))
            else {
                continue;
            };
            match name {
                "COUNT" => {
                    if let Some(done) = case.take() {
                        cases.push(done);
                    }
                    case = Some(Case::default());
                }
                "EntropyInput" => case.as_mut().unwrap().entropy = hex(value),
                "Nonce" => case.as_mut().unwrap().nonce = hex(value),
                "PersonalizationString" => case.as_mut().unwrap().personalization = hex(value),
                "EntropyInputReseed" => case.as_mut().unwrap().reseed_entropy = hex(value),
                "AdditionalInputReseed" => case.as_mut().unwrap().reseed_additional = hex(value),
                "AdditionalInput" => case.as_mut().unwrap().additional.push(hex(value)),
                "ReturnedBits" => case.as_mut().unwrap().returned = hex(value),
                _ => {}
            }
        }
        cases.extend(case);
        cases
    }

    /// Runs the CAVP procedure: instantiate, reseed if the file has one, generate twice and
    /// compare the second output (CAVP DRBGVS, Section 6.2).
    fn run(file: &str, reseeds: bool) -> usize {
        let cases = cases(file);
        for (number, case) in cases.iter().enumerate() {
            let mut drbg = HmacDrbg::instantiate(&case.entropy, &case.nonce, &case.personalization);
            if reseeds {
                drbg.reseed(&case.reseed_entropy, &case.reseed_additional);
            }
            let mut out = vec![0; case.returned.len()];
            drbg.generate(&mut out, &case.additional[0]).unwrap();
            drbg.generate(&mut out, &case.additional[1]).unwrap();
            assert_eq!(out, case.returned, "case {number}");
        }
        cases.len()
    }

    #[test]
    fn cavp_vectors_without_reseed() {
        let count = run(&published("hmac_drbg_no_reseed.rsp"), false);
        assert_eq!(count, CAVP_TESTS);
    }

    #[test]
    fn cavp_vectors_with_reseed() {
        let count = run(&published("hmac_drbg_pr_false.rsp"), true);
        assert_eq!(count, CAVP_TESTS);
    }
}

#[test]
fn requests_and_reseeds_at_their_limits() {
    let mut drbg = HmacDrbg::instantiate(&[1; OUTPUT_LENGTH], &[2; NONCE_LENGTH], &[]);
    let mut largest = vec![0; MAX_BYTES_PER_REQUEST];
    assert_eq!(drbg.generate(&mut largest, &[]), Ok(()));
    let mut too_long = vec![0; MAX_BYTES_PER_REQUEST.checked_add(1).unwrap()];
    assert_eq!(drbg.generate(&mut too_long, &[]), Err(CryptoError::Length));
    let (value, key, _) = drbg.state();
    let mut at_interval = HmacDrbg::from_state(*value, *key, RESEED_INTERVAL);
    assert_eq!(at_interval.generate(&mut [0; 1], &[]), Ok(()));
    assert_eq!(at_interval.generate(&mut [0; 1], &[]), Err(CryptoError::ReseedRequired));
    at_interval.reseed(&[3; OUTPUT_LENGTH], &[]);
    assert_eq!(at_interval.generate(&mut [0; 1], &[]), Ok(()));
}

#[test]
fn debug_shows_no_state() {
    let drbg = HmacDrbg::instantiate(&[0xAB; OUTPUT_LENGTH], &[0xCD; NONCE_LENGTH], &[]);
    assert_eq!(format!("{drbg:?}"), "HmacDrbg");
}
