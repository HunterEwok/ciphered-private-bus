// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of owner keys kept as bytes (`api.md` 8.1).

use super::*;
use crate::codec::REGISTERED_SUITES;

/// The random bytes of the tests, one byte repeated.
const RANDOM: [u8; MIN_ENTROPY_LENGTH] = [0x5A; MIN_ENTROPY_LENGTH];
/// Other random bytes.
const OTHER_RANDOM: [u8; MIN_ENTROPY_LENGTH] = [0x5B; MIN_ENTROPY_LENGTH];
/// Content to sign.
const CONTENT: &[u8] = b"the content of a request";
/// Other content.
const OTHER_CONTENT: &[u8] = b"the content of another request";
/// A cipher suite no text defines, and one beyond the numbers of suites.
const UNKNOWN_SUITES: [u32; 2] = [0xFFFF, 0x0001_0001];
/// The bit flipped in a changed key.
const FLIPPED_BIT: u8 = 1;
/// The byte the output buffers hold before a call.
const BEFORE: u8 = 0xEE;

/// The suites of this build.
fn built() -> Vec<CipherSuite> {
    REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_some()).collect()
}

/// The number of `suite` as the interface gives it.
fn number(suite: CipherSuite) -> u32 {
    u32::from(suite.value())
}

/// The key pair of `suite` made from `random`.
fn key_pair(suite: CipherSuite, random: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let lengths = owner_key_pair_lengths(number(suite)).unwrap();
    let (mut private, mut public) = (vec![BEFORE; lengths.private_key], vec![BEFORE; lengths.public_key]);
    make_owner_key_pair(number(suite), random, &mut private, &mut public).unwrap();
    (private, public)
}

/// The signature of `content` with `private`, or why there is none; the buffer holds zeros then.
fn signature(suite: CipherSuite, private: &[u8], random: &[u8], content: &[u8]) -> Result<Vec<u8>, Status> {
    let mut signature = vec![BEFORE; owner_signature_length(number(suite)).unwrap()];
    let signed = sign_with_owner_key(number(suite), private, random, content, &mut signature);
    if signed.is_err() {
        assert!(signature.iter().all(|byte| *byte == 0));
    }
    signed.map(|()| signature)
}

#[test]
fn a_signature_with_a_key_made_here_verifies_with_its_public_key() {
    for suite in built() {
        let crypto = suite_crypto(suite).unwrap();
        let (private, public) = key_pair(suite, &RANDOM);
        assert_eq!(private[..FORM_LENGTH], PRIVATE_KEY_FORM.to_be_bytes());
        let signed = signature(suite, &private, &OTHER_RANDOM, CONTENT).unwrap();
        crypto.verify(Signer::Owner, &public, &[CONTENT], &signed).unwrap();
        assert!(crypto.verify(Signer::Owner, &public, &[OTHER_CONTENT], &signed).is_err());
        // The same random bytes make the same key pair, others another one.
        assert_eq!(key_pair(suite, &RANDOM), (private.clone(), public.clone()));
        let (other_private, other_public) = key_pair(suite, &OTHER_RANDOM);
        assert!(other_private != private && other_public != public);
    }
}

#[test]
fn every_random_byte_counts() {
    let Some(suite) = built().first().copied() else { return };
    let mut more = RANDOM.to_vec();
    more.push(BEFORE);
    let mut last_differs = more.clone();
    *last_differs.last_mut().unwrap() ^= FLIPPED_BIT;
    let keys = [&RANDOM[..], &more, &last_differs].map(|random| key_pair(suite, random).1);
    assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2]);
}

#[test]
fn too_few_random_bytes_are_refused() {
    let few = &RANDOM[1..];
    for suite in built() {
        let (private, _) = key_pair(suite, &RANDOM);
        assert_eq!(signature(suite, &private, few, CONTENT), Err(Status::NeedsEntropy));
        let lengths = owner_key_pair_lengths(number(suite)).unwrap();
        let (mut made, mut public) = (vec![BEFORE; lengths.private_key], vec![BEFORE; lengths.public_key]);
        assert_eq!(make_owner_key_pair(number(suite), few, &mut made, &mut public), Err(Status::NeedsEntropy));
        assert!(made.iter().chain(&public).all(|byte| *byte == 0));
    }
}

#[test]
fn a_private_key_of_another_form_suite_or_length_is_refused() {
    for suite in built() {
        let (private, _) = key_pair(suite, &RANDOM);
        let mut other_form = private.clone();
        other_form[FORM_LENGTH - 1] ^= FLIPPED_BIT;
        let mut other_suite = private.clone();
        other_suite[HEADER_LENGTH - 1] ^= FLIPPED_BIT;
        let longer = [&private[..], &[0]].concat();
        let shorter = &private[..private.len() - 1];
        for key in [&other_form[..], &other_suite, &longer, shorter, &private[..FORM_LENGTH], &[]] {
            assert_eq!(signature(suite, key, &OTHER_RANDOM, CONTENT), Err(Status::InvalidArgument));
        }
    }
}

#[test]
fn a_suite_this_build_does_not_carry_is_refused() {
    let absent = REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_none()).map(number);
    for suite in absent.chain(UNKNOWN_SUITES) {
        let refused = Status::UnsupportedCipherSuite;
        assert_eq!(owner_key_pair_lengths(suite), Err(refused));
        assert_eq!(owner_signature_length(suite), Err(refused));
        assert_eq!(make_owner_key_pair(suite, &RANDOM, &mut [], &mut []), Err(refused));
        assert_eq!(sign_with_owner_key(suite, &[], &RANDOM, CONTENT, &mut []), Err(refused));
    }
}

/// The byte of a seed that is a private key in every suite.
const SEED_BYTE: u8 = 0x21;
/// The byte of another such seed.
const OTHER_SEED_BYTE: u8 = 0x22;
/// The integer 1 in its last byte, the least significant of a seed.
const ONE: u8 = 1;
/// Bytes of a seed of each suite, in order of value (`api.md` 8.1).
const SEED_LENGTHS: [usize; 6] = [32, 72, 32, 32, 64, 32];
/// The suites whose seed is an integer in a range, so that not every seed is a private key.
const SUITES_WITH_A_RANGE: [CipherSuite; 3] = [
    CipherSuite::P256ChaCha20Poly1305Sha256,
    CipherSuite::Gost256Gost512KuznyechikMgmStreebog256,
    CipherSuite::Sm2Sm4GcmSm3,
];

/// The key pair of `suite` that `seed` determines, or why there is none; both buffers hold zeros then.
fn seeded(suite: CipherSuite, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Status> {
    let lengths = owner_key_pair_lengths(number(suite)).unwrap();
    let (mut private, mut public) = (vec![BEFORE; lengths.private_key], vec![BEFORE; lengths.public_key]);
    let made = make_owner_key_pair_from_seed(number(suite), seed, &mut private, &mut public);
    if made.is_err() {
        assert!(private.iter().chain(&public).all(|byte| *byte == 0));
    }
    made.map(|()| (private, public))
}

/// A seed of `suite` of the byte `byte`.
fn seed_of(suite: CipherSuite, byte: u8) -> Vec<u8> {
    vec![byte; owner_key_seed_length(number(suite)).unwrap()]
}

/// The seed of `suite` that is the integer 1.
fn seed_of_one(suite: CipherSuite) -> Vec<u8> {
    let mut seed = seed_of(suite, 0);
    *seed.last_mut().unwrap() = ONE;
    seed
}

#[test]
fn a_seed_has_the_length_of_its_suite() {
    for (suite, length) in REGISTERED_SUITES.into_iter().zip(SEED_LENGTHS) {
        if suite_crypto(suite).is_some() {
            assert_eq!(owner_key_seed_length(number(suite)), Ok(length), "{suite:?}");
        }
    }
}

#[test]
fn a_seed_gives_one_key_pair_that_signs() {
    for suite in built() {
        let crypto = suite_crypto(suite).unwrap();
        let seed = seed_of(suite, SEED_BYTE);
        let (private, public) = seeded(suite, &seed).unwrap();
        assert_eq!(private[..FORM_LENGTH], PRIVATE_KEY_FORM.to_be_bytes());
        assert_eq!(private[FORM_LENGTH..HEADER_LENGTH], suite.value().to_be_bytes());
        let signed = signature(suite, &private, &RANDOM, CONTENT).unwrap();
        crypto.verify(Signer::Owner, &public, &[CONTENT], &signed).unwrap();
        // The same seed gives the same key pair, another seed another one.
        assert_eq!(seeded(suite, &seed), Ok((private.clone(), public.clone())));
        let (other_private, other_public) = seeded(suite, &seed_of(suite, OTHER_SEED_BYTE)).unwrap();
        assert!(other_private != private && other_public != public);
        // Every byte of it counts.
        for place in [0, seed.len() - 1] {
            let mut changed = seed.clone();
            changed[place] ^= FLIPPED_BIT;
            assert_ne!(seeded(suite, &changed).unwrap().1, public);
        }
    }
}

#[test]
fn a_seed_is_what_the_signature_of_the_suite_makes_its_key_pair_from() {
    for suite in built() {
        let crypto = suite_crypto(suite).unwrap();
        let signer = library_signer(crypto).unwrap();
        let lengths = crypto.private_lengths().signature(Signer::Owner);
        // A seed with every byte different, so that its order shows.
        let seed: Vec<u8> = (SEED_BYTE..).take(lengths.candidate).collect();
        let mut candidate = seed.clone();
        if suite == CipherSuite::Gost256Gost512KuznyechikMgmStreebog256 {
            // The integer of the seed has its most significant byte first; this suite keeps it the other way.
            candidate.reverse();
        }
        let (mut private, mut public) = (vec![0; lengths.private_key], vec![0; suite.lengths().owner_key]);
        signer.owner_key_pair(&candidate, &mut private, &mut public).unwrap();
        let made = seeded(suite, &seed).unwrap();
        assert_eq!((&made.0[HEADER_LENGTH..], &made.1[..]), (&private[..], &public[..]), "{suite:?}");
    }
}

/// The base point of P-256, uncompressed (FIPS 186-5 refers to SP 800-186, Section 3.2.1.3): the public key
/// of the private key 1.
#[cfg(feature = "suite-0x0001")]
const P256_BASE_POINT: [u8; 65] = [
    0x04, 0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2, 0x77, 0x03,
    0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96, 0x4F, 0xE3, 0x42, 0xE2, 0xFE,
    0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE,
    0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
];

#[cfg(feature = "suite-0x0001")]
#[test]
fn the_seed_one_of_suite_0x0001_gives_the_base_point() {
    let suite = CipherSuite::P256ChaCha20Poly1305Sha256;
    let (private, public) = seeded(suite, &seed_of_one(suite)).unwrap();
    assert_eq!(public, P256_BASE_POINT);
    assert_eq!(private[HEADER_LENGTH..], seed_of_one(suite));
}

/// The x coordinate of the base point of the 512-bit curve of suite 0x0005 (RFC 7836, Appendix A.1): the
/// public key of the private key 1 begins with it, least significant byte first.
#[cfg(feature = "suite-0x0005")]
const GOST_BASE_POINT_X: u8 = 3;

#[cfg(feature = "suite-0x0005")]
#[test]
fn the_seed_one_of_suite_0x0005_gives_the_base_point_and_a_key_kept_the_other_way() {
    let suite = CipherSuite::Gost256Gost512KuznyechikMgmStreebog256;
    let seed = seed_of_one(suite);
    let (private, public) = seeded(suite, &seed).unwrap();
    let (x, _) = public.split_at(seed.len());
    assert_eq!((x[0], x[1..].iter().all(|byte| *byte == 0)), (GOST_BASE_POINT_X, true));
    // The library keeps the integer with its least significant byte first.
    let kept: Vec<u8> = seed.iter().rev().copied().collect();
    assert_eq!(private[HEADER_LENGTH..], kept);
}

#[test]
fn a_seed_outside_the_range_of_private_keys_or_of_another_length_is_refused() {
    for suite in built() {
        let seed = seed_of(suite, SEED_BYTE);
        let longer = [&seed[..], &[SEED_BYTE]].concat();
        for other in [&longer[..], &seed[1..], &seed[..1], &[]] {
            assert_eq!(seeded(suite, other), Err(Status::InvalidArgument), "{suite:?}");
        }
        // Zero and the largest integer are private keys of no curve; any bytes are the seed of the others.
        let has_range = SUITES_WITH_A_RANGE.contains(&suite);
        for byte in [0, u8::MAX] {
            let made = seeded(suite, &seed_of(suite, byte));
            assert_eq!(made.as_ref().err(), has_range.then_some(&Status::InvalidArgument), "{suite:?}");
        }
        assert!(seeded(suite, &seed_of_one(suite)).is_ok());
    }
}

#[test]
fn a_seed_of_a_suite_this_build_does_not_carry_is_refused() {
    let absent = REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_none()).map(number);
    for suite in absent.chain(UNKNOWN_SUITES) {
        let refused = Status::UnsupportedCipherSuite;
        assert_eq!(owner_key_seed_length(suite), Err(refused));
        assert_eq!(make_owner_key_pair_from_seed(suite, &[], &mut [], &mut []), Err(refused));
    }
}

#[test]
fn what_is_drawn_at_once_has_its_place_in_every_suite() {
    for suite in built() {
        let lengths = suite_crypto(suite).unwrap().private_lengths().signature(Signer::Owner);
        assert!(lengths.candidate <= MAX_DRAWN_BYTES && lengths.randomness <= MAX_DRAWN_BYTES);
    }
}
