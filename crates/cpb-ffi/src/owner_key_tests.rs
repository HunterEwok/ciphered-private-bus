// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions for owner keys kept as bytes, called as a C program calls them.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

#[cfg(feature = "key-in-library")]
use core::ptr::{null, null_mut};

use cpb::codec::{CipherSuite, REGISTERED_SUITES};
#[cfg(feature = "key-in-library")]
use cpb::crypto::Signer;
use cpb::crypto::suite_crypto;
use cpb::status::Status;

use crate::owner_key_api::{cpb_make_owner_key_pair, cpb_make_owner_key_pair_from_seed, cpb_sign_with_owner_key};
use crate::{SuiteLengths, cpb_get_suite_lengths};

/// `CPB_MIN_ENTROPY_LENGTH`.
const ENTROPY_LENGTH: usize = cpb::device::random::MIN_ENTROPY_LENGTH;
/// The random bytes of these tests.
const RANDOM: [u8; ENTROPY_LENGTH] = [0x5A; ENTROPY_LENGTH];
/// Content to sign.
const CONTENT: &[u8] = b"the content of a request";
/// More bytes than any key or signature of the suites has.
const ROOM: usize = 20_000;
/// A length no call writes.
const UNWRITTEN: usize = usize::MAX;
/// The byte of a seed that is a private key in every suite, and that of another one.
const SEED_BYTE: u8 = 0x21;
#[cfg(feature = "key-in-library")]
const OTHER_SEED_BYTE: u8 = 0x22;
/// A cipher suite no text defines.
#[cfg(feature = "key-in-library")]
const UNKNOWN_SUITE: u32 = 0xFFFF;

/// The first suite of this build.
fn suite() -> CipherSuite {
    REGISTERED_SUITES.into_iter().find(|suite| suite_crypto(*suite).is_some()).unwrap()
}

/// The number of [`suite`] as the interface gives it.
fn number() -> u32 {
    u32::from(suite().value())
}

/// What a call that fills one or two buffers gave: its status and the bytes, of the lengths it wrote.
#[derive(Debug, PartialEq, Eq)]
struct Filled {
    status: Status,
    lengths: [usize; 2],
    first: Vec<u8>,
    second: Vec<u8>,
}

/// A function of the header that makes a key pair from bytes: random ones, or a seed.
type Maker = unsafe extern "C" fn(u32, *const u8, usize, *mut u8, usize, *mut usize, *mut u8, usize, *mut usize) -> u32;

/// Makes a key pair from `random` with buffers of the two capacities.
fn make(suite: u32, random: &[u8], capacities: [usize; 2]) -> Filled {
    make_with(cpb_make_owner_key_pair, suite, random, capacities)
}

/// Makes the key pair of `seed` with buffers of the two capacities.
fn make_from_seed(suite: u32, seed: &[u8], capacities: [usize; 2]) -> Filled {
    make_with(cpb_make_owner_key_pair_from_seed, suite, seed, capacities)
}

/// The seed of the first suite of this build whose bytes are all `byte`, of the length the library gives.
fn seed_of(byte: u8) -> Vec<u8> {
    let mut lengths =
        SuiteLengths { struct_size: u32::try_from(size_of::<SuiteLengths>()).unwrap(), ..Default::default() };
    // SAFETY: a structure of the test of the size it states.
    let status = unsafe { cpb_get_suite_lengths(number(), &raw mut lengths) };
    assert_eq!(status, Status::Ok.value());
    vec![byte; usize::try_from(lengths.owner_key_seed).unwrap()]
}

/// Makes a key pair with `maker` from `random` with buffers of the two capacities.
fn make_with(maker: Maker, suite: u32, random: &[u8], capacities: [usize; 2]) -> Filled {
    let (mut first, mut second) = (vec![0; capacities[0]], vec![0; capacities[1]]);
    let mut lengths = [UNWRITTEN; 2];
    let [first_length, second_length] = &mut lengths;
    // SAFETY: every pointer is of memory of the test, as long as the lengths beside it say.
    let status = unsafe {
        maker(
            suite,
            random.as_ptr(),
            random.len(),
            first.as_mut_ptr(),
            first.len(),
            first_length,
            second.as_mut_ptr(),
            second.len(),
            second_length,
        )
    };
    Filled { status: Status::from_value(status).unwrap(), lengths, first, second }
}

/// Signs [`CONTENT`] with `private` and `random` into a buffer of `capacity` bytes.
fn sign(suite: u32, private: &[u8], random: &[u8], capacity: usize) -> (Status, usize, Vec<u8>) {
    let mut signature = vec![0; capacity];
    let mut length = UNWRITTEN;
    // SAFETY: every pointer is of memory of the test, as long as the lengths beside it say.
    let status = unsafe {
        cpb_sign_with_owner_key(
            suite,
            private.as_ptr(),
            private.len(),
            random.as_ptr(),
            random.len(),
            CONTENT.as_ptr(),
            CONTENT.len(),
            signature.as_mut_ptr(),
            signature.len(),
            &raw mut length,
        )
    };
    (Status::from_value(status).unwrap(), length, signature)
}

#[cfg(not(feature = "key-in-library"))]
#[test]
fn a_build_without_keys_in_the_library_carries_neither_function() {
    let made = make(number(), &RANDOM, [ROOM; 2]);
    assert_eq!((made.status, made.lengths), (Status::NotBuilt, [UNWRITTEN; 2]));
    let (status, length, _) = sign(number(), &RANDOM, &RANDOM, ROOM);
    assert_eq!((status, length), (Status::NotBuilt, UNWRITTEN));
    let seeded = make_from_seed(number(), &seed_of(SEED_BYTE), [ROOM; 2]);
    assert_eq!((seeded.status, seeded.lengths), (Status::NotBuilt, [UNWRITTEN; 2]));
}

#[cfg(feature = "key-in-library")]
#[test]
fn a_seed_gives_one_key_pair_that_signs_and_another_length_gives_none() {
    let seed = seed_of(SEED_BYTE);
    let made = make_from_seed(number(), &seed, [ROOM; 2]);
    assert_eq!(made.status, Status::Ok);
    let [private_length, public_length] = made.lengths;
    // The lengths are those of a key pair made from random bytes.
    assert_eq!(made.lengths, make(number(), &RANDOM, [ROOM; 2]).lengths);
    assert!(made.first[private_length..].iter().chain(&made.second[public_length..]).all(|byte| *byte == 0));
    let (status, length, signature) = sign(number(), &made.first[..private_length], &RANDOM, ROOM);
    assert_eq!(status, Status::Ok);
    let crypto = suite_crypto(suite()).unwrap();
    crypto.verify(Signer::Owner, &made.second[..public_length], &[CONTENT], &signature[..length]).unwrap();
    // The same seed gives the same key pair, another seed another one.
    assert_eq!(make_from_seed(number(), &seed, [ROOM; 2]), made);
    assert_ne!(make_from_seed(number(), &seed_of(OTHER_SEED_BYTE), [ROOM; 2]).second, made.second);
    // A seed of another length is refused, and nothing of a key is left.
    let longer = [&seed[..], &[SEED_BYTE]].concat();
    for other in [&longer[..], &seed[1..], &[]] {
        let refused = make_from_seed(number(), other, [ROOM; 2]);
        assert_eq!((refused.status, refused.lengths), (Status::InvalidArgument, made.lengths));
        assert!(refused.first.iter().chain(&refused.second).all(|byte| *byte == 0));
    }
    for capacities in [[private_length - 1, public_length], [private_length, public_length - 1], [0; 2]] {
        let small = make_from_seed(number(), &seed, capacities);
        assert_eq!((small.status, small.lengths), (Status::BufferTooSmall, made.lengths));
        assert!(small.first.iter().chain(&small.second).all(|byte| *byte == 0));
    }
    let unknown = make_from_seed(UNKNOWN_SUITE, &seed, [ROOM; 2]);
    assert_eq!((unknown.status, unknown.lengths), (Status::UnsupportedCipherSuite, [UNWRITTEN; 2]));
}

#[cfg(feature = "key-in-library")]
#[test]
fn a_seed_and_its_buffers_given_as_null_pointers_are_refused() {
    let invalid = Status::InvalidArgument.value();
    let seed = seed_of(SEED_BYTE);
    let mut bytes = vec![0; ROOM];
    let mut other = vec![0; ROOM];
    let (bytes, other) = (bytes.as_mut_ptr(), other.as_mut_ptr());
    let (mut length, mut other_length) = (UNWRITTEN, UNWRITTEN);
    let (length, other_length) = (&raw mut length, &raw mut other_length);
    let make = |given, private, private_length, public, public_length| {
        // SAFETY: every pointer is null or of memory of the test, as long as its length says.
        unsafe {
            cpb_make_owner_key_pair_from_seed(
                number(),
                given,
                seed.len(),
                private,
                ROOM,
                private_length,
                public,
                ROOM,
                public_length,
            )
        }
    };
    assert_eq!(make(null(), bytes, length, other, other_length), invalid);
    assert_eq!(make(seed.as_ptr(), null_mut(), length, other, other_length), invalid);
    assert_eq!(make(seed.as_ptr(), bytes, null_mut(), other, other_length), invalid);
    assert_eq!(make(seed.as_ptr(), bytes, length, null_mut(), other_length), invalid);
    assert_eq!(make(seed.as_ptr(), bytes, length, other, null_mut()), invalid);
    // SAFETY: the memory of the test, which no call wrote.
    assert_eq!(unsafe { (length.read(), other_length.read()) }, (UNWRITTEN, UNWRITTEN));
}

#[cfg(feature = "key-in-library")]
#[test]
fn a_key_pair_signs_and_the_lengths_are_given() {
    let made = make(number(), &RANDOM, [ROOM; 2]);
    assert_eq!(made.status, Status::Ok);
    let [private_length, public_length] = made.lengths;
    assert_eq!(public_length, suite().lengths().owner_key);
    // Nothing is written past the lengths given.
    assert!(made.first[private_length..].iter().chain(&made.second[public_length..]).all(|byte| *byte == 0));
    let private = &made.first[..private_length];
    let (status, length, signature) = sign(number(), private, &RANDOM, ROOM);
    assert_eq!((status, length), (Status::Ok, suite().lengths().owner_signature));
    let crypto = suite_crypto(suite()).unwrap();
    crypto.verify(Signer::Owner, &made.second[..public_length], &[CONTENT], &signature[..length]).unwrap();
    assert_eq!(sign(number(), &private[1..], &RANDOM, ROOM).0, Status::InvalidArgument);
}

#[cfg(feature = "key-in-library")]
#[test]
fn a_buffer_too_small_gives_the_lengths_needed_and_no_key() {
    let whole = make(number(), &RANDOM, [ROOM; 2]);
    let [private_length, public_length] = whole.lengths;
    for capacities in [[private_length - 1, public_length], [private_length, public_length - 1], [0; 2]] {
        let made = make(number(), &RANDOM, capacities);
        assert_eq!((made.status, made.lengths), (Status::BufferTooSmall, whole.lengths));
        assert!(made.first.iter().chain(&made.second).all(|byte| *byte == 0));
    }
    let exact = make(number(), &RANDOM, whole.lengths);
    assert_eq!(exact.status, Status::Ok);
    let needed = suite().lengths().owner_signature;
    let (status, length, signature) = sign(number(), &exact.first, &RANDOM, needed - 1);
    assert_eq!((status, length), (Status::BufferTooSmall, needed));
    assert!(signature.iter().all(|byte| *byte == 0));
}

#[cfg(feature = "key-in-library")]
#[test]
fn few_random_bytes_and_an_unknown_suite_are_refused() {
    let few = &RANDOM[1..];
    assert_eq!(make(number(), few, [ROOM; 2]).status, Status::NeedsEntropy);
    let private = make(number(), &RANDOM, [ROOM; 2]);
    let private = &private.first[..private.lengths[0]];
    assert_eq!(sign(number(), private, few, ROOM).0, Status::NeedsEntropy);
    let refused = make(UNKNOWN_SUITE, &RANDOM, [ROOM; 2]);
    assert_eq!((refused.status, refused.lengths), (Status::UnsupportedCipherSuite, [UNWRITTEN; 2]));
    assert_eq!(sign(UNKNOWN_SUITE, private, &RANDOM, ROOM).0, Status::UnsupportedCipherSuite);
}

#[cfg(feature = "key-in-library")]
#[test]
fn null_pointers_are_refused() {
    let invalid = Status::InvalidArgument.value();
    let mut bytes = vec![0; ROOM];
    let mut other = vec![0; ROOM];
    let (bytes, other) = (bytes.as_mut_ptr(), other.as_mut_ptr());
    let (mut length, mut other_length) = (UNWRITTEN, UNWRITTEN);
    let (length, other_length) = (&raw mut length, &raw mut other_length);
    let random = RANDOM.as_ptr();
    let make = |random, private, private_length, public, public_length| {
        // SAFETY: every pointer is null or of memory of the test, as long as its length says.
        unsafe {
            cpb_make_owner_key_pair(
                number(),
                random,
                ENTROPY_LENGTH,
                private,
                ROOM,
                private_length,
                public,
                ROOM,
                public_length,
            )
        }
    };
    assert_eq!(make(null(), bytes, length, other, other_length), invalid);
    assert_eq!(make(random, null_mut(), length, other, other_length), invalid);
    assert_eq!(make(random, bytes, null_mut(), other, other_length), invalid);
    assert_eq!(make(random, bytes, length, null_mut(), other_length), invalid);
    assert_eq!(make(random, bytes, length, other, null_mut()), invalid);
    let sign = |private, random, content, signature, signature_length| {
        // SAFETY: every pointer is null or of memory of the test, as long as its length says.
        unsafe {
            cpb_sign_with_owner_key(
                number(),
                private,
                ENTROPY_LENGTH,
                random,
                ENTROPY_LENGTH,
                content,
                ENTROPY_LENGTH,
                signature,
                ROOM,
                signature_length,
            )
        }
    };
    assert_eq!(sign(null(), random, random, bytes, length), invalid);
    assert_eq!(sign(random, null(), random, bytes, length), invalid);
    assert_eq!(sign(random, random, null(), bytes, length), invalid);
    assert_eq!(sign(random, random, random, null_mut(), length), invalid);
    assert_eq!(sign(random, random, random, bytes, null_mut()), invalid);
    // SAFETY: the memory of the test, which no call wrote.
    assert_eq!(unsafe { (length.read(), other_length.read()) }, (UNWRITTEN, UNWRITTEN));
}
