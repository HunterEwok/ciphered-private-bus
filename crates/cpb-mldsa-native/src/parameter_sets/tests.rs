// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `parameter_sets`: the published vectors of FIPS 204 run in the crate `cpb`.

use super::*;

/// The header of the library, whose lengths and names the declarations here repeat.
const HEADER: &str = include_str!("../../mldsa-native/mldsa/mldsa_native.h");

const SEED: [u8; SEED_LENGTH] = [7; SEED_LENGTH];
const RANDOMNESS: [u8; RANDOMNESS_LENGTH] = [9; RANDOMNESS_LENGTH];
const REPRESENTATIVE: [u8; REPRESENTATIVE_LENGTH] = [11; REPRESENTATIVE_LENGTH];
const ANOTHER_REPRESENTATIVE: [u8; REPRESENTATIVE_LENGTH] = [12; REPRESENTATIVE_LENGTH];
/// `MLD_ERR_INVALID_SIGNATURE` of the header.
const INVALID_SIGNATURE: c_int = -6;

/// The number that the header gives the name `name`.
fn number_of_header(name: &str) -> usize {
    let mut values = HEADER.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("#define") && words.next() == Some(name)).then(|| words.next()).flatten()
    });
    values.next().unwrap().parse().unwrap()
}

/// The lengths of `P` are those of the header for the parameter set `set`.
fn lengths_are_those_of_the_header<P: ParameterSet>(set: &str) {
    assert_eq!(P::PUBLIC_KEY_LENGTH, number_of_header(&format!("MLDSA{set}_PUBLICKEYBYTES")));
    assert_eq!(P::EMPTY_PRIVATE_KEY.as_ref().len(), number_of_header(&format!("MLDSA{set}_SECRETKEYBYTES")));
    assert_eq!(P::SIGNATURE_LENGTH, number_of_header(&format!("MLDSA{set}_BYTES")));
}

/// A signature verifies with its key, for its representative, and not when either or a byte of it is
/// another.
fn a_signature_verifies_only_as_it_was_made<P: ParameterSet>() {
    let mut private = P::EMPTY_PRIVATE_KEY;
    let mut public = vec![0; P::PUBLIC_KEY_LENGTH];
    P::key_pair(&SEED, &mut private, &mut public).unwrap();
    let mut alone = P::EMPTY_PRIVATE_KEY;
    P::private_key(&SEED, &mut alone).unwrap();
    assert_eq!(private.as_ref(), alone.as_ref());

    let mut signature = vec![0; P::SIGNATURE_LENGTH];
    P::sign(private.as_ref(), &REPRESENTATIVE, &RANDOMNESS, &mut signature).unwrap();
    assert_eq!(P::verify(&public, &REPRESENTATIVE, &signature), Ok(()));
    let invalid = Err(Error::Library(INVALID_SIGNATURE));
    assert_eq!(P::verify(&public, &ANOTHER_REPRESENTATIVE, &signature), invalid);
    let mut changed = signature.clone();
    changed[0] ^= 1;
    assert_eq!(P::verify(&public, &REPRESENTATIVE, &changed), invalid);
}

/// Every slice of another length than the set has is refused before the library is called.
fn other_lengths_are_refused<P: ParameterSet>() {
    let mut private = P::EMPTY_PRIVATE_KEY;
    let mut public = vec![0; P::PUBLIC_KEY_LENGTH];
    let mut signature = vec![0; P::SIGNATURE_LENGTH];
    assert_eq!(P::key_pair(&SEED, &mut private, &mut public[1..]), Err(Error::Length));
    let short_key = P::sign(&private.as_ref()[1..], &REPRESENTATIVE, &RANDOMNESS, &mut signature);
    assert_eq!(short_key, Err(Error::Length));
    let short_signature = P::sign(private.as_ref(), &REPRESENTATIVE, &RANDOMNESS, &mut signature[1..]);
    assert_eq!(short_signature, Err(Error::Length));
    assert_eq!(P::verify(&public[1..], &REPRESENTATIVE, &signature), Err(Error::Length));
    assert_eq!(P::verify(&public, &REPRESENTATIVE, &signature[1..]), Err(Error::Length));
}

#[test]
fn the_lengths_are_those_of_the_header_of_the_library() {
    lengths_are_those_of_the_header::<MlDsa44>("44");
    lengths_are_those_of_the_header::<MlDsa65>("65");
    lengths_are_those_of_the_header::<MlDsa87>("87");
    assert_eq!(number_of_header("MLDSA_SEEDBYTES"), SEED_LENGTH);
    assert_eq!(number_of_header("MLDSA_RNDBYTES"), RANDOMNESS_LENGTH);
    assert_eq!(number_of_header("MLDSA_CRHBYTES"), REPRESENTATIVE_LENGTH);
}

#[test]
fn a_signature_of_every_parameter_set_verifies_only_as_it_was_made() {
    a_signature_verifies_only_as_it_was_made::<MlDsa44>();
    a_signature_verifies_only_as_it_was_made::<MlDsa65>();
    a_signature_verifies_only_as_it_was_made::<MlDsa87>();
}

#[test]
fn slices_of_other_lengths_are_refused_by_every_parameter_set() {
    other_lengths_are_refused::<MlDsa44>();
    other_lengths_are_refused::<MlDsa65>();
    other_lengths_are_refused::<MlDsa87>();
}

#[test]
fn an_error_says_what_it_is() {
    assert_eq!(Error::Library(INVALID_SIGNATURE).to_string(), "mldsa-native returned the code -6");
    assert_eq!(Error::Length.to_string(), "a slice has another length than the parameter set gives");
}
