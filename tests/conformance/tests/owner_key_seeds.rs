// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The owner key pair that a seed determines (api.md 8.1): a group owner who keeps the seed on paper gets the
//! same key pair from it in every version and build of the library. The seeds and their public keys are those of
//! `vectors/crypto/`, the published key pairs of each owner signature algorithm with them.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{approve_first_state, created_group_of, next_group_state, settle_network, state_of};
use cpb_conformance::observe::{require_suites, required, suite_lengths, supported_suites};
use cpb_conformance::vectors::{OwnerKeySeed, owner_key_seeds};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::owner::OwnerKeyPair;
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, World};
use cpb_sys::{cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4f57_4e45_5253_4545;
/// The keys the group owner needs before the first owner key update: the confirming key of epoch 0, the
/// recovery key and the owner key of epoch 0.
const KEYS_OF_A_GROUP: usize = 3;
const TEXT: &str = "api.md 8.1, A.1";

/// `cpb_make_owner_key_pair_from_seed` gives for each seed of the vectors the public key that stands with it,
/// the published key pairs among them, and the same key pair when it is asked again. A seed of another length
/// than `owner_key_seed` of `cpb_get_suite_lengths`, and a private key outside its range, 0 and the order of the
/// curve with them and in suite 0x0006 one below the order, give `CPB_STATUS_INVALID_ARGUMENT`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_seed_determines_its_owner_key_pair() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_key_seeds.rs::a_seed_determines_its_owner_key_pair";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    let world = World::new(SEED);
    for suite in suites {
        let lengths = suite_lengths(suite).ok_or("the library gives no lengths of the suite")?;
        let length = usize::try_from(lengths.owner_key_seed).map_err(|error| error.to_string())?;
        for OwnerKeySeed { description, seed, public_key } in owner_key_seeds(suite)? {
            let (status, pair) = OwnerKeyPair::from_seed(suite, &seed)?;
            let again = OwnerKeyPair::from_seed(suite, &seed)?;
            let same = again == (status, pair.clone());
            let as_long = seed.len() == length;
            let expected_status =
                if public_key.is_some() { cpb_status::CPB_STATUS_OK } else { cpb_status::CPB_STATUS_INVALID_ARGUMENT };
            let its_key = pair.map(|pair| pair.public_key) == public_key;
            let expected = "cpb_make_owner_key_pair_from_seed gives the key pair the seed determines, with the public \
                            key of the vector, and the same one again; a seed whose length is not owner_key_seed of \
                            cpb_get_suite_lengths, or that is outside the range of the private keys of the suite, \
                            gives CPB_STATUS_INVALID_ARGUMENT";
            let observed = format!(
                "{suite:?}, {description}: {} bytes, owner_key_seed {length}; {status:?} for {expected_status:?}; the \
                 public key of the vector {its_key}; the same again {same}",
                seed.len()
            );
            let held = status == expected_status && its_key && same && (as_long || public_key.is_none());
            if record(&world, required(TEST, &[], TEXT, expected), &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group owner whose first keys all come from seeds, each seed of the vectors in the place of each key, creates
/// a group, approves its first group states and updates the owner key: the host takes the signatures of the
/// recovery key proof, the owner key confirmation, the group states and the owner key update made with them.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn keys_from_seeds_sign_for_the_group_owner() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_key_seeds.rs::keys_from_seeds_sign_for_the_group_owner";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut pairs = Vec::new();
        for case in owner_key_seeds(suite)?.into_iter().filter(|case| case.public_key.is_some()) {
            let (status, pair) = OwnerKeyPair::from_seed(suite, &case.seed)?;
            pairs.push((case.description, pair.ok_or_else(|| format!("a seed of the vectors gives {status:?}"))?));
        }
        for first in 0..pairs.len() {
            let chosen: Vec<&(String, OwnerKeyPair)> = pairs.iter().cycle().skip(first).take(KEYS_OF_A_GROUP).collect();
            let [(confirming_name, confirming), (_, recovery), (_, owner_key)] = chosen.as_slice() else {
                return Err(Failure::from("the vectors hold too few seeds"));
            };
            let mut world = World::new(SEED);
            let owner = world.add_owner("group owner", suite);
            let keys = world.owners.get_mut(owner).ok_or("no group owner")?;
            keys.confirming_keys = vec![confirming.clone(), recovery.clone()];
            keys.owner_keys = vec![owner_key.clone()];
            let public = (confirming.public_key.clone(), recovery.public_key.clone());
            let group = created_group_of(&mut world, TEST, DeviceConfig::new(suite), (owner, None), public)?;
            approve_first_state(&mut world, TEST, &group)?;
            next_group_state(&mut world, TEST, &group)?;
            let approved = state_of(&mut world, group.host.device)?;
            update_owner_key(&mut world, TEST, &group)?;
            next_group_state(&mut world, TEST, &group)?;
            settle_network(&mut world, TEST)?;
            let state = state_of(&mut world, group.host.device)?;
            let expected = "the host takes every signature made with keys from seeds: it hosts the group states of \
                            the first epoch approved with them, takes the owner key update and hosts a group state of \
                            the next epoch";
            let observed = format!(
                "{suite:?}, the confirming key from {confirming_name} and the two after it: epoch {}, group state {}; \
                 after the owner key update role {:?}, epoch {}, group state {}",
                approved.epoch, approved.group_state_number, state.role, state.epoch, state.group_state_number
            );
            let held = approved.epoch == 0
                && approved.group_state_number != 0
                && state.role == cpb_role::CPB_ROLE_HOST
                && state.epoch == approved.epoch.saturating_add(1)
                && state.group_state_number != 0;
            let claim = required(TEST, &[], "api.md 8.1, 8.2, 8.3, 8.4; format 6.5, 6.9, 6.10", expected);
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
