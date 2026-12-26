// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! One store request goes wrong, wherever it comes: a group goes through one act (`cpb_conformance::course`),
//! and the first write or deletion that a device asks for on the way fails, then in another run the second, and
//! so on to the last; and at each of them the device loses its power: before the request is carried out,
//! after, before the core learns of it, or before it while those that wait with it are carried out; or the request
//! fails and the power is lost later, after one more request or when the device asks for none (api.md 5.2). Of
//! requests that a device makes at once any may be carried out when the power fails: each choice among them has a
//! run too. Each time the act comes about after it is done again. A device that lost a write and went on may hold
//! other records than its state asks for until it starts again: then every device does, the group is still where
//! the act led, and only then are the records looked at. At rest every device holds those of its state and takes
//! its full load.
//!
//! `long_every_store_request_goes_wrong_once` takes every request of every act in one cipher suite. The fuzzer
//! takes one in each of its runs, of `INPUTS_OF_A_RUN` inputs, in an act, a suite and a way that the seed of the
//! run says; `CPB_FUZZ_SCHEDULE_SEED` plays the run of one seed.
//!
//! `fuzz_one_group_lives_on` keeps one group for the whole run: as many cycles of acts as `CPB_FUZZ_INPUTS` has
//! `INPUTS_OF_A_CYCLE`, with admissions, removals, new hosts and owner keys, and a rest after each cycle.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeMap;

use cpb_conformance::at_rest::rest;
use cpb_conformance::course::{Act, Course, Scene};
use cpb_conformance::full_load::check_full_load;
use cpb_conformance::fuzz;
use cpb_conformance::observe::supported_suites;
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, life_cycle_suite, record};
use cpb_simulator::world::{MetFault, PlannedFault, StoreFault};
use cpb_simulator::{Random, World};
use cpb_sys::cpb_cipher_suite;

const SECTION: &str = "api.md 5.2; format C.1, C.3; goals 3, 4";
/// The seed of the runs with a fault, unless `CPB_FUZZ_SEED` gives another; each run mixes in its number.
const SEED: u64 = 0x4641_554C_5400;
/// The seed of the long life, unless `CPB_FUZZ_SEED` gives another.
const SEED_OF_A_LONG_LIFE: u64 = 0x4C4F_4E47_4C49;
/// Group members besides the host when an act begins.
const MEMBERS: usize = 2;
/// The same in the long life, in which one is removed in each cycle.
const MEMBERS_OF_A_LONG_LIFE: usize = 3;
/// How many inputs of a run of the fuzzer one act with a fault stands for.
const INPUTS_OF_A_RUN: u64 = 25;
/// How many inputs one cycle of the long life stands for.
const INPUTS_OF_A_CYCLE: u64 = 100;
/// What one act gave.
#[derive(Clone, Debug)]
struct Played {
    /// How many store requests it took.
    requests: u64,
    /// The number of the first of those a device made at once, and how many they were.
    asked_at_once: Vec<(u64, usize)>,
    /// The one that went wrong.
    met: Option<MetFault>,
    /// How often the act was begun.
    begun: usize,
}

/// One act of a new group, with the fault `planned` or none, and the rest after it.
fn play(
    test: &str,
    (suite, seed): (cpb_cipher_suite, u64),
    scene: Scene,
    planned: Option<PlannedFault>,
) -> Result<Played, Failure> {
    let mut world = World::new(seed);
    let mut course = Course::begin(&mut world, test, suite, MEMBERS, scene)?;
    world.stores_answered = 0;
    world.asked_at_once.clear();
    world.planned_fault = planned;
    let begun = course.perform(&mut world, test, scene.act)?;
    let (requests, asked_at_once) = (world.stores_answered, world.asked_at_once.clone());
    world.end()?;
    Ok(Played { requests, asked_at_once, met: world.met_fault, begun })
}

/// Plays `scene` with the fault `planned`; gives what it found.
fn found_with(
    test: &'static str,
    (suite, seed): (cpb_cipher_suite, u64),
    scene: Scene,
    planned: PlannedFault,
) -> Result<Option<String>, Failure> {
    let name = format!("suite 0x{:04X}, {scene:?}, store request {}, {:?}", suite.0, planned.request, planned.fault);
    let (is_well, observed) = match play(test, (suite, seed), scene, Some(planned)) {
        // A run without its fault would show nothing: up to the fault it is the run that counted the requests.
        Ok(Played { requests, met, begun, .. }) => {
            (met.is_some(), format!("{name}: begun {begun} times, {requests} store requests, the fault met {met:?}"))
        }
        Err(failure) => (false, format!("{name}: {failure:?}")),
    };
    let claim = Claim {
        test,
        requirements: &[],
        section: SECTION,
        expected: "whichever store request fails or costs a device its power, the act comes about after it is done again, \
                   and at rest every device holds the records of its state and takes its full load",
        strength: Strength::Required,
    };
    record(&World::new(seed), claim, &observed, is_well)?;
    Ok((!is_well).then_some(observed))
}

/// Every store request of every act goes wrong in every way, one in each run.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_every_store_request_goes_wrong_once() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_storage_faults.rs::long_every_store_request_goes_wrong_once";
    let suite = life_cycle_suite();
    let mut failed = Vec::new();
    for scene in Scene::STORING {
        let Played { requests, asked_at_once, .. } = play(TEST, (suite, SEED), scene, None)?;
        let of_one = (0..requests).flat_map(|request| StoreFault::EACH_REQUEST.map(|fault| (request, fault)));
        let of_several = asked_at_once.into_iter().flat_map(|(first, waiting)| {
            StoreFault::choices_among(waiting).into_iter().map(move |fault| (first, fault))
        });
        for (request, fault) in of_one.chain(of_several) {
            failed.extend(found_with(TEST, (suite, SEED), scene, PlannedFault { request, fault })?);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What the run with the seed `seed` is about: the scenes one after another, each time around in the next suite of
/// `suites` and in the next way to go wrong.
fn subject_of(seed: u64, suites: &[cpb_cipher_suite]) -> Option<(cpb_cipher_suite, Scene, StoreFault)> {
    let number = SEED ^ seed;
    let scenes = u64::try_from(Scene::STORING.len()).unwrap_or(u64::MAX);
    let suite = suites.get(fuzz::turn_of(0, number, scenes, suites.len())).copied()?;
    let scene = Scene::STORING.get(fuzz::turn_of(number, 0, scenes, Scene::STORING.len())).copied()?;
    let in_every_suite = scenes.saturating_mul(u64::try_from(suites.len()).unwrap_or(u64::MAX));
    let rounds = number.checked_div(in_every_suite).unwrap_or(0);
    let fault = StoreFault::WAYS
        .get(fuzz::turn_of(number.saturating_add(rounds), number, scenes, StoreFault::WAYS.len()))
        .copied()?;
    Some((suite, scene, fault))
}

/// One store request, chosen by chance among those that the act takes, goes wrong.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_one_store_request_goes_wrong() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_storage_faults.rs::fuzz_one_store_request_goes_wrong";
    let suites = supported_suites();
    let run_seed = fuzz::run_seed(SEED)?;
    let runs = fuzz::inputs().div_ceil(INPUTS_OF_A_RUN).max(1);
    let seeds = match fuzz::schedule_seed_asked()? {
        Some(asked) => vec![asked],
        None => (0..runs).map(|run| run_seed ^ run).collect(),
    };
    let mut requests_of: BTreeMap<(u32, Scene), u64> = BTreeMap::new();
    let mut failed = Vec::new();
    for (played, seed) in (1_u64..).zip(seeds) {
        let (suite, scene, fault) =
            subject_of(seed, &suites).ok_or("the library supports no cipher suite (format 4.11)")?;
        let requests = match requests_of.get(&(suite.0, scene)) {
            Some(requests) => *requests,
            None => play(TEST, (suite, SEED), scene, None)?.requests,
        };
        requests_of.insert((suite.0, scene), requests);
        let request = Random::new(seed).below(requests.max(1));
        let found = found_with(TEST, (suite, SEED), scene, PlannedFault { request, fault })?;
        failed.extend(found.map(|found| format!("{}={seed}: {found}", fuzz::SCHEDULE_SEED_VARIABLE)));
        fuzz::progress(TEST, played.saturating_mul(INPUTS_OF_A_RUN), runs.saturating_mul(INPUTS_OF_A_RUN));
    }
    fail_if_any(TEST, run_seed, &failed)
}

/// One group lives through cycle after cycle, and nothing that a cycle leaves behind keeps the next from
/// coming about: after each the devices hold the records of their states and take their full load.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_one_group_lives_on() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_storage_faults.rs::fuzz_one_group_lives_on";
    let suites = supported_suites();
    let run_seed = fuzz::run_seed(SEED_OF_A_LONG_LIFE)?;
    let turn = fuzz::turn_of(SEED_OF_A_LONG_LIFE ^ run_seed, 0, 1, suites.len());
    let suite = suites.get(turn).copied().ok_or("the library supports no cipher suite (format 4.11)")?;
    let cycles = fuzz::inputs().div_ceil(INPUTS_OF_A_CYCLE).max(1);
    let mut world = World::new(run_seed);
    let mut course = Course::begin(&mut world, TEST, suite, MEMBERS_OF_A_LONG_LIFE, Scene::A_NEW_GROUP)?;
    for cycle in 1..=cycles {
        let lived = live_a_cycle(&mut world, TEST, &mut course);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: SECTION,
            expected: "a group goes on through admissions, removals, new hosts, owner keys and sessions; after each \
                       cycle every device holds the records of its state and takes its full load",
            strength: Strength::Required,
        };
        let is_well = lived.is_ok();
        let observed = format!("suite 0x{:04X}, cycle {cycle} of {cycles}: {lived:?}", suite.0);
        record(&world, claim, &observed, is_well)?;
        if !is_well {
            return fail_if_any(TEST, run_seed, &[observed]);
        }
        fuzz::progress(TEST, cycle.saturating_mul(INPUTS_OF_A_CYCLE), cycles.saturating_mul(INPUTS_OF_A_CYCLE));
    }
    Ok(())
}

/// The acts of a cycle, and the rest after them. A removed device is taken away.
fn live_a_cycle(world: &mut World, test: &str, course: &mut Course) -> Result<(), Failure> {
    for act in Act::CYCLE {
        let leaving = course.group.members.first().map(|member| member.device).filter(|_| act == Act::Removal);
        course.prepare(world, test, act)?;
        course.perform(world, test, act)?;
        if let Some(device) = leaving {
            world.lose_power(device)?;
        }
    }
    rest(world, test, "after a cycle")?;
    check_full_load(world, test)?;
    rest(world, test, "after the full load of a cycle")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{SEED, Scene, StoreFault, subject_of};
    use cpb_conformance::SUITES;

    #[test]
    fn the_runs_in_a_row_meet_every_scene_in_every_suite_and_way() {
        let suites = SUITES.len();
        let all = Scene::STORING.len().saturating_mul(suites).saturating_mul(StoreFault::WAYS.len());
        let runs = u64::try_from(all).unwrap_or_default();
        let subjects = |runs: u64| -> BTreeSet<_> {
            let of = |run| subject_of(SEED ^ run, &SUITES);
            (0..runs).filter_map(of).map(|(suite, scene, fault)| (suite.0, scene, fault)).collect()
        };
        let one_of_each = u64::try_from(Scene::STORING.len()).unwrap_or_default();
        let scenes: BTreeSet<_> = subjects(one_of_each).into_iter().map(|(_, scene, _)| scene).collect();
        assert_eq!(scenes.len(), Scene::STORING.len());
        assert_eq!(subjects(runs).len(), all);
        assert_eq!(subject_of(SEED, &[]), None);
    }
}
