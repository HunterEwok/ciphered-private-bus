// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! One store request goes wrong, wherever it comes: a group goes through one act (`cpb_conformance::course`),
//! and the first write or deletion that a device asks for on the way fails, then in another run the second, and
//! so on to the last; and at each of them the device loses its power: before the request is carried out,
//! after, before the core learns of it, or before it while those that wait with it are carried out; or the request
//! fails and the power is lost later, after one more request or when the device asks for none (api.md 5.2); in some
//! runs it fails so and is carried out all the same. Of requests that a device makes at once any may be carried out
//! when the power fails: each choice among them has a run too. Each time the act comes about after it is done again.
//! A device that lost a write and went on may hold other records than its state asks for until it starts again: then
//! every device does, the group is still where the act led, and only then are the records looked at. At rest every
//! device holds those of its state and takes its full load.
//!
//! The tests whose names begin with `long_store_faults_` take every request of the act of one scene each, in one
//! cipher suite, so that they run side by side. The fuzzer takes one in each of its runs, of `INPUTS_OF_A_RUN`
//! inputs, in an act, a suite and a way that the seed of the run says; `CPB_FUZZ_SCHEDULE_SEED` plays the run of
//! one seed. Each names a kind of finding once, with the account of its first run; with `CPB_FUZZ_STORE_FAULT` the
//! test of the scene, which a finding names too, plays the one run that the finding names, and the tests of the
//! other scenes play none.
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
use std::time::Instant;

use cpb_conformance::at_rest::rest;
use cpb_conformance::builds::share_out;
use cpb_conformance::course::{Act, Course, Scene};
use cpb_conformance::found::{Findings, without_history};
use cpb_conformance::full_load::check_full_load;
use cpb_conformance::fuzz;
use cpb_conformance::observe::supported_suites;
use cpb_conformance::schedules::tell_the_run;
use cpb_conformance::tally::{Stage, Tally, Weight};
use cpb_conformance::{Claim, Failure, SUITES, Strength, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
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

/// One act of a new group, with a fault or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Subject {
    suite: cpb_cipher_suite,
    scene: Scene,
    planned: Option<PlannedFault>,
}

/// What separates the parts of the name of a run.
const BETWEEN_PARTS: char = ',';

/// The name of the run, which `CPB_FUZZ_STORE_FAULT` takes.
impl std::fmt::Display for Subject {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "0x{:04X}{BETWEEN_PARTS}{}", self.suite.0, self.scene)?;
        self.planned.map_or(Ok(()), |PlannedFault { request, fault }| {
            write!(formatter, "{BETWEEN_PARTS}{request}{BETWEEN_PARTS}{fault}")
        })
    }
}

impl Subject {
    /// The run of a name.
    fn named(name: &str) -> Option<Self> {
        let mut parts = name.trim().split(BETWEEN_PARTS);
        let (suite, scene) = (parts.next()?, parts.next()?);
        let (request, fault) = (parts.next()?.parse().ok()?, StoreFault::named(parts.next()?)?);
        let suite = SUITES.into_iter().find(|one| format!("0x{:04X}", one.0) == suite)?;
        let scene = Scene::STORING.into_iter().find(|one| one.to_string() == scene)?;
        let subject = Self { suite, scene, planned: Some(PlannedFault { request, fault }) };
        parts.next().is_none().then_some(subject)
    }
}

/// Plays `subject` in `world`, and the rest after it; `steps` tells where in the history the act begins.
fn play_in(
    world: &mut World,
    test: &str,
    subject: Subject,
    steps: &mut Vec<(usize, String)>,
) -> Result<Played, Failure> {
    let Subject { suite, scene, planned } = subject;
    let mut course = Course::begin(world, test, suite, MEMBERS, scene)?;
    steps.push((world.mark(), format!("{:?}, whose store requests are counted from 0", scene.act)));
    world.stores_answered = 0;
    world.asked_at_once.clear();
    world.planned_fault = planned;
    let begun = course.perform(world, test, scene.act)?;
    let (requests, asked_at_once) = (world.stores_answered, world.asked_at_once.clone());
    world.end()?;
    Ok(Played { requests, asked_at_once, met: world.met_fault, begun })
}

/// Plays a scene without a fault, to count its store requests.
fn play(test: &str, (suite, seed): (cpb_cipher_suite, u64), scene: Scene) -> Result<Played, Failure> {
    play_in(&mut World::new(seed), test, Subject { suite, scene, planned: None }, &mut Vec::new())
}

/// What the name of the test of a scene begins with, before the acts of the scene.
const BEFORE_THE_SCENE: &str = "long_store_faults_";

/// The name of the test that takes every store request of `scene`: its acts in order, as in
/// `long_store_faults_owner_key_update_new_host`.
fn test_of(scene: Scene) -> String {
    let mut name = BEFORE_THE_SCENE.to_owned();
    for character in scene.to_string().chars() {
        if character.is_ascii_uppercase() && !name.ends_with('_') {
            name.push('_');
        }
        if character.is_ascii_alphabetic() {
            name.push(character.to_ascii_lowercase());
        }
    }
    name
}

/// Plays `subject` and adds to `findings` what it found, under the name of the run with `prefix` before it and the
/// test that plays it again after it, and with the account of the run if it is the first of its kind.
fn look_at(
    test: &'static str,
    seed: u64,
    subject: Subject,
    prefix: &str,
    findings: &mut Findings,
) -> Result<(), Failure> {
    let again = test_of(subject.scene);
    let name = format!("{prefix}{}={subject} (played again by {again})", fuzz::STORE_FAULT_VARIABLE);
    let (mut world, mut steps) = (World::new(seed), Vec::new());
    let (is_well, observed) = match play_in(&mut world, test, subject, &mut steps) {
        // A run without its fault would show nothing: up to the fault it is the run that counted the requests.
        Ok(Played { requests, met, begun, .. }) => {
            (met.is_some(), format!("{name}: begun {begun} times, {requests} store requests, the fault met {met:?}"))
        }
        Err(failure) => (false, format!("{name}: {}", without_history(&failure))),
    };
    let claim = Claim {
        test,
        requirements: &[],
        section: SECTION,
        expected: "whichever store request fails or costs a device its power, the act comes about after it is done again, \
                   and at rest every device holds the records of its state and takes its full load",
        strength: Strength::Required,
    };
    if record(&world, claim, &observed, is_well)? != Outcome::Failed {
        return Ok(());
    }
    world.leave_out_the_ending();
    let found = observed.strip_prefix(&name).unwrap_or(&observed);
    if findings.add(&subject.scene.to_string(), &name, found) {
        let mut devices = Vec::new();
        for device in 0..world.devices.len() {
            // A device that has no key yet has no name but its position.
            devices.push((device, world.key_reference_of(device).unwrap_or_default()));
        }
        findings.tell_more(&tell_the_run(&mut world, test, &devices, &steps)?);
    }
    Ok(())
}

/// Every store request of the act of one scene goes wrong in every way, one in each run; `test` names the scene.
/// With `CPB_FUZZ_STORE_FAULT` it plays the run of that name alone, if it is one of its scene.
fn every_store_request_goes_wrong_once(test: &'static str) -> Result<(), Failure> {
    let scene = Scene::STORING
        .into_iter()
        .find(|scene| test.rsplit("::").next() == Some(test_of(*scene).as_str()))
        .ok_or_else(|| format!("{test} names no scene"))?;
    let mut findings = Findings::default();
    if let Some(name) = fuzz::store_fault_asked() {
        let asked = Subject::named(&name)
            .ok_or_else(|| format!("{} is {name:?}, which names no run", fuzz::STORE_FAULT_VARIABLE))?;
        if asked.scene == scene {
            look_at(test, SEED, asked, "", &mut findings)?;
        }
        return findings.fail_if_any(test, SEED);
    }
    let suite = life_cycle_suite();
    let Played { requests, asked_at_once, .. } = play(test, (suite, SEED), scene)?;
    let of_one = (0..requests).flat_map(|request| StoreFault::EACH_REQUEST.map(|fault| (request, fault)));
    let of_several = asked_at_once
        .into_iter()
        .flat_map(|(first, waiting)| StoreFault::choices_among(waiting).into_iter().map(move |fault| (first, fault)));
    for (request, fault) in of_one.chain(of_several) {
        let subject = Subject { suite, scene, planned: Some(PlannedFault { request, fault }) };
        look_at(test, SEED, subject, "", &mut findings)?;
    }
    findings.fail_if_any(test, SEED)
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_founding() -> Result<(), Failure> {
    every_store_request_goes_wrong_once("tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_founding")
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_admission() -> Result<(), Failure> {
    every_store_request_goes_wrong_once("tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_admission")
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_next_group_state() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_next_group_state",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_suspension() -> Result<(), Failure> {
    every_store_request_goes_wrong_once("tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_suspension")
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_suspension_end_of_suspension() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_suspension_end_of_suspension",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_new_sessions() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_new_sessions",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_removal() -> Result<(), Failure> {
    every_store_request_goes_wrong_once("tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_removal")
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_owner_key_update() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_owner_key_update",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_new_host() -> Result<(), Failure> {
    every_store_request_goes_wrong_once("tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_new_host")
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_closure() -> Result<(), Failure> {
    every_store_request_goes_wrong_once("tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_closure")
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_owner_key_update_owner_key_update() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_owner_key_update_owner_key_update",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_owner_key_update_new_host() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_owner_key_update_new_host",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_new_host_new_host() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_new_host_new_host",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_new_host_admission() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_new_host_admission",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_owner_key_update_new_host_closure() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_owner_key_update_new_host_closure",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_group_state_not_saved_new_host() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_group_state_not_saved_new_host",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_owner_key_update_not_saved_new_host() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_owner_key_update_not_saved_new_host",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_owner_key_update_owner_key_update_not_saved_new_host() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_owner_key_update_owner_key_update_not_saved_new_host",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_new_host_group_state_not_saved_new_host() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_new_host_group_state_not_saved_new_host",
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_store_faults_new_host_owner_key_update_not_saved_new_host() -> Result<(), Failure> {
    every_store_request_goes_wrong_once(
        "tests/conformance/tests/fuzz_storage_faults.rs::long_store_faults_new_host_owner_key_update_not_saved_new_host",
    )
}

/// The ways in which the request of a run goes wrong.
fn every_way() -> Vec<StoreFault> {
    StoreFault::WAYS.into_iter().chain(StoreFault::CARRIED_OUT).collect()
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
    let ways = every_way();
    let fault = ways.get(fuzz::turn_of(number.saturating_add(rounds), number, scenes, ways.len())).copied()?;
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
    let mut findings = Findings::default();
    for (played, seed) in (1_u64..).zip(seeds) {
        let (suite, scene, fault) =
            subject_of(seed, &suites).ok_or("the library supports no cipher suite (format 4.11)")?;
        let requests = match requests_of.get(&(suite.0, scene)) {
            Some(requests) => *requests,
            None => play(TEST, (suite, SEED), scene)?.requests,
        };
        requests_of.insert((suite.0, scene), requests);
        let request = Random::new(seed).below(requests.max(1));
        let subject = Subject { suite, scene, planned: Some(PlannedFault { request, fault }) };
        look_at(TEST, SEED, subject, &format!("{}={seed}, ", fuzz::SCHEDULE_SEED_VARIABLE), &mut findings)?;
        fuzz::progress(TEST, played.saturating_mul(INPUTS_OF_A_RUN), runs.saturating_mul(INPUTS_OF_A_RUN));
    }
    findings.fail_if_any(TEST, run_seed)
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
    let mut tally = Tally::begin(TEST)?;
    let mut began = Instant::now();
    let mut world = World::new(run_seed);
    share_out(&mut world, suite)?;
    let mut course = Course::begin(&mut world, TEST, suite, MEMBERS_OF_A_LONG_LIFE, Scene::A_NEW_GROUP)?;
    tally.spent(Stage::Beginning, &mut began);
    tally.life_begins(&mut world);
    for cycle in 1..=cycles {
        let lived = live_a_cycle(&mut world, TEST, &mut course, &mut tally);
        tally.life_ends(None, lived.is_err());
        tally.life_goes_on(&world);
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
fn live_a_cycle(world: &mut World, test: &str, course: &mut Course, tally: &mut Tally) -> Result<(), Failure> {
    let mut began = Instant::now();
    for act in Act::CYCLE {
        let leaving = course.group.members.first().map(|member| member.device).filter(|_| act == Act::Removal);
        course.prepare(world, test, act)?;
        if !course.has_what_it_takes(act) {
            continue;
        }
        let before = tally.before(world);
        let performed = course.perform(world, test, act);
        tally.moved((&format!("{act:?}"), Weight::Acts), before, world, |device| course.group.role_of(device));
        performed?;
        if let Some(device) = leaving {
            world.lose_power(device)?;
        }
    }
    tally.spent(Stage::Moves, &mut began);
    rest(world, test, "after a cycle")?;
    check_full_load(world, test)?;
    rest(world, test, "after the full load of a cycle")?;
    tally.spent(Stage::Checks, &mut began);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{PlannedFault, SEED, Scene, Subject, every_way, subject_of, test_of};
    use cpb_conformance::SUITES;

    #[test]
    fn a_run_is_found_by_its_name() {
        const REQUEST: u64 = 24;
        for (scene, fault) in Scene::STORING.into_iter().zip(every_way().into_iter().cycle()) {
            for suite in SUITES {
                let subject = Subject { suite, scene, planned: Some(PlannedFault { request: REQUEST, fault }) };
                assert_eq!(Subject::named(&subject.to_string()), Some(subject), "{subject}");
            }
        }
        let names =
            ["", "0x0001,NewHost", "0x0001,NewHost,x,Fails", "0x0009,NewHost,1,Fails", "0x0001,NewHost,1,Fails,2"];
        assert!(names.into_iter().all(|name| Subject::named(name).is_none()));
    }

    #[test]
    fn every_scene_has_a_test_of_its_name() {
        let tests = include_str!("fuzz_storage_faults.rs");
        for scene in Scene::STORING {
            let begin = format!("\nfn {}() ", test_of(scene));
            assert_eq!(tests.matches(&begin).count(), 1, "{scene}");
        }
        let names: BTreeSet<_> = Scene::STORING.into_iter().map(test_of).collect();
        assert_eq!(names.len(), Scene::STORING.len());
    }

    #[test]
    fn the_runs_in_a_row_meet_every_scene_in_every_suite_and_way() {
        let suites = SUITES.len();
        let all = Scene::STORING.len().saturating_mul(suites).saturating_mul(every_way().len());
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
