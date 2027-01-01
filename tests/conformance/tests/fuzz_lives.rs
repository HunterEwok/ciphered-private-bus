// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A fuzzer of the lives of a group among the devices of an attacker (`cpb_conformance::lives`): a group of
//! three core group members and two captured ones, whose host is a core device or a captured one, goes through
//! random steps chosen by the seed of its life. The group owner admits and removes devices, moves the host and
//! updates the owner key; a captured host revokes keys and takes the revocations back; the attacker repeats
//! earlier messages, cuts devices off and copies one. A life takes about half of the kinds of moves, so that
//! one kind does not always undo what another began, and at least one of the moves of several steps
//! (`Move::STORIES`), which it takes more often than any other: in each a device has to refuse, or to take, a
//! message because of what came before it. Before it the group owner moves the host to a device of the kind the
//! story needs.
//!
//! The oracle (`cpb_conformance::oracle`) checks after every step what the bus model forbids, that no packet is
//! taken twice, that a certificate comes from the host it names, that a device beside its copy stops, and that
//! a packet a device has to take is taken; every call returns a status the text gives it. In the end the network
//! loses nothing: in most lives every core group member works again, and in the others the group owner closes the
//! group and they stop.
//!
//! A run gives `CPB_FUZZ_INPUTS` steps, 200 unless set, in lives of `STEPS_OF_A_LIFE`; the lives go to the cipher
//! suites of the library in turns, and the seed of a life says its suite and its story. With `CPB_FUZZ_SCHEDULE_SEED` set to the
//! seed of a result line it plays that life alone, and a life that fails then adds the account of its run
//! (`cpb_conformance::account`).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeMap;
use std::time::Instant;

use cpb_conformance::builds::share_out;
use cpb_conformance::fuzz::{self, Watchdog};
use cpb_conformance::lives::{
    CAPTURED_MEMBERS, CORE_MEMBERS, Life, Move, faults_of_a_life, moves_of_a_life, next_move, unlawful_calls,
};
use cpb_conformance::observe::supported_suites;
use cpb_conformance::schedules::tell_the_run;
use cpb_conformance::tally::{Stage, Tally};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::{Random, World};
use cpb_sys::cpb_cipher_suite;

const TEST: &str = "tests/conformance/tests/fuzz_lives.rs::fuzz_lives_of_a_group";
const SECTION: &str = "models/bus/bus.pyv; format 12; api.md 9.1";
/// The seed of every run in this file, unless `CPB_FUZZ_SEED` gives another; each life mixes in its number.
const SEED: u64 = 0x4C49_5645_5300;
/// Steps of one life.
const STEPS_OF_A_LIFE: u64 = 100;
/// This many lives in a row are of one cipher suite: a short run stays in the first.
const LIVES_OF_A_SUITE: u64 = 2;
/// The time limit of a step counts this many signatures of the group owner: moving the host makes up to six, and
/// a step may bring the network to rest.
const OWNER_SIGNATURES_OF_A_STEP: u32 = 12;
/// One life in this many ends with the closure of the group.
const CLOSED_ONE_IN: u64 = 4;
/// A run of at least this many lives in which no device had to take a packet fails: it would show nothing about
/// lost packets.
const LIVES_THAT_OWE_A_PACKET: usize = 12;
/// In as many lives that all ended well each story came to its last step at least once.
const LIVES_THAT_END_THEIR_STORIES: usize = 32;

/// How a life went: how often each situation came about, how many packets devices had to take, and which
/// condition kept the others from being owed.
#[derive(Debug, Default)]
struct Account {
    met: BTreeMap<&'static str, usize>,
    owed: usize,
    not_owed: BTreeMap<&'static str, usize>,
}

impl Account {
    fn of(world: &World, life: &Life) -> Self {
        let observer = world.observer.as_ref();
        Self {
            met: life.met().clone(),
            owed: observer.map_or(0, |observer| observer.packets_owed()),
            not_owed: observer.map(|observer| observer.packets_not_owed()).unwrap_or_default(),
        }
    }

    fn add(&mut self, other: Self) {
        self.owed = self.owed.saturating_add(other.owed);
        for (sum, counts) in [(&mut self.met, other.met), (&mut self.not_owed, other.not_owed)] {
            for (name, count) in counts {
                let of_all = sum.entry(name).or_default();
                *of_all = of_all.saturating_add(count);
            }
        }
    }
}

/// The cipher suite of the life with the seed `seed`: the seed alone says it.
fn suite_of(seed: u64, suites: &[cpb_cipher_suite]) -> Option<cpb_cipher_suite> {
    suites.get(fuzz::turn_of(0, SEED ^ seed, LIVES_OF_A_SUITE, suites.len())).copied()
}

/// The story (`Move::STORIES`) that the life with the seed `seed` has for certain: one after another, so that the
/// lives of every one of the `suites` cipher suites meet every story (`fuzz::story_at`).
fn story_of(seed: u64, suites: usize) -> Option<Move> {
    let lives_of_a_round = LIVES_OF_A_SUITE.saturating_mul(u64::try_from(suites).unwrap_or(1));
    Move::STORIES.get(fuzz::story_at(SEED ^ seed, lives_of_a_round, Move::STORIES.len())?).copied()
}

/// Records a finding of a life; gives it.
fn found(world: &World, observed: String) -> Result<String, Failure> {
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: SECTION,
        expected: "a step of a life keeps the rules of the interface and the properties of the bus, and at its end the \
                   group works again or is closed; a life that breaks one ends there and the next begins",
        strength: Strength::Required,
    };
    record(world, claim, &observed, false)?;
    Ok(observed)
}

/// Plays the life of `seed`, the one numbered `played` of the run; gives its findings and its account.
fn play(
    (watchdog, tally): (&Watchdog, &mut Tally),
    (seed, suite, story): (u64, cpb_cipher_suite, Move),
    (played, lives): (u64, u64),
    is_told: bool,
) -> Result<(Vec<String>, Account), Failure> {
    let mut began = Instant::now();
    let mut failed = Vec::new();
    let mut world = World::new(seed);
    share_out(&mut world, suite)?;
    let mut random = Random::new(seed);
    let has_a_captured_host = story.needs_a_captured_host().unwrap_or(random.chance(1, 2));
    let is_closed = random.chance(1, CLOSED_ONE_IN);
    let moves = moves_of_a_life(&mut random, story);
    let name = format!(
        "{}={seed}: life in suite 0x{:04X} with a {} host and the moves {moves:?}",
        fuzz::SCHEDULE_SEED_VARIABLE,
        suite.0,
        if has_a_captured_host { "captured" } else { "core" }
    );
    let mut life = Life::begin(&mut world, TEST, suite, has_a_captured_host, (CORE_MEMBERS, CAPTURED_MEMBERS))?;
    world.faults = faults_of_a_life(&mut random);
    tally.life_begins(&mut world);
    tally.spent(Stage::Beginning, &mut began);
    let mark = world.mark();
    let mut steps = Vec::new();
    for round in 0..STEPS_OF_A_LIFE {
        let next = next_move(&mut random, &moves, story);
        let label = format!("{name}, step {round} ({next:?})");
        steps.push((world.mark(), label.clone()));
        watchdog.begin(watchdog.too_long(TEST, SECTION, seed, &label));
        let before = tally.before(&world);
        life.storage.step = steps.len();
        let outcome = life.take(&mut world, TEST, &mut random, next);
        watchdog.end();
        tally.moved((&format!("{next:?}"), next.weight()), before, &world, |device| life.role_of(device));
        tally.names(life.named_keys());
        let given = played.saturating_mul(STEPS_OF_A_LIFE).saturating_add(round).saturating_add(1);
        fuzz::progress(TEST, given, lives.saturating_mul(STEPS_OF_A_LIFE));
        if let Err(failure) = outcome {
            failed.push(found(&world, format!("{label}: {failure:?}"))?);
            break;
        }
    }
    tally.spent(Stage::Moves, &mut began);
    if failed.is_empty() {
        steps.push((world.mark(), format!("{name}, after its steps")));
        let ended = if is_closed { life.closes(&mut world, TEST) } else { life.works_again(&mut world, TEST) };
        if let Err(failure) = ended {
            failed.push(found(&world, format!("{name}, after its steps: {failure:?}"))?);
        }
    }
    tally.spent(Stage::End, &mut began);
    let calls = unlawful_calls(&world, mark, life.admits());
    let account = Account::of(&world, &life);
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: SECTION,
        expected: "every call returns a status the text gives it in a running group, and CPB_STATUS_STOPPED only on a \
                   device that has stopped",
        strength: Strength::Required,
    };
    let observed = format!("{name}: {account:?}; calls that returned another status: {calls:?}");
    record(&world, claim, &observed, calls.is_empty())?;
    if !calls.is_empty() {
        failed.push(observed);
    }
    if failed.is_empty() {
        steps.push((world.mark(), format!("{name}, at rest")));
        if let Err(failure) = world.end() {
            failed.push(format!("{name}, at rest: {failure}"));
        }
    }
    tally.spent(Stage::Checks, &mut began);
    tally.planned_faults(&life.storage);
    tally.life_ends(None, !failed.is_empty());
    for finding in &mut failed {
        *finding = format!("{finding}\nthe life until then: {account:?}");
    }
    if is_told && !failed.is_empty() {
        failed.push(tell_the_run(&mut world, TEST, &life.named_devices(), &steps)?);
    }
    Ok((failed, account))
}

/// A story that never comes to its last step tries nothing: in a run of many lives, none of which ended before its
/// time, each came to it. Gives what is missing.
fn stories_without_an_end(
    run_seed: u64,
    lives: usize,
    failed: &[String],
    account: &Account,
) -> Result<Option<String>, Failure> {
    if lives < LIVES_THAT_END_THEIR_STORIES || !failed.is_empty() {
        return Ok(None);
    }
    let has_no_end = |story: &Move| !story.last_situations().iter().any(|last| account.met.contains_key(last));
    let endless: Vec<Move> = Move::STORIES.into_iter().filter(has_no_end).collect();
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: SECTION,
        expected: "in a run of many lives each story comes to its last step at least once",
        strength: Strength::Required,
    };
    let observed =
        format!("{lives} lives of seed {run_seed}: stories without their last step: {endless:?}; {account:?}");
    record(&World::new(run_seed), claim, &observed, endless.is_empty())?;
    Ok((!endless.is_empty()).then_some(observed))
}

/// Random lives of a group whose attacker holds devices of it: whatever the order, the core devices do what the
/// text says, and afterwards the group works or is closed.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_lives_of_a_group() -> Result<(), Failure> {
    let suites = supported_suites();
    if suites.is_empty() {
        return Err(Failure::from(format!("{TEST}: the library supports no cipher suite (format 4.11)")));
    }
    let watchdog = Watchdog::start_for(OWNER_SIGNATURES_OF_A_STEP);
    let run_seed = fuzz::run_seed(SEED)?;
    let asked = fuzz::schedule_seed_asked()?;
    let first_ones = fuzz::inputs().div_ceil(STEPS_OF_A_LIFE).max(1);
    let seeds = asked.map_or_else(|| (0..first_ones).map(|life| run_seed ^ life).collect(), |asked| vec![asked]);
    let lives = u64::try_from(seeds.len()).unwrap_or(u64::MAX);
    let mut failed = Vec::new();
    let mut account = Account::default();
    let mut tally = Tally::begin(TEST)?;
    for (played, seed) in (0_u64..).zip(&seeds) {
        let suite = suite_of(*seed, &suites).ok_or("no cipher suite has the life")?;
        let story = story_of(*seed, suites.len()).ok_or("no story is left for the life")?;
        let (findings, of_the_life) =
            play((&watchdog, &mut tally), (*seed, suite, story), (played, lives), asked.is_some())?;
        failed.extend(findings);
        account.add(of_the_life);
    }
    let is_owed = account.owed != 0 || seeds.len() < LIVES_THAT_OWE_A_PACKET;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 9.5, 9.13, C.3",
        expected: "in a run of many lives some device is given a packet of a transfer that it has to take",
        strength: Strength::Required,
    };
    let observed = format!("{lives} lives of seed {run_seed}: {account:?}");
    record(&World::new(run_seed), claim, &observed, is_owed)?;
    if !is_owed {
        failed.push(observed);
    }
    failed.extend(stories_without_an_end(run_seed, seeds.len(), &failed, &account)?);
    fail_if_any(TEST, run_seed, &failed)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{LIVES_OF_A_SUITE, SEED, story_of, suite_of};
    use cpb_conformance::SUITES;
    use cpb_conformance::lives::Move;

    #[test]
    fn the_seed_of_a_life_says_its_suite() {
        assert_eq!(suite_of(SEED, &SUITES), SUITES.first().copied());
        assert_eq!(suite_of(SEED ^ 2, &SUITES), SUITES.get(1).copied());
        assert_eq!(suite_of(SEED, &[]), None);
    }

    /// Also for a library with a few of the suites.
    #[test]
    fn lives_in_a_row_have_every_story_and_every_suite_meets_each() {
        let of_all_stories = u64::try_from(Move::STORIES.len()).unwrap_or_default();
        for count in 1..=SUITES.len() {
            let suites = SUITES.get(..count).unwrap_or_default();
            let of = |life: u64| story_of(SEED ^ life, count);
            let stories: BTreeSet<Option<Move>> = (0..of_all_stories).map(of).collect();
            assert_eq!(stories, Move::STORIES.into_iter().map(Some).collect());
            let in_a_round = LIVES_OF_A_SUITE.saturating_mul(u64::try_from(count).unwrap_or_default());
            let lives = 0..in_a_round.saturating_mul(of_all_stories);
            let met: BTreeSet<_> =
                lives.map(|life| (suite_of(SEED ^ life, suites).map(|suite| suite.0), of(life))).collect();
            assert_eq!(met.len(), count.saturating_mul(Move::STORIES.len()), "{count} cipher suites");
        }
    }
}
