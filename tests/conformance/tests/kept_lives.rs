// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Lives of a group of core devices that are written down (`cpb_conformance::scripts`).
//!
//! `kept_lives_of_a_group` plays the files of `kept-lives`: lives that once went wrong, or that have to keep
//! coming about. Each says in its lines `reaches` what it has to come to (`cpb_conformance::reached`), and one that
//! ends well without coming to it MISSED its situation, which fails the test too: it tries nothing any more.
//! `CPB_KEPT_LIVES` names another file or folder to play in their place; a life that fails then adds the account of
//! its run (`cpb_conformance::account`), and the file that `CPB_FUZZ_PROGRESS` names gets a line for each thing a life
//! came to, for what it missed and for the kind of its finding. `tools/play_life.py` plays lives so. The finding of any
//! test of this file ends with the script of its life, which is such a file once it says what it reaches.
//!
//! `fuzz_written_lives_of_a_group` plays random scripts: `CPB_FUZZ_INPUTS` steps in lives of `MOST_STEPS`. One in
//! `ONE_FROM_A_KEPT_LIFE` begins with the steps of a kept life and goes on by chance. The seed of a life says its
//! script, and `CPB_FUZZ_SCHEDULE_SEED` plays the life of one seed.
//!
//! `long_speed_of_written_lives` measures how many lives a core plays in a second, and what takes the time: it
//! writes a line for each cipher suite to the file that `CPB_FUZZ_PROGRESS` names. How a life ends is not its
//! matter: it counts the findings and does not fail for them.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use cpb_conformance::found::name_of;
use cpb_conformance::observe::{require_suites, supported_suites};
use cpb_conformance::reached::{Situation, counted};
use cpb_conformance::schedules::pick;
use cpb_conformance::scripts::{Beginning, Judged, MOST_STEPS, Played, Player, Script, Times};
use cpb_conformance::tally::{KEPT_LIFE_EXTENSION, KEPT_LIVES, Tally};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, fuzz, record};
use cpb_simulator::{Random, World};
use cpb_sys::cpb_cipher_suite;

/// The variable that names a file or a folder of lives to play in place of `KEPT_LIVES`.
const KEPT_LIVES_VARIABLE: &str = "CPB_KEPT_LIVES";
/// The interface, whose functions a kept life may name.
const HEADER: &str = include_str!("../../../include/cpb.h");
/// The seed of the random scripts, unless `CPB_FUZZ_SEED` gives another; each life mixes in its number.
const SEED: u64 = 0x5343_5249_5054;
/// Of so many random lives one begins as a kept life does: chance alone never comes to what some of them reach.
const ONE_FROM_A_KEPT_LIFE: u64 = 8;
/// How long lives are played in each cipher suite to measure their speed.
const MEASURED_IN_A_SUITE: Duration = Duration::from_secs(20);

/// The files at `place`, in the order of their names; the file itself if it is one.
fn files_at(place: &Path) -> Result<Vec<PathBuf>, Failure> {
    if place.is_file() {
        return Ok(vec![place.to_owned()]);
    }
    let mut files = Vec::new();
    let cannot_read = |error: std::io::Error| format!("{} cannot be read: {error}", place.display());
    for entry in std::fs::read_dir(place).map_err(cannot_read)? {
        let path = entry.map_err(cannot_read)?.path();
        if path.extension().is_some_and(|extension| extension == KEPT_LIFE_EXTENSION) {
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(Failure::from(format!("{} holds no life", place.display())));
    }
    Ok(files)
}

/// The place that `KEPT_LIVES_VARIABLE` names, if it names one.
fn place_asked() -> Option<PathBuf> {
    std::env::var_os(KEPT_LIVES_VARIABLE).filter(|place| !place.is_empty()).map(PathBuf::from)
}

/// The script in the file `path`.
fn script_in(path: &Path) -> Result<Script, Failure> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(Script::from_text(&text).map_err(|error| format!("{}: {error}", path.display()))?)
}

/// The kept lives are read: a file with a mistake would try nothing. Each says what it reaches; one that
/// `CPB_KEPT_LIVES` names need not, such as the finding of a random life.
#[test]
fn kept_lives_are_scripts() -> Result<(), Failure> {
    let asked = place_asked();
    let need_not_reach = asked.is_some();
    for path in files_at(&asked.unwrap_or_else(|| PathBuf::from(KEPT_LIVES)))? {
        let script = script_in(&path)?;
        let fails = |what: String| Err(Failure::from(format!("{} {what}", path.display())));
        if script.steps.is_empty() {
            return fails("has no step".to_owned());
        }
        if script.reaches.is_empty() && !need_not_reach {
            return fails("does not say what it reaches".to_owned());
        }
        let is_declared = |function: &&str| HEADER.contains(&format!("{function}("));
        if let Some(function) =
            script.reaches.iter().filter_map(Situation::function).find(|function| !is_declared(function))
        {
            return fails(format!("reaches a status of {function}, which include/cpb.h does not declare"));
        }
    }
    Ok(())
}

/// Notes what a life came to in the file `CPB_FUZZ_PROGRESS`, for `tools/play_life.py`.
fn note_what_came(name: &str, life: &Played) {
    fuzz::note(&format!("life {name}"));
    for (situation, times) in counted(&life.reached) {
        fuzz::note(&format!("reached {times} x {situation}"));
    }
    if let Some(missed) = life.missed.as_ref().and_then(|missed| missed.lines().next()) {
        fuzz::note(&format!("missed {missed}"));
    }
    if let Some(kind) = &life.kind {
        fuzz::note(&format!("finding {}: {kind}", name_of(kind)));
    }
}

/// Records that a kept life came to its end but not to what it is kept for.
fn record_a_miss(test: &str, name: &str, missed: &str) -> Result<String, Failure> {
    let claim = Claim {
        test,
        requirements: &[],
        section: "a measure of the tests",
        expected: "a kept life comes to what its file says that it reaches: otherwise it tries nothing",
        strength: Strength::Required,
    };
    let observed = format!("{name}: MISSED: {missed}");
    record(&World::new(SEED), claim, &observed, false)?;
    Ok(observed)
}

/// Every kept life comes to its end by the text, and to what its file says that it reaches; one of a cipher suite
/// the library does not support is played in the first that it does.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn kept_lives_of_a_group() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/kept_lives.rs::kept_lives_of_a_group";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let asked = place_asked();
    let is_told = asked.is_some();
    let place = asked.unwrap_or_else(|| PathBuf::from(KEPT_LIVES));
    let mut player = Player::new(TEST);
    let mut failed = Vec::new();
    for path in files_at(&place)? {
        let mut script = script_in(&path)?;
        if let Some(first) = suites.first().filter(|_| !suites.contains(&script.suite)) {
            script.suite = *first;
        }
        let name = path.display().to_string();
        let life = player.play(&name, &script, Judged::FullLoad, is_told)?;
        if is_told {
            note_what_came(&name, &life);
        }
        if let Some(missed) = life.missed.as_ref().filter(|_| life.finding.is_none()) {
            failed.push(record_a_miss(TEST, &name, missed)?);
        }
        failed.extend(life.finding);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The random script of the life with the seed `seed`: the seed alone says it.
fn script_of(seed: u64, suites: &[cpb_cipher_suite], kept: &[Script]) -> Option<Script> {
    let suite = suites.get(fuzz::turn_of(0, SEED ^ seed, 1, suites.len())).copied()?;
    let mut random = Random::new(seed);
    if random.chance(1, ONE_FROM_A_KEPT_LIFE) {
        return Some(kept.get(pick(&mut random, kept.len()))?.gone_on_with(&mut random, suite, MOST_STEPS));
    }
    Some(Script::random(&mut random, suite, MOST_STEPS))
}

/// Random scripts: whatever the order of the steps, the core devices do what the text says.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_written_lives_of_a_group() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/kept_lives.rs::fuzz_written_lives_of_a_group";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let run_seed = fuzz::run_seed(SEED)?;
    let steps = u64::try_from(MOST_STEPS).unwrap_or(1);
    let lives = fuzz::inputs().div_ceil(steps).max(1);
    let asked = fuzz::schedule_seed_asked()?;
    let seeds = asked.map_or_else(|| (0..lives).map(|life| run_seed ^ life).collect(), |asked| vec![asked]);
    let kept = files_at(Path::new(KEPT_LIVES))?.iter().map(|path| script_in(path)).collect::<Result<Vec<_>, _>>()?;
    let mut player = Player::counting(TEST, Tally::begin(TEST)?);
    let mut failed = Vec::new();
    for (played, seed) in (1_u64..).zip(seeds) {
        let script = script_of(seed, &suites, &kept).ok_or("no script for the seed")?;
        let name = format!("{}={seed}", fuzz::SCHEDULE_SEED_VARIABLE);
        failed.extend(player.play(&name, &script, Judged::FullLoad, asked.is_some())?.finding);
        fuzz::progress(TEST, played.saturating_mul(steps), lives.saturating_mul(steps));
    }
    fail_if_any(TEST, run_seed, &failed)
}

/// What the result lines call a life played to measure how long it takes.
const MEASURED: &str = "a measured life";

/// What the lives played in one cipher suite came to.
#[derive(Debug, Default)]
struct Measured {
    lives: u32,
    findings: u32,
    times: Times,
}

/// Plays random scripts of `suite` for `MEASURED_IN_A_SUITE`; gives also how long it took to make the beginnings.
fn measure(player: &mut Player, suite: cpb_cipher_suite) -> Result<(Duration, Measured), Failure> {
    let mut made = Duration::ZERO;
    for beginning in Beginning::ALL {
        let script = Script { suite, beginning, ..Script::from_bytes(&[]) };
        made = made.saturating_add(player.play(MEASURED, &script, Judged::Records, false)?.times.beginning);
    }
    let mut measured = Measured::default();
    let mut random = Random::new(SEED);
    while measured.times.whole() < MEASURED_IN_A_SUITE {
        let script = Script::random(&mut random, suite, MOST_STEPS);
        let life = player.play(MEASURED, &script, Judged::FullLoad, false)?;
        measured.lives = measured.lives.saturating_add(1);
        measured.findings = measured.findings.saturating_add(u32::from(life.finding.is_some()));
        measured.times.add(life.times);
    }
    Ok((made, measured))
}

/// How many lives of `MOST_STEPS` random steps a core plays in a second, and what takes the time.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_speed_of_written_lives() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/kept_lives.rs::long_speed_of_written_lives";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut player = Player::new(TEST);
    for suite in suites {
        let (made, Measured { lives, findings, times }) = measure(&mut player, suite)?;
        let of_a_life = |time: Duration| time.checked_div(lives).unwrap_or_default();
        let a_second = |time: Duration| f64::from(lives) / time.as_secs_f64();
        let without_full_load = times.whole().saturating_sub(times.full_load);
        let observed = format!(
            "suite 0x{:04X}: {:.2} lives of {MOST_STEPS} steps in a second, {:.2} without the full load; a life \
             takes {:.2?} to begin, {:.2?} for its steps, {:.2?} to end, {:.2?} for its records and {:.2?} for the \
             full load; {lives} lives, {findings} of them with a finding, which ends them early; the beginnings were \
             made in {made:.2?}",
            suite.0,
            a_second(times.whole()),
            a_second(without_full_load),
            of_a_life(times.beginning),
            of_a_life(times.steps),
            of_a_life(times.end),
            of_a_life(times.records),
            of_a_life(times.full_load),
        );
        fuzz::note(&format!("{TEST}: {observed}"));
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "a measure of the tests",
            expected: "lives are played one after another; their speed is a measure and no requirement",
            strength: Strength::Required,
        };
        record(&World::new(SEED), claim, &observed, true)?;
    }
    Ok(())
}
