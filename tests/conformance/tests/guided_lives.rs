// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Three ways to look for one finding with written lives (`cpb_conformance::scripts`), to compare them:
//!
//! - `new`: every life is a new random one, as in `fuzz_written_lives_of_a_group`;
//! - `changed`: one life in `ONE_CHANGED` is an earlier one, whichever it was, with a change of whole steps;
//! - `guided`: as `changed`, but only of the lives that came to a transition between two devices
//!   (`cpb_conformance::tally`) to which none had come before.
//!
//! `CPB_SEARCH` names the way, and `CPB_FUZZ_NAME_SOUGHT` the finding: a life that ends with another one does not end
//! the search. It goes on until a life has the finding or `CPB_SEARCH_SECONDS` are over, and then adds a line of JSON
//! to the file `CPB_FUZZ_PROGRESS` names. The time is that of the way: following the transitions is part of `guided`
//! alone, and the other two follow them only for the comparison. `tools/compare_searches.py` runs it.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{require_suites, supported_suites};
use cpb_conformance::schedules::pick;
use cpb_conformance::scripts::{Judged, Player, Script, files_at, script_in};
use cpb_conformance::tally::{KEPT_LIVES, Tally};
use cpb_conformance::{Failure, fuzz};
use cpb_simulator::Random;

/// The seed of the lives, unless `CPB_FUZZ_SEED` gives another.
const SEED: u64 = 0x5345_4152_4348;
const WAY_VARIABLE: &str = "CPB_SEARCH";
const SECONDS_VARIABLE: &str = "CPB_SEARCH_SECONDS";
/// How long a search lasts if nothing says it.
const SECONDS: u64 = 5;
/// Of so many lives, one is a changed one.
const ONE_CHANGED: u64 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    New,
    Changed,
    Guided,
}

impl Way {
    const ALL: [(Self, &'static str); 3] = [(Self::New, "new"), (Self::Changed, "changed"), (Self::Guided, "guided")];
}

fn count(number: usize) -> Value {
    Value::Number(i128::try_from(number).unwrap_or(i128::MAX))
}

fn milliseconds(time: Duration) -> Value {
    Value::Number(i128::try_from(time.as_millis()).unwrap_or(i128::MAX))
}

/// Looks for the finding in the way `way` for `limit`; gives what the search came to.
fn search(test: &'static str, (way, name): (Way, &str), limit: Duration) -> Result<Value, Failure> {
    let suite = supported_suites().first().copied().ok_or("no cipher suite")?;
    let run_seed = fuzz::run_seed(SEED)?;
    let mut random = Random::new(run_seed);
    let lives_kept =
        files_at(Path::new(KEPT_LIVES))?.iter().map(|path| script_in(path)).collect::<Result<Vec<_>, _>>()?;
    let mut player = Player::counting(test, Tally::begin(test)?);
    let (mut earlier, mut found) = (Vec::<Script>::new(), None);
    let (mut lives, mut changed) = (0_usize, 0_usize);
    let (mut choosing, mut time) = (Duration::ZERO, Duration::ZERO);
    let began = Instant::now();
    while found.is_none() && time < limit {
        let chose = Instant::now();
        let kept =
            (way != Way::New && random.chance(1, ONE_CHANGED)).then(|| earlier.get(pick(&mut random, earlier.len())));
        let script = match kept.flatten() {
            Some(script) => {
                changed = changed.saturating_add(1);
                script.changed(&mut random)
            }
            None => Script::of_a_random_life(&mut random, suite, &lives_kept),
        };
        choosing = choosing.saturating_add(chose.elapsed());
        let before = player.so_far();
        let life = player.play(
            &format!("life {lives} of the search with the seed {run_seed}"),
            &script,
            Judged::FullLoad,
            false,
        )?;
        lives = lives.saturating_add(1);
        found = life.finding.filter(|finding| fuzz::is_sought(finding).unwrap_or(false));
        let so_far = player.so_far();
        if way == Way::Changed || way == Way::Guided && so_far.transitions > before.transitions {
            earlier.push(script);
        }
        let follows = if way == Way::Guided { Duration::ZERO } else { so_far.following };
        time = began.elapsed().saturating_sub(follows);
    }
    let so_far = player.so_far();
    let serving = choosing.saturating_add(if way == Way::Guided { so_far.following } else { Duration::ZERO });
    Ok(json::object([
        ("way", Value::Text(name.to_owned())),
        ("seed", Value::Number(run_seed.into())),
        ("found", Value::Bool(found.is_some())),
        ("milliseconds", milliseconds(time)),
        ("milliseconds_of_the_search", milliseconds(serving)),
        ("lives", count(lives)),
        ("changed", count(changed)),
        ("kept", count(earlier.len())),
        ("situations", count(so_far.situations)),
        ("standings", count(so_far.standings)),
        ("transitions", count(so_far.transitions)),
        ("finding", found.map_or(Value::Null, Value::Text)),
    ]))
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_way_to_look_for_a_finding() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/guided_lives.rs::a_way_to_look_for_a_finding";
    require_suites(TEST, &supported_suites())?;
    let asked = std::env::var(WAY_VARIABLE).unwrap_or_default();
    let ways = Way::ALL.into_iter().filter(|(_, name)| asked.is_empty() || asked == *name);
    let seconds = std::env::var(SECONDS_VARIABLE).ok().map_or(Ok(SECONDS), |seconds| seconds.parse());
    let limit = Duration::from_secs(seconds.map_err(|error| format!("{SECONDS_VARIABLE}: {error}"))?);
    for way in ways {
        let told = search(TEST, way, limit)?;
        if let Some(path) = std::env::var_os(fuzz::PROGRESS_VARIABLE) {
            let opened = std::fs::OpenOptions::new().create(true).append(true).open(&path);
            let written = opened.and_then(|mut file| writeln!(file, "{}", told.to_text()));
            written.map_err(|error| format!("{}: {error}", path.display()))?;
        }
    }
    Ok(())
}
