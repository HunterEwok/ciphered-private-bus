// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The target of `tools/run_guided_group.py`: libFuzzer gives it bytes, which are the life of a group of core devices
//! (`cpb_conformance::scripts`), and it plays that life in the first cipher suite that the library supports, or in
//! the one that `CPB_CONFORMANCE_ONLY_SUITE` names. A life that goes wrong does not end the search: the first one of
//! each kind is written down, and none is kept as an input to go on from. With a library that supports no cipher
//! suite it only reads the lives, writes them again and asks the library for its suites.
//!
//! What it does is in the variables of `Settings`, which the script sets.

#![no_main]

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cpb_conformance::Failure;
use cpb_conformance::found::{kind_of, name_of, without_history};
use cpb_conformance::observe::{suite_name, supported_suites};
use cpb_conformance::scripts::changes::{changed, first_scripts, joined};
use cpb_conformance::scripts::{BEFORE_THE_SCRIPT, Beginning, Judged, Player, Script};
use cpb_simulator::Random;
use cpb_sys::cpb_cipher_suite;
use libfuzzer_sys::{Corpus, fuzz_crossover, fuzz_mutator, fuzz_target};

/// The folder to which the lives that went wrong are written.
const FINDINGS_VARIABLE: &str = "CPB_GUIDED_FINDINGS";
/// The file that says when the search began, from time to time how many lives were played, and the name of the finding
/// of each life that went wrong, one line for each.
const LOG_VARIABLE: &str = "CPB_GUIDED_LOG";
/// Set, it puts every life to the full load too.
const FULL_LOAD_VARIABLE: &str = "CPB_GUIDED_FULL_LOAD";
/// The folder to which the inputs that a search begins with and the names of the cipher suites are written: the
/// target then ends.
const FIRST_INPUTS_VARIABLE: &str = "CPB_GUIDED_FIRST_INPUTS";
/// The file to which the life of the one input given is written, with what came of it.
const TOLD_LIFE_VARIABLE: &str = "CPB_GUIDED_TOLD_LIFE";
/// Beside the folder of the first inputs: a line for each cipher suite that the library supports.
const SUITES_FILE: &str = "suites.txt";
/// The first word of each line of the log.
const BEGAN: &str = "began";
const PLAYED: &str = "played";
const FOUND: &str = "found";
/// How often the log says how many lives were played.
const LOGGED_EVERY: Duration = Duration::from_secs(5);

const TEST: &str = "tools/run_guided_group.py";
const THE_LIFE: &str = "an input of the search";
/// The kind of a failure that comes before a life can begin.
const NO_BEGINNING: &str = "the group did not come to the beginning of the life";
/// What the file of a told life says until the life is at its end.
const ENDED_THE_PROGRAM: &str = "the library ended the program that played this life, or a step took too long";
const NOTHING_WRONG: &str = "nothing went wrong in this life";

/// What the script asks for.
#[derive(Debug)]
struct Settings {
    findings: Option<PathBuf>,
    log: Option<PathBuf>,
    told_life: Option<PathBuf>,
    judged: Judged,
}

/// The search of this process.
#[derive(Debug)]
struct Search {
    settings: Settings,
    /// What plays the lives, and in which cipher suite; none if the library supports none.
    group: Option<(Player, cpb_cipher_suite)>,
    /// The kinds of findings already written down.
    known: BTreeSet<String>,
    played: u64,
    logged: Instant,
}

/// A life that went wrong.
struct Finding {
    kind: String,
    /// What went wrong, without the history of the run.
    said: String,
    script: Script,
}

thread_local! {
    static SEARCH: RefCell<Option<Search>> = const { RefCell::new(None) };
}

fn path_in(variable: &str) -> Option<PathBuf> {
    env::var_os(variable).filter(|path| !path.is_empty()).map(PathBuf::from)
}

/// Ends the program: a search that cannot write what it finds is none.
fn give_up(doing: &str, error: &dyn std::fmt::Display) -> ! {
    eprintln!("{TEST}: {doing}: {error}");
    process::exit(1)
}

fn write_file(path: &Path, text: impl AsRef<[u8]>) {
    if let Err(error) = fs::write(path, text) {
        give_up(&format!("cannot write {}", path.display()), &error);
    }
}

/// A file of `kept-lives`: what is told of the life, as comments, and its script.
fn life_as_a_file(told: &str, script: &Script) -> String {
    let mut text = String::new();
    for line in told.lines() {
        // A string takes every text.
        let _ = writeln!(text, "# {line}");
    }
    let _ = write!(text, "{script}");
    text
}

/// Writes the inputs to begin with and the names of the cipher suites, and ends the program.
fn write_first_inputs(folder: &Path) -> ! {
    for (number, script) in (1_usize..).zip(first_scripts()) {
        write_file(&folder.join(format!("first-{number}")), script.to_bytes());
    }
    let suites: String = supported_suites().into_iter().map(|suite| suite_name(suite) + "\n").collect();
    write_file(&folder.with_file_name(SUITES_FILE), suites);
    process::exit(0)
}

impl Search {
    fn begin() -> Self {
        let judged = if path_in(FULL_LOAD_VARIABLE).is_some() { Judged::FullLoad } else { Judged::Records };
        let settings = Settings {
            findings: path_in(FINDINGS_VARIABLE),
            log: path_in(LOG_VARIABLE),
            told_life: path_in(TOLD_LIFE_VARIABLE),
            judged,
        };
        let group = supported_suites().first().map(|suite| (Player::new(TEST), *suite));
        let mut search = Self { settings, group, known: BTreeSet::new(), played: 0, logged: Instant::now() };
        if search.settings.told_life.is_none() {
            search.make_the_beginnings();
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        search.log(&format!("{BEGAN} {}", now.as_secs_f64()));
        search
    }

    /// Makes the groups that lives begin with, so that what this reaches in the library counts for no input.
    fn make_the_beginnings(&mut self) {
        for beginning in Beginning::ALL {
            let script = Script { beginning, ..Script::from_bytes(&[]) };
            if let Some(finding) = self.play(script) {
                self.note(&finding);
            }
        }
    }

    /// Plays a life; gives what went wrong, if anything did.
    fn play(&mut self, mut script: Script) -> Option<Finding> {
        let (player, suite) = self.group.as_mut()?;
        script.suite = *suite;
        let (kind, said) = match player.play(THE_LIFE, &script, self.settings.judged, false) {
            Ok(life) => (life.kind?, life.finding.unwrap_or_default()),
            Err(failure) => {
                (format!("{NO_BEGINNING}: {}", kind_of(&without_history(&failure))), format!("{failure:?}"))
            }
        };
        let said = said.split(BEFORE_THE_SCRIPT).next().unwrap_or_default().to_owned();
        Some(Finding { kind, said: without_history(&Failure::from(said)), script })
    }

    fn log(&self, line: &str) {
        let Some(path) = &self.settings.log else { return };
        let written =
            OpenOptions::new().create(true).append(true).open(path).and_then(|mut file| writeln!(file, "{line}"));
        if let Err(error) = written {
            give_up(&format!("cannot write {}", path.display()), &error);
        }
    }

    /// Counts a finding, and writes the first one of its kind down.
    fn note(&mut self, finding: &Finding) {
        let name = name_of(&finding.kind);
        self.log(&format!("{FOUND} {name}"));
        if !self.known.insert(name.clone()) {
            return;
        }
        let Some(folder) = &self.settings.findings else { return };
        let told = format!("finding {name}: {}\n{}", finding.kind, finding.said);
        // The script takes a file as whole once it has its name.
        let path = folder.join(format!("{name}.txt"));
        let unfinished = folder.join(format!("{name}.{}", process::id()));
        write_file(&unfinished, life_as_a_file(&told, &finding.script));
        if let Err(error) = fs::rename(&unfinished, &path) {
            give_up(&format!("cannot write {}", path.display()), &error);
        }
    }

    /// Plays the life that `bytes` are; whether to go on from it.
    fn try_input(&mut self, bytes: &[u8]) -> Corpus {
        if self.logged.elapsed() >= LOGGED_EVERY {
            self.log(&format!("{PLAYED} {}", self.played));
            self.logged = Instant::now();
        }
        self.played = self.played.saturating_add(1);
        let script = Script::from_bytes(bytes);
        assert!(Script::from_bytes(&script.to_bytes()) == script, "a script is not read as it was written");
        if let Some(path) = self.settings.told_life.clone() {
            self.tell(&path, script);
            return Corpus::Keep;
        }
        if self.group.is_none() {
            // A call, so that such a run shows whether the library counts what it reaches.
            return if supported_suites().is_empty() { Corpus::Keep } else { Corpus::Reject };
        }
        let Some(finding) = self.play(script) else { return Corpus::Keep };
        self.note(&finding);
        Corpus::Reject
    }

    /// Writes the life of `script` to the file at `path`, also if the library ends the program in it.
    fn tell(&mut self, path: &Path, mut script: Script) {
        if let Some((_, suite)) = &self.group {
            script.suite = *suite;
        }
        write_file(path, life_as_a_file(ENDED_THE_PROGRAM, &script));
        let finding = self.play(script.clone());
        let told = finding.map_or_else(|| NOTHING_WRONG.to_owned(), |finding| finding.said);
        write_file(path, life_as_a_file(&told, &script));
    }
}

/// Copies `bytes` to the beginning of `place`, as many as it takes; gives how many.
fn copy_to(bytes: &[u8], place: &mut [u8]) -> usize {
    place.iter_mut().zip(bytes).map(|(old, new)| *old = *new).count()
}

fuzz_target!(
    init: {
        if let Some(folder) = path_in(FIRST_INPUTS_VARIABLE) {
            write_first_inputs(&folder);
        }
        let search = Search::begin();
        SEARCH.with_borrow_mut(|place| *place = Some(search));
    },
    |bytes: &[u8]| -> Corpus {
        SEARCH.with_borrow_mut(|search| search.as_mut().map_or(Corpus::Reject, |search| search.try_input(bytes)))
    }
);

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    let new = changed(data.get(..size).unwrap_or_default(), &mut Random::new(u64::from(seed)));
    copy_to(&new, data.get_mut(..max_size).unwrap_or_default())
});

fuzz_crossover!(|first: &[u8], second: &[u8], out: &mut [u8], seed: u32| {
    copy_to(&joined(first, second, &mut Random::new(u64::from(seed))), out)
});
