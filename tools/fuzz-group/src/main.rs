// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The target of `tools/run_guided_group.py`: libFuzzer gives it bytes, which are the life of a group of core devices
//! (`cpb_conformance::scripts`), and it plays that life in the first cipher suite that the library supports, or in
//! the one that `CPB_CONFORMANCE_ONLY_SUITE` names. A life that goes wrong does not end the search: the first one of
//! each kind is written down, and none is kept as an input to go on from. With a library that supports no cipher
//! suite it only reads the lives, writes them again and asks the library for its suites.
//!
//! What guides the search is the code of the library that a life reaches and the marks of what its devices went
//! through (`cpb_conformance::scripts::marks`).
//!
//! What it does is in the variables of `Settings`, which the script sets.

#![no_main]

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::mem;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cpb_conformance::Failure;
use cpb_conformance::SUITES;
use cpb_conformance::found::{kind_of, name_of, without_history};
use cpb_conformance::observe::{suite_name, supported_suites};
use cpb_conformance::schedules::pick;
use cpb_conformance::scripts::changes::{changed, first_scripts, joined};
use cpb_conformance::scripts::marks::MARKS;
use cpb_conformance::scripts::{BEFORE_THE_SCRIPT, Beginning, Judged, MOST_STEPS, Player, Script, Times};
use cpb_simulator::Random;
use cpb_sys::cpb_cipher_suite;
use libfuzzer_sys::{Corpus, fuzz_crossover, fuzz_mutator, fuzz_target};

/// The folder to which the lives that went wrong are written.
const FINDINGS_VARIABLE: &str = "CPB_GUIDED_FINDINGS";
/// The file that says when the search began, from time to time how many lives were played, what took the time and
/// which marks are new, and the name of the finding of each life that went wrong with the time, one line for each.
const LOG_VARIABLE: &str = "CPB_GUIDED_LOG";
/// Set, it puts every life to the full load too.
const FULL_LOAD_VARIABLE: &str = "CPB_GUIDED_FULL_LOAD";
/// The folder to which the inputs that a search begins with and the names of the cipher suites are written: the
/// target then ends.
const FIRST_INPUTS_VARIABLE: &str = "CPB_GUIDED_FIRST_INPUTS";
/// The file to which the life of the one input given is written, with what came of it.
const TOLD_LIFE_VARIABLE: &str = "CPB_GUIDED_TOLD_LIFE";
/// The folders of the lives kept in the other cipher suites, one after another as in `PATH`: the steps of a life do not
/// depend on the cipher suite, so one that reached something new in another may do so in this one too.
const OTHER_LIVES_VARIABLE: &str = "CPB_GUIDED_OTHER_LIVES";
/// The folder of the lives kept in the cipher suite of this search. libFuzzer reads those that are there when it
/// begins; those that other processes add are only changed, so that no life is played twice.
const SHARED_LIVES_VARIABLE: &str = "CPB_GUIDED_SHARED_LIVES";
/// Set, the marks of a life do not guide the search; the log has them all the same.
const WITHOUT_MARKS_VARIABLE: &str = "CPB_GUIDED_WITHOUT_MARKS";
/// Set, every life is a random one, as `fuzz_written_lives_of_a_group` plays them, whatever those before reached.
const RANDOM_LIVES_VARIABLE: &str = "CPB_GUIDED_RANDOM_LIVES";
/// Beside the folder of the first inputs: a line for each cipher suite that the library supports.
const SUITES_FILE: &str = "suites.txt";
/// The first word of each line of the log.
const BEGAN: &str = "began";
const PLAYED: &str = "played";
const FOUND: &str = "found";
const MARKED: &str = "marks";
/// How often the log says how many lives were played.
const LOGGED_EVERY: Duration = Duration::from_secs(5);
/// Of the lives that are not read from the corpus, one in so many is a changed life that another process kept, while
/// there is one that was not taken.
const OTHER_LIFE_ONE_IN: u64 = 4;
/// How often the folders of the lives that others kept are looked at for new ones.
const LOOKED_EVERY: Duration = Duration::from_mins(1);

const TEST: &str = "tools/run_guided_group.py";
const THE_LIFE: &str = "an input of the search";
/// The kind of a failure that comes before a life can begin.
const NO_BEGINNING: &str = "the group did not come to the beginning of the life";
/// What the file of a told life says until the life is at its end.
const ENDED_THE_PROGRAM: &str = "the library ended the program that played this life, or a step took too long";
const NOTHING_WRONG: &str = "nothing went wrong in this life";

/// A counter for each mark. libFuzzer sets them to 0 in whole words of the machine.
#[repr(C, align(8))]
struct Counters([AtomicU8; MARKS]);

/// libFuzzer takes each counter in this section that is not 0 after a life for a place that the life reached.
#[unsafe(link_section = "__libfuzzer_extra_counters")]
#[used]
static COUNTERS: Counters = Counters([const { AtomicU8::new(0) }; MARKS]);

/// What the script asks for.
#[derive(Debug)]
struct Settings {
    findings: Option<PathBuf>,
    log: Option<PathBuf>,
    told_life: Option<PathBuf>,
    judged: Judged,
    has_random_lives: bool,
    is_guided_by_marks: bool,
}

/// The lives that other processes kept.
#[derive(Debug, Default)]
struct OtherLives {
    folders: Vec<PathBuf>,
    /// The names of the files met. libFuzzer names a file by its bytes, so equal lives have equal names.
    met: BTreeSet<OsString>,
    waiting: Vec<PathBuf>,
    looked: Option<Instant>,
}

impl OtherLives {
    /// Those in the other cipher suites, and those that will be added in this one.
    fn begin() -> Self {
        let folders = env::var_os(OTHER_LIVES_VARIABLE).filter(|folders| !folders.is_empty());
        let mut folders: Vec<PathBuf> = folders.map_or_else(Vec::new, |folders| env::split_paths(&folders).collect());
        let mut met = BTreeSet::new();
        if let Some(shared) = path_in(SHARED_LIVES_VARIABLE) {
            met.extend(fs::read_dir(&shared).into_iter().flatten().flatten().map(|file| file.file_name()));
            folders.push(shared);
        }
        Self { folders, met, ..Self::default() }
    }

    fn look(&mut self) {
        if self.looked.is_some_and(|looked| looked.elapsed() < LOOKED_EVERY) {
            return;
        }
        self.looked = Some(Instant::now());
        for file in self.folders.iter().filter_map(|folder| fs::read_dir(folder).ok()).flatten().flatten() {
            if self.met.insert(file.file_name()) {
                self.waiting.push(file.path());
            }
        }
    }

    /// One that was not given before, if there is any.
    fn next(&mut self, random: &mut Random) -> Option<Vec<u8>> {
        if self.waiting.is_empty() {
            self.look();
        }
        if self.waiting.is_empty() {
            return None;
        }
        fs::read(self.waiting.swap_remove(pick(random, self.waiting.len()))).ok()
    }
}

/// The search of this process.
#[derive(Debug)]
struct Search {
    settings: Settings,
    /// What plays the lives, and in which cipher suite; none if the library supports none.
    group: Option<(Player, cpb_cipher_suite)>,
    /// The kinds of findings already written down.
    known: BTreeSet<String>,
    other_lives: OtherLives,
    /// The marks met so far, and those of them that the log does not have yet.
    marks: BTreeSet<u16>,
    new_marks: Vec<u16>,
    /// Whether the next life is one that `propose` gave; else libFuzzer read it from a file.
    is_proposed: bool,
    played: u64,
    /// Those of them that were read from files, at the beginning.
    read: u64,
    /// The steps of all of them.
    steps: usize,
    /// How long the lives played took.
    times: Times,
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

/// The time of the system, as the script has it too.
fn seconds_now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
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
            has_random_lives: path_in(RANDOM_LIVES_VARIABLE).is_some(),
            is_guided_by_marks: path_in(WITHOUT_MARKS_VARIABLE).is_none(),
        };
        let group = supported_suites().first().map(|suite| (Player::new(TEST).noting_marks(), *suite));
        let mut search = Self {
            settings,
            group,
            known: BTreeSet::new(),
            other_lives: OtherLives::begin(),
            marks: BTreeSet::new(),
            new_marks: Vec::new(),
            is_proposed: false,
            played: 0,
            read: 0,
            steps: 0,
            times: Times::default(),
            logged: Instant::now(),
        };
        if search.settings.told_life.is_none() {
            search.make_the_beginnings();
            search.times = Times::default();
        }
        search.log(&format!("{BEGAN} {}", seconds_now()));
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
            Ok(life) => {
                self.times.add(life.times);
                for mark in life.marks {
                    if let Some(counter) =
                        COUNTERS.0.get(usize::from(mark)).filter(|_| self.settings.is_guided_by_marks)
                    {
                        counter.store(1, Ordering::Relaxed);
                    }
                    if self.marks.insert(mark) {
                        self.new_marks.push(mark);
                    }
                }
                (life.kind?, life.finding.unwrap_or_default())
            }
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

    /// Says in the log how many lives were played, how many of them were read, how many steps they had, and how many
    /// milliseconds all of them took to begin, for their steps, to end, and for the records at rest and the full load;
    /// and which marks are new.
    fn log_the_lives(&mut self) {
        let times = &self.times;
        let judging = times.records.saturating_add(times.full_load);
        let parts = [times.beginning, times.steps, times.end, judging];
        let [beginning, steps, end, judging] = parts.map(|time| time.as_millis());
        let lives = [self.played, self.read].map(|count| count.to_string()).join(" ");
        self.log(&format!("{PLAYED} {lives} {} {beginning} {steps} {end} {judging}", self.steps));
        if !self.new_marks.is_empty() {
            let marks: Vec<String> = self.new_marks.drain(..).map(|mark| mark.to_string()).collect();
            self.log(&format!("{MARKED} {}", marks.join(" ")));
        }
    }

    /// The next life to try: a random one, a changed one that another process kept, or the one that `change` gives.
    fn propose(&mut self, seed: u32, change: impl FnOnce(&mut Random) -> Vec<u8>) -> Vec<u8> {
        self.is_proposed = true;
        let mut random = Random::new(u64::from(seed));
        if self.settings.has_random_lives {
            let [first_suite, ..] = SUITES;
            let suite = self.group.as_ref().map_or(first_suite, |(_, suite)| *suite);
            return Script::random(&mut random, suite, MOST_STEPS).to_bytes();
        }
        if random.chance(1, OTHER_LIFE_ONE_IN)
            && let Some(life) = self.other_lives.next(&mut random)
        {
            return changed(&life, &mut random);
        }
        change(&mut random)
    }

    /// Counts a finding, and writes the first one of its kind down.
    fn note(&mut self, finding: &Finding) {
        let name = name_of(&finding.kind);
        self.log(&format!("{FOUND} {name} {}", seconds_now()));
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
            self.log_the_lives();
            self.logged = Instant::now();
        }
        self.played = self.played.saturating_add(1);
        if !mem::take(&mut self.is_proposed) {
            self.read = self.read.saturating_add(1);
        }
        let script = Script::from_bytes(bytes);
        assert!(Script::from_bytes(&script.to_bytes()) == script, "a script is not read as it was written");
        self.steps = self.steps.saturating_add(script.steps.len());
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

/// The next life to try (`Search::propose`).
fn proposed(seed: u32, change: impl FnOnce(&mut Random) -> Vec<u8>) -> Vec<u8> {
    SEARCH.with_borrow_mut(|search| search.as_mut().map_or_else(Vec::new, |search| search.propose(seed, change)))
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
    let new = proposed(seed, |random| changed(data.get(..size).unwrap_or_default(), random));
    copy_to(&new, data.get_mut(..max_size).unwrap_or_default())
});

fuzz_crossover!(|first: &[u8], second: &[u8], out: &mut [u8], seed: u32| {
    copy_to(&proposed(seed, |random| joined(first, second, random)), out)
});
