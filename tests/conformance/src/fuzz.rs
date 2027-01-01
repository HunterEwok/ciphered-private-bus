// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the fuzzers of the tests share: a mutator of byte strings, a watchdog that bounds the time
//! of the calls on one input, and the number of inputs of a run. `judge` says what the text makes of
//! a changed input.
//!
//! The fuzzers know nothing of the library's code: they change inputs a run of the bus gave, give
//! them to a core through the interface, and judge what comes back by the text and by the oracle of
//! the bus model. Everything comes from the seed of the run, so a finding repeats with its seed and
//! the number of its input (`to_repeat`). The seed is fixed in each file of fuzzers, so that a run repeats the
//! one before it; `CPB_FUZZ_SEED` gives a run another, and with it other inputs. The inputs go to every cipher
//! suite of the library in turns (`turn_of`), whatever their number.

use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cpb_simulator::Random;
use cpb_simulator::results::{CheckResult, Outcome};

use crate::Failure;

/// Inputs of one fuzzer in a run that is not long: what the run of the tests gives it.
pub const SHORT_RUN_INPUTS: u64 = 200;
/// The fewest inputs a fuzzer gives in a run.
const FEWEST_INPUTS: u64 = 1;
/// The variable that sets the number of inputs of each fuzzer, for the long runs on a server.
pub const INPUTS_VARIABLE: &str = "CPB_FUZZ_INPUTS";
/// The variable that sets the seed of the fuzzers, in place of the one fixed in their file.
pub const SEED_VARIABLE: &str = "CPB_FUZZ_SEED";
/// What a seed written in hexadecimal begins with.
const HEXADECIMAL_PREFIX: &str = "0x";
/// The base of such a seed.
const HEXADECIMAL: u32 = 16;
/// The longest a call on one input may take, in seconds, unless `CPB_FUZZ_INPUT_SECONDS` says
/// otherwise. The inputs are messages and records of a run of the bus, changed a little: none is
/// longer than a few times the longest message of the run, and a core takes a message in one pass
/// (format 13.3). A call that takes longer hangs or does work out of proportion to its input. A
/// library built without optimisations signs slowly in some suites: give it a larger limit.
pub const DEFAULT_INPUT_SECONDS: u64 = 5;
/// The variable that sets the time limit of one input, in seconds.
pub const INPUT_SECONDS_VARIABLE: &str = "CPB_FUZZ_INPUT_SECONDS";
/// The variable that gives the seed of the one schedule to play again.
pub const SCHEDULE_SEED_VARIABLE: &str = "CPB_FUZZ_SCHEDULE_SEED";
/// The environment variable with the one run with a fault in a store request to play again.
pub const STORE_FAULT_VARIABLE: &str = "CPB_FUZZ_STORE_FAULT";
/// The variable that names a file to which the fuzzers append how far they are.
pub const PROGRESS_VARIABLE: &str = "CPB_FUZZ_PROGRESS";
/// A fuzzer notes how far it is after this many inputs.
const PROGRESS_EVERY: u64 = 1000;
/// How often the watchdog looks at the call under way.
const WATCH_INTERVAL: Duration = Duration::from_millis(100);
/// The changes one input gets, at most.
const MAXIMUM_CHANGES: u64 = 4;
/// The widths, in bytes, of the numbers a change reads as a length field or a counter.
const NUMBER_WIDTHS: [usize; 3] = [1, 2, 4];
/// The longest run of bytes a change inserts, removes or copies.
const LONGEST_SPAN: u64 = 64;
/// Bits in a byte.
const BITS_PER_BYTE: u64 = 8;

/// The time limit of a call on one input in this run: `CPB_FUZZ_INPUT_SECONDS`, or the default.
#[must_use]
pub fn input_time_limit() -> Duration {
    let seconds = std::env::var(INPUT_SECONDS_VARIABLE).ok().and_then(|value| value.parse().ok());
    Duration::from_secs(seconds.unwrap_or(DEFAULT_INPUT_SECONDS))
}

/// Appends to the file `CPB_FUZZ_PROGRESS` names, if any, how many of its inputs `test` has given,
/// every `PROGRESS_EVERY` inputs and at the last: a long run shows how far it is.
pub fn progress(test: &str, given: u64, total: u64) {
    if given % PROGRESS_EVERY != 0 && given != total {
        return;
    }
    note(&format!("{test}: {given} of {total} inputs"));
}

/// Appends `line` to the file `CPB_FUZZ_PROGRESS` names, if any.
pub fn note(line: &str) {
    let Ok(path) = std::env::var(PROGRESS_VARIABLE) else {
        return;
    };
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        // A note that cannot be written leaves the run as it is.
        let _ = writeln!(file, "{line}");
    }
}

/// The number of inputs of each fuzzer in this run: `CPB_FUZZ_INPUTS`, or the short run. A run
/// gives at least one input: zero would let a fuzzer pass without trying anything, and the result
/// line of each fuzzer names how many it gave.
#[must_use]
pub fn inputs() -> u64 {
    std::env::var(INPUTS_VARIABLE)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(SHORT_RUN_INPUTS)
        .max(FEWEST_INPUTS)
}

/// The seed that `text`, the value of `variable`, gives: a decimal number as a result line shows it, or a
/// hexadecimal one after `0x`; none of an empty text.
fn seed_in(variable: &str, text: &str) -> Result<Option<u64>, String> {
    if text.is_empty() {
        return Ok(None);
    }
    let number = text
        .strip_prefix(HEXADECIMAL_PREFIX)
        .map_or_else(|| text.parse(), |digits| u64::from_str_radix(digits, HEXADECIMAL));
    number.map(Some).map_err(|error| format!("{variable} is {text:?}, which is no seed: {error}"))
}

/// The seed a variable of the environment gives, if it is set. A value that is no seed ends the run: one with
/// another seed than the one asked for would pass for the run asked for.
fn seed_asked(variable: &str) -> Result<Option<u64>, Failure> {
    let Some(value) = std::env::var_os(variable) else {
        return Ok(None);
    };
    Ok(seed_in(variable, &value.to_string_lossy())?)
}

/// The seed of this run: that of `CPB_FUZZ_SEED`, or `fixed`, the one of the file of the fuzzer.
///
/// # Errors
///
/// `CPB_FUZZ_SEED` is set to something else than a number of 64 bits.
pub fn run_seed(fixed: u64) -> Result<u64, Failure> {
    Ok(seed_asked(SEED_VARIABLE)?.unwrap_or(fixed))
}

/// The seed of the one schedule this run plays again, with the account of what happened: the seed of a
/// result line, in `CPB_FUZZ_SCHEDULE_SEED`; none in a run that looks for findings.
///
/// # Errors
///
/// `CPB_FUZZ_SCHEDULE_SEED` is set to something else than a number of 64 bits.
pub fn schedule_seed_asked() -> Result<Option<u64>, Failure> {
    seed_asked(SCHEDULE_SEED_VARIABLE)
}

/// The text of the variable `CPB_FUZZ_STORE_FAULT`: the one run with a fault in a store request to play again, as a
/// finding names it; none in a run that looks for findings.
#[must_use]
pub fn store_fault_asked() -> Option<String> {
    std::env::var_os(STORE_FAULT_VARIABLE)
        .map(|value| value.to_string_lossy().into_owned())
        .filter(|value| !value.is_empty())
}

/// What repeats the input number `input` of a fuzzer with the seed `seed`: the fuzzer gives the same inputs up
/// to it, in the same order to the same devices, whatever the number of inputs of the run that found it.
#[must_use]
pub fn to_repeat(seed: u64, input: u64) -> String {
    format!("{SEED_VARIABLE}={seed} {INPUTS_VARIABLE}={}", input.saturating_add(1))
}

/// The place, among `count` cipher suites, of the one that input number `input` of part number `part` of a
/// fuzzer is for: each suite gets `turn` inputs in a row, and part number n begins with suite number n, so a
/// short run of several parts meets several suites. The number of inputs of the run has no say in it, so that
/// an input is the same in a shorter run.
#[must_use]
pub fn turn_of(part: u64, input: u64, turn: u64, count: usize) -> usize {
    let turns = part.saturating_add(input.checked_div(turn).unwrap_or(0));
    let count = u64::try_from(count).unwrap_or(1).max(1);
    usize::try_from(turns % count).unwrap_or(0)
}

/// The place, among `count` stories, of the one that life number `life` of a run has, where the lives get their cipher
/// suites in rounds of `round` lives: one story after another, and one further each time both counts have run out
/// together. So `count` lives in a row, from a multiple of `count` on, have every story, and `count * round` of them
/// bring every story to every place of a round once, whatever the two numbers are. None without stories.
#[must_use]
pub fn story_at(life: u64, round: u64, count: usize) -> Option<usize> {
    let count = u64::try_from(count).ok().filter(|count| *count != 0)?;
    let round = round.max(1);
    let both_run_out = round.checked_div(common_divisor(round, count))?.saturating_mul(count);
    let further = life.checked_div(both_run_out)?;
    usize::try_from((life % count).saturating_add(further % count) % count).ok()
}

/// The greatest common divisor of two numbers, the first if the second is zero.
const fn common_divisor(first: u64, second: u64) -> u64 {
    match first.checked_rem(second) {
        Some(rest) => common_divisor(second, rest),
        None => first,
    }
}

/// One kind of change of an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// One bit turned over.
    FlipBit,
    /// One byte set to a random value.
    SetByte,
    /// A number of 1, 2 or 4 bytes, read big-endian, set to one more than the bytes that follow
    /// it (format 3.5: a length beyond what was delivered).
    LengthBeyondInput,
    /// Such a number set to the largest value of its width.
    NumberAtMaximum,
    /// Such a number set to zero.
    NumberAtZero,
    /// The input cut at a random place.
    Truncate,
    /// Random bytes added at the end.
    Extend,
    /// Random bytes inserted at a random place.
    Insert,
    /// A run of bytes removed.
    Remove,
    /// A run of bytes of another input written over a run of this one.
    Splice,
}

impl Change {
    /// Every kind of change.
    pub const ALL: [Self; 10] = [
        Self::FlipBit,
        Self::SetByte,
        Self::LengthBeyondInput,
        Self::NumberAtMaximum,
        Self::NumberAtZero,
        Self::Truncate,
        Self::Extend,
        Self::Insert,
        Self::Remove,
        Self::Splice,
    ];
}

/// A position below `length`, or 0 for an empty input.
fn position_below(random: &mut Random, length: usize) -> usize {
    usize::try_from(random.below(u64::try_from(length).unwrap_or(u64::MAX))).unwrap_or(0)
}

/// A length of a span, from 1 to `LONGEST_SPAN`.
fn span(random: &mut Random) -> usize {
    usize::try_from(random.below(LONGEST_SPAN).saturating_add(1)).unwrap_or(1)
}

/// Writes `value` big-endian into `width` bytes at `at`, as far as the input reaches.
fn write_number(bytes: &mut [u8], at: usize, width: usize, value: u64) {
    let big_endian = value.to_be_bytes();
    let start = big_endian.len().saturating_sub(width);
    for (offset, byte) in big_endian.iter().skip(start).enumerate() {
        if let Some(target) = bytes.get_mut(at.saturating_add(offset)) {
            *target = *byte;
        }
    }
}

/// The largest value of a number `width` bytes wide.
fn maximum_of_width(width: usize) -> u64 {
    let bits = u32::try_from(width).unwrap_or(u32::MAX).saturating_mul(u32::try_from(BITS_PER_BYTE).unwrap_or(0));
    1_u64.checked_shl(bits).map_or(u64::MAX, |bound| bound.saturating_sub(1))
}

/// Applies one change to `bytes`; `others` gives the runs a splice copies.
pub fn apply(random: &mut Random, change: Change, bytes: &mut Vec<u8>, others: &[Vec<u8>]) {
    let length = bytes.len();
    let at = position_below(random, length);
    let width = NUMBER_WIDTHS.get(position_below(random, NUMBER_WIDTHS.len())).copied().unwrap_or(1);
    match change {
        Change::FlipBit => {
            let bit = random.below(BITS_PER_BYTE);
            if let Some(byte) = bytes.get_mut(at) {
                *byte ^= 1_u8 << bit;
            }
        }
        Change::SetByte => {
            let value = random.bytes(1).first().copied().unwrap_or(0);
            if let Some(byte) = bytes.get_mut(at) {
                *byte = value;
            }
        }
        Change::LengthBeyondInput => {
            let following = u64::try_from(length.saturating_sub(at.saturating_add(width))).unwrap_or(u64::MAX);
            write_number(bytes, at, width, following.saturating_add(1).min(maximum_of_width(width)));
        }
        Change::NumberAtMaximum => write_number(bytes, at, width, maximum_of_width(width)),
        Change::NumberAtZero => write_number(bytes, at, width, 0),
        Change::Truncate => bytes.truncate(at),
        Change::Extend => {
            let count = span(random);
            let added = random.bytes(count);
            bytes.extend_from_slice(&added);
        }
        Change::Insert => {
            let count = span(random);
            let added = random.bytes(count);
            let tail = bytes.split_off(at.min(length));
            bytes.extend_from_slice(&added);
            bytes.extend_from_slice(&tail);
        }
        Change::Remove => {
            let end = at.saturating_add(span(random)).min(length);
            bytes.drain(at.min(end)..end);
        }
        Change::Splice => {
            let Some(other) = others.get(position_below(random, others.len())) else {
                return;
            };
            let from = position_below(random, other.len());
            let run = other.get(from..from.saturating_add(span(random)).min(other.len())).unwrap_or_default();
            for (offset, byte) in run.iter().enumerate() {
                if let Some(target) = bytes.get_mut(at.saturating_add(offset)) {
                    *target = *byte;
                }
            }
        }
    }
}

/// One input made from `seed`: one to `MAXIMUM_CHANGES` changes of random kinds. Gives the input
/// and the changes, for the result line.
pub fn mutate(random: &mut Random, seed: &[u8], others: &[Vec<u8>]) -> (Vec<u8>, Vec<Change>) {
    let mut bytes = seed.to_vec();
    let count = random.below(MAXIMUM_CHANGES).saturating_add(1);
    let mut changes = Vec::new();
    for _ in 0..count {
        let change = Change::ALL.get(position_below(random, Change::ALL.len())).copied().unwrap_or(Change::FlipBit);
        apply(random, change, &mut bytes, others);
        changes.push(change);
    }
    (bytes, changes)
}

/// The call under way: when it began, and the result line that names it if it runs too long.
type Watched = Arc<Mutex<Option<(Instant, CheckResult)>>>;

/// A thread that ends the run when a call on one input takes longer than the limit: it
/// writes the result line of that input and aborts the process, as a fuzzer does with a hang (a
/// call that never returns cannot be judged after it returns).
#[derive(Debug)]
pub struct Watchdog {
    limit: Duration,
    watched: Watched,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Starts the watchdog with the limit of this run (`input_time_limit`).
    #[must_use]
    pub fn start() -> Self {
        Self::start_for(1)
    }

    /// Starts the watchdog for inputs that take `long_calls` calls, each of which may take the limit of this
    /// run: a step of a schedule in which the group owner signs more than once.
    #[must_use]
    pub fn start_for(long_calls: u32) -> Self {
        let limit = input_time_limit().saturating_mul(long_calls);
        let watched: Watched = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let watched = Arc::clone(&watched);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(WATCH_INTERVAL);
                    let guard = watched.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some((began, result)) = guard.as_ref() {
                        if began.elapsed() > limit {
                            // The line is the finding; nothing is left to do if it cannot be written.
                            let _ = result.log();
                            std::process::abort();
                        }
                    }
                }
            })
        };
        Self { limit, watched, stop, thread: Some(thread) }
    }

    /// The limit it holds a call to.
    #[must_use]
    pub const fn limit(&self) -> Duration {
        self.limit
    }

    /// The result line of an input that ran too long.
    #[must_use]
    pub fn too_long(&self, test: &str, section: &str, seed: u64, input: &str) -> CheckResult {
        CheckResult {
            test: test.to_owned(),
            requirements: Vec::new(),
            section: section.to_owned(),
            expected: format!(
                "the calls on one input return within the limit of this run, {} seconds",
                self.limit.as_secs()
            ),
            observed: format!("{input}: a call had not returned when the limit passed; the run was ended"),
            seed,
            outcome: Outcome::Failed,
        }
    }

    /// Watches the call that follows, with the result line it writes if the call runs too long.
    pub fn begin(&self, result: CheckResult) {
        *self.watched.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), result));
    }

    /// Makes the calls of `act` on one input under the watch: with the message or the record go the
    /// snapshots around it, the checks of the oracle and the wipe that ends a run, since each of
    /// them calls the library and can hang as `receive` can.
    pub fn watch<Given>(&self, result: CheckResult, act: impl FnOnce() -> Given) -> Given {
        self.begin(result);
        let given = act();
        self.end();
        given
    }

    /// Ends the watch of the call; gives how long it took.
    pub fn end(&self) -> Duration {
        let began = self.watched.lock().unwrap_or_else(PoisonError::into_inner).take();
        began.map_or(Duration::ZERO, |(instant, _)| instant.elapsed())
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            // A watchdog that failed has already aborted the run.
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        Change, Random, SEED_VARIABLE, apply, maximum_of_width, mutate, seed_in, story_at, to_repeat, turn_of,
        write_number,
    };

    #[test]
    fn numbers_are_written_big_endian_within_the_input() {
        let mut bytes = vec![0_u8; 3];
        write_number(&mut bytes, 1, 2, 0x0102);
        assert_eq!(bytes, [0, 1, 2]);
        write_number(&mut bytes, 2, 4, u64::MAX);
        assert_eq!(bytes, [0, 1, 0xFF]);
    }

    #[test]
    fn the_largest_values_of_the_widths() {
        assert_eq!(maximum_of_width(1), 0xFF);
        assert_eq!(maximum_of_width(2), 0xFFFF);
        assert_eq!(maximum_of_width(4), 0xFFFF_FFFF);
        assert_eq!(maximum_of_width(8), u64::MAX);
    }

    #[test]
    fn every_change_works_on_an_empty_input() {
        let mut random = Random::new(1);
        for change in Change::ALL {
            let mut bytes = Vec::new();
            apply(&mut random, change, &mut bytes, &[vec![1, 2, 3]]);
        }
    }

    #[test]
    fn the_same_seed_makes_the_same_inputs() {
        let seed = b"a message of the bus".to_vec();
        let first = mutate(&mut Random::new(7), &seed, &[]);
        let second = mutate(&mut Random::new(7), &seed, &[]);
        assert_eq!(first, second);
    }

    #[test]
    fn a_seed_is_read_as_a_result_line_shows_it() {
        let read = |text: &str| seed_in(SEED_VARIABLE, text);
        assert_eq!(read("5068093459126767701"), Ok(Some(5_068_093_459_126_767_701)));
        assert_eq!(read("0x46555A5A494E5055"), Ok(Some(0x4655_5A5A_494E_5055)));
        assert_eq!(read(&u64::MAX.to_string()), Ok(Some(u64::MAX)));
        assert_eq!(read(""), Ok(None));
        for wrong in ["seven", "-1", "0x", "18446744073709551616", " 7"] {
            assert!(read(wrong).is_err_and(|error| error.contains(SEED_VARIABLE)), "{wrong:?}");
        }
    }

    #[test]
    fn the_input_after_the_last_is_the_number_of_inputs_that_repeats_it() {
        assert_eq!(to_repeat(7, 0), "CPB_FUZZ_SEED=7 CPB_FUZZ_INPUTS=1");
        assert_eq!(to_repeat(7, 41), "CPB_FUZZ_SEED=7 CPB_FUZZ_INPUTS=42");
    }

    #[test]
    fn every_story_comes_to_every_place_of_a_round_whatever_their_numbers() {
        const MOST_STORIES: u64 = 30;
        const LONGEST_ROUND: u64 = 14;
        for (stories, round) in (1..=MOST_STORIES).flat_map(|stories| (1..=LONGEST_ROUND).map(move |of| (stories, of)))
        {
            let count = usize::try_from(stories).unwrap_or_default();
            let lives = stories * round;
            let of = |life: u64| story_at(life, round, count);
            let met: BTreeSet<_> = (0..lives).map(|life| (life % round, of(life))).collect();
            assert!(met.iter().all(|(_, story)| story.is_some_and(|story| story < count)));
            assert_eq!(u64::try_from(met.len()), Ok(lives), "{stories} stories, rounds of {round} lives");
            for first in (0..lives).step_by(count) {
                let in_a_row: BTreeSet<_> = (first..first + stories).map(of).collect();
                assert_eq!(in_a_row.len(), count, "{stories} stories, rounds of {round} lives, from life {first}");
            }
        }
        assert_eq!(story_at(7, 0, 3), Some(0));
        assert_eq!(story_at(7, 2, 0), None);
    }

    #[test]
    fn every_suite_has_its_turns() {
        let turns =
            |part: u64, inputs: u64| -> Vec<usize> { (0..inputs).map(|input| turn_of(part, input, 2, 3)).collect() };
        assert_eq!(turns(0, 8), [0, 0, 1, 1, 2, 2, 0, 0]);
        assert_eq!(turns(1, 4), [1, 1, 2, 2]);
        assert_eq!(turns(5, 2), [2, 2]);
        // One suite takes every input; none is not a division by zero.
        assert_eq!(turn_of(4, 9, 2, 1), 0);
        assert_eq!(turn_of(4, 9, 2, 0), 0);
    }
}
