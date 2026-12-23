// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the fuzzers of the tests share: a mutator of byte strings, a watchdog that bounds the time
//! of the calls on one input, and the number of inputs of a run. `judge` says what the text makes of
//! a changed input.
//!
//! The fuzzers know nothing of the library's code: they change inputs a run of the bus gave, give
//! them to a core through the interface, and judge what comes back by the text and by the oracle of
//! the bus model. Everything comes from the seed of the run, so a finding repeats with its seed and
//! the number of its input.

use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cpb_simulator::Random;
use cpb_simulator::results::{CheckResult, Outcome};

/// Inputs of one fuzzer in a run that is not long: what the run of the tests gives it.
pub const SHORT_RUN_INPUTS: u64 = 200;
/// The fewest inputs a fuzzer gives in a run.
const FEWEST_INPUTS: u64 = 1;
/// The variable that sets the number of inputs of each fuzzer, for the long runs on a server.
pub const INPUTS_VARIABLE: &str = "CPB_FUZZ_INPUTS";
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
    let Ok(path) = std::env::var(PROGRESS_VARIABLE) else {
        return;
    };
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        // A note that cannot be written leaves the run as it is.
        let _ = writeln!(file, "{test}: {given} of {total} inputs");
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

/// The seed of the one schedule this run plays again, with the account of what happened: the seed of a
/// result line, in `CPB_FUZZ_SCHEDULE_SEED`; none in a run that looks for findings.
#[must_use]
pub fn schedule_seed_asked() -> Option<u64> {
    std::env::var(SCHEDULE_SEED_VARIABLE).ok().and_then(|value| value.parse().ok())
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
        let limit = input_time_limit();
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

/// The result line of an input that ran too long.
#[must_use]
pub fn too_long(test: &str, section: &str, seed: u64, input: &str) -> CheckResult {
    CheckResult {
        test: test.to_owned(),
        requirements: Vec::new(),
        section: section.to_owned(),
        expected: format!(
            "the calls on one input return within the limit of this run, {} seconds",
            input_time_limit().as_secs()
        ),
        observed: format!("{input}: a call had not returned when the limit passed; the run was ended"),
        seed,
        outcome: Outcome::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::{Change, Random, apply, maximum_of_width, mutate, write_number};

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
}
