// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Changes of scripts in the form of bytes, for a search that keeps the lives which reach something new and goes on
//! from them. Every change goes by whole records, so that the steps it leaves alone stay as they were, and none
//! touches the cipher suite: a search is in one. A script that is changed goes on with random steps until it has
//! `MOST_STEPS`, as random scripts have: what goes wrong only late in a life is not met by short ones.

use cpb_simulator::Random;

use super::{
    Act, BEGINNING, Beginning, CHOICES_OF_A_STEP, END, End, MOST_STEPS, NETWORK, RECORD_LENGTH, SEED, Script, Step,
};
use crate::SUITES;
use crate::lives::Move;
use crate::schedules::pick;

/// The length of the longest script.
pub const LONGEST: usize = RECORD_LENGTH * (MOST_STEPS + 1);
/// The most changes made at once.
const MOST_CHANGES: u64 = 4;
/// The most steps that one change repeats, takes out or moves.
const MOST_STEPS_AT_ONCE: usize = 8;
/// Of a byte that is changed, one in so many becomes any byte, and the others one below `SMALL_NUMBERS`: most
/// choices are among a few things.
const ANY_BYTE_ONE_IN: u64 = 4;
const SMALL_NUMBERS: u64 = 8;
/// What the bits of the byte of the network are below.
const NETWORKS: u64 = 8;

type Record = [u8; RECORD_LENGTH];

/// One change of the steps of a script or of its header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    /// A new step comes in.
    Insert,
    /// Some steps go.
    TakeOut,
    /// Some steps come once more, at any place.
    Repeat,
    /// Some steps go to another place.
    Relocate,
    /// All steps from one on go, so that the life goes on from there with others.
    GoOnFrom,
    /// A choice of a step is another.
    Choice,
    /// A step is another, with the same choices.
    Number,
    /// The header says something else.
    Header,
}

impl Change {
    /// Every change; one that stands here twice comes twice as often.
    const ALL: [Self; 11] = [
        Self::Insert,
        Self::Insert,
        Self::TakeOut,
        Self::Repeat,
        Self::Relocate,
        Self::GoOnFrom,
        Self::GoOnFrom,
        Self::Choice,
        Self::Choice,
        Self::Number,
        Self::Header,
    ];
}

/// The header of `bytes` and the records of its steps, of which there are no more than a script has.
fn records_of(bytes: &[u8]) -> (Record, Vec<Record>) {
    let mut records = bytes.chunks(RECORD_LENGTH).map(|part| {
        let mut record = [0; RECORD_LENGTH];
        for (place, byte) in record.iter_mut().zip(part) {
            *place = *byte;
        }
        record
    });
    let header = records.next().unwrap_or_default();
    (header, records.take(MOST_STEPS).collect())
}

fn bytes_of(header: Record, steps: &[Record]) -> Vec<u8> {
    let kept = steps.iter().take(MOST_STEPS);
    [&header].into_iter().chain(kept).flatten().copied().collect()
}

fn number_of_a_step(random: &mut Random) -> u8 {
    Act::NUMBERED.get(pick(random, Act::NUMBERED.len())).map_or(0, |(number, _, _)| *number)
}

fn byte_of_a_choice(random: &mut Random) -> u8 {
    let bound = if random.chance(1, ANY_BYTE_ONE_IN) { u64::from(u8::MAX) + 1 } else { SMALL_NUMBERS };
    u8::try_from(random.below(bound)).unwrap_or(0)
}

/// Writes `byte` at the place `place` of `record`.
fn write(record: &mut Record, place: usize, byte: u8) {
    if let Some(old) = record.get_mut(place) {
        *old = byte;
    }
}

/// Some steps that follow one another, by their places; none if there is no step.
fn some_steps(random: &mut Random, count: usize) -> std::ops::Range<usize> {
    let first = pick(random, count);
    let length = pick(random, MOST_STEPS_AT_ONCE.min(count.saturating_sub(first))).saturating_add(1);
    first..first.saturating_add(length).min(count)
}

/// Puts `new` among `steps`, at any place.
fn put_in(random: &mut Random, steps: &mut Vec<Record>, new: Vec<Record>) {
    let place = pick(random, steps.len().saturating_add(1));
    steps.splice(place..place, new);
}

fn change_header(random: &mut Random, header: &mut Record) {
    const PARTS: [usize; 4] = [BEGINNING, NETWORK, END, SEED];
    let place = PARTS.get(pick(random, PARTS.len())).copied().unwrap_or(SEED);
    if place == SEED {
        let byte = SEED.saturating_add(pick(random, RECORD_LENGTH.saturating_sub(SEED)));
        write(header, byte, u8::try_from(random.below(u64::from(u8::MAX) + 1)).unwrap_or(0));
        return;
    }
    let kinds = match place {
        BEGINNING => u64::try_from(Beginning::NAMED.len()).unwrap_or(1),
        END => u64::try_from(End::ALL.len()).unwrap_or(1),
        _ => NETWORKS,
    };
    write(header, place, u8::try_from(random.below(kinds)).unwrap_or(0));
}

fn apply(random: &mut Random, change: Change, header: &mut Record, steps: &mut Vec<Record>) {
    match change {
        Change::Insert => {
            let mut record = [0; RECORD_LENGTH];
            for place in &mut record {
                *place = byte_of_a_choice(random);
            }
            write(&mut record, 0, number_of_a_step(random));
            put_in(random, steps, vec![record]);
        }
        Change::TakeOut => {
            let some = some_steps(random, steps.len());
            steps.drain(some);
        }
        Change::Repeat => {
            let some = some_steps(random, steps.len());
            let repeated = steps.get(some).map(<[Record]>::to_vec).unwrap_or_default();
            put_in(random, steps, repeated);
        }
        Change::Relocate => {
            let some = some_steps(random, steps.len());
            let moved = steps.drain(some).collect();
            put_in(random, steps, moved);
        }
        Change::GoOnFrom => steps.truncate(pick(random, steps.len())),
        Change::Choice => {
            let place = pick(random, CHOICES_OF_A_STEP).saturating_add(1);
            let step = pick(random, steps.len());
            let byte = byte_of_a_choice(random);
            if let Some(record) = steps.get_mut(step) {
                write(record, place, byte);
            }
        }
        Change::Number => {
            let step = pick(random, steps.len());
            let number = number_of_a_step(random);
            if let Some(record) = steps.get_mut(step) {
                write(record, 0, number);
            }
        }
        Change::Header => change_header(random, header),
    }
}

/// `steps`, and random ones after them up to `MOST_STEPS`.
fn filled(random: &mut Random, mut steps: Vec<Record>) -> Vec<Record> {
    let missing = MOST_STEPS.saturating_sub(steps.len());
    steps.extend((0..missing).map(|_| Step::random(random).to_record()));
    steps
}

/// The script `bytes` with a few changes, and as long as scripts get.
#[must_use]
pub fn changed(bytes: &[u8], random: &mut Random) -> Vec<u8> {
    let (mut header, mut steps) = records_of(bytes);
    for _ in 0..=random.below(MOST_CHANGES) {
        let change = Change::ALL.get(pick(random, Change::ALL.len())).copied().unwrap_or(Change::Insert);
        apply(random, change, &mut header, &mut steps);
    }
    bytes_of(header, &filled(random, steps))
}

/// A script that begins as `first` does, up to one of its steps, and goes on as `second` does from one of its own;
/// it is as long as scripts get.
#[must_use]
pub fn joined(first: &[u8], second: &[u8], random: &mut Random) -> Vec<u8> {
    let (header, mut steps) = records_of(first);
    let (_, others) = records_of(second);
    steps.truncate(pick(random, steps.len().saturating_add(1)));
    let from = pick(random, others.len().saturating_add(1));
    steps.extend(others.into_iter().skip(from));
    bytes_of(header, &filled(random, steps))
}

/// Short scripts that a search begins with: at each beginning, each step alone, after which the network comes to
/// rest. Half of the groups are closed at the end.
#[must_use]
pub fn first_scripts() -> Vec<Script> {
    let [suite, ..] = SUITES;
    let begun = Beginning::ALL.into_iter().flat_map(|beginning| Act::NUMBERED.map(|(_, _, act)| (beginning, act)));
    let ends = End::ALL.into_iter().cycle();
    begun
        .zip(ends)
        .map(|((beginning, act), (end, _))| {
            let steps = [act, Act::Move(Move::Rest)].map(|act| Step { act, choices: [0; CHOICES_OF_A_STEP] }).to_vec();
            Script { suite, beginning, end, steps, ..Script::from_bytes(&[]) }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use cpb_simulator::Random;

    use super::{
        Act, Beginning, Change, LONGEST, MOST_STEPS, RECORD_LENGTH, Script, apply, changed, first_scripts, joined,
        records_of,
    };
    use crate::SUITES;

    const SEED_OF_THE_TESTS: u64 = 5;
    const ROUNDS: usize = 2000;

    fn script(random: &mut Random, steps: usize) -> Vec<u8> {
        Script::random(random, SUITES[1], steps).to_bytes()
    }

    #[test]
    fn a_changed_script_is_one_of_the_same_suite_and_within_the_length() {
        let mut random = Random::new(SEED_OF_THE_TESTS);
        let mut bytes = script(&mut random, 1);
        for _ in 0..ROUNDS {
            bytes = changed(&bytes, &mut random);
            let read = Script::from_bytes(&bytes);
            assert_eq!(read.suite, SUITES[1]);
            assert!(bytes.len() <= LONGEST && bytes.len() % RECORD_LENGTH == 0);
            assert_eq!(read.steps.len(), MOST_STEPS, "a step is missing or has a number that no step has");
        }
    }

    /// All but the steps that a change is about stay as they were, in their order.
    #[test]
    fn a_change_leaves_the_other_steps_as_they_were() {
        let mut random = Random::new(SEED_OF_THE_TESTS);
        for change in Change::ALL {
            for _ in 0..ROUNDS / MOST_STEPS {
                let (mut header, old) = records_of(&script(&mut random, MOST_STEPS / 2));
                let mut new = old.clone();
                apply(&mut random, change, &mut header, &mut new);
                let same_first = old.iter().zip(&new).take_while(|(one, other)| one == other).count();
                let same_last = old.iter().rev().zip(new.iter().rev()).take_while(|(one, other)| one == other).count();
                match change {
                    Change::Insert | Change::TakeOut | Change::Repeat | Change::GoOnFrom => {
                        assert!(same_first + same_last >= old.len().min(new.len()), "{change:?}");
                    }
                    Change::Choice | Change::Number => assert!(same_first + same_last + 1 >= old.len(), "{change:?}"),
                    Change::Relocate => {
                        let sorted = |steps: &[_]| {
                            let mut steps = steps.to_vec();
                            steps.sort_unstable();
                            steps
                        };
                        assert_eq!(sorted(&old), sorted(&new));
                    }
                    Change::Header => assert_eq!(old, new),
                }
            }
        }
    }

    #[test]
    fn a_script_without_steps_or_of_no_bytes_gets_all_of_them() {
        let mut random = Random::new(SEED_OF_THE_TESTS);
        for bytes in [&[][..], &[1, 2], &[1; RECORD_LENGTH]] {
            assert_eq!(Script::from_bytes(&changed(bytes, &mut random)).steps.len(), MOST_STEPS);
        }
    }

    #[test]
    fn a_joined_script_begins_as_the_first_and_goes_on_as_the_second() {
        let mut random = Random::new(SEED_OF_THE_TESTS);
        let mut going_on = 0;
        for _ in 0..ROUNDS {
            let [first, second] = [(); 2].map(|()| script(&mut random, MOST_STEPS));
            let result = joined(&first, &second, &mut random);
            assert_eq!(result.len(), LONGEST);
            assert_eq!(result.get(..RECORD_LENGTH), first.get(..RECORD_LENGTH));
            let [first, second, result] = [first, second, result].map(|bytes| records_of(&bytes).1);
            let of_the_first = result.iter().zip(&first).take_while(|(one, other)| one == other).count();
            let rest = result.get(of_the_first..).unwrap_or_default();
            let Some(from) = second.iter().position(|step| Some(step) == rest.first()) else { continue };
            assert!(second.iter().skip(from).zip(rest).all(|(one, other)| one == other));
            going_on += 1;
        }
        assert!(going_on > ROUNDS / 2, "{going_on}");
    }

    #[test]
    fn a_search_begins_with_every_step_at_every_beginning() {
        let scripts = first_scripts();
        let met: BTreeSet<(Beginning, Option<Act>)> =
            scripts.iter().map(|script| (script.beginning, script.steps.first().map(|step| step.act))).collect();
        assert_eq!(met.len(), Beginning::ALL.len() * Act::NUMBERED.len());
        assert_eq!(scripts.len(), met.len());
    }
}
