// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The life of a group of core devices as something written down: a `Script` says the cipher suite, how the
//! group stood at the beginning, what its network does, and then one step after another, each with the choices it
//! takes. The same script gives the same life. It has two forms:
//!
//! - bytes, for a search that changes them: a header of `RECORD_LENGTH` bytes and then a record of as many for
//!   each step. Any bytes are a script: what is missing is 0, and a number beyond the last of its kind is taken
//!   by its remainder. The first byte of a step is its number, which it keeps for good; under one that no step
//!   has nothing happens. The choices of one step stand in its own record alone, so that a step changed, added or
//!   taken out leaves those of the others as they were;
//! - text, for people and for the files of `kept-lives`: a line for each part of the header and for each step,
//!   whose name the bytes of its choices follow, but for zeros at the end. `#` begins a comment. A line `reaches`
//!   names a situation (`crate::reached`) that the steps have to come to, each after that of the line before.
//!
//! A script with such a line is kept for what it comes to: if it no longer does, or one of its store faults meets no
//! request, the life missed its situation, although nothing went wrong. The bytes do not hold these lines.
//!
//! `Player` plays scripts. It makes the group of each beginning once, whose devices then lose their power, and
//! every life goes on from the records they hold.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use cpb_simulator::network::Envelope;
use cpb_simulator::world::{PlannedFault, RecordFault, StoreFault};
use cpb_simulator::{Choices, Faults, Random, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_record_kind};

use crate::at_rest::rest;
use crate::builds::share_out;
use crate::found::{kind_of, without_history};
use crate::full_load::check_full_load;
use crate::fuzz::Watchdog;
use crate::group::{settle_network, step_ok};
use crate::lives::store_faults::{Due, GivenFault};
use crate::lives::{CORE_MEMBERS, FAULT_ONE_IN, Life, Move, Storage, unlawful_calls};
use crate::reached::{Met, Reached, Role, Situation, counted, first_missed};
use crate::schedules::{pick, tell_the_run};
use crate::tally::{FaultFate, KEPT_LIFE_EXTENSION, SoFar, Stage, Tally, Weight};
use crate::{Claim, Failure, Outcome, SUITES, Strength, record};

/// The bytes of the header and of each step.
pub const RECORD_LENGTH: usize = 8;
/// The bytes of a step after its number.
const CHOICES_OF_A_STEP: usize = RECORD_LENGTH - 1;
/// The most steps of a script: the bytes after them are not read.
pub const MOST_STEPS: usize = 64;
/// Of so many random lives one begins as a kept life does: chance alone never comes to what some of them reach.
const ONE_FROM_A_KEPT_LIFE: u64 = 8;
/// Step numbers are taken by their remainder of this; those that no step has are free for later ones.
const STEP_NUMBERS: u8 = 64;
/// A `HoldMessage` step keeps its message for fewer steps than this beyond one.
const MOST_STEPS_HELD: u64 = 12;
/// The moves that change what the group owner signed.
const GROUP_CHANGES: [Move; 6] =
    [Move::NextGroupState, Move::Permission, Move::Removal, Move::Admission, Move::OwnerKeyUpdate, Move::NewHost];
/// How many of the next store requests a `StoreFault` step chooses among.
const NEXT_REQUESTS: u64 = 16;
/// The time limit of a step counts this many signatures of the group owner: moving the host makes up to six, and
/// a step may bring the network to rest.
const OWNER_SIGNATURES_OF_A_STEP: u32 = 12;
/// What stands before the script in the text of a finding.
pub const BEFORE_THE_SCRIPT: &str = "; its script:\n";
/// What a run does once it has taken the steps of its script.
const AFTER_THE_STEPS: &str = "after the steps";
const SECTION: &str = "models/bus/bus.pyv; format 12; api.md 5.2, 9.1";
/// The seed of the groups at their beginnings.
const SEED_OF_THE_BEGINNINGS: u64 = 0x0042_4547_494E;
/// The seed of the choices of the network in a step is made of its record with this multiplier, the prime of the
/// 64-bit FNV hash.
const MIXING_PRIME: u64 = 0x0100_0000_01B3;

/// Where the parts of the header stand.
const SUITE: usize = 0;
const BEGINNING: usize = 1;
const NETWORK: usize = 2;
const END: usize = 3;
const SEED: usize = 4;
/// The bits of the byte of the network.
const LOSES: u8 = 1;
const REPEATS: u8 = 2;
const REORDERS: u8 = 4;

const COMMENT: char = '#';
/// The word before a situation that the steps have to come to.
const REACHES: &str = "reaches";
const HEXADECIMAL_PREFIX: &str = "0x";
const HEXADECIMAL: u32 = 16;

/// How the group stands when a life begins. The numbers are those of the bytes: a new one comes last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Beginning {
    /// A host and `CORE_MEMBERS` group members in the first epoch.
    NewGroup,
    /// The group owner has updated the owner key once.
    LaterEpoch,
    /// A group member has become the host, and the former host is a group member.
    MovedHost,
}

impl Beginning {
    /// Every beginning.
    pub const ALL: [Self; 3] = [Self::NewGroup, Self::LaterEpoch, Self::MovedHost];

    const NAMED: [(Self, &'static str); 3] =
        [(Self::NewGroup, "new-group"), (Self::LaterEpoch, "later-epoch"), (Self::MovedHost, "moved-host")];

    /// The moves that lead there from a new group.
    const fn moves(self) -> &'static [Move] {
        match self {
            Self::NewGroup => &[],
            Self::LaterEpoch => &[Move::OwnerKeyUpdate],
            Self::MovedHost => &[Move::NewHost],
        }
    }
}

/// How a life ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum End {
    /// The group works again.
    Working,
    /// The group owner closes the group.
    Closed,
}

impl End {
    const ALL: [(Self, &'static str); 2] = [(Self::Working, "working"), (Self::Closed, "closed")];
}

/// What a step does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Act {
    /// A move of a random life.
    Move(Move),
    /// The network delivers one message, whichever it holds.
    DeliverMessage,
    /// The network loses one message, whichever it holds.
    LoseMessage,
    /// One of the next store requests goes wrong, in one of the ways of `StoreFault`. It is one that a device
    /// makes when it is given a message, the time or another call whose outcome a life does not rely on.
    StoreFault,
    /// As `StoreFault`, for the next request that a device of one role makes for a record of one kind: such a step
    /// means the same when a library asks for its records in another order. Its choices are the way in
    /// `StoreFault::WAYS`, the role in `Role::ALL`, the kind in `cpb_record_kind::ALL`, and 1 for a deletion.
    RecordFault,
    /// The network keeps one message, whichever it holds, and has it again behind the others some steps later.
    HoldMessage,
}

impl Act {
    /// The number and the name of each: a number, once given, is of that step for good.
    const NUMBERED: [(u8, &'static str, Self); 29] = [
        (1, "deliver-some", Self::Move(Move::Deliver)),
        (2, "rest", Self::Move(Move::Rest)),
        (3, "transfer", Self::Move(Move::Transfer)),
        (4, "new-session", Self::Move(Move::NewSession)),
        (5, "power-failure", Self::Move(Move::PowerFailure)),
        (6, "next-deadline", Self::Move(Move::NextDeadline)),
        (7, "suspension", Self::Move(Move::Suspension)),
        (8, "next-group-state", Self::Move(Move::NextGroupState)),
        (9, "permission", Self::Move(Move::Permission)),
        (10, "removal", Self::Move(Move::Removal)),
        (11, "bootstrapping", Self::Move(Move::Bootstrapping)),
        (12, "admission", Self::Move(Move::Admission)),
        (13, "owner-key-update", Self::Move(Move::OwnerKeyUpdate)),
        (14, "new-host", Self::Move(Move::NewHost)),
        (15, "replay", Self::Move(Move::Replay)),
        (16, "partition", Self::Move(Move::Partition)),
        (17, "copy", Self::Move(Move::Copy)),
        (18, "heard-of-a-copy", Self::Move(Move::HeardOfACopy)),
        (19, "overtaken-packets", Self::Move(Move::OvertakenPackets)),
        (20, "deliver-message", Self::DeliverMessage),
        (21, "lose-message", Self::LoseMessage),
        (22, "store-fault", Self::StoreFault),
        (23, "record-fault", Self::RecordFault),
        (24, "failing-record", Self::Move(Move::FailingRecord)),
        (25, "slow-application", Self::Move(Move::SlowApplication)),
        (26, "late-answers", Self::Move(Move::LateAnswers)),
        (27, "lost-packets", Self::Move(Move::LostPackets)),
        (28, "last-sessions", Self::Move(Move::LastSessions)),
        (29, "hold-message", Self::HoldMessage),
    ];

    /// The steps of random scripts. `RecordFault` is none: most roles and kinds of record that it can name go with no
    /// store request, and `Move::FailingRecord` chooses among those that do.
    fn random() -> Vec<Self> {
        Self::NUMBERED
            .iter()
            .map(|(_, _, act)| *act)
            .filter(|act| ![Self::RecordFault, Self::HoldMessage].contains(act))
            .collect()
    }

    fn name(self) -> &'static str {
        Self::NUMBERED.iter().find(|(_, _, act)| *act == self).map_or("", |(_, name, _)| name)
    }

    /// What the step is to the length of a life.
    const fn weight(self) -> Weight {
        match self {
            Self::Move(step) => step.weight(),
            Self::DeliverMessage | Self::LoseMessage | Self::StoreFault | Self::RecordFault | Self::HoldMessage => {
                Weight::Delivers
            }
        }
    }
}

/// One step: what it does and the bytes of its choices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// What it does.
    pub act: Act,
    /// The bytes that its choices are read from, one after another.
    pub choices: [u8; CHOICES_OF_A_STEP],
}

/// The choices of a step, read from its bytes; those beyond the last are 0, the first of what there is to choose
/// from and the more usual one of two.
#[derive(Clone, Debug)]
pub struct WrittenChoices {
    bytes: [u8; CHOICES_OF_A_STEP],
    next: usize,
}

impl WrittenChoices {
    /// The choices written in `bytes`.
    #[must_use]
    pub const fn new(bytes: [u8; CHOICES_OF_A_STEP]) -> Self {
        Self { bytes, next: 0 }
    }

    fn byte(&mut self) -> u64 {
        let byte = self.bytes.get(self.next).copied().unwrap_or(0);
        self.next = self.next.saturating_add(1);
        u64::from(byte)
    }
}

impl Choices for WrittenChoices {
    /// One thing takes no byte, and more than 256 take two.
    fn below(&mut self, bound: u64) -> u64 {
        const VALUES_OF_A_BYTE: u64 = 1 << u8::BITS;
        if bound <= 1 {
            return 0;
        }
        let mut number = self.byte();
        if bound > VALUES_OF_A_BYTE {
            number = number.saturating_mul(VALUES_OF_A_BYTE).saturating_add(self.byte());
        }
        number.checked_rem(bound).unwrap_or(0)
    }

    /// The last ones of `denominator` are true, so that a byte 0 is false.
    fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        self.below(denominator) >= denominator.saturating_sub(numerator)
    }
}

/// The life of a group, written down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    /// The cipher suite of the group.
    pub suite: cpb_cipher_suite,
    /// How the group stands when it begins.
    pub beginning: Beginning,
    /// What the network does with the messages.
    pub faults: Faults,
    /// How it ends.
    pub end: End,
    /// What the random values of the devices follow from.
    pub seed: u32,
    /// The steps.
    pub steps: Vec<Step>,
    /// What the steps have to come to, in order; nothing in a script that is not kept for a situation.
    pub reaches: Vec<Situation>,
}

/// The one of `named` with the number `number`, by its remainder.
fn numbered<Kind: Copy>(named: &[(Kind, &'static str)], number: u8) -> Option<Kind> {
    usize::from(number).checked_rem(named.len()).and_then(|place| named.get(place)).map(|(kind, _)| *kind)
}

/// The place and the name of `kind` among `named`.
fn place_of<Kind: Copy + PartialEq>(named: &[(Kind, &'static str)], kind: Kind) -> (u8, &'static str) {
    let place = named.iter().position(|(one, _)| *one == kind).unwrap_or(0);
    (u8::try_from(place).unwrap_or(0), named.get(place).map_or("", |(_, name)| name))
}

fn network(byte: u8) -> Faults {
    let one_in = |bit: u8| if byte & bit == 0 { 0 } else { FAULT_ONE_IN };
    Faults { drop_one_in: one_in(LOSES), duplicate_one_in: one_in(REPEATS), reorder: byte & REORDERS != 0 }
}

/// The words of the text for what a network does, each with whether it does so.
fn words_of(faults: Faults) -> [(&'static str, bool, u8); 3] {
    [
        ("loses", faults.drop_one_in != 0, LOSES),
        ("repeats", faults.duplicate_one_in != 0, REPEATS),
        ("reorders", faults.reorder, REORDERS),
    ]
}

impl Script {
    /// The script that `bytes` are, whatever they are.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut records = bytes.chunks(RECORD_LENGTH);
        let header = records.next().unwrap_or_default();
        let part = |place: usize| header.get(place).copied().unwrap_or(0);
        let mut seed = [0; size_of::<u32>()];
        for (place, byte) in seed.iter_mut().enumerate() {
            *byte = part(SEED.saturating_add(place));
        }
        let suite = usize::from(part(SUITE)).checked_rem(SUITES.len()).and_then(|place| SUITES.get(place)).copied();
        let [first_suite, ..] = SUITES;
        Self {
            suite: suite.unwrap_or(first_suite),
            beginning: numbered(&Beginning::NAMED, part(BEGINNING)).unwrap_or(Beginning::NewGroup),
            faults: network(part(NETWORK)),
            end: numbered(&End::ALL, part(END)).unwrap_or(End::Working),
            seed: u32::from_be_bytes(seed),
            steps: records.take(MOST_STEPS).filter_map(Step::from_record).collect(),
            reaches: Vec::new(),
        }
    }

    /// The bytes of the script: `from_bytes` gives it again, but for what it has to come to.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let suite = SUITES.iter().position(|suite| *suite == self.suite).and_then(|place| u8::try_from(place).ok());
        let network = words_of(self.faults).iter().filter(|(_, is_so, _)| *is_so).map(|(_, _, bit)| *bit).sum();
        let mut bytes = vec![
            suite.unwrap_or(0),
            place_of(&Beginning::NAMED, self.beginning).0,
            network,
            place_of(&End::ALL, self.end).0,
        ];
        bytes.extend(self.seed.to_be_bytes());
        for step in &self.steps {
            bytes.push(step.number());
            bytes.extend(step.choices);
        }
        bytes
    }

    /// The script that `text` tells.
    ///
    /// # Errors
    ///
    /// A line is none of a script; the error names it.
    pub fn from_text(text: &str) -> Result<Self, String> {
        let mut script = Self::from_bytes(&[]);
        for (number, line) in (1_usize..).zip(text.lines()) {
            let told = line.split(COMMENT).next().unwrap_or_default();
            let mut words = told.split_whitespace();
            let Some(first) = words.next() else { continue };
            let rest: Vec<&str> = words.collect();
            script.read_line(first, &rest).ok_or_else(|| format!("line {number} is none of a script: {line}"))?;
        }
        if script.steps.len() > MOST_STEPS {
            return Err(format!("{} steps, more than {MOST_STEPS}", script.steps.len()));
        }
        Ok(script)
    }

    /// Reads one line; none if it is none of a script.
    fn read_line(&mut self, first: &str, rest: &[&str]) -> Option<()> {
        match (first, rest) {
            ("suite", [number]) => {
                let number = u32::from_str_radix(number.strip_prefix(HEXADECIMAL_PREFIX)?, HEXADECIMAL).ok()?;
                self.suite = SUITES.into_iter().find(|suite| suite.0 == number)?;
            }
            ("beginning", [word]) => {
                self.beginning = Beginning::NAMED.into_iter().find(|(_, name)| name == word)?.0;
            }
            ("end", [word]) => self.end = End::ALL.into_iter().find(|(_, name)| name == word)?.0,
            ("seed", [number]) => self.seed = number.parse().ok()?,
            ("network", words) => {
                let mut byte = 0;
                for word in words {
                    byte |= words_of(Faults::default()).into_iter().find(|(name, _, _)| name == word)?.2;
                }
                self.faults = network(byte);
            }
            (REACHES, words) => self.reaches.push(Situation::from_words(words)?),
            (name, bytes) => {
                let (_, _, act) = Act::NUMBERED.into_iter().find(|(_, one, _)| *one == name)?;
                let mut choices = [0; CHOICES_OF_A_STEP];
                if bytes.len() > choices.len() {
                    return None;
                }
                for (choice, byte) in choices.iter_mut().zip(bytes) {
                    *choice = byte.parse().ok()?;
                }
                self.steps.push(Step { act, choices });
            }
        }
        Some(())
    }

    /// The script of a random life with the choices of `random`, in the cipher suite `suite`: one in
    /// `ONE_FROM_A_KEPT_LIFE` begins with the steps of one of `kept` and goes on by chance.
    pub fn of_a_random_life(random: &mut Random, suite: cpb_cipher_suite, kept: &[Self]) -> Self {
        let goes_on = random.chance(1, ONE_FROM_A_KEPT_LIFE);
        let begun = if goes_on { kept.get(pick(random, kept.len())) } else { None };
        match begun {
            Some(script) => script.gone_on_with(random, suite, MOST_STEPS),
            None => Self::random(random, suite, MOST_STEPS),
        }
    }

    /// A script with the choices of `random`, of `steps` steps in the cipher suite `suite`: half of them deliver.
    pub fn random(random: &mut Random, suite: cpb_cipher_suite, steps: usize) -> Self {
        let bytes = random.bytes(RECORD_LENGTH);
        let mut script = Self { suite, ..Self::from_bytes(&bytes) };
        script.steps.extend((0..steps.min(MOST_STEPS)).map(|_| Step::random(random)));
        script
    }

    /// This script with one change of whole steps: two deliveries change places, a message is held back, a device loses
    /// its power, a change of the group comes at another time, or other steps follow the first ones.
    #[must_use]
    pub fn changed(&self, random: &mut Random) -> Self {
        const WAYS: u64 = 5;
        let mut script = self.clone();
        let places = |script: &Self, is_one: fn(Act) -> bool| -> Vec<usize> {
            script.steps.iter().enumerate().filter(|(_, step)| is_one(step.act)).map(|(place, _)| place).collect()
        };
        let anywhere = pick(random, script.steps.len().saturating_add(1));
        match random.below(WAYS) {
            0 => {
                let delivers = |act| matches!(act, Act::Move(Move::Deliver) | Act::DeliverMessage);
                let deliveries = places(&script, delivers);
                let one = deliveries.get(pick(random, deliveries.len())).copied();
                let other = deliveries.get(pick(random, deliveries.len())).copied();
                if let Some((one, other)) = one.zip(other) {
                    script.steps.swap(one, other);
                }
            }
            1 => script.steps.insert(anywhere, Step::with_choices(Act::HoldMessage, random)),
            2 => script.steps.insert(anywhere, Step::with_choices(Act::Move(Move::PowerFailure), random)),
            3 => {
                let changes = places(&script, |act| GROUP_CHANGES.iter().any(|change| act == Act::Move(*change)));
                if let Some(from) = changes.get(pick(random, changes.len())).copied() {
                    let change = script.steps.remove(from);
                    script.steps.insert(anywhere.min(script.steps.len()), change);
                }
            }
            _ => {
                script.steps.truncate(anywhere);
                script.steps.extend((anywhere..MOST_STEPS).map(|_| Step::random(random)));
            }
        }
        script.steps.truncate(MOST_STEPS);
        script
    }

    /// This script in the cipher suite `suite`, one step the longer somewhere in every other case, and then with steps
    /// of `random` up to `steps` in all: what a kept life came to is where a new one begins.
    #[must_use]
    pub fn gone_on_with(&self, random: &mut Random, suite: cpb_cipher_suite, steps: usize) -> Self {
        let mut script = Self { suite, reaches: Vec::new(), ..self.clone() };
        if random.chance(1, 2) {
            let place = pick(random, script.steps.len().saturating_add(1));
            script.steps.insert(place, Step::random(random));
        }
        let more = steps.min(MOST_STEPS).saturating_sub(script.steps.len());
        script.steps.extend((0..more).map(|_| Step::random(random)));
        script.steps.truncate(MOST_STEPS);
        script
    }
}

impl Step {
    /// A step with the choices of `random`: half of them deliver.
    fn random(random: &mut Random) -> Self {
        /// Of `TURNS` steps, those that deliver some messages and those after which the network is at rest.
        const TURNS: u64 = 10;
        const DELIVERING: u64 = 4;
        const RESTING: u64 = 5;
        let act = match random.below(TURNS) {
            turn if turn < DELIVERING => Act::Move(Move::Deliver),
            turn if turn < RESTING => Act::Move(Move::Rest),
            _ => {
                let acts = Act::random();
                acts.get(pick(random, acts.len())).copied().unwrap_or(Act::Move(Move::Deliver))
            }
        };
        Self::with_choices(act, random)
    }

    fn with_choices(act: Act, random: &mut Random) -> Self {
        let mut choices = [0; CHOICES_OF_A_STEP];
        for (choice, byte) in choices.iter_mut().zip(random.bytes(CHOICES_OF_A_STEP)) {
            *choice = byte;
        }
        Self { act, choices }
    }

    /// The step of a record; none if no step has its number.
    fn from_record(record: &[u8]) -> Option<Self> {
        let (number, bytes) = record.split_first()?;
        let number = number.checked_rem(STEP_NUMBERS)?;
        let (_, _, act) = Act::NUMBERED.into_iter().find(|(one, _, _)| *one == number)?;
        let mut choices = [0; CHOICES_OF_A_STEP];
        for (choice, byte) in choices.iter_mut().zip(bytes) {
            *choice = *byte;
        }
        Some(Self { act, choices })
    }

    fn number(self) -> u8 {
        Act::NUMBERED.iter().find(|(_, _, act)| *act == self.act).map_or(0, |(number, _, _)| *number)
    }

    /// The seed of what the network chooses in the step, from its own record alone.
    fn seed(self) -> u64 {
        let record = [self.number()].into_iter().chain(self.choices);
        record.fold(0, |seed, byte| (seed ^ u64::from(byte)).wrapping_mul(MIXING_PRIME))
    }
}

impl fmt::Display for Step {
    fn fmt(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(text, "{}", self.act.name())?;
        let told = self.choices.iter().rposition(|choice| *choice != 0).map_or(0, |last| last.saturating_add(1));
        for choice in self.choices.iter().take(told) {
            write!(text, " {choice}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Script {
    fn fmt(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(text, "suite {HEXADECIMAL_PREFIX}{:04X}", self.suite.0)?;
        writeln!(text, "beginning {}", place_of(&Beginning::NAMED, self.beginning).1)?;
        write!(text, "network")?;
        for (name, _, _) in words_of(self.faults).into_iter().filter(|(_, is_so, _)| *is_so) {
            write!(text, " {name}")?;
        }
        writeln!(text)?;
        writeln!(text, "end {}", place_of(&End::ALL, self.end).1)?;
        writeln!(text, "seed {}", self.seed)?;
        for situation in &self.reaches {
            writeln!(text, "{REACHES} {situation}")?;
        }
        for step in &self.steps {
            writeln!(text, "{step}")?;
        }
        Ok(())
    }
}

/// How much of the ending of a run (`crate::at_rest`) a life is put to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Judged {
    /// The records at rest.
    Records,
    /// Also the full load.
    FullLoad,
}

/// How long the parts of lives took.
#[derive(Clone, Copy, Debug, Default)]
pub struct Times {
    /// The devices start again from the records of the beginning; the first life of each also makes it.
    pub beginning: Duration,
    /// The steps of the script.
    pub steps: Duration,
    /// The group works again or is closed.
    pub end: Duration,
    /// The records at rest.
    pub records: Duration,
    /// The full load.
    pub full_load: Duration,
}

impl Times {
    /// Adds those of another life.
    pub fn add(&mut self, other: Self) {
        for (sum, time) in [
            (&mut self.beginning, other.beginning),
            (&mut self.steps, other.steps),
            (&mut self.end, other.end),
            (&mut self.records, other.records),
            (&mut self.full_load, other.full_load),
        ] {
            *sum = sum.saturating_add(time);
        }
    }

    /// The time of the parts by the stages of a life.
    fn stages(self) -> [(Stage, Duration); 4] {
        let checks = self.records.saturating_add(self.full_load);
        [
            (Stage::Beginning, self.beginning),
            (Stage::Moves, self.steps),
            (Stage::End, self.end),
            (Stage::Checks, checks),
        ]
    }

    /// The time of all parts.
    #[must_use]
    pub fn whole(&self) -> Duration {
        [self.beginning, self.steps, self.end, self.records, self.full_load].iter().sum()
    }
}

/// What came of a script.
#[derive(Debug)]
pub struct Played {
    /// What went wrong, if anything did, with the text of the script, which a file of `kept-lives` may hold.
    pub finding: Option<String>,
    /// The kind of the finding: the step that failed and what it failed with, without the numbers and the values
    /// that differ from one life to the next.
    pub kind: Option<String>,
    /// How long its parts took.
    pub times: Times,
    /// How often each situation came about (`Life::met`).
    pub met: BTreeMap<&'static str, usize>,
    /// What the steps came to, in order.
    pub reached: Vec<Situation>,
    /// For a life that did not come to what its script says that it reaches: what it missed, and what it came to in
    /// its place.
    pub missed: Option<String>,
}

/// What a script missed of what it is kept for; none if it missed nothing or is kept for
/// nothing.
fn missed(script: &Script, reached: &[Situation], faults: &[GivenFault]) -> Option<String> {
    if script.reaches.is_empty() {
        return None;
    }
    let mut told: Vec<String> =
        faults.iter().filter(|given| given.fate != FaultFate::Met).map(ToString::to_string).collect();
    if let Some(situation) = first_missed(&script.reaches, reached) {
        told.insert(0, format!("the steps did not come to \"{situation}\""));
    }
    let came_to = || {
        let counts = counted(reached).into_iter();
        counts.map(|(situation, times)| format!("  {times} x {situation}")).collect::<Vec<String>>().join("\n")
    };
    (!told.is_empty()).then(|| format!("{}\nthe steps came to:\n{}", told.join("; "), came_to()))
}

/// Plays scripts, one after another.
#[derive(Debug)]
pub struct Player {
    test: &'static str,
    watchdog: Watchdog,
    /// Counts what the lives come to.
    tally: Tally,
    kept: BTreeMap<(u32, Beginning), (World, Life)>,
}

impl Player {
    /// A player for `test`.
    #[must_use]
    pub fn new(test: &'static str) -> Self {
        Self::counting(test, Tally::silent(test))
    }

    /// A player for `test` that counts in `tally` what its lives come to.
    #[must_use]
    pub fn counting(test: &'static str, tally: Tally) -> Self {
        Self { test, watchdog: Watchdog::start_for(OWNER_SIGNATURES_OF_A_STEP), tally, kept: BTreeMap::new() }
    }

    /// The group that `script` begins with, whose devices have started from their records: their random values
    /// follow from the seed of the script.
    fn begin(&mut self, script: &Script) -> Result<(World, Life), Failure> {
        let (kept, life) = match self.kept.entry((script.suite.0, script.beginning)) {
            Entry::Occupied(kept) => kept.into_mut(),
            Entry::Vacant(place) => place.insert(make(self.test, script.suite, script.beginning)?),
        };
        let mut world = kept.begun_again(u64::from(script.seed))?;
        let started = start_all(&mut world, self.test);
        if let Err(failure) = started {
            world.leave_out_the_ending();
            return Err(failure);
        }
        Ok((world, life.clone()))
    }

    /// How much the lives so far came to.
    #[must_use]
    pub fn so_far(&self) -> SoFar {
        self.tally.so_far()
    }

    /// Plays the life of `script` and records what came of it. The result line and a finding begin with `name`,
    /// which says how to play that life alone. If `is_told`, a finding has the account of the run.
    ///
    /// # Errors
    ///
    /// The group could not be brought to its beginning, or the result line cannot be written.
    pub fn play(&mut self, name: &str, script: &Script, judged: Judged, is_told: bool) -> Result<Played, Failure> {
        let began = Instant::now();
        let (mut world, life) = self.begin(script)?;
        self.tally.life_begins(&mut world);
        let times = Times { beginning: began.elapsed(), ..Times::default() };
        let mark = world.mark();
        let mut run =
            Run { reached: Reached::begin(&world), world, life, times, steps: Vec::new(), held: Vec::new(), doing: "" };
        let outcome = run
            .take_the_steps(self.test, &self.watchdog, &mut self.tally, script)
            .and_then(|()| run.end(self.test, script.end))
            .and_then(|()| run.judge(self.test, mark, judged));
        let met = run.life.met().clone();
        let claim = Claim {
            test: self.test,
            requirements: &[],
            section: SECTION,
            expected: "a step of a life keeps the rules of the interface and the properties of the bus, and at its end \
                       the group works again or is closed and is at rest as the text says",
            strength: Strength::Required,
        };
        let observed = match &outcome {
            Ok(()) => format!("{name}: the life came to its end; {met:?}{BEFORE_THE_SCRIPT}{script}"),
            Err(failure) => format!("{name}: {failure:?}; {met:?}{BEFORE_THE_SCRIPT}{script}"),
        };
        // A library that broke a rule of the interface has failed, whatever became of the life.
        let has_failed = record(&run.world, claim, &observed, outcome.is_ok())? == Outcome::Failed;
        let kind = has_failed.then(|| run.kind_of_its_failure(outcome.as_ref().err()));
        let mut finding = has_failed.then_some(observed);
        if let Some(finding) = finding.as_mut().filter(|_| is_told) {
            finding.push_str(&tell_the_run(&mut run.world, self.test, &run.life.named_devices(), &run.steps)?);
        }
        // The run was put to as much of it as was asked for.
        run.world.leave_out_the_ending();
        self.tally.planned_faults(&run.life.storage);
        for (stage, time) in run.times.stages() {
            self.tally.took(stage, time);
        }
        let reached = run.reached.situations;
        self.tally.life_ends(Some(&reached), finding.is_some());
        let missed = missed(script, &reached, run.life.storage.given());
        Ok(Played { finding, kind, times: run.times, met, reached, missed })
    }
}

/// Every device starts from its records, the host first, and hears the others.
fn start_all(world: &mut World, test: &str) -> Result<(), Failure> {
    for device in 0..world.devices.len() {
        let call = world.start_device(device, Start::default())?;
        step_ok(world, test, "api.md 3.1, 5.2", call)?;
        settle_network(world, test)?;
    }
    Ok(())
}

/// A group brought to `beginning` whose devices have lost their power at rest.
fn make(test: &str, suite: cpb_cipher_suite, beginning: Beginning) -> Result<(World, Life), Failure> {
    let mut world = World::new(SEED_OF_THE_BEGINNINGS);
    let made = make_in(&mut world, test, suite, beginning);
    // It is no run of its own: each that begins from it has an ending.
    world.leave_out_the_ending();
    Ok((world, made?))
}

fn make_in(world: &mut World, test: &str, suite: cpb_cipher_suite, beginning: Beginning) -> Result<Life, Failure> {
    share_out(world, suite)?;
    let mut life = Life::begin_with_cores(world, test, suite, CORE_MEMBERS)?;
    for step in beginning.moves() {
        life.take(world, test, &mut WrittenChoices::new([0; CHOICES_OF_A_STEP]), *step)?;
        settle_network(world, test)?;
    }
    life.works_again(world, test)?;
    for device in 0..world.devices.len() {
        world.lose_power(device)?;
    }
    world.observe()?;
    Ok(life)
}

/// The run of one script.
#[derive(Debug)]
struct Run {
    world: World,
    life: Life,
    /// What the steps came to.
    reached: Reached,
    times: Times,
    /// Where each step begins in the history, and what it is.
    steps: Vec<(usize, String)>,
    /// The name of the step under way, or `AFTER_THE_STEPS`.
    doing: &'static str,
    /// The messages that the network keeps, each until a step.
    held: Vec<(usize, Envelope)>,
}

impl Run {
    /// The kind of what ended the life, or of the rule of the interface that the library broke in it.
    fn kind_of_its_failure(&self, failure: Option<&Failure>) -> String {
        let told = failure.map_or_else(|| self.world.violations().join("; "), without_history);
        let label = self.steps.last().map_or("", |(_, label)| label);
        let said = told.strip_prefix(label).unwrap_or(&told).trim_start_matches(": ");
        format!("{}: {}", self.doing, kind_of(said))
    }

    fn take_the_steps(
        &mut self,
        test: &str,
        watchdog: &Watchdog,
        tally: &mut Tally,
        script: &Script,
    ) -> Result<(), Failure> {
        let began = Instant::now();
        self.world.faults = script.faults;
        for (number, step) in (1_usize..).zip(&script.steps) {
            let label = format!("step {number}, {step}");
            self.steps.push((self.world.mark(), label.clone()));
            self.doing = step.act.name();
            watchdog.begin(watchdog.too_long(test, SECTION, u64::from(script.seed), &format!("{label} of\n{script}")));
            let ends_before = self.ends_of_stories();
            let before = tally.before(&self.world);
            let taken = self.take(test, number, *step);
            watchdog.end();
            self.look(&ends_before);
            tally.moved((step.act.name(), step.act.weight()), before, &self.world, |_| None);
            tally.names(self.life.named_keys());
            taken.map_err(|failure| format!("{label}: {failure:?}"))?;
        }
        let held = std::mem::take(&mut self.held);
        self.give_back(held);
        self.steps.push((self.world.mark(), AFTER_THE_STEPS.to_owned()));
        self.doing = AFTER_THE_STEPS;
        self.times.steps = began.elapsed();
        Ok(())
    }

    /// How often each story came to its last step.
    fn ends_of_stories(&self) -> BTreeMap<&'static str, usize> {
        let ends = Move::STORIES.into_iter().flat_map(Move::last_situations);
        ends.map(|end| (*end, self.life.met().get(end).copied().unwrap_or(0))).collect()
    }

    /// Notes what the step just taken came to: `ends_before` is how often each story had come to its end.
    fn look(&mut self, ends_before: &BTreeMap<&'static str, usize>) {
        let met =
            self.life.storage.given().last().filter(|given| given.fate == FaultFate::Met).zip(self.world.met_fault);
        // A fault that an earlier step met is behind what was read.
        let met = met.map(|(given, request)| Met { at: self.world.met_fault_at, fault: given.fault, request });
        self.reached.go_on(&self.world, |device| self.life.role_of(device), met);
        for (end, times) in self.ends_of_stories() {
            if ends_before.get(end).is_some_and(|before| *before < times) {
                self.reached.situations.push(Situation::Story(end));
            }
        }
    }

    /// Takes a step.
    fn take(&mut self, test: &str, number: usize, step: Step) -> Result<(), Failure> {
        self.world.network_random = Some(Random::new(step.seed()));
        self.life.storage.step = number;
        let (due, held) = std::mem::take(&mut self.held).into_iter().partition(|(until, _)| *until <= number);
        self.held = held;
        self.give_back(due);
        let taken = self.act(test, number, step.act, &mut WrittenChoices::new(step.choices));
        self.world.network_random = None;
        taken
    }

    /// The network has messages again that it kept.
    fn give_back(&mut self, held: Vec<(usize, Envelope)>) {
        for (_, message) in held {
            self.world.network.put_back(message);
        }
    }

    fn act(&mut self, test: &str, number: usize, act: Act, choices: &mut WrittenChoices) -> Result<(), Failure> {
        match act {
            Act::Move(step) => self.life.take(&mut self.world, test, choices, step)?,
            Act::DeliverMessage => {
                self.life.begin_step(&mut self.world, Storage::MayFail)?;
                let given = self.one_message(choices).map(|id| self.world.deliver(id));
                self.life.storage.take_back(&mut self.world);
                given.transpose()?;
                self.world.observe()?;
            }
            Act::LoseMessage => {
                if let Some(id) = self.one_message(choices) {
                    self.world.network.take(id);
                }
            }
            Act::HoldMessage => {
                let id = self.one_message(choices);
                let steps = usize::try_from(choices.below(MOST_STEPS_HELD)).unwrap_or(0).saturating_add(2);
                if let Some(message) = id.and_then(|id| self.world.network.take(id)) {
                    self.held.push((number.saturating_add(steps), message));
                }
            }
            Act::StoreFault => {
                let request = choices.below(NEXT_REQUESTS);
                if let Some(fault) = StoreFault::WAYS.get(pick(choices, StoreFault::WAYS.len())).copied() {
                    self.life.storage.plan(Due::Numbered(PlannedFault { request, fault }));
                }
            }
            Act::RecordFault => {
                let fault = StoreFault::WAYS.get(pick(choices, StoreFault::WAYS.len())).copied();
                let role = Role::ALL.get(pick(choices, Role::ALL.len())).map(|(role, _)| *role);
                let kind = cpb_record_kind::ALL.get(pick(choices, cpb_record_kind::ALL.len())).copied();
                let is_deletion = choices.chance(1, 2);
                if let (Some(fault), Some(role), Some(kind)) = (fault, role, kind) {
                    let is_wanted =
                        |device: &usize| self.reached.role_of(*device, &|device| self.life.role_of(device)) == role;
                    let devices = (0..self.world.devices.len()).filter(is_wanted).collect();
                    self.life.storage.plan(Due::OfARecord(RecordFault { devices, kind, is_deletion, fault }));
                }
            }
        }
        Ok(())
    }

    /// The number of a message that the network holds.
    fn one_message(&self, choices: &mut WrittenChoices) -> Option<u64> {
        let place = pick(choices, self.world.network.len());
        self.world.network.in_flight().nth(place).map(|envelope| envelope.id)
    }

    fn end(&mut self, test: &str, end: End) -> Result<(), Failure> {
        let began = Instant::now();
        let ended = match end {
            End::Working => self.life.works_again(&mut self.world, test),
            End::Closed => self.life.closes(&mut self.world, test),
        };
        self.times.end = began.elapsed();
        Ok(ended.map_err(|failure| format!("{AFTER_THE_STEPS}: {failure:?}"))?)
    }

    /// What the calls since `mark` returned, and the devices at rest.
    fn judge(&mut self, test: &str, mark: usize, judged: Judged) -> Result<(), Failure> {
        let calls = unlawful_calls(&self.world, mark, self.life.admits());
        if !calls.is_empty() {
            return Err(Failure::from(format!("calls that returned a status the text does not give them: {calls:?}")));
        }
        let began = Instant::now();
        rest(&mut self.world, test, "after the life")?;
        self.times.records = began.elapsed();
        if judged == Judged::FullLoad {
            let began = Instant::now();
            check_full_load(&mut self.world, test)?;
            rest(&mut self.world, test, "after the full load")?;
            self.times.full_load = began.elapsed();
        }
        Ok(())
    }
}

/// The files at `place`, in the order of their names; the file itself if it is one.
///
/// # Errors
///
/// The place cannot be read, or holds no life.
pub fn files_at(place: &Path) -> Result<Vec<PathBuf>, Failure> {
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

/// The script in the file `path`.
///
/// # Errors
///
/// The file cannot be read, or holds no script.
pub fn script_in(path: &Path) -> Result<Script, Failure> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(Script::from_text(&text).map_err(|error| format!("{}: {error}", path.display()))?)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use cpb_simulator::{Choices, Random};

    use super::{Act, MOST_STEPS, Move, RECORD_LENGTH, STEP_NUMBERS, Script, Step, WrittenChoices};
    use crate::SUITES;

    const SEED: u64 = 1;
    const SCRIPTS: usize = 200;
    const MOST_BYTES: u64 = 700;

    #[test]
    fn any_bytes_are_a_script_that_its_bytes_and_its_text_give_again() {
        let mut random = Random::new(SEED);
        for _ in 0..SCRIPTS {
            let length = usize::try_from(random.below(MOST_BYTES)).unwrap_or(0);
            let script = Script::from_bytes(&random.bytes(length));
            assert!(script.steps.len() <= MOST_STEPS);
            assert_eq!(Script::from_bytes(&script.to_bytes()), script);
            assert_eq!(Script::from_text(&script.to_string()), Ok(script));
        }
    }

    #[test]
    fn a_random_script_is_of_its_suite_and_meets_every_step() {
        let mut random = Random::new(SEED);
        let mut met = BTreeSet::new();
        for suite in SUITES {
            let script = Script::random(&mut random, suite, MOST_STEPS);
            assert_eq!((script.suite, script.steps.len()), (suite, MOST_STEPS));
            met.extend(script.steps.iter().map(|step| step.act));
        }
        assert_eq!(met.len(), Act::random().len());
    }

    #[test]
    fn a_script_gone_on_with_keeps_its_steps_in_their_order() {
        let kept = Script::random(&mut Random::new(7), SUITES[0], 9);
        for seed in 0..64 {
            let longer = kept.gone_on_with(&mut Random::new(seed), SUITES[1], MOST_STEPS);
            assert_eq!((longer.suite, longer.beginning, longer.seed), (SUITES[1], kept.beginning, kept.seed));
            assert_eq!(longer.steps.len(), MOST_STEPS);
            let mut steps = longer.steps.iter().take(kept.steps.len() + 1);
            assert!(kept.steps.iter().all(|step| steps.any(|one| one == step)));
        }
    }

    #[test]
    fn step_numbers_and_names_are_each_of_one_step() {
        let numbers: BTreeSet<u8> = Act::NUMBERED.into_iter().map(|(number, _, _)| number).collect();
        let names: BTreeSet<&str> = Act::NUMBERED.into_iter().map(|(_, name, _)| name).collect();
        let acts: BTreeSet<Act> = Act::NUMBERED.into_iter().map(|(_, _, act)| act).collect();
        assert!([numbers.len(), names.len(), acts.len()].iter().all(|count| *count == Act::NUMBERED.len()));
        assert!(numbers.iter().all(|number| (1..STEP_NUMBERS).contains(number)));
    }

    /// The choices of a step do not change with the steps before it, nor does what the network does in it.
    #[test]
    fn a_step_taken_out_leaves_the_others_as_they_were() {
        let script = Script::random(&mut Random::new(SEED), SUITES[0], MOST_STEPS);
        let mut bytes = script.to_bytes();
        bytes.drain(RECORD_LENGTH..RECORD_LENGTH + RECORD_LENGTH);
        let shorter = Script::from_bytes(&bytes);
        assert_eq!(Some(shorter.steps.as_slice()), script.steps.get(1..));
        let seeds: BTreeSet<u64> = script.steps.iter().copied().map(Step::seed).collect();
        assert_eq!(seeds.len(), MOST_STEPS);
    }

    #[test]
    fn choices_beyond_the_bytes_are_the_first_and_the_usual_ones() {
        const MANY: u64 = 1000;
        let mut choices = WrittenChoices::new([1, 2, 7, 0, 0, 0, 0]);
        assert_eq!(choices.below(MANY), 258);
        assert_eq!(choices.below(1), 0);
        assert!(choices.chance(1, 8));
        for _ in 0..MOST_STEPS {
            assert_eq!(choices.below(MANY), 0);
            assert!(!choices.chance(1, 2));
        }
    }

    #[test]
    fn a_text_with_comments_is_read_and_a_wrong_line_is_named() {
        let text = "# A life.\nsuite 0x0002\nnetwork reorders # and nothing else\n\nrest\ntransfer 0 3\n";
        let script = Script::from_text(text).unwrap_or_else(|_| Script::from_bytes(&[]));
        assert_eq!(script.suite, SUITES[1]);
        assert!(script.faults.reorder && script.faults.drop_one_in == 0);
        let steps: Vec<(Act, u8)> = script.steps.iter().map(|step| (step.act, step.choices[1])).collect();
        assert_eq!(steps, [(Act::Move(Move::Rest), 0), (Act::Move(Move::Transfer), 3)]);
        for wrong in ["rests", "suite 0x0009", "transfer 256", "rest 0 0 0 0 0 0 0 0", "seed", "network breaks"] {
            assert_eq!(Script::from_text(wrong), Err(format!("line 1 is none of a script: {wrong}")));
        }
    }
}
