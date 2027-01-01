// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a run of random lives came to. The random runs of a group count here the moves they took and those that
//! changed something, the store faults and what became of each, the statuses, the refusals and the events, where the
//! time went, how two devices stood to each other and how that changed (`pairs`), and the situations that chance
//! seldom brings about (`Rare`), with the names of those that no life of the run came to. The lives that are written
//! down (`kept-lives`) are among them: each says what it is kept for.
//!
//! The counts of a run go as one JSON object to the file that `CPB_FUZZ_TALLY` names, after a life every few seconds
//! and when the run ends, whatever its outcome: a run that is ended from outside leaves the counts of most of its
//! lives. Without the variable a run counts nothing and looks at nothing more. The counts change no choice of a run: a
//! seed gives the same life with them and without.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::world::{Ending, Happening, Observer, StoreFault};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_record_kind, cpb_status};

use crate::Failure;
use crate::json::{Value, object};
use crate::lives::store_faults::StoreFaults;
use crate::reached::{Reached, Role, Situation, first_missed};
use crate::scripts::Script;

mod pairs;
mod rare;
mod steps;

pub use pairs::{Answer, Cause, GroupStates, Reach, Side, Standing, Transition};
pub use rare::Rare;

use pairs::Pairs;
use rare::Rarities;
use steps::Steps;

/// The variable that names the file which gets the counts of a run.
pub const TALLY_VARIABLE: &str = "CPB_FUZZ_TALLY";
/// The folder of the lives that are kept.
pub const KEPT_LIVES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/kept-lives");
/// What the name of a kept life ends with.
pub const KEPT_LIFE_EXTENSION: &str = "txt";
/// How long the lives of a run go on before their counts are written again.
const BETWEEN_WRITES: Duration = Duration::from_secs(10);
/// What the name of a situation begins with for which a life is kept.
const KEPT_LIFE: &str = "kept life ";

/// A stage of a life, for the time it took.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Bringing the group to where the life begins.
    Beginning,
    /// The moves.
    Moves,
    /// Bringing the group to where it works again, or to its closure.
    End,
    /// The checks at rest after that.
    Checks,
}

impl Stage {
    const ALL: [(Self, &'static str); 4] =
        [(Self::Beginning, "beginning"), (Self::Moves, "moves"), (Self::End, "end"), (Self::Checks, "checks")];
}

/// What became of a planned store fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultFate {
    /// No store request it is for came, or none yet.
    Waits,
    /// It met one.
    Met,
    /// Another one took its place before one came.
    Replaced,
}

/// How often a move was taken, and how often it changed something.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Taken {
    times: u64,
    changed: u64,
}

/// The faults of one way that were planned for one kind of record, or for any.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Planned {
    times: u64,
    replaced: u64,
    never_came: u64,
    met: BTreeMap<String, u64>,
}

/// How often each of a number of things came about.
type Times<Thing> = BTreeMap<Thing, u64>;

/// The counts of a run.
#[derive(Clone, Debug, Default)]
struct Counts {
    lives: u64,
    lives_with_a_finding: u64,
    /// Those in which a device took a transfer of another whose display name it did not hold.
    lives_without_a_name: u64,
    seconds: BTreeMap<Stage, Duration>,
    moves: BTreeMap<String, Taken>,
    /// How many lives had so many moves that changed something and were more than a delivery.
    lengths: Times<u64>,
    faults: BTreeMap<(StoreFault, Option<u32>), Planned>,
    /// By the kind of the record and whether it is a deletion, what became of the store requests.
    stores: BTreeMap<(u32, bool), Times<&'static str>>,
    statuses: BTreeMap<&'static str, Times<u32>>,
    refusals: Times<u32>,
    events: Times<u32>,
    rare: Times<Rare>,
    kept: Times<String>,
    reach: Reach,
}

fn count<Thing: Ord>(times: &mut Times<Thing>, thing: Thing) {
    let of_all = times.entry(thing).or_default();
    *of_all = of_all.saturating_add(1);
}

fn number(value: u64) -> Value {
    Value::Number(value.into())
}

fn table<Name: ToString>(entries: impl IntoIterator<Item = (Name, Value)>) -> Value {
    Value::Object(entries.into_iter().map(|(name, value)| (name.to_string(), value)).collect())
}

fn times_of<'a, Thing: 'a>(times: &'a Times<Thing>, name: impl Fn(&'a Thing) -> String) -> Value {
    table(times.iter().map(|(thing, count)| (name(thing), number(*count))))
}

fn record_name(kind: u32, is_deletion: bool) -> String {
    format!("{} {:?}", if is_deletion { "delete" } else { "write" }, cpb_record_kind(kind))
}

impl Counts {
    /// The situations of a run with how often it came to each, those it never came to with 0.
    fn situations(&self) -> Times<String> {
        let rare = Rare::ALL.iter();
        let mut situations: Times<String> =
            rare.map(|(rare, name)| ((*name).to_owned(), self.rare.get(rare).copied().unwrap_or(0))).collect();
        situations.extend(self.kept.iter().map(|(name, times)| (name.clone(), *times)));
        situations
    }

    /// How many transfers a device took without holding the display name of the sender.
    fn without_a_name(&self) -> u64 {
        self.rare.get(&Rare::TransferWithoutAName).copied().unwrap_or(0)
    }

    fn to_value(&self, test: &str) -> Value {
        let seconds = Stage::ALL.iter().map(|(stage, name)| {
            // JSON of the suite has whole numbers only.
            let time = self.seconds.get(stage).copied().unwrap_or_default();
            (*name, Value::Number(i128::try_from(time.as_millis()).unwrap_or(i128::MAX)))
        });
        let moves = self
            .moves
            .iter()
            .map(|(name, taken)| (name, object([("taken", number(taken.times)), ("changed", number(taken.changed))])));
        let faults = self.faults.iter().map(|((fault, kind), planned)| {
            let of = kind.map_or_else(|| "any record".to_owned(), |kind| format!("{:?}", cpb_record_kind(kind)));
            let fates = object([
                ("planned", number(planned.times)),
                ("met", times_of(&planned.met, Clone::clone)),
                ("replaced", number(planned.replaced)),
                ("never_came", number(planned.never_came)),
            ]);
            (format!("{fault} of {of}"), fates)
        });
        let stores = self.stores.iter().map(|((kind, is_deletion), fates)| {
            (record_name(*kind, *is_deletion), times_of(fates, |fate| (*fate).to_owned()))
        });
        let statuses = self
            .statuses
            .iter()
            .map(|(function, statuses)| (function, times_of(statuses, |status| format!("{:?}", cpb_status(*status)))));
        let situations = self.situations();
        let never = situations.iter().filter(|(_, times)| **times == 0).map(|(name, _)| Value::Text(name.clone()));
        object([
            ("test", Value::Text(test.to_owned())),
            ("lives", number(self.lives)),
            ("lives_with_a_finding", number(self.lives_with_a_finding)),
            ("lives_with_a_transfer_without_a_name", number(self.lives_without_a_name)),
            ("milliseconds", table(seconds)),
            ("moves", table(moves)),
            ("lives_by_moves_that_changed", times_of(&self.lengths, ToString::to_string)),
            ("store_faults", table(faults)),
            ("store_requests", table(stores)),
            ("statuses", table(statuses)),
            ("refusals", times_of(&self.refusals, |check| format!("{:?}", cpb_check(*check)))),
            ("events", times_of(&self.events, |event| format!("{:?}", cpb_event_kind(*event)))),
            ("never_came_to", Value::Array(never.collect())),
            ("situations", times_of(&situations, Clone::clone)),
            ("standings", times_of(&self.reach.standings, ToString::to_string)),
            ("transitions", times_of(&self.reach.transitions, ToString::to_string)),
        ])
    }
}

/// Counts what a life goes through beside what the run is held to.
#[derive(Debug)]
struct Watch {
    inner: Box<dyn Observer>,
    counts: Rc<RefCell<Counts>>,
    steps: Steps,
    pairs: Pairs,
    rarities: Rarities,
    /// The record that each store request names, and whether it is a deletion.
    asked: BTreeMap<(usize, u32), (u32, bool)>,
}

impl Watch {
    fn count_the_history(&mut self, world: &World, from: usize) {
        let mut counts = self.counts.borrow_mut();
        for entry in world.history.get(from..).unwrap_or_default() {
            let Participant::Device(device) = entry.participant else { continue };
            let mut answered = |asked: &mut BTreeMap<_, _>, store_id: u32, fate: &'static str| {
                if let Some(record) = asked.remove(&(device, store_id)) {
                    count(counts.stores.entry(record).or_default(), fate);
                }
            };
            match &entry.happening {
                Happening::StoreAsked { store_id, name, record } => {
                    self.asked.insert((device, *store_id), (name.kind, record.is_none()));
                }
                Happening::Stored { store_id, written } => {
                    answered(&mut self.asked, *store_id, if *written { "carried_out" } else { "failed" });
                }
                Happening::CarriedOutYetFailed { store_id } => {
                    answered(&mut self.asked, *store_id, "carried_out_yet_failed");
                }
                Happening::StoreAfterPowerLoss { store_id, left } => {
                    let is_carried_out = matches!(left, AfterPowerLoss::New);
                    let fate = if is_carried_out { "carried_out_at_a_power_loss" } else { "lost" };
                    answered(&mut self.asked, *store_id, fate);
                }
                Happening::Call(call) | Happening::ToldAtOnce { call, .. } | Happening::Delivered { call, .. } => {
                    count(counts.statuses.entry(call.function).or_default(), call.status.0);
                }
                Happening::Log(logged) if logged.check != cpb_check::CPB_CHECK_NONE => {
                    count(&mut counts.refusals, logged.check.0);
                }
                Happening::Event(event) => count(&mut counts.events, event.kind.0),
                _ => {}
            }
        }
    }
}

impl Observer for Watch {
    fn packets_owed(&self) -> usize {
        self.inner.packets_owed()
    }

    fn packets_not_owed(&self) -> BTreeMap<&'static str, usize> {
        self.inner.packets_not_owed()
    }

    fn again(&self) -> Option<Box<dyn Observer>> {
        self.inner.again()
    }

    fn after_step(&mut self, world: &mut World) -> Result<(), String> {
        self.inner.after_step(world)?;
        let before = self.steps.looks.clone();
        let step = self.steps.next(world);
        self.count_the_history(world, step.from);
        let mut counts = self.counts.borrow_mut();
        self.rarities.after_step(world, (&before, &self.steps), &step, &mut counts.rare);
        self.pairs.after_step(world, &self.steps, &step, &mut counts.reach);
        Ok(())
    }

    fn ending(&self) -> Option<Ending> {
        self.inner.ending()
    }
}

/// Where the world stood before a move.
#[derive(Clone, Debug)]
pub struct Before {
    mark: usize,
    seen: usize,
    in_flight: Vec<u64>,
    isolated: Vec<Participant>,
}

impl Before {
    fn of(world: &World) -> Self {
        Self {
            mark: world.mark(),
            seen: world.seen.len(),
            in_flight: world.network.in_flight().map(|envelope| envelope.id).collect(),
            isolated: world.isolated.clone(),
        }
    }

    /// Whether anything is otherwise now. A call that a device answered and nothing came of is no change.
    fn has_changed(&self, world: &World) -> bool {
        let entries = world.history.get(self.mark..).unwrap_or_default();
        let is_a_change = |happening: &Happening| {
            !matches!(
                happening,
                Happening::Call(_)
                    | Happening::ToldAtOnce { .. }
                    | Happening::Step(_)
                    | Happening::Layer(_)
                    | Happening::KeysShown(_)
            )
        };
        let now = Self::of(world);
        entries.iter().any(|entry| is_a_change(&entry.happening))
            || (self.seen, &self.in_flight, &self.isolated) != (now.seen, &now.in_flight, &now.isolated)
    }
}

/// What a move is to the length of a life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weight {
    /// It delivers, loses or answers what there is.
    Delivers,
    /// Somebody begins something.
    Acts,
}

/// The life under way.
#[derive(Debug, Default)]
struct LifeSoFar {
    reached: Reached,
    moves: u64,
    /// How many transfers without a display name the run had come to when the life began.
    without_a_name_before: u64,
    /// The keys that the group state names, and those that an earlier one named.
    named: BTreeSet<Vec<u8>>,
    removed: BTreeSet<Vec<u8>>,
}

impl LifeSoFar {
    fn begin(world: &World) -> Self {
        Self { reached: Reached::begin(world), ..Self::default() }
    }

    /// Whether the group state that names `now` names a key again that the group owner had removed.
    fn names_again(&mut self, now: BTreeSet<Vec<u8>>) -> bool {
        let is_again = !now.is_disjoint(&self.removed);
        self.removed.extend(self.named.difference(&now).cloned());
        self.removed.retain(|key| !now.contains(key));
        self.named = now;
        is_again
    }
}

/// The counts of a run, if `CPB_FUZZ_TALLY` asks for them.
#[derive(Debug)]
pub struct Tally {
    test: String,
    /// The file for the counts; none for a run that counts nothing.
    path: Option<PathBuf>,
    written: Instant,
    counts: Rc<RefCell<Counts>>,
    /// What each kept life comes to, by its name.
    kept: Vec<(String, Vec<Situation>)>,
    life: LifeSoFar,
}

/// The kept lives in `folder`, each with what it says that it reaches.
fn kept_lives_in(folder: &Path) -> Result<Vec<(String, Vec<Situation>)>, Failure> {
    let cannot_read = |error: std::io::Error| Failure::from(format!("{} cannot be read: {error}", folder.display()));
    let mut kept = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(cannot_read)? {
        let path = entry.map_err(cannot_read)?.path();
        if path.extension().is_none_or(|extension| extension != KEPT_LIFE_EXTENSION) {
            continue;
        }
        let script = Script::from_text(&std::fs::read_to_string(&path).map_err(cannot_read)?)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        kept.push((format!("{KEPT_LIFE}{name}"), script.reaches));
    }
    kept.sort_by(|one, other| one.0.cmp(&other.0));
    Ok(kept)
}

impl Tally {
    /// The counts of `test` for the file that `CPB_FUZZ_TALLY` names; without it nothing is counted.
    ///
    /// # Errors
    ///
    /// The kept lives cannot be read.
    pub fn begin(test: &str) -> Result<Self, Failure> {
        let path = std::env::var_os(TALLY_VARIABLE).filter(|path| !path.is_empty()).map(PathBuf::from);
        let kept = if path.is_some() { kept_lives_in(Path::new(KEPT_LIVES))? } else { Vec::new() };
        let mut tally = Self::silent(test);
        (tally.path, tally.kept) = (path, kept);
        Ok(tally)
    }

    /// Counts nothing.
    #[must_use]
    pub fn silent(test: &str) -> Self {
        Self {
            test: test.to_owned(),
            path: None,
            written: Instant::now(),
            counts: Rc::default(),
            kept: Vec::new(),
            life: LifeSoFar::default(),
        }
    }

    const fn counts_nothing(&self) -> bool {
        self.path.is_none()
    }

    /// A life begins in `world`, whose group stands. Without an observer in the world, only the moves are counted.
    pub fn life_begins(&mut self, world: &mut World) {
        if self.counts_nothing() {
            return;
        }
        self.life = self.begun(world);
        let steps = Steps::begin(world);
        let Some(inner) = world.observer.take() else { return };
        let watch = Watch {
            inner,
            counts: Rc::clone(&self.counts),
            pairs: Pairs::begin(world, &steps),
            steps,
            rarities: Rarities::default(),
            asked: BTreeMap::new(),
        };
        world.observer = Some(Box::new(watch));
    }

    /// Another life begins where the one before ended, in the same world.
    pub fn life_goes_on(&mut self, world: &World) {
        if !self.counts_nothing() {
            self.life = self.begun(world);
        }
    }

    /// A life that begins where `world` stands.
    fn begun(&self, world: &World) -> LifeSoFar {
        LifeSoFar { without_a_name_before: self.counts.borrow().without_a_name(), ..LifeSoFar::begin(world) }
    }

    /// Where `world` stands before a move; none if nothing is counted.
    #[must_use]
    pub fn before(&self, world: &World) -> Option<Before> {
        (!self.counts_nothing()).then(|| Before::of(world))
    }

    /// A move was taken. `role` says what each device is in the group as the group owner knows it.
    pub fn moved(
        &mut self,
        (name, weight): (&str, Weight),
        before: Option<Before>,
        world: &World,
        role: impl Fn(usize) -> Option<Role>,
    ) {
        let Some(before) = before else { return };
        let has_changed = before.has_changed(world);
        self.life.reached.go_on(world, role, None);
        if has_changed && weight == Weight::Acts {
            self.life.moves = self.life.moves.saturating_add(1);
        }
        let mut counts = self.counts.borrow_mut();
        let taken = counts.moves.entry(name.to_owned()).or_default();
        taken.times = taken.times.saturating_add(1);
        taken.changed = taken.changed.saturating_add(u64::from(has_changed));
    }

    /// The group state names the keys `now`, by their references.
    pub fn names(&mut self, now: BTreeSet<Vec<u8>>) {
        if !self.counts_nothing() && self.life.names_again(now) {
            count(&mut self.counts.borrow_mut().rare, Rare::KeyAdmittedAgain);
        }
    }

    /// The store faults that a life planned.
    pub fn planned_faults(&self, faults: &StoreFaults) {
        for given in faults.given() {
            let request = given.met.map(|met| (met.name.kind, met.is_deletion));
            self.planned_a_fault(given.fault, given.kind, given.fate, request);
        }
    }

    /// The store fault `fault`, planned for a record of `kind` or for any, came to `fate`, and met `request` if it
    /// met one: the kind of a record, and whether it is a deletion.
    fn planned_a_fault(&self, fault: StoreFault, kind: Option<u32>, fate: FaultFate, request: Option<(u32, bool)>) {
        if self.counts_nothing() {
            return;
        }
        let mut counts = self.counts.borrow_mut();
        let planned = counts.faults.entry((fault, kind)).or_default();
        planned.times = planned.times.saturating_add(1);
        match fate {
            FaultFate::Waits => planned.never_came = planned.never_came.saturating_add(1),
            FaultFate::Replaced => planned.replaced = planned.replaced.saturating_add(1),
            FaultFate::Met => {
                let name = request.map_or_else(String::new, |(kind, is_deletion)| record_name(kind, is_deletion));
                count(&mut planned.met, name);
            }
        }
    }

    /// Adds the time since `began` to that of `stage`; the next stage begins now.
    pub fn spent(&self, stage: Stage, began: &mut Instant) {
        self.took(stage, began.elapsed());
        *began = Instant::now();
    }

    /// Adds `time` to that of `stage`.
    pub fn took(&self, stage: Stage, time: Duration) {
        let mut counts = self.counts.borrow_mut();
        let of_all = counts.seconds.entry(stage).or_default();
        *of_all = of_all.saturating_add(time);
    }

    /// The life ended. `reached` is what it came to, if the caller followed it itself.
    pub fn life_ends(&mut self, reached: Option<&[Situation]>, has_a_finding: bool) {
        if self.counts_nothing() {
            return;
        }
        let life = std::mem::take(&mut self.life);
        let reached = reached.unwrap_or(&life.reached.situations);
        let mut counts = self.counts.borrow_mut();
        counts.lives = counts.lives.saturating_add(1);
        counts.lives_with_a_finding = counts.lives_with_a_finding.saturating_add(u64::from(has_a_finding));
        let went_without_a_name = counts.without_a_name() > life.without_a_name_before;
        counts.lives_without_a_name = counts.lives_without_a_name.saturating_add(u64::from(went_without_a_name));
        count(&mut counts.lengths, life.moves);
        for (name, situations) in &self.kept {
            let times = counts.kept.entry(name.clone()).or_default();
            *times = times.saturating_add(u64::from(first_missed(situations, reached).is_none()));
        }
        drop(counts);
        if self.written.elapsed() >= BETWEEN_WRITES {
            self.write();
            self.written = Instant::now();
        }
    }

    /// Puts the counts so far in the place of those written before, whole at once.
    fn write(&self) {
        let Some(path) = &self.path else { return };
        let text = self.counts.borrow().to_value(&self.test).to_text();
        let unfinished = path.with_extension("unfinished");
        if let Err(error) = std::fs::write(&unfinished, text).and_then(|()| std::fs::rename(&unfinished, path)) {
            eprintln!("the counts of {} cannot be written to {}: {error}", self.test, path.display());
        }
    }
}

impl Drop for Tally {
    fn drop(&mut self) {
        self.write();
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io::Read;
    use std::path::Path;
    use std::rc::Rc;

    use cpb_simulator::device::Call;
    use cpb_simulator::world::{Entry, Happening, StoreFault};
    use cpb_simulator::{Participant, World};
    use cpb_sys::{cpb_record_kind, cpb_status};

    use super::{Before, FaultFate, KEPT_LIVES, LifeSoFar, Tally, Weight, kept_lives_in};
    use crate::json::Value;
    use crate::reached::Role;

    const SEED: u64 = 1;
    const DEVICE: usize = 0;
    const DELIVER: &str = "deliver";
    const REMOVE: &str = "remove a device";

    /// Counts for a file that no test writes, since it forgets the tally or takes the path away.
    fn counting() -> Tally {
        let mut tally = Tally::silent("a test");
        tally.path = Some("nowhere".into());
        tally
    }

    fn happens(world: &mut World, happening: Happening) {
        world.history.push(Entry { time: 0, participant: Participant::Device(DEVICE), happening });
    }

    const fn a_call() -> Happening {
        Happening::Call(Call { function: "cpb_core_open_transfer", status: cpb_status::CPB_STATUS_WRONG_STATE })
    }

    #[test]
    fn a_call_alone_is_no_change_and_what_comes_of_one_is() {
        let mut world = World::new(SEED);
        let before = Before::of(&world);
        happens(&mut world, a_call());
        assert!(!before.has_changed(&world));
        happens(&mut world, Happening::PowerLost);
        assert!(before.has_changed(&world));
        let before = Before::of(&world);
        assert!(!before.has_changed(&world));
        world.isolated.push(Participant::Device(DEVICE));
        assert!(before.has_changed(&world));
    }

    #[test]
    fn a_life_is_as_long_as_its_acts_that_changed_something() {
        let mut world = World::new(SEED);
        let mut tally = counting();
        tally.life_begins(&mut world);
        for (name, weight, happening) in [
            (DELIVER, Weight::Delivers, Happening::PowerLost),
            (REMOVE, Weight::Acts, a_call()),
            (REMOVE, Weight::Acts, Happening::PowerLost),
        ] {
            let before = tally.before(&world);
            happens(&mut world, happening);
            tally.moved((name, weight), before, &world, |_| Some(Role::Member));
        }
        let fault = StoreFault::Fails;
        let kind = cpb_record_kind::CPB_RECORD_GROUP_STATE.0;
        tally.planned_a_fault(fault, Some(kind), FaultFate::Met, Some((kind, false)));
        tally.planned_a_fault(fault, Some(kind), FaultFate::Waits, None);
        tally.planned_a_fault(fault, None, FaultFate::Replaced, None);
        tally.life_ends(None, true);
        tally.path = None;
        let value = tally.counts.borrow().to_value(&tally.test);
        let at = |path: &[&str]| path.iter().try_fold(&value, |value, name| value.get(name)).and_then(Value::as_number);
        assert_eq!(at(&["lives"]), Some(1));
        assert_eq!(at(&["lives_with_a_finding"]), Some(1));
        assert_eq!(at(&["moves", DELIVER, "changed"]), Some(1));
        assert_eq!((at(&["moves", REMOVE, "taken"]), at(&["moves", REMOVE, "changed"])), (Some(2), Some(1)));
        assert_eq!(at(&["lives_by_moves_that_changed", "1"]), Some(1));
        let of_a_group_state = "Fails of CPB_RECORD_GROUP_STATE";
        assert_eq!(at(&["store_faults", of_a_group_state, "planned"]), Some(2));
        assert_eq!(at(&["store_faults", of_a_group_state, "never_came"]), Some(1));
        assert_eq!(at(&["store_faults", of_a_group_state, "met", "write CPB_RECORD_GROUP_STATE"]), Some(1));
        assert_eq!(at(&["store_faults", "Fails of any record", "replaced"]), Some(1));
        let never = value.get("never_came_to").and_then(Value::as_array).map(<[Value]>::len);
        assert_eq!(never, Some(super::Rare::ALL.len()));
    }

    #[test]
    fn a_tally_without_a_file_counts_nothing_and_leaves_the_world_alone() {
        let mut world = World::new(SEED);
        let mut tally = Tally::silent("a test");
        tally.life_begins(&mut world);
        assert!(tally.before(&world).is_none());
        tally.planned_a_fault(StoreFault::Fails, None, FaultFate::Waits, None);
        tally.life_ends(None, false);
        assert_eq!(tally.counts.borrow().lives, 0);
        assert!(tally.counts.borrow().faults.is_empty() && Rc::strong_count(&tally.counts) == 1);
    }

    #[test]
    fn whoever_reads_the_counts_while_they_are_written_anew_reads_those_before() -> Result<(), Box<dyn Error>> {
        let path = std::env::temp_dir().join(format!("cpb-tally-{}.json", std::process::id()));
        let mut tally = Tally::silent("a test");
        tally.path = Some(path.clone());
        tally.write();
        let before = std::fs::read_to_string(&path)?;
        let mut reader = std::fs::File::open(&path)?;
        tally.counts.borrow_mut().lives = 1;
        tally.write();
        let mut read = String::new();
        reader.read_to_string(&mut read)?;
        let after = std::fs::read_to_string(&path)?;
        tally.path = None;
        std::fs::remove_file(&path)?;
        assert_eq!(read, before);
        assert_ne!(after, before);
        Ok(())
    }

    #[test]
    fn a_key_is_named_again_only_after_its_removal() {
        const KEYS: [u8; 2] = [1, 2];
        let mut life = LifeSoFar::default();
        for (named, is_again) in [(2, false), (1, false), (1, false), (2, true), (2, false)] {
            let now = KEYS.into_iter().take(named).map(|key| vec![key]).collect();
            assert_eq!(life.names_again(now), is_again);
        }
    }

    #[test]
    fn every_kept_life_is_counted_by_its_name() -> Result<(), crate::Failure> {
        let kept = kept_lives_in(Path::new(KEPT_LIVES))?;
        assert!(!kept.is_empty());
        assert!(kept.iter().all(|(name, situations)| name.starts_with(super::KEPT_LIFE) && !situations.is_empty()));
        Ok(())
    }
}
