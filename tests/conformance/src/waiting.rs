// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages and commands that reach a core while the records of the ones before them are not confirmed yet.
//!
//! `interleave` gives a device its inputs one after another and answers its store requests in between: a request
//! is carried out or fails before the next input, or waits behind it, and after a failure the application tells
//! the core the time, at which the core asks again (api.md 5.2). `Ways` goes through every such order in turn.
//! `interleave_in_group` does the same to one device of a group whose other devices go on meanwhile: the inputs are
//! what the group owner, the host or another device begins, and the messages of the group reach the device in between.
//! `come_to_rest` then lets everything that waits be carried out. `Application` says how the application of the
//! device treats the outputs of its core besides.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use cpb_simulator::device::Call;
use cpb_simulator::interface::{Event, EventDetail};
use cpb_simulator::storage::RecordName;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_event_kind, cpb_record_kind, cpb_status};

use crate::Failure;
use crate::group::settle_network;
use crate::states::message_kind;

/// The fewest outputs a core holds (`cpb_core_limits.max_queued_outputs`).
pub const FEWEST_QUEUED_OUTPUTS: u32 = 3;
/// `StorePolicy::failure_one_in` under which every request fails.
const EVERY_REQUEST: u64 = 1;
/// More ways than a test means to go through, unless it says so: a core whose store requests do not end.
const MOST_WAYS: usize = 5000;
/// How often a device is told the time, at most, until it asks to store nothing more.
const MOST_CALLS_OF_TIME: usize = 8;
/// How often the messages of the other devices are taken up before they have to be quiet.
const MOST_ROUNDS_OF_THE_OTHERS: usize = 64;
/// After a failure the application tells the time at once, after the next step, or once nothing else is left.
const STEPS_UNTIL_THE_TIME: usize = 1;

/// Every order of the inputs number 0 to `count` - 1, that of the numbers first.
#[must_use]
pub fn orders(count: usize) -> Vec<Vec<usize>> {
    let Some(last) = count.checked_sub(1) else { return vec![Vec::new()] };
    let shorter = orders(last);
    let places = (0..count).rev();
    places
        .flat_map(|place| {
            shorter.iter().map(move |order| {
                let mut longer = order.clone();
                longer.insert(place, last);
                longer
            })
        })
        .collect()
}

/// A choice that a way made: which, and among how many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Choice {
    chosen: usize,
    among: usize,
}

/// One of `shares` shares of the ways through a run, which runs of their own go through side by side; the first has the
/// number 0. A way belongs to the share that the first step at which it leaves the plain course counts out, and the
/// plain course, whose choices are all the first ones, to the first share: every way is in one share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    /// The number of this share.
    pub number: usize,
    /// How many there are.
    pub shares: usize,
}

impl Share {
    /// The one share of ways that are not shared out.
    pub const ALL: Self = Self { number: 0, shares: 1 };

    /// Whether the ways that leave the plain course at the step `place` are of this share.
    fn has(self, place: usize) -> bool {
        place.checked_rem(self.shares) == Some(self.number)
    }
}

impl Default for Share {
    fn default() -> Self {
        Self::ALL
    }
}

/// Every way through a run that chooses at each step among the actions possible there, one way after another.
#[derive(Clone, Debug)]
pub struct Ways {
    share: Share,
    most: usize,
    choices: Vec<Choice>,
    place: usize,
    gone: usize,
}

impl Default for Ways {
    fn default() -> Self {
        Self { share: Share::ALL, most: MOST_WAYS, choices: Vec::new(), place: 0, gone: 0 }
    }
}

impl Ways {
    /// The ways of one share, which are fewer than `most`.
    #[must_use]
    pub fn fewer_than(most: usize, share: Share) -> Self {
        Self { most, ..Self::of(share) }
    }

    /// The ways of one share. The plain course comes first in every share, since it shows where the others leave it.
    #[must_use]
    pub fn of(share: Share) -> Self {
        Self { share, ..Self::default() }
    }

    fn is_plain(&self) -> bool {
        self.choices.iter().all(|choice| choice.chosen == 0)
    }

    /// The choice of the next step of this way among `among` actions.
    pub fn choose(&mut self, among: usize) -> usize {
        let place = self.place;
        self.place = place.saturating_add(1);
        if let Some(choice) = self.choices.get(place).filter(|choice| choice.among == among) {
            return choice.chosen;
        }
        self.choices.truncate(place);
        self.choices.push(Choice { chosen: 0, among });
        0
    }

    /// Goes on to the next way; false once all were gone through.
    ///
    /// # Errors
    ///
    /// The ways do not end.
    pub fn go_on(&mut self) -> Result<bool, Failure> {
        self.choices.truncate(self.place);
        self.place = 0;
        if self.share.number == 0 || !self.is_plain() {
            self.gone = self.gone.saturating_add(1);
        }
        if self.gone >= self.most {
            return Err(Failure::from(format!("more than {} orders of the inputs and the store requests", self.most)));
        }
        while let Some(Choice { chosen, among }) = self.choices.pop() {
            let next = chosen.saturating_add(1);
            let is_of_this_share = !self.is_plain() || self.share.has(self.choices.len());
            if next < among && is_of_this_share {
                self.choices.push(Choice { chosen: next, among });
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// How many ways of the share were gone through.
    #[must_use]
    pub const fn gone(&self) -> usize {
        self.gone
    }
}

/// How the application of a device treats the outputs of its core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Application {
    /// Whether its core holds the fewest outputs there can be, and not the default number.
    pub holds_few: bool,
    /// Whether it takes the events only once all is at rest, and not after every input. In a group it takes them also
    /// where an input is refused and nothing else is left to do: its core may lack the room for the next events.
    pub leaves_events: bool,
}

impl Application {
    /// Makes the core of `device` hold as many outputs as it says from the next start on.
    ///
    /// # Errors
    ///
    /// The device does not exist.
    pub fn configure(self, world: &mut World, device: usize) -> Result<(), Failure> {
        let holder = world.devices.get_mut(device).ok_or("no such device")?;
        if self.holds_few {
            holder.config.limits.max_queued_outputs = FEWEST_QUEUED_OUTPUTS;
        }
        Ok(())
    }
}

/// What a device did in one way.
#[derive(Clone, Debug, Default)]
pub struct Way {
    /// The steps, for a result line.
    pub told: String,
    /// The inputs that it took, in this order.
    pub taken: Vec<usize>,
    /// The inputs that it refused or discarded, with the status, in this order.
    pub refused: Vec<(usize, cpb_status)>,
    /// How many of its store requests failed.
    pub failures: usize,
    /// Whether an input came after a failure and before the time was told.
    pub input_after_a_failure: bool,
}

/// One step of a way.
#[derive(Clone, Copy, Debug)]
enum Act {
    /// The device is given its next input.
    Input,
    /// The device is given the next message of the others.
    Message,
    /// The store request with this number is carried out.
    Store(u32, RecordName),
    /// The store request with this number fails.
    Fail(u32, RecordName),
    /// The application tells the time, since it can write again.
    Time,
}

/// Each record of `device` that waits, with the first request for it, oldest first.
#[must_use]
pub fn waiting_requests(world: &World, device: usize) -> Vec<(u32, RecordName)> {
    let mut named = BTreeSet::new();
    let pending = world.devices.get(device).map(|holder| holder.store.pending()).unwrap_or_default();
    let first = pending.iter().filter(|pending| named.insert(pending.name));
    first.map(|pending| (pending.store_id, pending.name)).collect()
}

/// The device answers a store request, which fails if `fails`; the ones that follow wait.
fn answer(world: &mut World, device: usize, store_id: u32, fails: bool) -> Result<(), Failure> {
    world.store_policy.failure_one_in = if fails { EVERY_REQUEST } else { 0 };
    let answered = world.answer_picked_stores(device, |pending| pending.store_id == store_id);
    world.store_policy.failure_one_in = 0;
    Ok(answered?)
}

/// Gives `device` the inputs number 0 to `inputs` - 1 with `give`, one after another, as `ways` says: any number
/// of its store requests is answered between two of them and after the last, at most `most_failures` of which
/// fail. All of them are answered in the end, and the time was told after the last failure. `way` gets what the
/// device did, also if an error ends it.
///
/// # Errors
///
/// The device broke a rule of the interface, or `give` failed.
pub fn interleave(
    world: &mut World,
    ways: &mut Ways,
    (device, application): (usize, Application),
    (inputs, most_failures): (usize, usize),
    way: &mut Way,
    mut give: impl FnMut(&mut World, usize) -> Result<Call, Failure>,
) -> Result<(), Failure> {
    let mut given = 0_usize;
    let mut has_failed = false;
    world.stores_held.push(device);
    world.devices.get_mut(device).ok_or("no such device")?.leaves_events = application.leaves_events;
    loop {
        let waiting = waiting_requests(world, device);
        let mut acts: Vec<Act> = (given < inputs).then_some(Act::Input).into_iter().collect();
        acts.extend(waiting.iter().map(|(store_id, name)| Act::Store(*store_id, *name)));
        if way.failures < most_failures {
            acts.extend(waiting.first().map(|(store_id, name)| Act::Fail(*store_id, *name)));
        }
        acts.extend(has_failed.then_some(Act::Time));
        if acts.is_empty() {
            return Ok(());
        }
        let act = acts.get(ways.choose(acts.len())).copied().ok_or("a way chose no step")?;
        let _ = write!(way.told, "{}{}", if way.told.is_empty() { "" } else { ", " }, name_of(act, given));
        match act {
            Act::Input => {
                let status = give(world, given)?.status;
                way.input_after_a_failure |= has_failed;
                if status == cpb_status::CPB_STATUS_OK {
                    way.taken.push(given);
                } else {
                    way.refused.push((given, status));
                    let _ = write!(way.told, " ({status:?})");
                }
                given = given.saturating_add(1);
            }
            Act::Store(store_id, _) => answer(world, device, store_id, false)?,
            Act::Fail(store_id, _) => {
                answer(world, device, store_id, true)?;
                way.failures = way.failures.saturating_add(1);
                has_failed = true;
            }
            Act::Time => {
                world.tell_time(device, world.now)?;
                has_failed = false;
            }
            Act::Message => return Err(Failure::from("no other device is there to send a message")),
        }
    }
}

/// How far the ways of `interleave_in_group` go from the plain course, in which every record is stored before the
/// next message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// How many store requests of a way may fail.
    pub failures: usize,
    /// How often a way may change between storing what waits and going on without, or begin the next input before
    /// the messages of the last one have arrived.
    pub turns: usize,
}

/// One device of a group, of whose way `interleave_in_group` goes the steps.
struct Course<'a> {
    world: &'a mut World,
    device: usize,
    inputs: usize,
    bounds: Bounds,
    /// The messages of the others that have not reached the device, in the order they were sent.
    messages: VecDeque<Envelope>,
    given: usize,
    turns: usize,
    /// Whether what waits to be stored goes on waiting.
    leaves_stores: bool,
    /// Whether the next input was refused and nothing has changed since.
    is_refused: bool,
    /// The steps since a store request failed after which the time was not told.
    since_a_failure: Option<usize>,
    /// Whether a session of the device was not announced because its boot count was not stored: the application then
    /// calls `cpb_core_start_session` once storage works again (api.md 5.2).
    lacks_a_session: bool,
    /// The input for which the application took the events left in the core, if nothing has changed since.
    events_taken_for: Option<usize>,
}

/// A step that is possible, and whether it is a turn.
type Possible = (Act, bool);

impl Course<'_> {
    /// Delivers the messages in flight to every device but this one, and what follows, and keeps those for it.
    fn others_go_on(&mut self) -> Result<(), Failure> {
        let this = Participant::Device(self.device);
        for _ in 0..MOST_ROUNDS_OF_THE_OTHERS {
            let in_flight = self.world.take_in_flight();
            if in_flight.is_empty() {
                return Ok(self.world.observe()?);
            }
            for envelope in in_flight {
                for recipient in self.world.recipients(&envelope) {
                    if recipient == this {
                        self.messages.push_back(envelope.clone());
                    } else {
                        self.world.deliver_to(&envelope, recipient)?;
                    }
                }
            }
        }
        Err(Failure::from("the other devices of the group go on sending messages"))
    }

    /// What the application still does where no other step is left; gives false if there is nothing. A call that is
    /// refused here is refused for good.
    fn application_goes_on(&mut self, application: Application, told: &mut String) -> Result<bool, Failure> {
        if self.lacks_a_session {
            if self.begins_a_session(told)? {
                return Ok(true);
            }
            return Err(Failure::from(format!("{told}: cpb_core_start_session is refused for good")));
        }
        if self.given < self.inputs && application.leaves_events && self.events_taken_for != Some(self.given) {
            self.world.devices.get_mut(self.device).ok_or("no such device")?.leaves_events = false;
            self.world.settle(Participant::Device(self.device))?;
            self.world.devices.get_mut(self.device).ok_or("no such device")?.leaves_events = true;
            self.events_taken_for = Some(self.given);
            self.is_refused = false;
            let _ = write!(told, ", events taken");
            return Ok(true);
        }
        Ok(false)
    }

    /// The application begins the session that the device lacks; gives whether the core took the call.
    fn begins_a_session(&mut self, told: &mut String) -> Result<bool, Failure> {
        let status = self.world.start_session(self.device)?.status;
        let _ = write!(told, ", session started ({status:?})");
        self.lacks_a_session = status != cpb_status::CPB_STATUS_OK;
        Ok(!self.lacks_a_session)
    }

    /// The steps possible now. The first of them is that of the plain course or of the last turn.
    fn possible(&self, failures: usize) -> Vec<Possible> {
        let waiting = waiting_requests(self.world, self.device);
        let oldest = waiting.first().copied();
        let store = oldest.map(|(store_id, name)| Act::Store(store_id, name));
        let has_input = self.given < self.inputs && !self.is_refused;
        let message = (!self.messages.is_empty()).then_some(Act::Message);
        let onward = message.or_else(|| has_input.then_some(Act::Input));
        let mut acts: Vec<Possible> = Vec::new();
        let [plain, other] = if self.leaves_stores { [onward, store] } else { [store, onward] };
        match (plain, other) {
            (Some(plain), other) => {
                acts.push((plain, false));
                acts.extend(other.map(|act| (act, true)));
            }
            (None, other) => acts.extend(other.map(|act| (act, false))),
        }
        if message.is_some() && has_input {
            acts.push((Act::Input, true));
        }
        acts.retain(|(_, is_turn)| !is_turn || self.turns < self.bounds.turns);
        if failures < self.bounds.failures {
            acts.extend(oldest.map(|(store_id, name)| (Act::Fail(store_id, name), false)));
        }
        if self.since_a_failure.is_some_and(|steps| steps <= STEPS_UNTIL_THE_TIME || acts.is_empty()) {
            acts.push((Act::Time, false));
        }
        acts
    }
}

/// Runs a group in which the application of `device` stores its records late or fails to, as `ways` says within
/// `bounds`: the messages of the others reach the device one after another, in the order they were sent, and `give`
/// begins the inputs number 0 to `inputs` - 1, on this device or on another. The records of the others are stored
/// at once. An input that was refused is given again once something has changed for the device. All of them are
/// taken in the end, and the time was told after the last failure; where the boot count of a session could not be
/// stored, the application then begins a session.
///
/// # Errors
///
/// A device broke a rule of the interface, `give` failed, or an input or a session is refused although nothing waits.
pub fn interleave_in_group(
    world: &mut World,
    ways: &mut Ways,
    (device, application): (usize, Application),
    (inputs, bounds): (usize, Bounds),
    way: &mut Way,
    mut give: impl FnMut(&mut World, usize) -> Result<Call, Failure>,
) -> Result<(), Failure> {
    world.stores_held.push(device);
    world.devices.get_mut(device).ok_or("no such device")?.leaves_events = application.leaves_events;
    let mut course = Course {
        world,
        device,
        inputs,
        bounds,
        messages: VecDeque::new(),
        given: 0,
        turns: 0,
        leaves_stores: false,
        is_refused: false,
        since_a_failure: None,
        lacks_a_session: false,
        events_taken_for: None,
    };
    loop {
        course.others_go_on()?;
        let acts = course.possible(way.failures);
        if acts.is_empty() {
            if course.application_goes_on(application, &mut way.told)? {
                continue;
            }
            return if course.given < inputs {
                Err(Failure::from(format!(
                    "{}: input {} is refused for good",
                    way.told,
                    course.given.saturating_add(1)
                )))
            } else {
                Ok(())
            };
        }
        let (act, is_turn) = acts.get(ways.choose(acts.len())).copied().ok_or("a way chose no step")?;
        let _ = write!(way.told, "{}{}", if way.told.is_empty() { "" } else { ", " }, name_of(act, course.given));
        if is_turn {
            course.turns = course.turns.saturating_add(1);
            // An input that overtakes a message says nothing of the records.
            if !matches!(act, Act::Input) || course.messages.is_empty() {
                course.leaves_stores = !matches!(act, Act::Store(..));
            }
        }
        course.since_a_failure = course.since_a_failure.map(|steps| steps.saturating_add(1));
        let was_refused = std::mem::take(&mut course.is_refused);
        course.events_taken_for = course.events_taken_for.filter(|_| matches!(act, Act::Input));
        match act {
            Act::Input => {
                let status = give(course.world, course.given)?.status;
                if status == cpb_status::CPB_STATUS_OK {
                    way.taken.push(course.given);
                    course.given = course.given.saturating_add(1);
                } else {
                    way.refused.push((course.given, status));
                    let _ = write!(way.told, " ({status:?})");
                    course.is_refused = true;
                }
            }
            Act::Message => {
                let envelope = course.messages.pop_front().ok_or("no message is left")?;
                let status = course.world.deliver_to(&envelope, Participant::Device(device))?.status;
                let kind = message_kind(&envelope.bytes);
                let _ = write!(way.told, " ({kind:?}, {status:?})");
                // One that was discarded changed nothing for an input that was refused.
                course.is_refused = was_refused && status != cpb_status::CPB_STATUS_OK;
            }
            Act::Store(store_id, _) => answer(course.world, device, store_id, false)?,
            Act::Fail(store_id, name) => {
                answer(course.world, device, store_id, true)?;
                course.lacks_a_session |= name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0;
                way.failures = way.failures.saturating_add(1);
                course.since_a_failure = Some(0);
            }
            Act::Time => {
                course.world.tell_time(device, course.world.now)?;
                course.since_a_failure = None;
                if course.lacks_a_session {
                    course.begins_a_session(&mut way.told)?;
                }
            }
        }
    }
}

/// A step for a result line; the inputs are counted from 1 there.
fn name_of(act: Act, given: usize) -> String {
    match act {
        Act::Input => format!("input {}", given.saturating_add(1)),
        Act::Message => "a message".to_owned(),
        Act::Store(_, name) => format!("record {} stored", name.kind),
        Act::Fail(_, name) => format!("record {} failed", name.kind),
        Act::Time => "time told".to_owned(),
    }
}

/// From now on the application of `device` takes every output, and storage works: what waits is carried out, the
/// device is told the time until it asks to store nothing more, and the messages are delivered.
///
/// # Errors
///
/// A participant broke a rule of the interface, or the device goes on asking.
pub fn come_to_rest(world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
    world.devices.get_mut(device).ok_or("no such device")?.leaves_events = false;
    world.stores_held.retain(|held| *held != device);
    world.store_policy.failure_one_in = 0;
    world.answer_held_stores(device)?;
    for _ in 0..MOST_CALLS_OF_TIME {
        let mark = world.mark();
        world.tell_time(device, world.now)?;
        settle_network(world, test)?;
        if world.stores_asked_since(Participant::Device(device), mark).is_empty() {
            return Ok(());
        }
    }
    Err(Failure::from(format!(
        "the device still asks to store records after it was told the time {MOST_CALLS_OF_TIME} times (api.md 5.2)"
    )))
}

/// The marks of a group state certificate (format 6.7), as the key references of the devices they stand on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    /// The devices whose transfers it suspends.
    pub suspended: BTreeSet<Vec<u8>>,
    /// The devices whose keys it revokes.
    pub revoked: BTreeSet<Vec<u8>>,
}

impl Marks {
    /// The marks that an application which knew `self` knows after `events`: each reports a change of one mark
    /// (api.md A.2, `CPB_EVENT_SUSPENSION_CHANGED` and `CPB_EVENT_KEY_REVOCATION_CHANGED`).
    ///
    /// # Errors
    ///
    /// An event reports no change: the mark was already so.
    pub fn after<'a>(&self, events: impl IntoIterator<Item = &'a Event>) -> Result<Self, String> {
        let mut known = self.clone();
        for event in events {
            let EventDetail::Device { device, suspended: is_set, .. } = &event.detail else { continue };
            let marked = match event.kind {
                cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED => &mut known.suspended,
                cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED => &mut known.revoked,
                _ => continue,
            };
            let has_changed = if *is_set { marked.insert(device.clone()) } else { marked.remove(device) };
            if !has_changed {
                return Err(format!("{:?} with the flag {is_set}, which the application knew", event.kind));
            }
        }
        Ok(known)
    }

    /// The marks but those on `devices`.
    #[must_use]
    pub fn without(&self, devices: &BTreeSet<Vec<u8>>) -> Self {
        let left = |marked: &BTreeSet<Vec<u8>>| marked.difference(devices).cloned().collect();
        Self { suspended: left(&self.suspended), revoked: left(&self.revoked) }
    }

    /// The marks for a result line, each device as `names` calls it.
    #[must_use]
    pub fn told(&self, names: &BTreeMap<Vec<u8>, &str>) -> String {
        let listed = |devices: &BTreeSet<Vec<u8>>| -> Vec<String> {
            let name =
                |device: &Vec<u8>| names.get(device).map_or_else(|| "another device".into(), ToString::to_string);
            devices.iter().map(name).collect()
        };
        format!("suspended {:?}, revoked {:?}", listed(&self.suspended), listed(&self.revoked))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_sys::cpb_event_kind;

    use super::{Marks, Share, Ways, orders};
    use crate::Failure;

    const DEVICE: &[u8] = b"device";

    /// The ways through a run of two steps, the second of which has as many actions as the first chose.
    #[test]
    fn ways_go_through_every_order_once() -> Result<(), Failure> {
        const ACTIONS: usize = 3;
        let mut ways = Ways::default();
        let mut gone = Vec::new();
        loop {
            let first = ways.choose(ACTIONS);
            let second = if first == 0 { None } else { Some(ways.choose(first)) };
            gone.push((first, second));
            if !ways.go_on()? {
                break;
            }
        }
        assert_eq!(gone, [(0, None), (1, Some(0)), (2, Some(0)), (2, Some(1))]);
        assert_eq!(ways.gone(), gone.len());
        Ok(())
    }

    #[test]
    fn shares_of_the_ways_hold_each_way_once() -> Result<(), Failure> {
        const ACTIONS: [usize; 4] = [2, 1, 3, 2];
        /// A fifth step with as many actions, after the last choice that is not the first of its step.
        const MORE_ACTIONS: usize = 2;
        let of_a_share = |share: Share| -> Result<Vec<Vec<usize>>, Failure> {
            let mut ways = Ways::of(share);
            let mut gone = Vec::new();
            loop {
                let mut way = ACTIONS.map(|among| ways.choose(among)).to_vec();
                if way.last() != Some(&0) {
                    way.push(ways.choose(MORE_ACTIONS));
                }
                gone.push(way);
                if !ways.go_on()? {
                    break;
                }
            }
            // The plain course opens every share and counts in the first alone.
            let counted = gone.split_off(usize::from(share.number != 0));
            assert_eq!(ways.gone(), counted.len());
            Ok(counted)
        };
        let all = of_a_share(Share::ALL)?;
        assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len());
        for shares in [2, 3, all.len()] {
            let mut together = Vec::new();
            for number in 0..shares {
                together.extend(of_a_share(Share { number, shares })?);
            }
            together.sort();
            assert_eq!(together, all, "{shares} shares");
        }
        Ok(())
    }

    #[test]
    fn orders_begin_with_that_of_the_numbers() {
        const INPUTS: usize = 3;
        let all = orders(INPUTS);
        let expected = [[0, 1, 2], [1, 0, 2], [0, 2, 1], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
        assert_eq!(all, expected.map(Vec::from));
    }

    #[test]
    fn marks_follow_the_events_and_refuse_one_that_changes_nothing() {
        let event = |kind, suspended| Event {
            kind,
            state_version: 1,
            detail: EventDetail::Device { device: DEVICE.to_vec(), display_name: Vec::new(), suspended },
        };
        let suspended = event(cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED, true);
        let revoked = event(cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED, true);
        let released = event(cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED, false);
        let known = Marks::default().after([&suspended, &revoked, &released]);
        let of_the_device = BTreeSet::from([DEVICE.to_vec()]);
        assert_eq!(known, Ok(Marks { suspended: BTreeSet::new(), revoked: of_the_device }));
        assert!(Marks::default().after([&suspended, &suspended]).is_err());
        assert!(Marks::default().after([&released]).is_err());
    }
}
