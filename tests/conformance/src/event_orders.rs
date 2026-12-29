// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Every order of a few events of a whole group, one order in each run. An event is the delivery of one message to
//! one device, the confirmation of one store request, a power loss of a device, which starts again at once, or a
//! change of the group state that the group owner approves beside the act at hand.
//!
//! In the plain course each record is stored at once and the messages arrive in the order they were sent. A run
//! leaves it at any one event, and the events that follow come in any order that the group admits, as many as
//! `Depth::events` says with the one at which it left; then the plain course goes on. Two events at different
//! devices, neither of which brought about the other, change nothing for each other: of the orders that differ only
//! in such events `Orders` goes through the one, in which a device with a lower number comes first where it can, and
//! an event of the plain course before all others.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::rc::Rc;

use cpb_simulator::storage::{AfterPowerLoss, RecordName};
use cpb_simulator::world::EventOrder;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_role, cpb_status};

use crate::Failure;
use crate::group::{Group, state_of};
use crate::manage::approve_draft;
use crate::states::message_kind;
use crate::waiting::{Ways, waiting_requests};

/// More events than an act of a small group takes: a group that does not go quiet.
const MOST_EVENTS: usize = 2000;
/// The name of the group in the group state that the group owner approves beside the act.
const NAME_BESIDE_THE_ACT: &[u8] = b"group, beside the act";

/// How far the runs go from the plain course.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Depth {
    /// How many events in a row come in any order.
    pub events: usize,
    /// How many of them are power losses at most.
    pub power_losses: usize,
    /// Whether one of them may be a change of the group state.
    pub has_a_change: bool,
}

/// What can happen next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    /// The network delivers a message to a device.
    Delivery(u64, usize),
    /// A device confirms a store request, of this number.
    Store(usize, u32, RecordName),
    /// A device loses its power, with what waits to be stored carried out or not, and starts again.
    PowerLoss(usize, AfterPowerLoss),
    /// The group owner approves a group state on the host.
    Change(usize),
}

impl Event {
    /// The device that has a part in the event.
    const fn device(self) -> usize {
        match self {
            Self::Delivery(_, device) | Self::Store(device, ..) | Self::PowerLoss(device, _) | Self::Change(device) => {
                device
            }
        }
    }
}

/// A message on its way to one device.
#[derive(Clone, Debug)]
struct OnTheWay {
    envelope: Envelope,
    device: usize,
    /// How many events of any order had come when it was sent.
    sent_after: usize,
}

/// The group state that the group owner approves beside the act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    /// It can come.
    Ahead,
    /// The host refused it, and nothing happened to it since.
    Refused,
    /// The group owner approved it, or no such change is asked for.
    Over,
}

/// The order of the events of one run.
#[derive(Debug)]
struct Course {
    ways: Ways,
    depth: Depth,
    group: Group,
    messages: VecDeque<OnTheWay>,
    /// The devices of the events since the run left the plain course, in their order.
    since_it_left: Vec<usize>,
    /// How many of them had come when the group last was quiet: none of the later ones can come before those.
    before_the_quiet: usize,
    /// Whether the run left the plain course.
    has_left: bool,
    /// The event of the plain course in the place of which another came.
    passed_over: Option<Event>,
    power_losses: usize,
    /// Whether a message reached a device before an earlier one of the same sender.
    has_overtaken: bool,
    change: Change,
    /// Whether the run is the same as another one, but for the order of events that change nothing for each other.
    is_repeated: bool,
    /// How many events came.
    events: usize,
    told: String,
}

/// The order of the events of a world, which goes through all of them run by run. It is a handle: the one that a
/// test gives to its world and the one it keeps are the same.
#[derive(Clone, Debug)]
pub struct Orders(Rc<RefCell<Course>>);

/// What a run was.
#[derive(Clone, Debug)]
pub struct Told {
    /// The events that did not come as in the plain course and those after them, for a result line.
    pub events: String,
    /// Whether another run has the same events but for the order of those that change nothing for each other: the
    /// run broke off then, and says nothing.
    pub is_repeated: bool,
}

impl Orders {
    /// The runs of `ways` in a group, `depth` from the plain course.
    #[must_use]
    pub fn new(ways: Ways, depth: Depth, group: Group) -> Self {
        Self(Rc::new(RefCell::new(Course {
            ways,
            depth,
            group,
            messages: VecDeque::new(),
            since_it_left: Vec::new(),
            before_the_quiet: 0,
            has_left: false,
            passed_over: None,
            power_losses: 0,
            has_overtaken: false,
            change: if depth.has_a_change { Change::Ahead } else { Change::Over },
            is_repeated: false,
            events: 0,
            told: String::new(),
        })))
    }

    /// From now on the events of `world` come as this run says, and no record is stored before its turn.
    pub fn arrange(&self, world: &mut World) {
        world.store_policy.hold = true;
        world.event_order = Some(Box::new(self.clone()));
    }

    /// The run is over: gives what it was, and the ways that go on with the next.
    #[must_use]
    pub fn told(&self, world: &mut World) -> (Told, Ways) {
        world.store_policy.hold = false;
        world.event_order = None;
        let course = self.0.borrow();
        (Told { events: course.told.clone(), is_repeated: course.is_repeated }, course.ways.clone())
    }
}

impl EventOrder for Orders {
    fn settle(&mut self, world: &mut World) -> Result<(), String> {
        self.0.borrow_mut().settle(world).map_err(|failure| format!("{failure:?}"))
    }

    fn has_overtaken(&self) -> bool {
        self.0.borrow().has_overtaken
    }
}

impl Course {
    fn settle(&mut self, world: &mut World) -> Result<(), Failure> {
        self.before_the_quiet = self.since_it_left.len();
        loop {
            self.take_the_messages(world);
            let possible = self.possible(world)?;
            let Some(event) = self.next(&possible)? else {
                return Ok(world.observe()?);
            };
            self.events = self.events.saturating_add(1);
            if self.events > MOST_EVENTS {
                return Err(Failure::from(format!("the group is not quiet after {MOST_EVENTS} events")));
            }
            self.happen(world, event)?;
            world.observe()?;
        }
    }

    /// Takes what the devices sent off the network, one message for each device that it goes to.
    fn take_the_messages(&mut self, world: &mut World) {
        for envelope in world.take_in_flight() {
            for recipient in world.recipients(&envelope) {
                if let (Participant::Device(device), false) = (recipient, world.isolated.contains(&recipient)) {
                    let sent_after = self.since_it_left.len();
                    self.messages.push_back(OnTheWay { envelope: envelope.clone(), device, sent_after });
                }
            }
        }
    }

    /// What can happen now, the event of the plain course first, unless the group is quiet there: then none is.
    fn possible(&self, world: &mut World) -> Result<Vec<Option<Event>>, Failure> {
        let mut events = Vec::new();
        for device in 0..world.devices.len() {
            let waiting = waiting_requests(world, device);
            events.extend(waiting.iter().map(|(store_id, name)| Some(Event::Store(device, *store_id, *name))));
        }
        events.extend(self.messages.iter().map(|message| Some(Event::Delivery(message.envelope.id, message.device))));
        if events.is_empty() {
            events.push(None);
        }
        if self.is_plain_for_good() {
            events.truncate(1);
            return Ok(events);
        }
        if self.power_losses < self.depth.power_losses {
            for device in 0..world.devices.len() {
                events.push(Some(Event::PowerLoss(device, AfterPowerLoss::Old)));
                if !waiting_requests(world, device).is_empty() {
                    events.push(Some(Event::PowerLoss(device, AfterPowerLoss::New)));
                }
            }
        }
        let host = self.group.host.device;
        if self.change == Change::Ahead && state_of(world, host)?.role == cpb_role::CPB_ROLE_HOST {
            events.push(Some(Event::Change(host)));
        }
        Ok(events)
    }

    /// Whether as many events came in any order as there may be.
    fn is_plain_for_good(&self) -> bool {
        self.since_it_left.len() >= self.depth.events
    }

    /// The next event of this run among the possible ones, none if the group is left quiet.
    fn next(&mut self, possible: &[Option<Event>]) -> Result<Option<Event>, Failure> {
        let plain = possible.first().copied().flatten();
        if self.is_plain_for_good() {
            return Ok(plain);
        }
        let left: Vec<Option<Event>> =
            possible.iter().copied().filter(|event| !event.is_some_and(|event| self.comes_elsewhere(event))).collect();
        if left.is_empty() {
            return self.leave_out();
        }
        let chosen = left.get(self.ways.choose(left.len())).copied().ok_or("a run chose no event")?;
        if !self.has_left && chosen != plain {
            (self.has_left, self.passed_over) = (true, plain);
        }
        Ok(chosen)
    }

    /// Ends a run that is the same as another.
    fn leave_out(&mut self) -> Result<Option<Event>, Failure> {
        self.is_repeated = true;
        Err(Failure::from("the run is the same as another"))
    }

    /// Whether `event` changes nothing for some events before it, and comes before them in another run.
    fn comes_elsewhere(&self, event: Event) -> bool {
        let device = event.device();
        if self.passed_over == Some(event) && !self.since_it_left.contains(&device) {
            return true;
        }
        let possible_after = match event {
            Event::Delivery(id, device) => {
                let message = self.messages.iter().find(|one| (one.envelope.id, one.device) == (id, device));
                message.map_or(0, |message| message.sent_after)
            }
            Event::Store(..) | Event::PowerLoss(..) | Event::Change(_) => 0,
        };
        let possible_after = possible_after.max(self.before_the_quiet);
        // The last event before the plain course goes on: that would begin with the event that was passed over.
        let is_last = self.has_left && self.since_it_left.len().saturating_add(1) == self.depth.events;
        let is_left_over =
            |passed_over: Event| passed_over.device() != device && !self.since_it_left.contains(&passed_over.device());
        if is_last && self.passed_over.is_some_and(is_left_over) {
            return true;
        }
        let since = self.since_it_left.get(possible_after..).unwrap_or_default();
        since.iter().rev().take_while(|earlier| **earlier != device).any(|earlier| *earlier > device)
    }

    fn happen(&mut self, world: &mut World, event: Event) -> Result<(), Failure> {
        let is_free = self.has_left && !self.is_plain_for_good();
        let device = event.device();
        let mut told = format!("{}device {device}: ", if self.told.is_empty() { "" } else { ", " });
        if device == self.group.host.device && self.change == Change::Refused {
            self.change = Change::Ahead;
        }
        match event {
            Event::Delivery(id, _) => {
                let place = self.messages.iter().position(|one| (one.envelope.id, one.device) == (id, device));
                let message = place.and_then(|place| self.messages.remove(place)).ok_or("no such message")?;
                let is_earlier = |one: &OnTheWay| {
                    (one.device, one.envelope.from) == (device, message.envelope.from) && one.envelope.id < id
                };
                self.has_overtaken |= self.messages.iter().any(is_earlier);
                let status = world.deliver_to(&message.envelope, Participant::Device(device))?.status;
                let kind = message_kind(&message.envelope.bytes);
                let _ = write!(told, "message {id} ({kind:?}, {status:?})");
            }
            Event::Store(_, store_id, name) => {
                world.answer_picked_stores(device, |pending| pending.store_id == store_id)?;
                let _ = write!(told, "record {} stored", name.kind);
            }
            Event::PowerLoss(_, left) => {
                self.power_losses = self.power_losses.saturating_add(1);
                world.lose_power_and_start(device, left)?;
                let _ = write!(told, "power lost, records that waited: {left:?}");
            }
            Event::Change(_) => {
                let is_taken = self.approve_a_change(world)?;
                self.change = if is_taken { Change::Over } else { Change::Refused };
                let _ = write!(told, "a group state {}", if is_taken { "approved" } else { "refused" });
            }
        }
        if self.has_left {
            self.told.push_str(&told);
        }
        if is_free {
            self.since_it_left.push(device);
        }
        Ok(())
    }

    fn approve_a_change(&self, world: &mut World) -> Result<bool, Failure> {
        let host = self.group.host.device;
        if !world.draft_begin(host)?.is_ok() {
            return Ok(false);
        }
        world.draft_set_group_name(host, NAME_BESIDE_THE_ACT)?;
        Ok(approve_draft(world, &self.group, host)?.status == cpb_status::CPB_STATUS_OK)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use cpb_simulator::interface::Destination;
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::{Envelope, Participant};

    use super::{Course, Depth, Event, OnTheWay, Orders};
    use crate::Failure;
    use crate::group::{Group, Member};
    use crate::waiting::{Share, Ways};

    /// The device that a message goes to, and the one that sends it once it stored its first record.
    const RECEIVER: usize = 1;
    const SENDER: usize = 2;
    /// Each of so many devices stores so many records, one after another.
    const DEVICES: usize = 3;
    const RECORDS: u32 = 2;
    const MESSAGE: u64 = 1;

    /// What happened to each device, in its order: what two orders of the same events have in common.
    type History = [Vec<Event>; DEVICES];

    fn group() -> Group {
        let host = Member { device: 0, key: Vec::new(), reference: Vec::new(), line: 0, name: Vec::new() };
        let suite = crate::SUITES[0];
        Group { suite, owner: 0, store: None, host, members: Vec::new(), captured: Vec::new(), captured_host: None }
    }

    fn store(device: usize, number: u32) -> Event {
        Event::Store(device, number, RecordName { kind: number, index: 0 })
    }

    fn message() -> Envelope {
        Envelope {
            id: MESSAGE,
            from: Participant::Device(SENDER),
            from_address: Vec::new(),
            destination: Destination::AllDevices,
            bytes: Vec::new(),
            sent_at: 0,
        }
    }

    fn note(histories: &mut History, event: Event) {
        if let Some(history) = histories.get_mut(event.device()) {
            history.push(event);
        }
    }

    /// What can happen after `histories`, that of the plain course first.
    fn possible(histories: &History) -> Vec<Option<Event>> {
        let mut events = Vec::new();
        for (device, history) in histories.iter().enumerate() {
            let next = (0..RECORDS).map(|number| store(device, number)).find(|event| !history.contains(event));
            events.extend(next.map(Some));
        }
        let delivery = Event::Delivery(MESSAGE, RECEIVER);
        if histories[SENDER].contains(&store(SENDER, 0)) && !histories[RECEIVER].contains(&delivery) {
            events.push(Some(delivery));
        }
        if events.is_empty() {
            events.push(None);
        }
        events
    }

    /// Goes through the runs of a group whose devices only store their records and deliver one message.
    fn histories_of(depth: usize) -> Result<Vec<History>, Failure> {
        let mut ways = Ways::of(Share::ALL);
        let mut all = Vec::new();
        loop {
            let depth = Depth { events: depth, power_losses: 0, has_a_change: false };
            let orders = Orders::new(ways, depth, group());
            let mut course = orders.0.borrow_mut();
            let mut histories = History::default();
            while let Ok(Some(event)) = course.next(&possible(&histories)) {
                note(&mut histories, event);
                if course.has_left && !course.is_plain_for_good() {
                    course.since_it_left.push(event.device());
                }
                note_the_message(&mut course, event);
            }
            if !course.is_repeated {
                all.push(histories);
            }
            ways = course.ways.clone();
            if !ways.go_on()? {
                return Ok(all);
            }
        }
    }

    fn note_the_message(course: &mut Course, event: Event) {
        if event == store(SENDER, 0) {
            let sent_after = course.since_it_left.len();
            course.messages.push_back(OnTheWay { envelope: message(), device: RECEIVER, sent_after });
        }
        if matches!(event, Event::Delivery(..)) {
            course.messages.clear();
        }
    }

    /// Every history that any order of the events gives.
    fn every_history(histories: &History, found: &mut BTreeSet<String>) {
        for event in possible(histories) {
            let Some(event) = event else {
                found.insert(format!("{histories:?}"));
                return;
            };
            let mut longer = histories.clone();
            note(&mut longer, event);
            every_history(&longer, found);
        }
    }

    #[test]
    fn a_row_as_long_as_the_run_gives_every_history_once() -> Result<(), Failure> {
        let mut every = BTreeSet::new();
        every_history(&History::default(), &mut every);
        let events = DEVICES * usize::try_from(RECORDS).map_err(|error| error.to_string())? + 1;
        let runs = histories_of(events)?;
        let found: BTreeSet<String> = runs.iter().map(|histories| format!("{histories:?}")).collect();
        assert_eq!(found, every);
        assert_eq!(runs.len(), found.len(), "a run came twice");
        Ok(())
    }

    #[test]
    fn a_shorter_row_gives_no_other_histories() -> Result<(), Failure> {
        const ROW: usize = 2;
        let mut every = BTreeSet::new();
        every_history(&History::default(), &mut every);
        let runs = histories_of(ROW)?;
        assert!(runs.len() > 1);
        assert!(runs.iter().all(|histories| every.contains(&format!("{histories:?}"))));
        Ok(())
    }
}
