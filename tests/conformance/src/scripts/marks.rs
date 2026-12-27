// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Marks of what the devices of a group went through in a life, for a search that keeps the lives which bring
//! about something new: how each device stood, what it was given there and what it did, which records it held, and
//! how the group stood as a whole. A mark says how a device stands beside the host, never the numbers of the epoch
//! or of the group state themselves, so that a life does not count as new because it is long.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use cpb_simulator::storage::{Operation, RecordStore};
use cpb_simulator::world::{Ending, Entry, Happening, Observer};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_core_state, cpb_role};

use crate::found::hash_of;
use crate::states::message_kind;

/// How many marks there are. What a life went through is mapped to them by a hash.
pub const MARKS: usize = 1 << u16::BITS;
/// Peers are counted up to this number: more of them make no new mark.
const MANY_PEERS: u64 = 3;
/// Where a number stands beside that of the host, once it is neither the same nor one behind.
const FURTHER_BEHIND: u64 = 2;
const AHEAD: u64 = 3;
/// In place of the kind of a message that is not among those sent, and of the role of a device without power.
const UNKNOWN_KIND: u64 = u64::MAX;
const NO_POWER: u64 = u64::MAX;
/// Kinds of records from this one on share a bit.
const LAST_BIT: u32 = u64::BITS - 1;

/// What a mark is about: its first word.
#[derive(Clone, Copy, Debug)]
enum About {
    /// How a device stands.
    Standing,
    /// The records that a device holds and those it asked to write or to delete, and its role.
    Records,
    /// How all devices of the group stand, whichever of them is which.
    Group,
    /// What a device was given, or did, and how it stood before.
    Met,
}

/// What happened to a device or was done by it.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Message,
    Call,
    Event,
    Check,
    PowerLoss,
}

/// What marks are made of, from the state that a core shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Shown {
    role: cpb_role,
    stop_reason: u32,
    is_ready: bool,
    is_suspended: bool,
    waits_for_updates: bool,
    epoch: u16,
    number: u32,
    peers: u32,
}

impl Shown {
    const fn of(state: &cpb_core_state) -> Self {
        Self {
            role: state.role,
            stop_reason: state.stop_reason.0,
            is_ready: state.ready,
            is_suspended: state.suspended,
            waits_for_updates: state.waits_for_owner_key_updates,
            epoch: state.epoch,
            number: state.group_state_number,
            peers: state.peer_count,
        }
    }

    const fn is_host(&self) -> bool {
        matches!(self.role, cpb_role::CPB_ROLE_HOST | cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE)
    }
}

/// What there is to see of a device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Look {
    /// What its core shows, if it has power and a core.
    shown: Option<Shown>,
    /// The kinds of the records it holds, a bit for each.
    held: u64,
    /// Those of the records it asked to write, and those of the records it asked to delete.
    writes: u64,
    deletes: u64,
}

/// How a device stands: its role and its state beside that of the host.
type Standing = [u64; 9];

const fn bit_of(kind: u32) -> u64 {
    1 << if kind < LAST_BIT { kind } else { LAST_BIT }
}

fn look_at(shown: Option<Shown>, store: &RecordStore) -> Look {
    let asked = |is_deletion: bool| {
        let pending = store.pending().iter();
        let kinds = pending.filter(|one| matches!(one.operation, Operation::Delete) == is_deletion);
        kinds.fold(0, |bits, one| bits | bit_of(one.name.kind))
    };
    let held = store.records().fold(0, |bits, (name, _)| bits | bit_of(name.kind));
    Look { shown, held, writes: asked(false), deletes: asked(true) }
}

/// Where the number `own` stands beside `other`: the same, one behind, further behind, or ahead.
const fn beside(own: u64, other: u64) -> u64 {
    match other.checked_sub(own) {
        None => AHEAD,
        Some(behind) if behind < FURTHER_BEHIND => behind,
        Some(_) => FURTHER_BEHIND,
    }
}

/// The host whose group state is the latest, if any device is one now.
fn host_among(looks: &[Look]) -> Option<Shown> {
    let hosts = looks.iter().filter_map(|look| look.shown).filter(Shown::is_host);
    hosts.max_by_key(|host| (host.epoch, host.number))
}

fn standing(look: &Look, host: Option<Shown>) -> Standing {
    let Some(shown) = look.shown else { return Standing::default() };
    let host = host.unwrap_or(shown);
    [
        1,
        u64::from(shown.role.0),
        u64::from(shown.stop_reason),
        u64::from(shown.is_ready),
        u64::from(shown.is_suspended),
        u64::from(shown.waits_for_updates),
        beside(u64::from(shown.epoch), u64::from(host.epoch)),
        beside(u64::from(shown.number), u64::from(host.number)),
        u64::from(shown.peers).min(MANY_PEERS),
    ]
}

/// The mark of these words.
fn mark_of(about: About, words: impl IntoIterator<Item = u64>) -> u16 {
    let hash = hash_of([about as u64].into_iter().chain(words).flat_map(u64::to_be_bytes));
    let folded = hash ^ (hash >> u32::BITS);
    let folded = folded ^ (folded >> u16::BITS);
    // The last two of its bytes.
    let [.., first, last] = folded.to_be_bytes();
    u16::from_be_bytes([first, last])
}

/// The marks of a life so far, which its observer and the search share.
pub(super) type Marks = Rc<RefCell<BTreeSet<u16>>>;

/// Notes the marks of a run beside what the run is held to.
#[derive(Debug)]
pub(super) struct Marking {
    inner: Box<dyn Observer>,
    marks: Marks,
    /// How much of the history was read.
    position: usize,
    looks: Vec<Look>,
}

impl Marking {
    /// Puts it in the place of the observer of `world`; without one nothing is noted.
    pub(super) fn begin(world: &mut World, marks: Marks) {
        let position = world.mark();
        let Some(inner) = world.observer.take() else { return };
        world.observer = Some(Box::new(Self { inner, marks, position, looks: Vec::new() }));
    }

    fn note(&self, about: About, words: impl IntoIterator<Item = u64>) {
        self.marks.borrow_mut().insert(mark_of(about, words));
    }

    /// Notes what happened to a device that stood as `before` says; none of it is of a mark for most entries.
    fn note_an_entry(&self, world: &World, entry: &Entry, before: Standing) {
        let [kind, what, outcome] = match &entry.happening {
            Happening::Delivered { id, call } => {
                let sent = world.seen.iter().rev().find(|envelope| envelope.id == *id);
                let kind = sent.and_then(|envelope| message_kind(&envelope.bytes));
                [Kind::Message as u64, kind.map_or(UNKNOWN_KIND, |kind| u64::from(kind.0)), u64::from(call.status.0)]
            }
            Happening::Call(call) => [Kind::Call as u64, hash_of(call.function.bytes()), u64::from(call.status.0)],
            Happening::Event(event) => [Kind::Event as u64, u64::from(event.kind.0), 0],
            Happening::Log(log) => [Kind::Check as u64, u64::from(log.check.0), u64::from(log.message_kind.0)],
            Happening::PowerLost => [Kind::PowerLoss as u64, 0, 0],
            _ => return,
        };
        self.note(About::Met, before.into_iter().chain([kind, what, outcome]));
    }

    fn look(&mut self, world: &mut World) -> Result<(), String> {
        let mut looks = Vec::with_capacity(world.devices.len());
        for device in &mut world.devices {
            let shown = if device.gives_a_state() { Some(Shown::of(&device.state()?)) } else { None };
            looks.push(look_at(shown, &device.store));
        }
        let host = host_among(&self.looks);
        for entry in world.history.get(self.position..).unwrap_or_default() {
            let Participant::Device(device) = entry.participant else { continue };
            let before = self.looks.get(device).copied().unwrap_or_default();
            self.note_an_entry(world, entry, standing(&before, host));
        }
        self.position = world.mark();
        if looks == self.looks {
            return Ok(());
        }
        let host = host_among(&looks);
        let mut group = Vec::with_capacity(looks.len());
        for look in &looks {
            let stands = standing(look, host);
            self.note(About::Standing, stands);
            let role = look.shown.map_or(NO_POWER, |shown| u64::from(shown.role.0));
            self.note(About::Records, [role, look.held, look.writes, look.deletes]);
            let [has_power, role, _, is_ready, _, _, epoch, number, _] = stands;
            group.push([has_power, role, is_ready, epoch, number]);
        }
        group.sort_unstable();
        self.note(About::Group, group.into_iter().flatten());
        self.looks = looks;
        Ok(())
    }
}

impl Observer for Marking {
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
        self.look(world)
    }

    fn ending(&self) -> Option<Ending> {
        self.inner.ending()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use cpb_simulator::device::DeviceConfig;

    use super::*;
    use crate::SUITES;

    /// Counts how often it is asked, and how often it is asked for one that goes on.
    #[derive(Clone, Debug, Default)]
    struct Counts(Rc<Cell<usize>>);

    impl Observer for Counts {
        fn again(&self) -> Option<Box<dyn Observer>> {
            Some(Box::new(self.clone()))
        }

        fn after_step(&mut self, _: &mut World) -> Result<(), String> {
            self.0.set(self.0.get() + 1);
            Ok(())
        }
    }

    fn device(role: cpb_role, epoch: u16, number: u32) -> Look {
        let shown = Shown { role, epoch, number, ..Shown::default() };
        Look { shown: Some(shown), ..Look::default() }
    }

    #[test]
    fn a_device_stands_beside_the_latest_host_whatever_the_numbers_are() {
        let of_group = |epoch: u16, number: u32| {
            let looks = [
                device(cpb_role::CPB_ROLE_HOST, epoch - 1, number + 1),
                device(cpb_role::CPB_ROLE_HOST, epoch, number),
                device(cpb_role::CPB_ROLE_MEMBER, epoch, number - 1),
            ];
            looks.map(|look| standing(&look, host_among(&looks)))
        };
        assert_eq!(of_group(1, 7), of_group(4, 90));
        let [former, host, member] = of_group(1, 7);
        assert!(former != host && host != member && former != member);
        assert_eq!([(7, 7), (6, 7), (5, 7), (1, 7), (8, 7)].map(|(own, other)| beside(own, other)), [0, 1, 2, 2, 3]);
    }

    #[test]
    fn a_mark_depends_on_what_it_is_about_and_on_every_word() {
        let marks = [
            mark_of(About::Standing, [1, 2]),
            mark_of(About::Standing, [2, 1]),
            mark_of(About::Records, [1, 2]),
            mark_of(About::Met, [1, 2, 0]),
        ];
        assert_eq!(BTreeSet::from(marks).len(), marks.len());
    }

    /// The observer before it still sees every step, and is the one that goes on in another run.
    #[test]
    fn what_happens_to_a_device_is_marked_once_and_the_observer_stays() -> Result<(), String> {
        let mut world = World::new(1);
        world.add_device("a device", DeviceConfig::new(SUITES[0]));
        let steps = Rc::new(Cell::new(0));
        world.observer = Some(Box::new(Counts(Rc::clone(&steps))));
        let marks = Marks::default();
        Marking::begin(&mut world, Rc::clone(&marks));
        world.observe()?;
        let at_rest = marks.borrow().len();
        world.lose_power(0)?;
        world.observe()?;
        let after_a_loss = marks.borrow().len();
        assert!(at_rest > 0 && after_a_loss == at_rest + 1, "{at_rest}, then {after_a_loss}");
        world.lose_power(0)?;
        world.observe()?;
        assert_eq!(marks.borrow().len(), after_a_loss);
        let observer = world.observer.take().and_then(|observer| observer.again());
        let asked = steps.get();
        observer.ok_or("no observer goes on")?.after_step(&mut world)?;
        assert_eq!((steps.get(), marks.borrow().len()), (asked + 1, after_a_loss));
        Ok(())
    }
}
