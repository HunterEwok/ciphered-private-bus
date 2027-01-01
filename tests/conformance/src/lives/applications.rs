// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The applications of the core devices in a life: they answer store requests late or fail to carry them out, leave
//! messages and events in the core for a while, or give it room for the fewest outputs (api.md 5.2, 5.3). A move that
//! needs a device to have stored what it was asked to begins once its application has caught up (`Storage`).

use std::collections::BTreeSet;

use cpb_simulator::world::{Happening, PlannedFault, RecordFault, StoreFault};
use cpb_simulator::{Choices, Participant, Start, World};
use cpb_sys::{cpb_record_kind, cpb_status};

use super::store_faults::Due;
use super::{Life, Move, Storage, lives, one_of};
use crate::Failure;
use crate::group::Member;
use crate::judge::{a_group_with_failing_storage_admits, a_running_group_admits};
use crate::manage::owner_hears;
use crate::reached::Role;
use crate::schedules::pick;
use crate::waiting::FEWEST_QUEUED_OUTPUTS;

/// What happens after an application grew slow or a store request is to fail, before the next move, at most.
const MOST_HAPPENINGS: u64 = 2;
/// The records by which a device moves on in its group, and the evidence that it owes others: what comes while one of
/// them is not stored meets the device between two steps of the text.
const TURNING_POINTS: [cpb_record_kind; 5] = [
    cpb_record_kind::CPB_RECORD_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER,
    cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE,
];
/// How many of the next store requests a fault chooses among that is for no record in particular.
pub(super) const NEXT_REQUESTS: u64 = 16;

/// How the application of a device is slow, or its core short of room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Habit {
    /// It answers no store request until it is told to.
    AnswersLate,
    /// It leaves the messages in the core.
    LeavesMessages,
    /// It leaves the events in the core.
    LeavesEvents,
    /// The core has room for the fewest outputs, from its next start on.
    HoldsFew,
}

impl Habit {
    /// Weighted: late answers bring about the most.
    const ALL: [Self; 6] = [
        Self::AnswersLate,
        Self::AnswersLate,
        Self::AnswersLate,
        Self::LeavesMessages,
        Self::LeavesEvents,
        Self::HoldsFew,
    ];
}

impl Life {
    /// Begins a step that asks this of the storage of the devices.
    ///
    /// # Errors
    ///
    /// A device broke a rule of the interface.
    pub fn begin_step(&mut self, world: &mut World, storage: Storage) -> Result<(), Failure> {
        owner_hears(world, &self.group)?;
        world.stores_answered = 0;
        match storage {
            Storage::MayFail => self.set_out(world)?,
            Storage::HostReady if self.group.captured_host.is_none() => catches_up(world, self.group.host.device)?,
            Storage::HostReady => {}
            Storage::Works => catch_up(world)?,
        }
        Ok(())
    }

    /// The fault that is due, if there is one, may meet its request from now on.
    fn set_out(&mut self, world: &mut World) -> Result<(), Failure> {
        if self.storage.is_one_due() {
            self.finish_who_is_in_the_group(world)?;
        }
        self.storage.set_out(world);
        Ok(())
    }

    /// The statuses that the text gives the calls of the life so far (`crate::lives::unlawful_calls`).
    #[must_use]
    pub fn admits(&self) -> fn(&str, cpb_status) -> bool {
        if self.had_a_slow_application || self.storage.has_met_one() {
            a_group_with_failing_storage_admits
        } else {
            a_running_group_admits
        }
    }

    /// A fault for one of the next store requests, or for the next one like one that a device has made: a write or a
    /// deletion of a record of its kind, by a device of its role. A fault that waits gives way half of the time.
    /// Most of the time something happens that the cores store records of while the fault waits.
    pub(super) fn failing_record(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        if self.storage.is_one_due() && random.chance(1, 2) {
            return Ok(());
        }
        // A device that goes on without the record asks for it again; the other ways end with a loss of power.
        let another = one_of(random, &StoreFault::WAYS).filter(|_| random.chance(1, 2));
        let fault = another.unwrap_or(StoreFault::Fails);
        let mut asked: BTreeSet<(Role, u32, bool)> = BTreeSet::new();
        for entry in &world.history {
            if let (Participant::Device(device), Happening::StoreAsked { name, record, .. }) =
                (entry.participant, &entry.happening)
            {
                asked.insert((self.role_or_new(device), name.kind, record.is_none()));
            }
        }
        let mut asked: Vec<(Role, u32, bool)> = asked.into_iter().collect();
        if random.chance(1, 2) {
            asked.retain(|(_, kind, is_deletion)| !is_deletion && TURNING_POINTS.contains(&cpb_record_kind(*kind)));
        }
        let chosen = one_of(random, &asked).filter(|_| random.chance(3, 4));
        let is_of_a_group_state =
            chosen.is_some_and(|(_, kind, _)| cpb_record_kind(kind) == cpb_record_kind::CPB_RECORD_GROUP_STATE);
        let is_followed = random.chance(3, 4);
        if is_followed && (is_of_a_group_state || random.chance(1, 3)) {
            self.next_group_state(world, test, random)?;
        }
        // At times the request is carried out all the same: a restart then gives back what the core does not count on.
        let fault = one_of(random, &StoreFault::CARRIED_OUT).filter(|_| random.chance(1, 4)).unwrap_or(fault);
        let due = if let Some((role, kind, is_deletion)) = chosen {
            let devices = (0..world.devices.len()).filter(|device| self.role_or_new(*device) == role).collect();
            Due::OfARecord(RecordFault { devices, kind: cpb_record_kind(kind), is_deletion, fault })
        } else {
            Due::Numbered(PlannedFault { request: random.below(NEXT_REQUESTS), fault })
        };
        self.storage.plan(due);
        self.meet("store faults planned");
        if is_followed {
            self.set_out(world)?;
            if random.chance(1, 2) {
                self.rest(world)?;
            } else {
                self.deliver_some(world, random)?;
            }
            self.something_happens(world, test, random, None)?;
            self.deliver_some(world, random)?;
            storage_works_again(world, random)?;
        }
        Ok(())
    }

    /// The group owner approves the next group state on the host, whose application has caught up.
    pub(super) fn next_group_state(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        self.begin_step(world, Storage::HostReady)?;
        self.act(world, test, random, Move::NextGroupState)
    }

    /// Something that the cores store records of: the host issues a certificate, or a device begins a session, at
    /// times the one that is `slow`.
    fn something_happens(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
        slow: Option<usize>,
    ) -> Result<(), Failure> {
        const WAYS: u64 = 3;
        match random.below(WAYS) {
            0 => match slow.filter(|device| lives(world, *device) && random.chance(1, 2)) {
                Some(device) => self.new_session_of(world, test, random, device),
                None => self.new_session(world, test, random),
            },
            1 if self.group.captured_host.is_some() => self.revocation(world, random),
            _ => self.suspension(world, random),
        }
    }

    fn role_or_new(&self, device: usize) -> Role {
        self.role_of(device).unwrap_or(Role::NewDevice)
    }

    /// The application of a device becomes slow, and most of the time something happens that it is slow with; or a
    /// slow one catches up.
    pub(super) fn slow_application(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        let living: Vec<usize> = self.living(world).into_iter().map(|member| member.device).collect();
        let (slow, quick): (Vec<usize>, Vec<usize>) = living.into_iter().partition(|device| is_slow(world, *device));
        if let Some(device) = one_of(random, &slow).filter(|_| random.chance(1, 2)) {
            return is_slow_no_more(world, device);
        }
        let Some(device) = one_of(random, &quick) else { return Ok(()) };
        let Some(habit) = one_of(random, &Habit::ALL) else { return Ok(()) };
        self.had_a_slow_application = true;
        self.meet("applications grown slow");
        let is_the_host = self.group.captured_host.is_none() && self.group.host.device == device;
        let holder = world.devices.get_mut(device).ok_or("no such device")?;
        match habit {
            Habit::AnswersLate => world.stores_held.push(device),
            Habit::LeavesMessages => holder.leaves_transmits = true,
            Habit::LeavesEvents => holder.leaves_events = true,
            Habit::HoldsFew if self.with_few_outputs.is_none() && !is_the_host => {
                holder.config.limits.max_queued_outputs = FEWEST_QUEUED_OUTPUTS;
                self.with_few_outputs = Some(device);
                world.lose_power(device)?;
                world.start_device(device, Start::default())?;
                if random.chance(1, 2) {
                    world.stores_held.push(device);
                }
            }
            Habit::HoldsFew => {}
        }
        if random.chance(1, 4) {
            return Ok(());
        }
        if random.chance(1, 2) {
            self.next_group_state(world, test, random)?;
        }
        for _ in 0..=random.below(MOST_HAPPENINGS) {
            self.deliver_some(world, random)?;
            self.something_happens(world, test, random, Some(device))?;
        }
        self.deliver_some(world, random)
    }

    /// The application of a device other than `spared` answers no store request from now on, and the group moves on: the
    /// device asks to store a certificate or a group state, and waits.
    pub(super) fn keep_a_record_waiting(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
        spared: &Member,
    ) -> Result<(), Failure> {
        let mut others = self.living(world);
        others.retain(|other| other.device != spared.device && !world.stores_held.contains(&other.device));
        let Some(slow) = one_of(random, &others) else { return Ok(()) };
        self.had_a_slow_application = true;
        self.meet("applications grown slow");
        if random.chance(1, 2) {
            self.next_group_state(world, test, random)?;
            world.stores_held.push(slow.device);
        } else {
            world.stores_held.push(slow.device);
            self.suspension(world, random)?;
        }
        self.rest(world)
    }
}

/// The applications whose storage failed tell their cores the time, half of them: a core then asks again for what
/// failed (api.md 5.2).
fn storage_works_again(world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
    for device in 0..world.devices.len() {
        if world.has_failed_since_a_start(device) && lives(world, device) && random.chance(1, 2) {
            world.tell_time(device, world.now)?;
        }
    }
    Ok(())
}

/// Whether the application of `device` leaves anything in its core.
fn is_slow(world: &World, device: usize) -> bool {
    let leaves = world.devices.get(device).is_some_and(|holder| holder.leaves_transmits || holder.leaves_events);
    leaves || world.stores_held.contains(&device)
}

/// The application of `device` carries out what waits, takes what its core holds and is slow no more.
pub(super) fn is_slow_no_more(world: &mut World, device: usize) -> Result<(), Failure> {
    catches_up(world, device)?;
    takes_all_at_once(world, device);
    Ok(())
}

/// From now on the application of `device` answers every store request and takes every output at once.
pub(super) fn takes_all_at_once(world: &mut World, device: usize) {
    world.stores_held.retain(|held| *held != device);
    if let Some(holder) = world.devices.get_mut(device) {
        holder.leaves_transmits = false;
        holder.leaves_events = false;
    }
}

/// The application of `device` carries out what waits and takes what its core holds; it stays as slow as it was. A
/// device whose store request failed first loses its power and starts again from the records it holds, unless it
/// stopped: what a failed write left undone is done after a restart at the latest (api.md 5.2).
pub(super) fn catches_up(world: &mut World, device: usize) -> Result<(), Failure> {
    let is_powered = world.devices.get(device).is_some_and(cpb_simulator::Device::is_powered);
    if !is_powered {
        return Ok(());
    }
    let holds_back = world.stores_held.contains(&device);
    let holder = world.devices.get(device).ok_or("no such device")?;
    let (transmits, events) = (holder.leaves_transmits, holder.leaves_events);
    takes_all_at_once(world, device);
    world.answer_held_stores(device)?;
    if world.has_failed_since_a_start(device) && lives(world, device) {
        world.lose_power(device)?;
        world.start_device(device, Start::default())?;
        world.observe()?;
    }
    if holds_back {
        world.stores_held.push(device);
    }
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    (holder.leaves_transmits, holder.leaves_events) = (transmits, events);
    Ok(())
}

/// Every application carries out what waits, takes what its core holds and is slow no more.
pub(super) fn catch_up(world: &mut World) -> Result<(), Failure> {
    (0..world.devices.len()).try_for_each(|device| is_slow_no_more(world, device))
}

/// The application of a device answers the oldest of the store requests that wait, at least one, and that of one
/// whose storage failed may try it again.
pub(super) fn late_answers(world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
    storage_works_again(world, random)?;
    let waiting_of = |world: &World, device: usize| -> Vec<u32> {
        let holder = world.devices.get(device).filter(|holder| holder.is_powered());
        let pending = holder.map(|holder| holder.store.pending()).unwrap_or_default();
        pending.iter().map(|pending| pending.store_id).collect()
    };
    let devices: Vec<usize> =
        (0..world.devices.len()).filter(|device| !waiting_of(world, *device).is_empty()).collect();
    let Some(device) = one_of(random, &devices) else { return Ok(()) };
    let waiting = waiting_of(world, device);
    let answered = pick(random, waiting.len()).saturating_add(1);
    let chosen: BTreeSet<u32> = waiting.into_iter().take(answered).collect();
    Ok(world.answer_picked_stores(device, |pending| chosen.contains(&pending.store_id))?)
}
