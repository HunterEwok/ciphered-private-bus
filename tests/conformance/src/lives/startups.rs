// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Startups in the middle of which something else comes, and requests for records that fail and come again (api.md
//! 3.1, 5.2), as moves of a life.

use cpb_simulator::storage::RecordName;
use cpb_simulator::world::{PlannedFault, RecordFault, StoreFault};
use cpb_simulator::{Choices, Participant, Start, World};
use cpb_sys::{cpb_record_kind, cpb_status};

use super::applications::NEXT_REQUESTS;
use super::store_faults::Due;
use super::{Life, MOST_ADDED, NAMES, lives, one_of};
use crate::Failure;
use crate::failed_requests::{came_again, has_to_come_again, requests_since};
use crate::group::{CODE_VALID_SECONDS, Member, new_device, state_of, step, step_ok};
use crate::manage::{Change, update_owner_key_in_flight};
use crate::schedules::{lacks_a_group_state, pick};

/// The last steps of the stories, as `Life::met` counts them.
pub(super) const TOLD_BETWEEN_RECORDS: &str = "startups in which the time was told between two records";
pub(super) const CAME_AGAIN: &str = "failed requests for a record that were due when the time was told";
pub(super) const OVERTAKEN: &str = "failed requests for a record that a later change or a stop overtook";
pub(super) const CAME_WITHOUT_A_SEED: &str = "new devices that came to a host whose random seed was not written";

const SEED_RECORD: cpb_record_kind = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;

impl Life {
    /// The power of a device fails, and the time is told in the middle of its startup, after some of its records and
    /// before that of the Group: the core asks for nothing, takes the other records and is in the group as before.
    pub(super) fn interrupted_startup(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        let living = self.living(world);
        // The host holds the most records that are there without the Group when one of them comes first.
        let is_the_host = random.chance(1, 2);
        let host = living.iter().find(|member| is_the_host && member.device == self.group.host.device);
        let Some(device) = host.cloned().or_else(|| one_of(random, &living)).map(|member| member.device) else {
            return Ok(());
        };
        world.lose_power(device)?;
        let mut others = world.devices.get(device).ok_or("no such device")?.store.names();
        if others.iter().all(|name| name.kind != cpb_record_kind::CPB_RECORD_GROUP.0) {
            // A device outside a group has no record that the others wait for.
            world.start_device(device, Start::default())?;
            return Ok(());
        }
        // The device key comes first most of the time, and often one record more: no group is made of so few.
        let mut first = Vec::new();
        let has_the_key = random.chance(3, 4);
        let is_short = random.chance(1, 2);
        let count = if is_short { 1 } else { pick(random, others.len()) };
        if has_the_key {
            let is_the_key = |name: &RecordName| name.kind == cpb_record_kind::CPB_RECORD_DEVICE_KEY.0;
            (first, others) = others.into_iter().partition(is_the_key);
        }
        for _ in 0..count {
            let can_come: Vec<RecordName> =
                others.iter().copied().filter(|name| name.kind != cpb_record_kind::CPB_RECORD_GROUP.0).collect();
            let Some(next) = one_of(random, &can_come) else { break };
            others.retain(|name| *name != next);
            first.push(next);
        }
        let begun = world.prepare_device(device, Start { first_records: 0, ..Start::default() })?.status;
        let given = world.give_back(device, &first)?.status;
        let mark = world.mark();
        let told = world.tell_time(device, world.now)?.status;
        let asked = world.stores_asked_since(Participant::Device(device), mark);
        let rest = world.give_back(device, &others)?.status;
        let started = world.start_session(device)?.status;
        self.meet(TOLD_BETWEEN_RECORDS);
        let kinds: Vec<_> = first.iter().map(|name| (cpb_record_kind(name.kind), name.index)).collect();
        step(
            world,
            test,
            "api.md 3.1, 5.2; format C.3 startup",
            "cpb_core_handle_timeout before the record of the Group is given back returns CPB_STATUS_OK and asks for \
             nothing, and the other records are taken after it",
            &format!(
                "device {device}: begun {begun:?}, records given {kinds:?} {given:?}, the time {told:?}, asked for \
                 {asked:?}; the others {rest:?}, the session {started:?}"
            ),
            [begun, given, told, rest].iter().all(|status| *status == cpb_status::CPB_STATUS_OK) && asked.is_empty(),
        )
    }

    /// One of the next requests for a record fails while the devices take a group state or an owner key update, or a
    /// new device comes, and the application tells the time once it can write again: the request comes again then, if
    /// not before, unless the device has stopped or gone to a later group state or epoch meanwhile.
    pub(super) fn failed_request_again(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        /// The ways in which records come to be stored.
        const WAYS: u64 = 3;
        if self.group.captured_host.is_some() || !lives(world, self.group.host.device) {
            return Ok(());
        }
        match random.below(WAYS) {
            0 => self.bootstrapping(world, test, false)?,
            1 => {
                update_owner_key_in_flight(world, test, &self.group)?;
                self.forget_the_certificate();
            }
            _ => {
                let name = one_of(random, &NAMES).unwrap_or_default();
                self.approve(world, test, &[Change::GroupName(name)])?;
            }
        }
        world.stores_answered = 0;
        let request = random.below(NEXT_REQUESTS);
        self.storage.plan(Due::Numbered(PlannedFault { request, fault: StoreFault::Fails }));
        self.storage.set_out(world);
        self.rest(world)?;
        let Some(met) = world.met_fault.filter(|_| world.planned_fault.is_none()) else { return Ok(()) };
        let made = requests_since(world, 0);
        let has_to_come = has_to_come_again((met.device, met.name.kind, met.is_deletion), &made);
        if !has_to_come || !lives(world, met.device) {
            return Ok(());
        }
        let Some(again) = came_again(world)? else { return Ok(()) };
        if again.is_overtaken && !again.came {
            self.meet(OVERTAKEN);
            return Ok(());
        }
        self.meet(CAME_AGAIN);
        step(
            world,
            test,
            "api.md 5.2",
            "the core asks again for a write or a deletion that failed at the next cpb_core_handle_timeout, if it did \
             not ask for it before, unless the device has stopped or gone to a later group state or epoch",
            &again.observed,
            again.came,
        )
    }

    /// The power of the host fails, and so does the write of its random seed at its next start; a new device begins
    /// with a code of its own, which the host accepted. The host has no session and discards its announcement; once the
    /// application has started the session again, it takes the announcement given again.
    pub(super) fn new_device_without_a_seed(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        let host = self.group.host.device;
        // A host answers no new device before it holds a group state of its epoch.
        let is_usual = self.group.captured_host.is_none() && lives(world, host);
        let answers = is_usual && state_of(world, host)?.ready && !lacks_a_group_state(world, host)?;
        if self.added >= MOST_ADDED || !answers {
            return Ok(());
        }
        self.added = self.added.saturating_add(1);
        let name = format!("later member {}", self.added);
        let device = new_device(world, test, &name, self.group.suite)?;
        let (call, code) = world.issue_device_bootstrapping_code(device)?;
        step_ok(world, test, "api.md 7.2", call)?;
        world.lose_power(host)?;
        self.storage.plan(Due::OfARecord(RecordFault {
            devices: vec![host],
            kind: SEED_RECORD,
            is_deletion: false,
            fault: StoreFault::Fails,
        }));
        self.storage.set_out(world);
        world.start_device(host, Start::default())?;
        let (accepted, taken) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &code)?;
        if accepted.is_ok() {
            let call = world.set_code_note(host, taken.code_id, name.as_bytes())?;
            step_ok(world, test, "api.md 7.2", call)?;
        }
        let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
        self.arriving.push(Member { device, key, reference, line: 0, name: name.clone().into_bytes() });
        let mark = world.mark();
        let call = world.start_bootstrapping(device, &code, name.as_bytes())?;
        step_ok(world, test, "api.md 7.2, format 8.2", call)?;
        let sent = world.sent_since(Participant::Device(device), mark).first().map(|envelope| (*envelope).clone());
        if let Some(announcement) = sent.filter(|_| accepted.is_ok()) {
            let participant = Participant::Device(host);
            let mark = world.mark();
            let told = world.inject(participant, &announcement.from_address, announcement.bytes.clone())?.status;
            let asked = world.stores_asked_since(participant, mark);
            self.meet(CAME_WITHOUT_A_SEED);
            let started = world.start_session(host)?.status;
            let again = world.inject(participant, &announcement.from_address, announcement.bytes)?.status;
            step(
                world,
                test,
                "api.md 5.2, 7.2; format 8.2, C.3",
                "a host whose write for its session failed discards the announcement of a new device and asks for no \
                 record; once cpb_core_start_session has brought the write again, it takes the same announcement",
                &format!(
                    "the announcement {told:?}, then asked for {asked:?}; the session {started:?}, the announcement \
                     given again {again:?}"
                ),
                told == cpb_status::CPB_STATUS_DISCARDED
                    && asked.is_empty()
                    && [started, again] == [cpb_status::CPB_STATUS_OK; 2],
            )?;
        } else {
            world.start_session(host)?;
        }
        Ok(())
    }
}
