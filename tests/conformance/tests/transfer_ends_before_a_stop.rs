// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group member that stops for good tells its application of the end of every transfer it has open, outgoing and
//! incoming, before it says why it stops (api.md 3.3, 6.1, A.2): `CPB_EVENT_STOPPED` comes last, and no event
//! after it. So it is too where the core has fewer places for events than transfers: the ends come out as the
//! application takes them.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeMap;

use cpb_conformance::catalog::remove_member;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, hosted_group, new_device_with,
    settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::close_group;
use cpb_conformance::observe::required;
use cpb_conformance::runs::{FIRST_DATA_PACKET, RUN_TRANSFER_LENGTH, open_run_transfer, run_suite, send_run_packet};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::{Event, EventDetail};
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{cpb_event_kind, cpb_role, cpb_status, cpb_stop_reason, cpb_transfer_direction};

/// The seed of every run in this file.
const SEED: u64 = 0x454E_4453_5F53_544F;
/// Fewer outputs than the device has transfers (`cpb_core_limits.max_queued_outputs`).
const FEW_PLACES: u32 = 3;
/// More events than any run of this file leaves in the core.
const MOST_EVENTS: usize = 24;

/// How the device comes to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// The group owner closes the group.
    Closure,
    /// The group owner removes the device, which hears of it in the next session of the host.
    Removal,
}

impl Stop {
    const fn reason(self) -> cpb_stop_reason {
        match self {
            Self::Closure => cpb_stop_reason::CPB_STOP_GROUP_CLOSED,
            Self::Removal => cpb_stop_reason::CPB_STOP_REMOVED,
        }
    }
}

/// A transfer as the device names it: the other device, its own side and the number.
type Name = (Vec<u8>, u32, u32);

/// The device, whose core has a number of places for outputs, and another group member.
struct Scene {
    world: World,
    group: Group,
    device: Member,
    other: Member,
}

impl Scene {
    fn new(test: &str, places: Option<u32>) -> Result<Self, Failure> {
        let suite = run_suite(test)?;
        let mut world = World::new(SEED);
        let mut group = hosted_group(&mut world, test, suite)?;
        for (name, places) in [("device", places), ("other", None)] {
            let mut config = DeviceConfig::new(suite);
            config.limits.max_queued_outputs = places.unwrap_or(config.limits.max_queued_outputs);
            let device = new_device_with(&mut world, test, name, config)?;
            bootstrap_with_host_code(&mut world, test, &group, device, name.as_bytes())?;
        }
        let admitted = admit_held_devices(&mut world, test, &mut group)?;
        let [device, other] = admitted.as_slice() else {
            return Err(Failure::from("the host admitted other than two devices"));
        };
        let (device, other) = (device.clone(), other.clone());
        begin_member_sessions(&mut world, test, &group)?;
        Ok(Self { world, group, device, other })
    }

    const fn participant(&self) -> Participant {
        Participant::Device(self.device.device)
    }

    /// The device opens a transfer to each of the two others and each of them one to it, none of which comes to its
    /// last packet.
    fn opens_transfers(&mut self, test: &str) -> Result<Vec<Name>, Failure> {
        let (host, device, other) = (self.group.host.clone(), self.device.clone(), self.other.clone());
        let mut names = Vec::new();
        for peer in [&host, &other] {
            for (sender, receiver, side) in [
                (&device, peer, cpb_transfer_direction::CPB_TRANSFER_OUTGOING),
                (peer, &device, cpb_transfer_direction::CPB_TRANSFER_INCOMING),
            ] {
                let (opened, number) = open_run_transfer(&mut self.world, sender, receiver, RUN_TRANSFER_LENGTH)?;
                settle_network(&mut self.world, test)?;
                let sent = send_run_packet(&mut self.world, sender, receiver, number, FIRST_DATA_PACKET, false)?;
                settle_network(&mut self.world, test)?;
                step(
                    &self.world,
                    test,
                    "api.md 6.1",
                    "a transfer is opened and its first data packet sent",
                    &format!("{opened:?}, {sent:?}"),
                    [opened, sent] == [cpb_status::CPB_STATUS_OK; 2],
                )?;
                names.push((peer.reference.clone(), side.0, number));
            }
        }
        Ok(names)
    }

    fn stops(&mut self, test: &str, stop: Stop) -> Result<(), Failure> {
        if stop == Stop::Closure {
            return close_group(&mut self.world, test, &self.group);
        }
        remove_member(&mut self.world, test, &mut self.group, &self.device)?;
        let call = self.world.start_session(self.group.host.device)?;
        step_ok(&self.world, test, "api.md 3.1, format 7.6", call)?;
        settle_network(&mut self.world, test)
    }

    /// The application of the device takes this many events more and leaves the others, or takes them all from now on.
    fn takes_events(&mut self, taken: Option<usize>) -> Result<(), Failure> {
        let device = self.world.devices.get_mut(self.device.device).ok_or("no such device")?;
        (device.leaves_events, device.events_to_take) = (taken.is_some(), taken.unwrap_or_default());
        Ok(self.world.settle(self.participant())?)
    }

    fn events_since(&self, mark: usize) -> Vec<Event> {
        self.world.events_since(self.participant(), mark).into_iter().cloned().collect()
    }
}

/// How often the events name the end of each transfer.
fn ends_in(events: &[Event]) -> BTreeMap<Name, usize> {
    let mut ends = BTreeMap::new();
    for event in events.iter().filter(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_ENDED) {
        if let EventDetail::Transfer { peer, direction, transfer_number, .. } = &event.detail {
            let count: &mut usize = ends.entry((peer.clone(), *direction, *transfer_number)).or_default();
            *count = count.saturating_add(1);
        }
    }
    ends
}

/// The device stops with four transfers open, and then starts again.
fn ends_every_transfer(test: &str, stop: Stop, places: Option<u32>) -> Result<Option<String>, Failure> {
    let mut scene = Scene::new(test, places)?;
    let mark = scene.world.mark();
    let transfers = scene.opens_transfers(test)?;
    let is_slow = places.is_some();
    if is_slow {
        scene.takes_events(Some(0))?;
    }
    scene.stops(test, stop)?;
    for _ in 0..if is_slow { MOST_EVENTS } else { 0 } {
        scene.takes_events(Some(1))?;
        settle_network(&mut scene.world, test)?;
    }
    scene.takes_events(None)?;
    settle_network(&mut scene.world, test)?;
    let events = scene.events_since(mark);
    let state = state_of(&mut scene.world, scene.device.device)?;
    let has_stopped = (state.role, state.stop_reason) == (cpb_role::CPB_ROLE_STOPPED, stop.reason());
    let restarted = scene.world.mark();
    scene.world.lose_power(scene.device.device)?;
    let call = scene.world.prepare_device(scene.device.device, Start::default())?;
    step_ok(&scene.world, test, "api.md 3.1", call)?;
    let _ = scene.world.start_session(scene.device.device)?;
    let ends = ends_in(&events);
    let again = ends_in(&scene.events_since(restarted)).len();
    let ended_once = transfers.iter().filter(|name| ends.get(*name) == Some(&1)).count();
    let stopped = events.iter().filter(|event| event.kind == cpb_event_kind::CPB_EVENT_STOPPED).count();
    let is_last = events.last().is_some_and(|event| event.kind == cpb_event_kind::CPB_EVENT_STOPPED);
    let observed = format!(
        "{stop:?}, {places:?} places: {ended_once} of {} transfers ended once, {} named in all; CPB_EVENT_STOPPED \
         {stopped} times, last: {is_last}; the snapshot shows the stop: {has_stopped}; after a restart {again} ends",
        transfers.len(),
        ends.len()
    );
    let is_right = ended_once == transfers.len()
        && ends.len() == transfers.len()
        && (stopped, is_last, has_stopped, again) == (1, true, true, 0);
    let claim = required(
        test,
        &[],
        "api.md 3.3, 6.1, A.2",
        "a group member with open transfers that stops for good reports CPB_EVENT_TRANSFER_ENDED once for each of them, \
         outgoing and incoming, then CPB_EVENT_STOPPED with the reason, and nothing after it, also where its core has \
         fewer places for events than transfers",
    );
    record(&scene.world, claim, &observed, is_right)?;
    if !is_right {
        scene.world.leave_out_the_ending();
    }
    Ok((!is_right).then_some(observed))
}

fn with_all_places_and_few(test: &str, stop: Stop) -> Result<(), Failure> {
    let mut failed = Vec::new();
    for places in [None, Some(FEW_PLACES)] {
        failed.extend(ends_every_transfer(test, stop, places)?);
    }
    fail_if_any(test, SEED, &failed)
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_closure_ends_every_transfer_first() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/transfer_ends_before_a_stop.rs::a_group_closure_ends_every_transfer_first";
    with_all_places_and_few(TEST, Stop::Closure)
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_removal_ends_every_transfer_first() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_ends_before_a_stop.rs::a_removal_ends_every_transfer_first";
    with_all_places_and_few(TEST, Stop::Removal)
}
