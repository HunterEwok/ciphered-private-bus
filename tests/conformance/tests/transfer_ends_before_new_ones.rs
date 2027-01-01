// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A transfer is named by the other side, the direction and its number, and a new group state or a new session of the
//! sender begins the numbers again (api.md 6.1, 6.2). An application that leaves its events in the core may so see one
//! name for two transfers, and tells them apart by the end of the first: `CPB_EVENT_TRANSFER_ENDED` of the one comes
//! before the first event of the other, however few places the events have. A core that has no place left to report the
//! end begins no new transfer of that name yet: `cpb_core_open_transfer` returns `CPB_STATUS_CAPACITY`, and a setup
//! packet is discarded and may be given again.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, hosted_group, new_device_with,
    settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{Change, approve};
use cpb_conformance::observe::required;
use cpb_conformance::runs::{FIRST_DATA_PACKET, RUN_TRANSFER_LENGTH, open_run_transfer, run_suite, send_run_packet};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::{Event, EventDetail};
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_status, cpb_transfer_direction};

/// The seed of every run in this file.
const SEED: u64 = 0x454E_4453_5F31_5354;
/// The outputs that the core of the device holds (`cpb_core_limits.max_queued_outputs`), from the fewest on.
const PLACES: [u32; 5] = [3, 4, 5, 6, 7];
/// How many data packets the host sends the device meanwhile, each with an event that its application leaves.
const MOST_LEFT: u32 = 7;
/// More events than any run of this file leaves in the core.
const MOST_EVENTS: usize = 24;
/// The display name of the group in the next group state.
const NEW_GROUP_NAME: &[u8] = b"group of new transfers";

/// A device with few places for events, and another group member.
struct Scene {
    world: World,
    group: Group,
    device: Member,
    other: Member,
}

/// Whether a transfer goes out from the device or comes in.
type Direction = cpb_transfer_direction;

impl Scene {
    fn new(test: &str, suite: cpb_cipher_suite, places: u32) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let mut group = hosted_group(&mut world, test, suite)?;
        for (name, places) in [("device", Some(places)), ("other", None)] {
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

    /// The application of the device takes this many events more and leaves the others, or takes them all from now on.
    fn takes_events(&mut self, taken: Option<usize>) -> Result<(), Failure> {
        let device = self.world.devices.get_mut(self.device.device).ok_or("no such device")?;
        (device.leaves_events, device.events_to_take) = (taken.is_some(), taken.unwrap_or_default());
        Ok(self.world.settle(self.participant())?)
    }

    /// The host sends the device `count` data packets, whose events its application leaves in the core.
    fn leaves_events_of(&mut self, test: &str, count: u32) -> Result<(), Failure> {
        let (opened, transfer) = open_run_transfer(&mut self.world, &self.group.host, &self.device, MOST_LEFT)?;
        let is_open = opened == cpb_status::CPB_STATUS_OK;
        step(&self.world, test, "api.md 6.1", "the host opens a transfer", &format!("{opened:?}"), is_open)?;
        settle_network(&mut self.world, test)?;
        self.takes_events(Some(0))?;
        for packet in FIRST_DATA_PACKET..=count {
            let sent = send_run_packet(&mut self.world, &self.group.host, &self.device, transfer, packet, false)?;
            let is_sent = sent == cpb_status::CPB_STATUS_OK;
            step(&self.world, test, "api.md 6.1", "the host sends a data packet", &format!("{sent:?}"), is_sent)?;
        }
        settle_network(&mut self.world, test)
    }

    /// The events since `mark` of the transfer `number` with the other group member, in order.
    fn told_of(&self, mark: usize, direction: Direction, number: u32) -> Vec<cpb_event_kind> {
        let is_of_it = |event: &&&Event| {
            matches!(&event.detail, EventDetail::Transfer { peer, direction: side, transfer_number, .. }
                if *peer == self.other.reference && *side == direction.0 && *transfer_number == number)
        };
        self.world.events_since(self.participant(), mark).iter().filter(is_of_it).map(|event| event.kind).collect()
    }
}

/// Two transfers of one name, and what the application of the device heard of them.
struct SameName {
    /// The run, which the result is recorded for.
    world: World,
    first: u32,
    second: u32,
    /// What every try to begin the second one gave.
    tries: Vec<cpb_status>,
    told: Vec<cpb_event_kind>,
}

impl SameName {
    /// What the application hears of two transfers of one name, of which the first ends.
    fn is_told_in_order(&self, begins: cpb_event_kind) -> bool {
        self.told == [begins, cpb_event_kind::CPB_EVENT_TRANSFER_ENDED, begins]
    }
}

/// The device opens a transfer, and the next group state ends it. Its application takes one event after another, and
/// before each it tries to open a transfer to the same device.
fn opens_another(test: &str, suite: cpb_cipher_suite, (places, left): (u32, u32)) -> Result<SameName, Failure> {
    let mut scene = Scene::new(test, suite, places)?;
    let mark = scene.world.mark();
    let (opened, first) = open_run_transfer(&mut scene.world, &scene.device, &scene.other, RUN_TRANSFER_LENGTH)?;
    let is_open = opened == cpb_status::CPB_STATUS_OK;
    step(&scene.world, test, "api.md 6.1", "the device opens a transfer", &format!("{opened:?}"), is_open)?;
    settle_network(&mut scene.world, test)?;
    scene.leaves_events_of(test, left)?;
    let before = state_of(&mut scene.world, scene.device.device)?.group_state_number;
    approve(&mut scene.world, test, &scene.group, &[Change::GroupName(NEW_GROUP_NAME)])?;
    let (mut second, mut tries) = (None, Vec::new());
    for _ in 0..MOST_EVENTS {
        if state_of(&mut scene.world, scene.device.device)?.group_state_number == before {
            scene.takes_events(Some(1))?;
            settle_network(&mut scene.world, test)?;
            continue;
        }
        let (status, number) = open_run_transfer(&mut scene.world, &scene.device, &scene.other, RUN_TRANSFER_LENGTH)?;
        tries.push(status);
        if status == cpb_status::CPB_STATUS_OK {
            second = Some(number);
            break;
        }
        let _ = scene.world.take_event_alone(scene.device.device)?;
    }
    let second = second.ok_or_else(|| format!("the device opens no transfer in the new group state: {tries:?}"))?;
    scene.takes_events(None)?;
    let told = scene.told_of(mark, Direction::CPB_TRANSFER_OUTGOING, second);
    Ok(SameName { world: scene.world, first, second, tries, told })
}

/// The setup packet of the transfer that the other group member opens, held back from the device.
fn setup_packet(scene: &mut Scene, test: &str) -> Result<(u32, Vec<Envelope>), Failure> {
    let (opened, number) = open_run_transfer(&mut scene.world, &scene.other, &scene.device, RUN_TRANSFER_LENGTH)?;
    let is_open = opened == cpb_status::CPB_STATUS_OK;
    step(&scene.world, test, "api.md 6.1", "the other member opens a transfer", &format!("{opened:?}"), is_open)?;
    Ok((number, scene.world.take_in_flight()))
}

/// The other group member opens a transfer to the device and begins a new session, which ends it. It opens another,
/// whose setup packet the transport gives the device before each event that its application takes.
fn takes_another(test: &str, suite: cpb_cipher_suite, (places, left): (u32, u32)) -> Result<SameName, Failure> {
    let mut scene = Scene::new(test, suite, places)?;
    let mark = scene.world.mark();
    let (first, setup) = setup_packet(&mut scene, test)?;
    for envelope in &setup {
        let call = scene.world.deliver_to(envelope, scene.participant())?;
        step_ok(&scene.world, test, "api.md 6.2", call)?;
    }
    scene.leaves_events_of(test, left)?;
    let call = scene.world.start_session(scene.other.device)?;
    step_ok(&scene.world, test, "api.md 3.1", call)?;
    settle_network(&mut scene.world, test)?;
    let (second, setup) = setup_packet(&mut scene, test)?;
    let mut tries = Vec::new();
    for _ in 0..MOST_EVENTS {
        let mut status = cpb_status::CPB_STATUS_EMPTY;
        for envelope in &setup {
            status = scene.world.deliver_to(envelope, scene.participant())?.status;
        }
        tries.push(status);
        if status == cpb_status::CPB_STATUS_OK {
            break;
        }
        let _ = scene.world.take_event_alone(scene.device.device)?;
    }
    scene.takes_events(None)?;
    let told = scene.told_of(mark, Direction::CPB_TRANSFER_INCOMING, second);
    Ok(SameName { world: scene.world, first, second, tries, told })
}

/// Plays `run` with each number of events left in the core and checks what the application hears.
fn in_order(
    test: &str,
    expected: &str,
    begins: cpb_event_kind,
    run: impl Fn(&str, cpb_cipher_suite, (u32, u32)) -> Result<SameName, Failure>,
) -> Result<(), Failure> {
    let suite = run_suite(test)?;
    let mut failed = Vec::new();
    let runs = PLACES.into_iter().flat_map(|places| (0..=places).map(move |left| (places, left)));
    for (places, left) in runs {
        let same_name = run(test, suite, (places, left))?;
        let SameName { world, first, second, tries, told } = &same_name;
        let observed = format!(
            "{places} places, {left} events left: transfer {first}, then {second}, begun after {tries:?}; the events of it: {told:?}"
        );
        let has_one_name = same_name.first == same_name.second;
        step(world, test, "api.md 6.1", "both transfers have one number", &observed, has_one_name)?;
        let held = same_name.is_told_in_order(begins);
        record(world, required(test, &[], "api.md 5.3, 6.1, 6.2, 10", expected), &observed, held)?;
        failed.extend((!held).then_some(observed));
    }
    fail_if_any(test, SEED, &failed)
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_end_of_a_transfer_comes_before_the_next_one_opened_with_its_number() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_ends_before_new_ones.rs::\
                        the_end_of_a_transfer_comes_before_the_next_one_opened_with_its_number";
    in_order(
        TEST,
        "a device whose application leaves its events opens a transfer with the number of one that the new group state \
         ended: the events of that name are CPB_EVENT_TRANSFER_WRITABLE, CPB_EVENT_TRANSFER_ENDED and \
         CPB_EVENT_TRANSFER_WRITABLE",
        cpb_event_kind::CPB_EVENT_TRANSFER_WRITABLE,
        opens_another,
    )
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_end_of_a_transfer_comes_before_the_next_one_taken_with_its_number() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/transfer_ends_before_new_ones.rs::\
                        the_end_of_a_transfer_comes_before_the_next_one_taken_with_its_number";
    in_order(
        TEST,
        "a device whose application leaves its events takes a transfer with the number of one that a new session of \
         its sender ended: the events of that name are CPB_EVENT_TRANSFER_OPENED, CPB_EVENT_TRANSFER_ENDED and \
         CPB_EVENT_TRANSFER_OPENED",
        cpb_event_kind::CPB_EVENT_TRANSFER_OPENED,
        takes_another,
    )
}
