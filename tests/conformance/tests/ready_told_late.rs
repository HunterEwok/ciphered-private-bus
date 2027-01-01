// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `CPB_EVENT_READY` waits while the application has left the core no room for an event (api.md 5.3). Another group
//! member can open a transfer to the device as soon as it holds the group state certificate, and the application reads
//! of both in the order in which they came about: a group member takes no packet of another one before it is ready
//! (format 9.5), so no `CPB_EVENT_TRANSFER_OPENED` of such a transfer stands before `CPB_EVENT_READY`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    Group, Member, admit_held_devices, bootstrap_with_host_code, event_kinds, hosted_group, new_device_with,
    settle_network, state_of, step, step_ok,
};
use cpb_conformance::observe::{deliver_holding, required, supported_suites};
use cpb_conformance::runs::open_run_transfer;
use cpb_conformance::states::message_kind;
use cpb_conformance::waiting::FEWEST_QUEUED_OUTPUTS;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5245_4144_595F_4C41;
/// The data packets of a transfer, of which none is sent: its setup packet is enough.
const SHORT_TRANSFER: u32 = 1;
const READY: cpb_event_kind = cpb_event_kind::CPB_EVENT_READY;
const TRANSFER_OPENED: cpb_event_kind = cpb_event_kind::CPB_EVENT_TRANSFER_OPENED;

/// How many events the application takes from the full core before the setup packet of the other member comes: those
/// that filled it, and every event until the core gives none.
const TAKEN_EVENTS: [Option<usize>; 2] = [Some(FEWEST_QUEUED_OUTPUTS as usize), None];

/// A host and two group members, the first of them with the fewest places for outputs.
struct Scene {
    world: World,
    group: Group,
    receiver: Member,
    sender: Member,
}

impl Scene {
    fn new(test: &str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let mut group = hosted_group(&mut world, test, suite)?;
        for (name, places) in [("receiver", Some(FEWEST_QUEUED_OUTPUTS)), ("sender", None)] {
            let mut config = DeviceConfig::new(suite);
            config.limits.max_queued_outputs = places.unwrap_or(config.limits.max_queued_outputs);
            let device = new_device_with(&mut world, test, name, config)?;
            bootstrap_with_host_code(&mut world, test, &group, device, name.as_bytes())?;
        }
        let admitted = admit_held_devices(&mut world, test, &mut group)?;
        let [receiver, sender] = admitted.as_slice() else {
            return Err(Failure::from("the host admitted other than two devices"));
        };
        let (receiver, sender) = (receiver.clone(), sender.clone());
        Ok(Self { world, group, receiver, sender })
    }

    const fn participant(&self) -> Participant {
        Participant::Device(self.receiver.device)
    }

    fn leaves_events(&mut self, leaves_events: bool) -> Result<(), Failure> {
        self.world.devices.get_mut(self.receiver.device).ok_or("no such device")?.leaves_events = leaves_events;
        Ok(())
    }

    /// The application of the receiver takes this many events, or all of them.
    fn takes_events(&mut self, taken: Option<usize>) -> Result<(), Failure> {
        let receiver = self.world.devices.get_mut(self.receiver.device).ok_or("no such device")?;
        (receiver.leaves_events, receiver.events_to_take) = (taken.is_some(), taken.unwrap_or_default());
        self.world.settle(self.participant())?;
        Ok(())
    }

    /// The receiver begins a session and holds the sessions of the others; gives the packets of the host for it, its
    /// certificate among them, which have not reached it.
    fn begins_a_session(&mut self, test: &str) -> Result<Vec<Envelope>, Failure> {
        let call = self.world.start_session(self.receiver.device)?;
        step_ok(&self.world, test, "api.md 3.1, format 7.1", call)?;
        let host = Participant::Device(self.group.host.device);
        let reference = self.receiver.reference.clone();
        deliver_holding(&mut self.world, |envelope| {
            let is_to_the_receiver = matches!(&envelope.destination, Destination::Device { key_reference, .. }
                if *key_reference == reference);
            let is_packet = message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET);
            envelope.from == host && is_to_the_receiver && is_packet
        })
    }

    /// The application leaves the events in the core of the receiver, while the host opens as many transfers to it as
    /// its core has places; then it gets the certificate. The core is ready, and the event that says so has no place.
    fn is_ready_without_a_place(&mut self, test: &str, certificate: &[Envelope]) -> Result<(), Failure> {
        self.leaves_events(true)?;
        let mark = self.world.mark();
        for _ in 0..FEWEST_QUEUED_OUTPUTS {
            let (opened, _) = open_run_transfer(&mut self.world, &self.group.host, &self.receiver, SHORT_TRANSFER)?;
            for envelope in self.world.take_in_flight() {
                let _ = self.world.deliver_to(&envelope, self.participant())?;
            }
            step(
                &self.world,
                test,
                "api.md 6.1",
                "the host opens a transfer",
                &format!("{opened:?}"),
                opened == cpb_status::CPB_STATUS_OK,
            )?;
        }
        for envelope in certificate {
            let _ = self.world.deliver_to(envelope, self.participant())?;
        }
        settle_network(&mut self.world, test)?;
        let is_ready = state_of(&mut self.world, self.receiver.device)?.ready;
        let told = event_kinds(&self.world, self.participant(), mark);
        step(
            &self.world,
            test,
            "format 9.5, api.md 5.3",
            "the group member is ready with the certificate, and its application has read no event",
            &format!("ready {is_ready}, events {told}"),
            is_ready && self.world.events_since(self.participant(), mark).is_empty(),
        )
    }

    /// The places among the events since `mark` of `CPB_EVENT_READY` and of the first transfer of the sender.
    fn places_since(&self, mark: usize) -> (Option<usize>, Option<usize>) {
        let events = self.world.events_since(self.participant(), mark);
        let is_of_the_sender = |detail: &EventDetail| matches!(detail, EventDetail::Transfer { peer, .. } if *peer == self.sender.reference);
        (
            events.iter().position(|event| event.kind == READY),
            events.iter().position(|event| event.kind == TRANSFER_OPENED && is_of_the_sender(&event.detail)),
        )
    }
}

/// The application takes the events that filled the core, and the next message is the setup packet of another group
/// member.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_application_reads_that_the_device_is_ready_before_a_transfer_of_another_member() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/ready_told_late.rs::an_application_reads_that_the_device_is_ready_before_a_transfer_of_another_member";
    let mut failed = Vec::new();
    for suite in supported_suites() {
        for taken in TAKEN_EVENTS {
            let mut scene = Scene::new(TEST, suite)?;
            let certificate = scene.begins_a_session(TEST)?;
            let mark = scene.world.mark();
            scene.is_ready_without_a_place(TEST, &certificate)?;
            scene.takes_events(taken)?;
            let (opened, _) = open_run_transfer(&mut scene.world, &scene.sender, &scene.receiver, SHORT_TRANSFER)?;
            settle_network(&mut scene.world, TEST)?;
            scene.takes_events(None)?;
            let (ready, transfer) = scene.places_since(mark);
            let observed = format!(
                "suite {:#06x}, events taken {taken:?}: cpb_core_open_transfer {opened:?}; the receiver told {}",
                suite.0,
                event_kinds(&scene.world, scene.participant(), mark)
            );
            let held = ready.zip(transfer).is_some_and(|(ready, transfer)| ready < transfer);
            let claim = required(
                TEST,
                &[],
                "format 9.5; api.md 5.3, A.2",
                "a group member whose core had no place for CPB_EVENT_READY when it took the certificate tells it \
                 before CPB_EVENT_TRANSFER_OPENED of the next transfer of another group member",
            );
            record(&scene.world, claim, &observed, held)?;
            if !held {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
