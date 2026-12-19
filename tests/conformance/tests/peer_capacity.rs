// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The stated limit of the sessions a core holds at once (`cpb_core_limits.max_peers`; format 7.5,
//! 9.5): a core whose table of sessions is full takes no new announcement, and it keeps the
//! sessions it holds until they end. The test checks that a stated limit holds; the measurements
//! on which the limits of memory and time are stated are made on the devices and are outside these
//! tests.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, Content, join, sealed, supported_suites};
use cpb_conformance::group::{
    admit_held_devices, bootstrap_with_host_code, event_kinds, hosted_group, new_device_with, reported, settle_network,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x5045_4552_5331;
/// Room for the sessions of the host and of one other device.
const HOST_AND_ONE_OTHER: u32 = 2;
/// The display name the group member with little room proposes.
const MEMBER_NAME: &[u8] = b"member with room for one other";
/// The number of the transfer the first other member opens.
const FIRST_TRANSFER: i128 = 1;

/// Whether `device` reported, since `mark`, that it now holds a session of the device `reference`.
fn holds_session_of(world: &World, device: usize, mark: usize, reference: &[u8]) -> bool {
    world.events_since(Participant::Device(device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED
            && matches!(&event.detail, EventDetail::Device { device, .. } if device == reference)
    })
}

/// A group member whose limits give room for the sessions of the host and of one other device
/// takes the session of the first other member that announces one; the second other member's
/// announcement finds the table full: the member takes none of it and logs `CPB_CHECK_CAPACITY`.
/// It keeps the session it holds: a setup packet of the first other member opens a transfer.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_full_table_of_sessions_takes_no_new_one_and_keeps_those_it_holds() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/peer_capacity.rs::a_full_table_of_sessions_takes_no_new_one_and_keeps_those_it_holds";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let mut config = DeviceConfig::new(suite);
        config.limits.max_peers = HOST_AND_ONE_OTHER;
        let member = new_device_with(&mut world, TEST, "member", config)?;
        bootstrap_with_host_code(&mut world, TEST, &group, member, MEMBER_NAME)?;
        let admitted = admit_held_devices(&mut world, TEST, &mut group)?;
        let reference = admitted.first().map(|added| added.reference.clone()).ok_or("the member was not admitted")?;
        let mark = world.mark();
        let first = join(&mut world, TEST, &captured, &mut group, "first other member")?;
        captured.command(&mut world, &first, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let second_mark = world.mark();
        let second = join(&mut world, TEST, &captured, &mut group, "second other member")?;
        captured.command(&mut world, &second, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let took_first = holds_session_of(&world, member, mark, &first.reference);
        let took_second = holds_session_of(&world, member, mark, &second.reference);
        let full = world
            .logs_since(Participant::Device(member), second_mark)
            .iter()
            .any(|log| log.check == cpb_check::CPB_CHECK_CAPACITY);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md cpb_core_limits.max_peers; format 7.5; the measurements behind the limits are \
                      outside these tests",
            expected: "a group member whose cpb_core_limits.max_peers gives room for the host and one other device \
                       takes the session of the first other member, takes none of the second and logs \
                       CPB_CHECK_CAPACITY for it",
            strength: Strength::Required,
        };
        let observed = format!(
            "took the first: {took_first}; took the second: {took_second}; CPB_CHECK_CAPACITY logged: {full}; \
             events: {}",
            event_kinds(&world, Participant::Device(member), mark)
        );
        if record(&world, claim, &observed, took_first && !took_second && full)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        let changes = json::object([("transfer_number", Value::Number(FIRST_TRANSFER))]);
        let setup = sealed(&mut world, &captured, &first, &reference, Content::honest("SetupPacketContent", changes))?;
        let mark = world.mark();
        world.inject(Participant::Device(member), &first.address, setup)?;
        settle_network(&mut world, TEST)?;
        let opened = reported(&world, Participant::Device(member), mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
        let claim = Claim {
            expected: "the group member keeps the session it holds while its table is full: a setup packet of the \
                       first other member opens a transfer (CPB_EVENT_TRANSFER_OPENED)",
            ..claim
        };
        let observed = format!("events: {}", event_kinds(&world, Participant::Device(member), mark));
        if record(&world, claim, &observed, opened)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
