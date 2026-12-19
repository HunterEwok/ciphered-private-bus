// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The life of a group through the interface (format Appendix C, api.md 7 and 8): creation by the
//! group owner's tool, bootstrapping with a code, admission, sessions and transfers.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    admit_held_devices, begin_member_sessions, bootstrap_with_host_code, event_kinds, group_with_members, hosted_group,
    new_device, reported, state_of,
};
use cpb_conformance::{Claim, Failure, LIFE_CYCLE_SUITE, Strength, check};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_record_kind, cpb_role, cpb_tool_event_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x4C49_4645;
/// The application protocol of the transfers of these tests.
const PROTOCOL: u16 = 7;
/// The length of the transfer these tests send, in data packets.
const TRANSFER_LENGTH: u32 = 2;
/// The payloads of its data packets, in order.
const PAYLOADS: [&[u8]; 2] = [b"first packet", b"last packet"];

fn holds_record(world: &World, device: usize, kind: cpb_record_kind) -> bool {
    world.devices.get(device).is_some_and(|holder| holder.store.records().any(|(name, _)| name.kind == kind.0))
}

/// The first host opens the owner request the tool seals to its session, takes the full group state
/// that names it as host, keeps it in nonvolatile memory, issues the first group state certificate
/// at once and answers with one host response.
///
/// Requirement: T-045
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn first_host_takes_full_group_state_and_certifies_it() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::first_host_takes_full_group_state_and_certifies_it";
    let mut world = World::new(SEED);
    let mark = world.mark();
    let group = hosted_group(&mut world, TEST, LIFE_CYCLE_SUITE)?;
    let kept = holds_record(&world, group.host.device, cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE)
        && holds_record(&world, group.host.device, cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE);
    let answered = world
        .tool_events_since(Participant::Tool(group.tool), mark)
        .iter()
        .any(|event| event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_REQUEST_ANSWERED.0);
    let claim = Claim {
        test: TEST,
        requirements: &["T-045"],
        section: "format C.3, 6.7, 11.3, 11.4; api.md A.4",
        expected: "the first host keeps CPB_RECORD_FULL_GROUP_STATE and CPB_RECORD_GROUP_STATE_CERTIFICATE, and the \
                   tool reports CPB_TOOL_EVENT_REQUEST_ANSWERED for its one host response",
        strength: Strength::Required,
    };
    check(&world, claim, &format!("records kept: {kept}; tool told of the answer: {answered}"), kept && answered)
}

/// A new device bootstraps with a code the host issued: the host answers its new device
/// announcement, takes its bootstrap device announcement and sends the bootstrap packet; the new
/// device takes it and reports `CPB_EVENT_BOOTSTRAPPED`; the host closes the code as used and holds
/// the admission request.
///
/// Requirement: T-034
/// Requirement: T-035
/// Requirement: T-040
/// Requirement: T-051
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn new_device_bootstraps_with_a_code_of_the_host() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::new_device_bootstraps_with_a_code_of_the_host";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, LIFE_CYCLE_SUITE)?;
    let device = new_device(&mut world, TEST, "new device", LIFE_CYCLE_SUITE)?;
    let mark = world.mark();
    bootstrap_with_host_code(&mut world, TEST, &group, device, b"new device")?;
    let host = Participant::Device(group.host.device);
    let closed = reported(&world, host, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED);
    let request_kept = holds_record(&world, group.host.device, cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST);
    let role = state_of(&mut world, device)?.role;
    let claim = Claim {
        test: TEST,
        requirements: &["T-034", "T-035", "T-040", "T-051"],
        section: "format C.3, 8.1 to 8.5, 9.9; api.md 7.2",
        expected: "the host reports CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED for the used code and keeps \
                   CPB_RECORD_ADMISSION_REQUEST; the new device's role is CPB_ROLE_NEW_DEVICE (bootstrapped)",
        strength: Strength::Required,
    };
    let observed = format!(
        "host: {}; admission request kept: {request_kept}; new device role {role:?}",
        event_kinds(&world, host, mark)
    );
    check(&world, claim, &observed, closed && request_kept && role == cpb_role::CPB_ROLE_NEW_DEVICE)
}

/// The tool takes the admission request from the host and approves a group state that names the
/// bootstrapped device; the host takes the full group state, certifies it and sends the device a
/// group state update packet, which makes it a ready group member.
///
/// Requirement: T-048
/// Requirement: T-054
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn bootstrapped_device_becomes_a_group_member() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::bootstrapped_device_becomes_a_group_member";
    let mut world = World::new(SEED);
    let mut group = hosted_group(&mut world, TEST, LIFE_CYCLE_SUITE)?;
    let device = new_device(&mut world, TEST, "new device", LIFE_CYCLE_SUITE)?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, b"new device")?;
    let added = admit_held_devices(&mut world, TEST, &mut group)?;
    let state = state_of(&mut world, device)?;
    let host_state = state_of(&mut world, group.host.device)?;
    let kept = holds_record(&world, device, cpb_record_kind::CPB_RECORD_GROUP_STATE)
        && holds_record(&world, device, cpb_record_kind::CPB_RECORD_OWN_LINE)
        && holds_record(&world, device, cpb_record_kind::CPB_RECORD_HOST_LINE);
    let claim = Claim {
        test: TEST,
        requirements: &["T-048", "T-054"],
        section: "format C.3, 9.7, 11.3; api.md 5.3, A.4",
        expected: "the device is a ready group member (CPB_ROLE_MEMBER) of the host's group state number and keeps \
                   its group state, its own line and the host's line; the host is still CPB_ROLE_HOST",
        strength: Strength::Required,
    };
    let observed = format!(
        "admitted {}; device role {:?}, ready {}, group state {} (host {}); records kept: {kept}; host role {:?}",
        added.len(),
        state.role,
        state.ready,
        state.group_state_number,
        host_state.group_state_number,
        host_state.role
    );
    let held = state.role == cpb_role::CPB_ROLE_MEMBER
        && state.ready
        && state.group_state_number == host_state.group_state_number
        && kept
        && host_state.role == cpb_role::CPB_ROLE_HOST;
    check(&world, claim, &observed, held)
}

/// Two group members that a permission links begin sessions, exchange announcements with their
/// lines and addressed announcements, and one sends the other a transfer of two data packets: the
/// receiver reports the transfer and both packets, with their numbers and payloads.
///
/// Requirement: T-014
/// Requirement: T-016
/// Requirement: T-057
/// Requirement: T-058
/// Requirement: T-100
/// Requirement: T-101
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn group_members_send_a_transfer() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::group_members_send_a_transfer";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, LIFE_CYCLE_SUITE, 2)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let (sender, receiver) = match group.members.as_slice() {
        [sender, receiver] => (sender.clone(), receiver.clone()),
        _ => return Err("the group does not have two members".into()),
    };
    let mark = world.mark();
    let (opened, transfer_number) =
        world.open_transfer(sender.device, &receiver.reference, TRANSFER_LENGTH, PROTOCOL)?;
    let mut sent = vec![opened];
    for (packet_number, payload) in (1..).zip(PAYLOADS) {
        let last = packet_number == TRANSFER_LENGTH;
        sent.push(world.send_data(
            sender.device,
            &receiver.reference,
            transfer_number,
            packet_number,
            last,
            payload,
        )?);
    }
    world.run_messages(cpb_conformance::group::SETTLE_STEPS)?;
    let events = world.events_since(Participant::Device(receiver.device), mark);
    let opened_event = events.iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED
            && matches!(&event.detail, EventDetail::Transfer { peer, transfer_number: number, numbers, .. }
                if *peer == sender.reference && *number == transfer_number
                    && numbers.first() == Some(&u64::from(TRANSFER_LENGTH)))
    });
    let accepted: Vec<(u64, Vec<u8>)> = events
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED)
        .filter_map(|event| match &event.detail {
            EventDetail::Transfer { numbers, payload, .. } => {
                Some((numbers.first().copied().unwrap_or(0), payload.clone()))
            }
            _ => None,
        })
        .collect();
    let all_ok = sent.iter().all(|call| call.is_ok());
    let expected_packets: Vec<(u64, Vec<u8>)> =
        (1..).zip(PAYLOADS).map(|(number, payload): (u64, &[u8])| (number, payload.to_vec())).collect();
    let claim = Claim {
        test: TEST,
        requirements: &["T-014", "T-016", "T-057", "T-058", "T-100", "T-101"],
        section: "format C.3, 7.2, 7.5, 9.5; api.md 6",
        expected: "cpb_core_open_transfer and cpb_core_send_data return CPB_STATUS_OK; the receiver reports \
                   CPB_EVENT_TRANSFER_OPENED with the sender, the transfer number and the length, then \
                   CPB_EVENT_PACKET_ACCEPTED for packets 1 and 2 with their payloads",
        strength: Strength::Required,
    };
    let statuses: Vec<String> = sent.iter().map(|call| format!("{} {:?}", call.function, call.status)).collect();
    let observed = format!(
        "{}; receiver: {}; packets accepted: {:?}",
        statuses.join(", "),
        event_kinds(&world, Participant::Device(receiver.device), mark),
        accepted.iter().map(|(number, _)| *number).collect::<Vec<_>>()
    );
    check(&world, claim, &observed, all_ok && opened_event && accepted == expected_packets)
}
