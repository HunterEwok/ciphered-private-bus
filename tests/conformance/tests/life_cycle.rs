// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The life of a group through the interface (format Appendix C, api.md 7 and 8): creation by the
//! group owner's tool, bootstrapping with a code, admission, sessions and transfers; and the whole
//! life of one group, from its creation to its closure, with bootstrapping by a short code last.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{
    bootstrap_with_short_code, remove_member_and_tell_it, rename_group, short_code_digits, update_owner_key,
};
use cpb_conformance::core_commands::Refusal;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, event_kinds,
    group_with_members, hosted_group, new_device, reported, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{admission_requests_given, is_of_the_bootstrapping, sent_kinds};
use cpb_conformance::{Claim, Failure, Strength, check, life_cycle_suite};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    cpb_draft_kind, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_stop_reason, cpb_tool_event_kind,
};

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
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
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
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let device = new_device(&mut world, TEST, "new device", life_cycle_suite())?;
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

/// The tool asks the host for the admission requests it holds: the host answers with one host
/// response, and that response holds the admission request of the device it bootstrapped, with the
/// key of the device, the display name it proposed and the number of the code it used; the tool
/// reports it and the answer.
///
/// Requirement: T-048
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_response_holds_the_admission_request_it_keeps() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::host_response_holds_the_admission_request_it_keeps";
    const PROPOSED_NAME: &[u8] = b"new device";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let device = new_device(&mut world, TEST, "new device", life_cycle_suite())?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, PROPOSED_NAME)?;
    let mark = world.mark();
    let call = world.request_admission_requests(group.tool)?;
    step_ok(&world, TEST, "api.md 8, format 11.3", call)?;
    settle_network(&mut world, TEST)?;
    let responses = sent_kinds(&world, group.host.device, mark)
        .into_iter()
        .filter(|kind| *kind == cpb_message_kind::CPB_MESSAGE_HOST_RESPONSE)
        .count();
    let answered = world
        .tool_events_since(Participant::Tool(group.tool), mark)
        .iter()
        .any(|event| event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_REQUEST_ANSWERED.0);
    let given = admission_requests_given(&world, group.tool, mark);
    let of_the_device = match given.as_slice() {
        [only] => is_of_the_bootstrapping(&mut world, only, device, PROPOSED_NAME)?,
        _ => false,
    };
    let claim = Claim {
        test: TEST,
        requirements: &["T-048"],
        section: "format 11.3, 11.4, 8.5; api.md A.4",
        expected: "the host answers the tool's owner request with one HostResponse that holds the one admission \
                   request it keeps: the tool reports CPB_TOOL_EVENT_ADMISSION_REQUEST once, with the key of the \
                   device, the display name it proposed and the number of the code it used, and \
                   CPB_TOOL_EVENT_REQUEST_ANSWERED",
        strength: Strength::Required,
    };
    let observed =
        format!("host responses sent: {responses}; admission requests given: {given:?}; tool answered: {answered}");
    check(&world, claim, &observed, responses == 1 && of_the_device && answered)
}

/// An admission request that the host holds when the group moves to the next owner key is not lost:
/// the host keeps what it says of the new device and gives it afterwards in the Group of the next
/// epoch, the only one in which the tool then takes it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_admission_request_outlasts_an_owner_key_update() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::an_admission_request_outlasts_an_owner_key_update";
    const PROPOSED_NAME: &[u8] = b"device before the update";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let device = new_device(&mut world, TEST, "new device", life_cycle_suite())?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, PROPOSED_NAME)?;
    let before = state_of(&mut world, group.host.device)?.epoch;
    let mark = world.mark();
    update_owner_key(&mut world, TEST, &group)?;
    let after = state_of(&mut world, group.host.device)?.epoch;
    let call = world.request_admission_requests(group.tool)?;
    step_ok(&world, TEST, "api.md 8, format 11.3", call)?;
    settle_network(&mut world, TEST)?;
    let given = admission_requests_given(&world, group.tool, mark);
    let of_the_device = match given.as_slice() {
        [only] => is_of_the_bootstrapping(&mut world, only, device, PROPOSED_NAME)?,
        _ => false,
    };
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 8.5, 11.4; api.md A.4",
        expected: "the host gives the tool the admission request of a device bootstrapped before the owner key \
                   update: the tool reports CPB_TOOL_EVENT_ADMISSION_REQUEST once, with the key of the device, the \
                   display name it proposed and the number of the code it used",
        strength: Strength::Required,
    };
    let observed = format!("host moved from epoch {before} to {after}; admission requests given: {given:?}");
    check(&world, claim, &observed, after > before && of_the_device)
}

/// The tool does not approve a group state in which two lines hold one device key: a draft that
/// adds a group member's key a second time is refused, when the line is added or when the draft is
/// approved; the tool sends nothing and reports no approval, and the host keeps its group state.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn tool_approves_no_group_state_with_two_lines_of_one_key() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::tool_approves_no_group_state_with_two_lines_of_one_key";
    const ONE_MEMBER: usize = 1;
    const SECOND_NAME: &[u8] = b"same key again";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
    let member = group.members.first().ok_or("the group has no member")?.clone();
    let before = state_of(&mut world, group.host.device)?.group_state_number;
    let mark = world.mark();
    let begun = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(&world, TEST, "api.md 8", begun)?;
    let (added, _) = world.draft_add_member(group.tool, &member.key, SECOND_NAME)?;
    let approved = if added.is_ok() { Some(world.approve_draft(group.tool)?) } else { None };
    settle_network(&mut world, TEST)?;
    let after = state_of(&mut world, group.host.device)?.group_state_number;
    let tool = Participant::Tool(group.tool);
    let sent = world.sent_since(tool, mark).len();
    let reported_approval = world
        .tool_events_since(tool, mark)
        .iter()
        .any(|event| event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_GROUP_STATE_APPROVED.0);
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 6.2",
        expected: "the tool does not approve a group state with two lines of one device key: \
                   cpb_tool_draft_add_member or cpb_tool_approve_draft does not return CPB_STATUS_OK, the tool \
                   sends nothing and reports no CPB_TOOL_EVENT_GROUP_STATE_APPROVED, and the host's group state \
                   number stays",
        strength: Strength::Required,
    };
    let observed = format!(
        "line added {:?}; approval {:?}; tool sent {sent} messages; approval reported: {reported_approval}; host's \
         group state number {before} then {after}",
        added.status,
        approved.map(|call| call.status)
    );
    let last = approved.unwrap_or(added);
    let refused = Refusal::AnyRefusal.admits(last.status);
    check(&world, claim, &observed, refused && sent == 0 && !reported_approval && after == before)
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
    let mut group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let device = new_device(&mut world, TEST, "new device", life_cycle_suite())?;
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
    let group = group_with_members(&mut world, TEST, life_cycle_suite(), 2)?;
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
    let accepted = accepted_packets(&world, receiver.device, mark);
    let all_ok = sent.iter().all(|call| call.is_ok());
    let expected_packets = packets_of_the_transfer(&sender.reference, transfer_number);
    let claim = Claim {
        test: TEST,
        requirements: &["T-014", "T-016", "T-057", "T-058", "T-100", "T-101"],
        section: "format C.3, 7.2, 7.5, 9.5; api.md 6",
        expected: "cpb_core_open_transfer and cpb_core_send_data return CPB_STATUS_OK; the receiver reports \
                   CPB_EVENT_TRANSFER_OPENED with the sender, the transfer number and the length, then \
                   CPB_EVENT_PACKET_ACCEPTED for packets 1 and 2, each with the sender, the transfer number, its \
                   payload and the end-of-transfer flag set on packet 2 only",
        strength: Strength::Required,
    };
    let statuses: Vec<String> = sent.iter().map(|call| format!("{} {:?}", call.function, call.status)).collect();
    let observed = format!(
        "{}; receiver: {}; packets accepted: {:?}",
        statuses.join(", "),
        event_kinds(&world, Participant::Device(receiver.device), mark),
        accepted.iter().map(AcceptedPacket::described).collect::<Vec<_>>()
    );
    check(&world, claim, &observed, all_ok && opened_event && accepted == expected_packets)
}

/// The display names the group takes in the whole life.
const RENAMED_GROUP: &[u8] = b"renamed group";

/// `sender` sends `receiver` a transfer of `TRANSFER_LENGTH` data packets; gives whether the
/// receiver opened it and accepted each packet with its payload, and what was seen.
fn transfer_arrives(world: &mut World, sender: &Member, receiver: &Member) -> Result<(bool, String), Failure> {
    let mark = world.mark();
    let (opened, transfer_number) =
        world.open_transfer(sender.device, &receiver.reference, TRANSFER_LENGTH, PROTOCOL)?;
    let mut statuses = vec![opened];
    for (packet_number, payload) in (1..).zip(PAYLOADS) {
        let last = packet_number == TRANSFER_LENGTH;
        statuses.push(world.send_data(
            sender.device,
            &receiver.reference,
            transfer_number,
            packet_number,
            last,
            payload,
        )?);
    }
    world.run_messages(cpb_conformance::group::SETTLE_STEPS)?;
    let accepted = accepted_packets(world, receiver.device, mark);
    let expected = packets_of_the_transfer(&sender.reference, transfer_number);
    let arrived = statuses.iter().all(|call| call.is_ok()) && accepted == expected;
    let calls: Vec<String> = statuses.iter().map(|call| format!("{} {:?}", call.function, call.status)).collect();
    let described: Vec<String> = accepted.iter().map(AcceptedPacket::described).collect();
    Ok((arrived, format!("{}; packets accepted [{}]", calls.join(", "), described.join("; "))))
}

/// Where `CPB_EVENT_PACKET_ACCEPTED` puts the packet number among its numbers.
const PACKET_NUMBER_AT: usize = 0;
/// Where `CPB_EVENT_PACKET_ACCEPTED` puts the end-of-transfer flag among its numbers.
const END_FLAG_AT: usize = 1;
/// The end-of-transfer flag of the last packet.
const LAST_PACKET: u64 = 1;
/// The end-of-transfer flag of every other packet.
const NOT_THE_LAST_PACKET: u64 = 0;

/// What `CPB_EVENT_PACKET_ACCEPTED` reports of one data packet (api.md 6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
struct AcceptedPacket {
    /// The key reference of the sender.
    sender: Vec<u8>,
    /// The transfer number.
    transfer_number: u32,
    /// The packet number.
    packet_number: Option<u64>,
    /// The end-of-transfer flag.
    end: Option<u64>,
    /// The payload.
    payload: Vec<u8>,
}

impl AcceptedPacket {
    fn described(&self) -> String {
        format!(
            "packet {:?} of transfer {} from {:02x?}, end flag {:?}, {} payload bytes",
            self.packet_number,
            self.transfer_number,
            self.sender,
            self.end,
            self.payload.len()
        )
    }
}

/// The data packets `receiver` reported as accepted since `mark`.
fn accepted_packets(world: &World, receiver: usize, mark: usize) -> Vec<AcceptedPacket> {
    world
        .events_since(Participant::Device(receiver), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED)
        .filter_map(|event| match &event.detail {
            EventDetail::Transfer { peer, transfer_number, numbers, payload, .. } => Some(AcceptedPacket {
                sender: peer.clone(),
                transfer_number: *transfer_number,
                packet_number: numbers.get(PACKET_NUMBER_AT).copied(),
                end: numbers.get(END_FLAG_AT).copied(),
                payload: payload.clone(),
            }),
            _ => None,
        })
        .collect()
}

/// The packets of a transfer of `PAYLOADS` from `sender` as the receiver reports them: in order,
/// the end-of-transfer flag on the last one only.
fn packets_of_the_transfer(sender: &[u8], transfer_number: u32) -> Vec<AcceptedPacket> {
    let length = u64::from(TRANSFER_LENGTH);
    (1..)
        .zip(PAYLOADS)
        .map(|(number, payload): (u64, &[u8])| AcceptedPacket {
            sender: sender.to_vec(),
            transfer_number,
            packet_number: Some(number),
            end: Some(if number == length { LAST_PACKET } else { NOT_THE_LAST_PACKET }),
            payload: payload.to_vec(),
        })
        .collect()
}

/// One stage of the life: a transfer between `sender` and `receiver` goes through.
fn stage_transfer(
    world: &mut World,
    test: &str,
    stage: &str,
    sender: &Member,
    receiver: &Member,
) -> Result<(), Failure> {
    let (arrived, observed) = transfer_arrives(world, sender, receiver)?;
    let expected = format!(
        "{stage}: a transfer of two data packets between two group members goes through, each packet accepted with \
         the sender, the transfer number and its payload, the end-of-transfer flag set on the last packet only"
    );
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 7, 9.5; api.md 6, 6.2",
        expected: &expected,
        strength: Strength::Required,
    };
    check(world, claim, &observed, arrived)
}

/// Records whether every group member holds the epoch its host holds.
fn in_the_epoch_of_the_host(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let host_epoch = state_of(world, group.host.device)?.epoch;
    let mut epochs = Vec::new();
    for member in &group.members {
        epochs.push(state_of(world, member.device)?.epoch);
    }
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 6.5, 7.1, 9.7",
        expected: "a group member that began a session after the owner key update holds the epoch of its host",
        strength: Strength::Required,
    };
    let observed = format!("host epoch {host_epoch}; group members {epochs:?}");
    check(world, claim, &observed, epochs.iter().all(|epoch| *epoch == host_epoch))
}

/// A group from its creation to its closure: the tool creates it with a first host; two devices
/// bootstrap with codes the host issues and are admitted; they send each other transfers after each
/// change of the group: a next group state, an owner key update, the removal of a third group
/// member; a device bootstraps with a short code last and is admitted; the group owner closes the
/// group, and every group member stops while the host takes the closure.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_whole_life_of_a_group() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::the_whole_life_of_a_group";
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, TEST, life_cycle_suite(), 3)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let (Some(first), Some(second), Some(third)) =
        (group.members.first().cloned(), group.members.get(1).cloned(), group.members.get(2).cloned())
    else {
        return Err(Failure::from("the group has fewer than three group members"));
    };
    stage_transfer(&mut world, TEST, "after the admission", &first, &second)?;

    rename_group(&mut world, TEST, &group, RENAMED_GROUP)?;
    stage_transfer(&mut world, TEST, "in the next group state", &second, &first)?;

    update_owner_key(&mut world, TEST, &group)?;
    // The tool sends the update to the host alone; each group member learns of it from the host in its
    // next session (format 7.1, 9.7).
    begin_member_sessions(&mut world, TEST, &group)?;
    in_the_epoch_of_the_host(&mut world, TEST, &group)?;
    stage_transfer(&mut world, TEST, "in the next epoch", &first, &second)?;

    remove_member_and_tell_it(&mut world, TEST, &mut group, &third)?;
    let removed = state_of(&mut world, third.device)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 7.2, 7.6",
        expected: "the removed group member stops in its next session: role CPB_ROLE_STOPPED, CPB_STOP_REMOVED",
        strength: Strength::Required,
    };
    let observed = format!("role {:?}, stop reason {:?}", removed.role, removed.stop_reason);
    check(
        &world,
        claim,
        &observed,
        removed.role == cpb_role::CPB_ROLE_STOPPED && removed.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED,
    )?;
    stage_transfer(&mut world, TEST, "after the removal", &second, &first)?;

    if short_code_digits(life_cycle_suite()) > 0 {
        let device = new_device(&mut world, TEST, "short code member", life_cycle_suite())?;
        bootstrap_with_short_code(&mut world, TEST, &group, device, b"short code member")?;
        let added = admit_held_devices(&mut world, TEST, &mut group)?;
        let newest = added.first().cloned().ok_or("the tool admitted no device")?;
        let call = world.start_session(newest.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        stage_transfer(&mut world, TEST, "after bootstrapping by a short code", &newest, &first)?;
    }

    let mark = world.mark();
    let call = world.close_group(group.tool)?;
    step_ok(&world, TEST, "api.md 8, format 6.6", call)?;
    settle_network(&mut world, TEST)?;
    let mut stopped = Vec::new();
    for member in &group.members {
        let state = state_of(&mut world, member.device)?;
        stopped.push((state.role, state.stop_reason));
    }
    let host_closed =
        reported(&world, Participant::Device(group.host.device), mark, cpb_event_kind::CPB_EVENT_GROUP_CLOSED);
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 6.6; api.md 8",
        expected: "at the closure every group member stops with CPB_STOP_GROUP_CLOSED and the host reports \
                   CPB_EVENT_GROUP_CLOSED",
        strength: Strength::Required,
    };
    let all_stopped = stopped
        .iter()
        .all(|(role, reason)| *role == cpb_role::CPB_ROLE_STOPPED && *reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED);
    check(&world, claim, &format!("group members {stopped:?}; host closed: {host_closed}"), all_stopped && host_closed)
}
