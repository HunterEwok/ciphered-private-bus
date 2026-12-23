// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The life of a group through the interface (format Appendix C, api.md 7 and 8): creation on its
//! first host, bootstrapping with a code, admission, sessions and transfers; and the whole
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
use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, event_kinds,
    group_with_members, hosted_group, new_device, next_group_state, reported, settle_network, state_of, step_ok,
};
use cpb_conformance::manage::{close_group, saved_group_copy};
use cpb_conformance::observe::{code_close_reasons, is_of_the_bootstrapping};
use cpb_conformance::{Claim, Failure, Strength, check, life_cycle_suite};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_FIRST_GROUP_STATE_NUMBER, cpb_code_close_reason, cpb_event_kind, cpb_record_kind, cpb_role, cpb_status,
    cpb_stop_reason,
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

/// The device the group owner created the group on takes the first group state the group owner approves
/// on it as its host: it keeps it with what a host keeps, issues the first group state certificate at
/// once and gives the application a group copy. The group state has the number the numbers of every
/// epoch begin with (format 2.4, 6.1).
///
/// Requirement: T-125
/// Requirement: T-123
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_creator_hosts_the_first_group_state_and_certifies_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/life_cycle.rs::the_creator_hosts_the_first_group_state_and_certifies_it";
    const KEPT: [cpb_record_kind; 3] = [
        cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
        cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
        cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    ];
    let mut world = World::new(SEED);
    let mark = world.mark();
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let host = group.host.device;
    let kept = KEPT.map(|kind| holds_record(&world, host, kind));
    // The application saves the group copy outside the device, apart from the other records.
    let copy_saved = saved_group_copy(&world, host).is_ok();
    let accepted = reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
    let number = state_of(&mut world, host)?.group_state_number;
    let claim = Claim {
        test: TEST,
        requirements: &["T-125"],
        section: "format C.3, 6.1, 6.7, 11.2, 11.3; api.md 8.2, 8.3",
        expected: "the device takes the first group state the group owner approved on it: it reports \
                   CPB_EVENT_GROUP_STATE_ACCEPTED, its group_state_number is CPB_FIRST_GROUP_STATE_NUMBER, and it \
                   stores CPB_RECORD_FULL_GROUP_STATE, CPB_RECORD_GROUP_STATE_CERTIFICATE, CPB_RECORD_HOSTED_GROUP \
                   and CPB_RECORD_GROUP_COPY",
        strength: Strength::Required,
    };
    let observed = format!(
        "accepted: {accepted}; group state number {number}; records of {KEPT:?} kept: {kept:?}; group copy saved: \
         {copy_saved}"
    );
    let held = accepted && number == CPB_FIRST_GROUP_STATE_NUMBER && kept.iter().all(|is_kept| *is_kept) && copy_saved;
    check(&world, claim, &observed, held)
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
    let closed = code_close_reasons(&world, group.host.device, mark);
    let request_kept = holds_record(&world, group.host.device, cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST);
    let role = state_of(&mut world, device)?.role;
    let claim = Claim {
        test: TEST,
        requirements: &["T-034", "T-035", "T-040", "T-051"],
        section: "format C.3, 8.1 to 8.5, 9.9; api.md 7.2",
        expected: "the host reports CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED once with CPB_CODE_USED and keeps \
                   CPB_RECORD_ADMISSION_REQUEST; the new device's role is CPB_ROLE_NEW_DEVICE (bootstrapped)",
        strength: Strength::Required,
    };
    let observed = format!(
        "host: {}; code closed {closed:?}; admission request kept: {request_kept}; new device role {role:?}",
        event_kinds(&world, host, mark)
    );
    check(
        &world,
        claim,
        &observed,
        closed == [cpb_code_close_reason::CPB_CODE_USED] && request_kept && role == cpb_role::CPB_ROLE_NEW_DEVICE,
    )
}

/// The host gives the group owner the admission request of the device it bootstrapped, with the key of
/// the device, the display name it proposed and the number of the code it used (format 8.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_host_gives_the_admission_request_it_keeps() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::the_host_gives_the_admission_request_it_keeps";
    const PROPOSED_NAME: &[u8] = b"new device";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let device = new_device(&mut world, TEST, "new device", life_cycle_suite())?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, PROPOSED_NAME)?;
    let (of_the_device, given) = gives_one_request(&mut world, group.host.device, device, PROPOSED_NAME)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 8.5; api.md 8.3",
        expected: "cpb_core_get_admission_request gives the one admission request the host holds: the key of the \
                   device, the display name it proposed and the number of the code it used",
        strength: Strength::Required,
    };
    check(&world, claim, &given, of_the_device)
}

/// Whether the core at `host` gives one admission request, that of `device`, bootstrapped with
/// `proposed_name`; and what it gives, in words.
fn gives_one_request(
    world: &mut World,
    host: usize,
    device: usize,
    proposed_name: &[u8],
) -> Result<(bool, String), Failure> {
    let (last, given) = world.admission_requests(host)?;
    let of_the_device = match given.as_slice() {
        [only] => is_of_the_bootstrapping(world, only, device, proposed_name)?,
        _ => false,
    };
    Ok((of_the_device, format!("admission requests given: {given:?}, then {:?}", last.status)))
}

/// An admission request that the host holds when the group moves to the next owner key is not lost:
/// the host keeps what it says of the new device and gives it afterwards.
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
    update_owner_key(&mut world, TEST, &group)?;
    let after = state_of(&mut world, group.host.device)?.epoch;
    let (of_the_device, given) = gives_one_request(&mut world, group.host.device, device, PROPOSED_NAME)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 8.5, 11.4; api.md 8.3",
        expected: "after the owner key update the host still gives the admission request of a device bootstrapped \
                   before it: the key of the device, the display name it proposed and the number of the code it used",
        strength: Strength::Required,
    };
    let observed = format!("host moved from epoch {before} to {after}; {given}");
    check(&world, claim, &observed, after > before && of_the_device)
}

/// No draft holds one device key in two lines (format 6.2): the line of the host, which a draft has
/// from its beginning, and a line added for an admission request are each refused a second time, and
/// the group owner is asked for no signature meanwhile.
///
/// Requirement: R-014
/// Requirement: T-124
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_draft_takes_no_second_line_of_one_key() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/life_cycle.rs::a_draft_takes_no_second_line_of_one_key";
    const SECOND_NAME: &[u8] = b"same key again";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let host = group.host.device;
    let device = new_device(&mut world, TEST, "new device", life_cycle_suite())?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, b"new device")?;
    let (_, requests) = world.admission_requests(host)?;
    let code_number = requests.first().map(|request| request.code_number.clone()).ok_or("no admission request")?;
    let mark = world.mark();
    let begun = world.draft_begin(host)?;
    step_ok(&world, TEST, "api.md 8.3", begun)?;
    let (own_again, _) = world.draft_add_member(host, None, SECOND_NAME)?;
    let (added, _) = world.draft_add_member(host, Some(&code_number), b"new device")?;
    step_ok(&world, TEST, "api.md 8.3", added)?;
    let (added_again, _) = world.draft_add_member(host, Some(&code_number), SECOND_NAME)?;
    let asked = world.signature_requests_since(Participant::Device(host), mark).len();
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 6.2; api.md 8.3, A.4",
        expected: "cpb_core_draft_add_member returns CPB_STATUS_INVALID_ARGUMENT for a device that has a line in the \
                   draft: for this device itself, and for an admission request added before",
        strength: Strength::Required,
    };
    let observed = format!(
        "this device again {:?}; the admission request again {:?}; signatures asked {asked}",
        own_again.status, added_again.status
    );
    let refused = [own_again, added_again].iter().all(|call| call.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT);
    check(&world, claim, &observed, refused && asked == 0)
}

/// The group owner approves on the host a group state that names the bootstrapped device of an admission
/// request; the host takes the group state, certifies it and sends the device a
/// group state update packet, which makes it a ready group member.
///
/// Requirement: T-126
/// Requirement: T-054
/// Requirement: T-124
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
        requirements: &["T-126", "T-054"],
        section: "format C.3, 9.7, 11.3; api.md 5.3, 8.3",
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

/// A group from its creation to its closure: the group owner creates it on its first host; two devices
/// bootstrap with codes the host issues and are admitted; they send each other transfers after each
/// change of the group: a next group state, an owner key update, the removal of a third group
/// member; a device bootstraps with a short code last and is admitted; the group owner closes the
/// group, and every group member stops while the host takes the closure.
///
/// Requirement: T-129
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
    next_group_state(&mut world, TEST, &group)?;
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
        let newest = added.first().cloned().ok_or("the group owner admitted no device")?;
        let call = world.start_session(newest.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        stage_transfer(&mut world, TEST, "after bootstrapping by a short code", &newest, &first)?;
    }

    let mark = world.mark();
    close_group(&mut world, TEST, &group)?;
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
