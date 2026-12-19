// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs and properties of the bus model (`models/bus/`) in which the attacker holds a device, a
//! host or the network, played on the core through the interface: what the group owner's tool
//! writes, read by a captured host; group state certificates its host did not sign; packets under
//! the keys of a session its sender has ended; transfer numbers again after a new group state; an
//! update unavailable packet of a captured host; packets of an uncaptured sender changed in flight;
//! packets sealed otherwise than the format says; copied key evidence the attacker makes.
//! `tests/model.toml` names the runs and properties each test checks.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, HEADER_OPEN, OTHER_GROUP, SENDER_ONLY, bootstrap_with_captured_code, bytes_of,
    captured_host_group, captured_host_with_members, flip, group_value, join, sealed, supported_suites,
};
use cpb_conformance::group::{
    GROUP_NAME, Group, HOST_NAME, Member, admit_held_devices, begin_member_sessions, event_kinds, group_with_members,
    hosted_group, new_device, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::states::{discard_claim, discards, message_kind, takes_nothing};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{cpb_draft_kind, cpb_event_kind, cpb_message_kind, cpb_role, cpb_status, cpb_transfer_end_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x004d_4f44_454c_4341;
/// The exchange of the keys of a session its sender has ended, which the captured device keeps
/// (`tools/cpb_device/device.py`).
const ENDED: &str = "ended";
/// The maximum session lifetime of the next group state, in seconds: any value above
/// `min_session_lifetime` that differs from the first.
const NEXT_SESSION_LIFETIME: u32 = 1800;
/// The most group members the new host of a group state may hold, above the members of the test.
const NEW_HOST_MAX_MEMBERS: u32 = 8;
/// The transfer number the captured member uses again.
const FIRST_TRANSFER: u32 = 1;
/// The length of a transfer of the tests, in data packets.
const TRANSFER_LENGTH: u32 = 1;
/// The application protocol of a transfer of the tests.
const TRANSFER_PROTOCOL: u16 = 7;
/// The payload of a data packet of the tests.
const PAYLOAD: &[u8] = b"model";
/// The first data packet of a transfer.
const FIRST_DATA_PACKET: u32 = 1;
/// Where the end-of-transfer flag is among the numbers of a `CPB_EVENT_PACKET_ACCEPTED`.
const END_OF_TRANSFER_NUMBER: usize = 1;
/// The value of a flag that is set, among the numbers of an event.
const FLAG_SET: u64 = 1;
/// The bit a test flips in a packet in flight.
const LAST_BIT: u8 = 0x01;
/// The variants of copied key evidence the captured device makes about itself
/// (`tools/cpb_device/device.py`): the second signature broken, the two boot counts apart, one
/// session public key twice, the second announcement signed by another device.
const EVIDENCE_VARIANTS: [&str; 4] = ["one_signed", "two_boot_counts", "same_session_key", "second_signer"];
/// The transport address copied key evidence comes from in the clear: anyone may deliver it.
const ANYONE_ADDRESS: &[u8] = b"anyone";
/// The variant whose second announcement another device signs.
const SECOND_SIGNER: &str = "second_signer";
/// The line index of the host of a group state the tool writes first (format 11.1).
const FIRST_HOST_LINE: i128 = 0;

/// Every full group state the group owner's tool writes names as host one of its lines, gives that
/// line no permissions, since the host sends to every member without them, is numbered above the
/// one before it and below the group closure, which the tool writes last and which has no lines,
/// and names no line by the value that stands for the group, though a device is named as the group
/// (format 6.1, 6.2, 6.4, 6.6): the captured host reads each one as the second reader of the format
/// reads it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn tool_writes_only_group_states_the_format_allows() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_model.rs::tool_writes_only_group_states_the_format_allows";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, GROUP_NAME)?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        next_group_state(&mut world, TEST, &group)?;
        let call = world.close_group(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.6", call)?;
        settle_network(&mut world, TEST)?;
        let taken = captured.command(&mut world, &host, "owner_messages", [])?;
        let messages = taken.get("messages").and_then(Value::as_array).unwrap_or_default();
        let mut findings = Vec::new();
        let mut full_group_states = 0usize;
        let mut last_number: Option<i128> = None;
        for message in messages {
            let type_name = message.get("type").and_then(Value::as_text).unwrap_or_default();
            let value = message.get("value").ok_or("an owner message without a value")?;
            if type_name == "FullGroupState" {
                full_group_states = full_group_states.saturating_add(1);
                findings.extend(unlike_the_format(value));
                let number = value
                    .get("group_state")
                    .and_then(|state| state.get("group_state_number"))
                    .and_then(Value::as_number);
                if number.is_none_or(|number| last_number.is_some_and(|last| number <= last)) {
                    findings.push(format!("group state number {number:?} after {last_number:?}"));
                }
                last_number = number;
            }
        }
        let last = messages.last().and_then(|message| message.get("type")).and_then(Value::as_text);
        if last != Some("GroupClosure") {
            findings.push(format!("the last message of the tool is {last:?}, not the group closure"));
        }
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 6.1, 6.2, 6.4, 6.6",
            expected: "every full group state the tool writes is numbered above the one before and below 2^32 - 1, \
                       names as host a line it has and gives that line no permissions, and no line's display name \
                       hash is the group name hash, though a device is named as the group; the group closure comes \
                       last",
            strength: Strength::Required,
        };
        let observed = format!("{full_group_states} full group states; {}", findings.join("; "));
        if record(&world, claim, &observed, findings.is_empty() && full_group_states > 0)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What a full group state, as the second reader reads it, has that format 6.1 and 6.2 do not
/// allow the tool to write.
fn unlike_the_format(full: &Value) -> Vec<String> {
    let state = full.get("group_state");
    let number = state.and_then(|state| state.get("group_state_number")).and_then(Value::as_number);
    let host = state.and_then(|state| state.get("host")).and_then(Value::as_number);
    let line_count = state.and_then(|state| state.get("line_count")).and_then(Value::as_number);
    let lines = full.get("lines").and_then(Value::as_array).unwrap_or_default();
    let mut findings = Vec::new();
    if number.is_none_or(|number| number >= i128::from(u32::MAX)) {
        findings.push(format!("group state number {number:?}"));
    }
    let host_line = host.and_then(|host| usize::try_from(host).ok()).and_then(|host| lines.get(host));
    if host.is_none_or(|host| line_count.is_none_or(|count| host >= count)) || host_line.is_none() {
        findings.push(format!("host {host:?} of {line_count:?} lines"));
    }
    let permissions = host_line.and_then(|line| line.get("permissions"));
    let empty = permissions.is_some_and(|set| {
        ["list", "runs"].iter().all(|name| set.get(name).and_then(Value::as_array).is_some_and(<[Value]>::is_empty))
            && set.get("bitmap").and_then(Value::as_text).is_some_and(str::is_empty)
    });
    if !empty {
        findings
            .push(format!("permissions of the host's line {}", permissions.map(Value::to_text).unwrap_or_default()));
    }
    let group_name_hash = state.and_then(|state| state.get("group_name_hash"));
    if lines.iter().any(|line| group_name_hash.is_some() && line.get("display_name_hash") == group_name_hash) {
        findings.push("a line's display name hash is the group name hash".to_owned());
    }
    findings
}

/// A group member takes a group state certificate only under the signature of its host, and none
/// that revokes the key of its host; the next certificate the host signs it then takes (format 6.7).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_takes_no_certificate_its_host_did_not_sign_or_that_revokes_the_host() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_model.rs::member_takes_no_certificate_its_host_did_not_sign_or_that_revokes_the_host";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, 1)?;
        let member = group.members.first().ok_or("the group has no member")?;
        let (device, reference) = (member.device, member.reference.clone());
        let next = i128::from(state_of(&mut world, device)?.host_number).saturating_add(1);
        let revoked_host = json::object([("lines", Value::Array(vec![Value::Number(FIRST_HOST_LINE)]))]);
        let cases = [
            (
                "a signature that is not its host's",
                json::object([("host_number", Value::Number(next))]),
                json::object([("host_signature", flip())]),
            ),
            (
                "a host number changed after the signature",
                json::object([("host_number", Value::Number(next))]),
                json::object([("host_number", Value::Number(next.saturating_add(1)))]),
            ),
            (
                "the key of its host revoked",
                json::object([("host_number", Value::Number(next)), ("revoked", revoked_host)]),
                json::object([]),
            ),
        ];
        for (what, changes, signed_changes) in cases {
            let (result, _) = captured.quietly(
                &mut world,
                &host,
                "certificate_to",
                [("peer", json::hex(&reference)), ("changes", changes), ("signed_changes", signed_changes)],
            )?;
            let expected = "a group member takes no group state certificate whose host signature does not verify \
                            with the key of its host, or that revokes the key of its host: nothing sent, stored or \
                            reported";
            let claim = discard_claim(TEST, &[], "format 6.7, 9.6", expected);
            if !takes_nothing(&mut world, claim, device, &host.address, bytes_of(&result, "packet")?)? {
                failed.push(format!("{suite:?}: a certificate with {what} changed something"));
            }
        }
        let mark = world.mark();
        captured.command(&mut world, &host, "certify", [("changes", json::object([]))])?;
        settle_network(&mut world, TEST)?;
        let number = i128::from(state_of(&mut world, device)?.host_number);
        step(
            &world,
            TEST,
            "format 6.7, 9.6",
            "a group member takes the next group state certificate its host signs",
            &format!(
                "host number {number}, expected {next}; events: {}",
                event_kinds(&world, Participant::Device(device), mark)
            ),
            number == next,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Packets sealed under the keys of a session its sender has ended give the receiver nothing once it
/// holds the sender's newer session, though the attacker who holds the sender kept those keys: from
/// a captured group member a setup packet, a data packet and the end of a transfer, from a captured
/// host a certificate packet (format 7.1, 7.5, 9.4). Before that, what the captured device sends in
/// its current session is taken, as from the device it is (format 9.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn packets_under_the_keys_of_an_ended_session_give_nothing() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::packets_under_the_keys_of_an_ended_session_give_nothing";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (_, sender, device, reference) = member_pair(&mut world, TEST, &captured, suite)?;
        let mark = world.mark();
        let setup = sealed(
            &mut world,
            &captured,
            &sender,
            &reference,
            Content::honest("SetupPacketContent", json::object([])),
        )?;
        world.inject(Participant::Device(device), &sender.address, setup)?;
        step(
            &world,
            TEST,
            "format 9.5; api.md A.2",
            "a group member takes the setup packet of a captured group member as from that member: it reports \
             CPB_EVENT_TRANSFER_OPENED naming its key reference",
            &event_kinds(&world, Participant::Device(device), mark),
            opened_from(&world, device, mark, &sender.reference),
        )?;
        let ended = ended_session(&mut world, TEST, &captured, &sender)?;
        let expected = "a group member that holds the newer session of a sender discards packets under the keys of \
                        its ended session: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 7.1, 7.5, 9.4", expected);
        let end = json::object([("end_of_transfer", Value::Number(1))]);
        for (type_name, changes) in [
            ("SetupPacketContent", json::object([])),
            ("DataPacketContent", json::object([("end_of_transfer", Value::Number(0))])),
            ("DataPacketContent", end),
        ] {
            let content = Content::under(type_name, ENDED, changes);
            let packet = sealed(&mut world, &captured, &sender, &reference, content)?;
            if !discards(&mut world, claim, device, &sender.address, packet)? {
                failed.push(format!("{suite:?}: {type_name} under the keys of an ended session was taken ({ended})"));
            }
        }

        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, 1)?;
        let member = group.members.first().ok_or("the group has no member")?;
        let (device, reference) = (member.device, member.reference.clone());
        let mark = world.mark();
        let setup =
            sealed(&mut world, &captured, &host, &reference, Content::honest("SetupPacketContent", json::object([])))?;
        world.inject(Participant::Device(device), &host.address, setup)?;
        step(
            &world,
            TEST,
            "format 9.5; api.md A.2",
            "a group member takes the setup packet of its captured host: it reports CPB_EVENT_TRANSFER_OPENED",
            &event_kinds(&world, Participant::Device(device), mark),
            opened_from(&world, device, mark, &host.reference),
        )?;
        ended_session(&mut world, TEST, &captured, &host)?;
        let content = Content::under("CertificatePacketContent", ENDED, json::object([]));
        let packet = sealed(&mut world, &captured, &host, &reference, content)?;
        let expected = "a group member that holds the newer session of its host discards a certificate packet under \
                        the keys of the host's ended session: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 7.1, 7.5, 9.6", expected);
        if !discards(&mut world, claim, device, &host.address, packet)? {
            failed
                .push(format!("{suite:?}: a certificate packet under the keys of the host's ended session was taken"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device that has forgotten a transfer of a sender takes a transfer under a number not above the
/// forgotten one once a new group state begins: the host after its next group state, and, as the
/// former host, from the new host after a group state that names it (run 21); a group member that
/// is not the host after the next group state, through which it stays a member (run 22) (format
/// 9.5, 9.12; api.md 6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_forgotten_transfer_number_is_taken_again_in_a_new_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::a_forgotten_transfer_number_is_taken_again_in_a_new_group_state";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let host = group.host.clone();
        start_and_pair(&mut world, TEST, &captured, &sender, &host.reference)?;
        let first = setup_taken(&mut world, &captured, &sender, &host)?;
        let call = world.forget_transfers(host.device, &sender.reference, FIRST_TRANSFER)?;
        step_ok(&world, TEST, "api.md 6", call)?;
        next_group_state(&mut world, TEST, &group)?;
        let again = setup_taken(&mut world, &captured, &sender, &host)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 9.5, 9.12; api.md 6",
            expected: "the host that forgot a transfer of a group member takes a setup packet under the same number \
                       in the next group state: CPB_EVENT_TRANSFER_OPENED",
            strength: Strength::Required,
        };
        let observed = format!("first: {first}; in the next group state: {again}");
        if record(&world, claim, &observed, first && again)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }

        let call = world.forget_transfers(host.device, &sender.reference, FIRST_TRANSFER)?;
        step_ok(&world, TEST, "api.md 6", call)?;
        let line = group.captured.first().ok_or("the captured member has no line")?.line;
        let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let call = world.draft_set_host(group.tool, line, NEW_HOST_MAX_MEMBERS)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let call = world.approve_draft(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.1", call)?;
        settle_network(&mut world, TEST)?;
        let state = state_of(&mut world, host.device)?;
        step(
            &world,
            TEST,
            "format 6.1, 9.6, 11",
            "the former host takes the group state that names the captured member as host and its certificate: \
             CPB_ROLE_MEMBER, ready",
            &format!("role {:?}, ready {}", state.role, state.ready),
            state.role == cpb_role::CPB_ROLE_MEMBER && state.ready,
        )?;
        let from_new_host = setup_taken(&mut world, &captured, &sender, &host)?;
        let claim = Claim {
            expected: "the former host takes a setup packet of the new host under a number not above the one it \
                       forgot: CPB_EVENT_TRANSFER_OPENED",
            ..claim
        };
        if record(&world, claim, &format!("taken: {from_new_host}"), from_new_host)? == Outcome::Failed {
            failed.push(format!("{suite:?}: the former host did not take the transfer of the new host"));
        }
        if let Some(observed) = a_member_takes_a_forgotten_number_again(TEST, suite)? {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member other than the host forgets a transfer of a captured member and stays a member
/// through the next group state, which the tool approves for the same host: there it takes a setup
/// packet under the forgotten number (run 22). Gives the observation if that did not hold.
fn a_member_takes_a_forgotten_number_again(
    test: &str,
    suite: cpb_sys::cpb_cipher_suite,
) -> Result<Option<String>, Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, sender, _, _) = member_pair(&mut world, test, &captured, suite)?;
    let receiver = group.members.first().cloned().ok_or("the group has no member")?;
    let before = state_of(&mut world, receiver.device)?;
    let first = setup_taken(&mut world, &captured, &sender, &receiver)?;
    let call = world.forget_transfers(receiver.device, &sender.reference, FIRST_TRANSFER)?;
    step_ok(&world, test, "api.md 6", call)?;
    next_group_state(&mut world, test, &group)?;
    let after = state_of(&mut world, receiver.device)?;
    let again = setup_taken(&mut world, &captured, &sender, &receiver)?;
    let stayed =
        after.role == cpb_role::CPB_ROLE_MEMBER && after.ready && after.group_state_number > before.group_state_number;
    let claim = Claim {
        test,
        requirements: &[],
        section: "models/bus/bus_traces.pyv.part, run 22; format 9.5, 9.12; api.md 6",
        expected: "a group member, not the host, that forgot a transfer of another group member and stays a member \
                   through the next group state takes a setup packet under the same number there: \
                   CPB_EVENT_TRANSFER_OPENED",
        strength: Strength::Required,
    };
    let observed = format!(
        "first: {first}; group state {} then {}, role {:?}, ready {}; in the next group state: {again}",
        before.group_state_number, after.group_state_number, after.role, after.ready
    );
    let held = first && stayed && again;
    Ok((record(&world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// A group member takes an update unavailable packet from the host of the group state it holds in
/// the host's current session, here a captured host, and stops: it cannot be brought forward
/// (format 9.8, 15).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_stops_on_an_update_unavailable_packet_of_its_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::member_stops_on_an_update_unavailable_packet_of_its_host";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, 1)?;
        let member = group.members.first().ok_or("the group has no member")?;
        let (device, reference) = (member.device, member.reference.clone());
        let packet = sealed(
            &mut world,
            &captured,
            &host,
            &reference,
            Content::honest("UpdateUnavailablePacketContent", json::object([])),
        )?;
        let mark = world.mark();
        world.inject(Participant::Device(device), &host.address, packet)?;
        let state = state_of(&mut world, device)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 9.8, 15",
            expected: "a group member takes an update unavailable packet of the host of its group state and stops: \
                       CPB_EVENT_STOPPED, CPB_ROLE_STOPPED",
            strength: Strength::Required,
        };
        let observed =
            format!("role {:?}; events: {}", state.role, event_kinds(&world, Participant::Device(device), mark));
        let held = state.role == cpb_role::CPB_ROLE_STOPPED
            && reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_STOPPED);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A setup packet and a data packet with the end of the transfer, sent by an uncaptured group
/// member and changed by one bit in flight, are discarded; the packets as sent are then taken,
/// the end of the transfer with them (format 3.5, 9.4, 9.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn packets_of_an_uncaptured_sender_changed_in_flight_are_discarded() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::packets_of_an_uncaptured_sender_changed_in_flight_are_discarded";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(sender), Some(receiver)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let mark = world.mark();
        let (call, transfer) =
            world.open_transfer(sender.device, &receiver.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
        step_ok(&world, TEST, "api.md 4.4, format 9.5", call)?;
        let call = world.send_data(sender.device, &receiver.reference, transfer, FIRST_DATA_PACKET, true, PAYLOAD)?;
        step_ok(&world, TEST, "api.md 4.4, format 9.5", call)?;
        let packets: Vec<(Vec<u8>, Vec<u8>)> = world
            .sent_since(Participant::Device(sender.device), mark)
            .iter()
            .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET))
            .map(|envelope| (envelope.from_address.clone(), envelope.bytes.clone()))
            .collect();
        let _ = world.take_in_flight();
        let expected = "a group member discards a packet of an uncaptured sender changed by one bit in flight: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 3.5, 9.4", expected);
        let mark = world.mark();
        for (from_address, bytes) in packets.iter().cloned() {
            let mut changed = bytes.clone();
            if let Some(last) = changed.last_mut() {
                *last ^= LAST_BIT;
            }
            if !discards(&mut world, claim, receiver.device, &from_address, changed)? {
                failed.push(format!("{suite:?}: a packet changed in flight was taken"));
            }
            world.inject(Participant::Device(receiver.device), &from_address, bytes)?;
        }
        let receiver_events = world.events_since(Participant::Device(receiver.device), mark);
        let last_taken = receiver_events.iter().any(|event| {
            event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED
                && matches!(&event.detail, EventDetail::Transfer { transfer_number, numbers, .. }
                    if *transfer_number == transfer && numbers.get(END_OF_TRANSFER_NUMBER) == Some(&FLAG_SET))
        });
        let ended_early = receiver_events.iter().any(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_ENDED);
        step(
            &world,
            TEST,
            "format 9.5; api.md A.2",
            "the group member takes the packets as sent: CPB_EVENT_TRANSFER_OPENED and CPB_EVENT_PACKET_ACCEPTED of \
             the packet with the end-of-transfer flag; a transfer taken whole gives no CPB_EVENT_TRANSFER_ENDED",
            &event_kinds(&world, Participant::Device(receiver.device), mark),
            opened_from(&world, receiver.device, mark, &sender.reference) && last_taken && !ended_early,
        )?;
        let open: Vec<&str> =
            [("the payload", PAYLOAD), ("the group name", GROUP_NAME), ("the host's name", HOST_NAME)]
                .into_iter()
                .filter(|(_, bytes)| in_the_clear(&world, bytes))
                .map(|(what, _)| what)
                .collect();
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 3.5, 9.5",
            expected: "no message on the network carries a payload, the group name or a display name in the clear",
            strength: Strength::Required,
        };
        if record(&world, claim, &format!("in the clear: {open:?}"), open.is_empty())? == Outcome::Failed {
            failed.push(format!("{suite:?}: in the clear: {open:?}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A setup packet of a captured group member sealed otherwise than the format says gives the
/// receiver nothing: under a key from the sender's secret alone, under the keys of another group
/// state, with the header left out of the authentication; the honest one opens the transfer
/// (format 7.4, 7.5, 9.4).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn packets_sealed_otherwise_than_the_format_says_are_discarded() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::packets_sealed_otherwise_than_the_format_says_are_discarded";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, sender, device, reference) = member_pair(&mut world, TEST, &captured, suite)?;
        let expected = "a group member discards a setup packet whose key is derived from the sender's secret alone, \
                        whose keys are of another group state, or whose authentication leaves out the header: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 7.4, 7.5, 9.4", expected);
        for variant in [SENDER_ONLY, OTHER_GROUP, HEADER_OPEN] {
            let setup = Content::honest("SetupPacketContent", json::object([])).with_variant(variant);
            let packet = sealed(&mut world, &captured, &sender, &reference, setup)?;
            if !discards(&mut world, claim, device, &sender.address, packet)? {
                failed.push(format!("{suite:?}: a setup packet sealed as {variant} was taken"));
            }
        }
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let mark = world.mark();
        let taken = setup_taken(&mut world, &captured, &sender, &member)?;
        step(
            &world,
            TEST,
            "format 9.5; api.md A.2",
            "the group member takes the honest setup packet: CPB_EVENT_TRANSFER_OPENED",
            &event_kinds(&world, Participant::Device(member.device), mark),
            taken,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Once the host suspends a captured group member, the host and a group member that holds the
/// group state certificate with the suspension discard its setup packets (format 6.7, 9.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_discard_setup_packets_of_a_suspended_captured_member() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::devices_discard_setup_packets_of_a_suspended_captured_member";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, sender, device, reference) = member_pair(&mut world, TEST, &captured, suite)?;
        let mark = world.mark();
        let call = world.suspend_member(group.host.device, &sender.reference)?;
        step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 6.7, 9.6; api.md A.2",
            "the group member takes the certificate with the suspension: CPB_EVENT_SUSPENSION_CHANGED",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED),
        )?;
        let expected = "the host that suspended a group member, and a group member whose certificate suspends it, \
                        discard its setup packet: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 6.7, 9.5", expected);
        for (receiver, receiver_reference) in [(device, reference), (group.host.device, group.host.reference.clone())] {
            let setup = Content::honest("SetupPacketContent", json::object([]));
            let packet = sealed(&mut world, &captured, &sender, &receiver_reference, setup)?;
            if !discards(&mut world, claim, receiver, &sender.address, packet)? {
                failed.push(format!("{suite:?}: a setup packet of the suspended member was taken"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Whether any message the network carried holds `bytes` as they are.
fn in_the_clear(world: &World, bytes: &[u8]) -> bool {
    world.seen.iter().any(|envelope| envelope.bytes.windows(bytes.len()).any(|window| window == bytes))
}

/// Whether `device` reported a transfer opened by `sender` since `mark`.
fn opened_from(world: &World, device: usize, mark: usize, sender: &[u8]) -> bool {
    world.events_since(Participant::Device(device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED
            && matches!(&event.detail, EventDetail::Transfer { peer, .. } if peer.as_slice() == sender)
    })
}

/// The captured device begins a new session, which the network carries to every device; gives the
/// boot count it announced.
fn ended_session(
    world: &mut World,
    test: &str,
    captured: &Captured,
    device: &CapturedDevice,
) -> Result<String, Failure> {
    captured.command(world, device, "start_session", [])?;
    settle_network(world, test)?;
    let state = captured.command(world, device, "state", [])?;
    Ok(format!("boot count {}", state.get("boot_count").map(Value::to_text).unwrap_or_default()))
}

/// The captured member seals to `receiver` a setup packet under the first transfer number and gives
/// it; gives whether the receiver reported the transfer opened.
fn setup_taken(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    receiver: &Member,
) -> Result<bool, Failure> {
    let changes = json::object([("transfer_number", Value::Number(i128::from(FIRST_TRANSFER)))]);
    let packet = sealed(world, captured, sender, &receiver.reference, Content::honest("SetupPacketContent", changes))?;
    let mark = world.mark();
    world.inject(Participant::Device(receiver.device), &sender.address, packet)?;
    Ok(opened_from(world, receiver.device, mark, &sender.reference))
}

/// The tool approves the next group state of `group`, with another session lifetime, and the
/// network settles.
fn next_group_state(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_set_session_lifetime(group.tool, NEXT_SESSION_LIFETIME)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)?;
    settle_network(world, test)
}

/// The captured device begins a session and checks that it then holds a pipe with the device of
/// `peer`.
fn start_and_pair(
    world: &mut World,
    test: &str,
    captured: &Captured,
    device: &CapturedDevice,
    peer: &[u8],
) -> Result<(), Failure> {
    captured.command(world, device, "start_session", [])?;
    settle_network(world, test)?;
    let state = captured.command(world, device, "state", [])?;
    let wanted = json::hex(peer);
    let paired = state.get("pipes").and_then(Value::as_array).unwrap_or_default().iter().any(|pipe| {
        pipe.get("device") == Some(&wanted)
            && pipe.get("exchange").and_then(Value::as_text) == Some("pair")
            && pipe.get("ready") == Some(&Value::Bool(true))
    });
    step(
        world,
        test,
        "format 7.2, 7.5",
        "a device that begins a session holds a pipe with each device its group state links it with",
        &state.to_text(),
        paired,
    )
}

/// A captured group member and a core group member that hold a pipe, each allowed to send to the
/// other: gives the group, the captured member, the core member and its key reference.
fn member_pair(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_sys::cpb_cipher_suite,
) -> Result<(Group, CapturedDevice, usize, Vec<u8>), Failure> {
    let mut group = group_with_members(world, test, suite, 1)?;
    let sender = join(world, test, captured, &mut group, "captured member")?;
    let device = group.members.first().ok_or("the group has no member")?.device;
    let reference = world.key_reference_of(device)?;
    start_and_pair(world, test, captured, &sender, &reference)?;
    Ok((group, sender, device, reference))
}

/// Copied key evidence that the attacker who holds a group member makes about it counts only when
/// both announcements verify with its key, under one boot count, with two session public keys
/// (format 7.3): neither the core member that holds its session nor the host takes any other, and the
/// member still takes its packets. The host takes no evidence about a device outside its group state,
/// nor does the member take evidence made of two real announcements of an uncaptured host. Once the
/// member takes the honest evidence, it reports it, drops the transfer of that device, refuses its
/// packets, sends it nothing and goes on taking the certificates of the host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_take_only_evidence_the_captured_key_signed_twice() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::devices_take_only_evidence_the_captured_key_signed_twice";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, sender, device, _) = member_pair(&mut world, TEST, &captured, suite)?;
        let other = captured.add(&mut world, "other", suite)?;
        let expected = "a group member that holds the session of a device, and the host, discard copied key evidence \
                        about that device whose second signature does not verify, whose boot counts differ, whose \
                        session public keys are one, or whose second announcement another device signed: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 7.3", expected);
        for variant in EVIDENCE_VARIANTS {
            let mut fields = vec![("variant", Value::Text(variant.to_owned()))];
            if variant == SECOND_SIGNER {
                fields.push(("signer", Value::Text(other.name.clone())));
            }
            let evidence = bytes_of(&captured.command(&mut world, &sender, "evidence", fields)?, "bytes")?;
            for receiver in [device, group.host.device] {
                if !discards(&mut world, claim, receiver, ANYONE_ADDRESS, evidence.clone())? {
                    failed.push(format!("{suite:?}: evidence of the variant {variant} was taken"));
                }
            }
        }
        outsider_evidence_refused(&mut world, TEST, &captured, &group, &other, &mut failed)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let taken = setup_taken(&mut world, &captured, &sender, &member)?;
        step(
            &world,
            TEST,
            "format 7.3, 9.5; api.md A.2",
            "after the evidence it discarded the group member still takes a setup packet of the captured member: \
             CPB_EVENT_TRANSFER_OPENED",
            &event_kinds(&world, Participant::Device(device), 0),
            taken,
        )?;
        let host_number = state_of(&mut world, device)?.host_number;
        let evidence = bytes_of(&captured.command(&mut world, &sender, "evidence", [])?, "bytes")?;
        let mark = world.mark();
        world.inject(Participant::Device(device), ANYONE_ADDRESS, evidence)?;
        settle_network(&mut world, TEST)?;
        let participant = Participant::Device(device);
        let reported_evidence = reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
        let end_reasons: Vec<u64> = world
            .events_since(participant, mark)
            .iter()
            .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_ENDED)
            .filter_map(|event| match &event.detail {
                EventDetail::Transfer { peer, numbers, .. } if *peer == sender.reference => numbers.first().copied(),
                _ => None,
            })
            .collect();
        let copied = u64::from(cpb_transfer_end_reason::CPB_TRANSFER_END_PEER_KEY_COPIED.0);
        let later_number = state_of(&mut world, device)?.host_number;
        let peer = world.devices.get_mut(device).ok_or("no such device")?.peer_named(&sender.reference)?;
        let held_as_copied = peer.is_some_and(|peer| peer.key_copied);
        step(
            &world,
            TEST,
            "format 7.3, 6.7; api.md 5.3, A.2",
            "the group member takes the honest evidence: CPB_EVENT_COPIED_KEY_EVIDENCE, the transfer of that device \
             ends with CPB_TRANSFER_END_PEER_KEY_COPIED, cpb_core_get_peer gives it with key_copied, and the member \
             takes the next group state certificate of its host",
            &format!(
                "host number {host_number} then {later_number}; reasons the transfer of that device ended with \
                 {end_reasons:?}; key_copied in cpb_core_get_peer {:?}; events: {}",
                peer.map(|peer| peer.key_copied),
                event_kinds(&world, participant, mark)
            ),
            reported_evidence && end_reasons.first() == Some(&copied) && held_as_copied && later_number > host_number,
        )?;
        refused_after_evidence(&mut world, TEST, &captured, &sender, device, &mut failed)?;
        uncaptured_evidence_refused(&mut world, TEST, &captured, &group, &sender, device, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A captured device outside the group state binds to the Group and begins a session; the host
/// discards the honest evidence about its key (format 7.3: the host takes evidence about the key of
/// a line of its group state only).
fn outsider_evidence_refused(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &Group,
    outsider: &CapturedDevice,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let binding = world.group_of_tool(group.tool)?;
    captured.command(world, outsider, "bind_group", [("group", group_value(&binding))])?;
    captured.command(world, outsider, "start_session", [])?;
    settle_network(world, test)?;
    let evidence = bytes_of(&captured.command(world, outsider, "evidence", [])?, "bytes")?;
    let expected = "the host discards copied key evidence about a device that no line of its group state names: \
                    CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(test, &[], "format 7.3", expected);
    if !discards(world, claim, group.host.device, ANYONE_ADDRESS, evidence)? {
        failed.push(format!("{:?}: evidence about a device outside the group state was taken", group.suite));
    }
    Ok(())
}

/// After the honest evidence the group member refuses the captured member: it discards its setup
/// packet and opens no transfer to it, which it refuses with `CPB_STATUS_PEER_KEY_COPIED`, or with
/// `CPB_STATUS_PEER_KEY_REVOKED` once the certificate of its host revokes the key, sending nothing.
fn refused_after_evidence(
    world: &mut World,
    test: &str,
    captured: &Captured,
    sender: &CapturedDevice,
    device: usize,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let reference = world.key_reference_of(device)?;
    let changes = json::object([("transfer_number", Value::Number(i128::from(FIRST_TRANSFER.saturating_add(1))))]);
    let packet = sealed(world, captured, sender, &reference, Content::honest("SetupPacketContent", changes))?;
    let expected = "a group member that holds evidence that the key of a device is copied discards its setup \
                    packet: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(test, &[], "format 7.3, 9.5", expected);
    if !discards(world, claim, device, &sender.address, packet)? {
        failed.push("a setup packet of a device whose key is copied was taken".to_owned());
    }
    let mark = world.mark();
    let (call, _) = world.open_transfer(device, &sender.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    let refused = [cpb_status::CPB_STATUS_PEER_KEY_COPIED, cpb_status::CPB_STATUS_PEER_KEY_REVOKED];
    let sent = world
        .sent_since(Participant::Device(device), mark)
        .iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET))
        .count();
    step(
        world,
        test,
        "format 7.3, 6.7; api.md 5.3",
        "a group member opens no transfer to a device whose key it holds as copied: CPB_STATUS_PEER_KEY_COPIED or \
         CPB_STATUS_PEER_KEY_REVOKED, no packet sent",
        &format!("{:?}, {sent} packets sent", call.status),
        refused.contains(&call.status) && sent == 0,
    )
}

/// The uncaptured host begins a new session; the group member discards evidence about the host's key
/// made of its two real announcements, whose boot counts differ (format 7.3: a key that is not
/// copied gives no evidence).
fn uncaptured_evidence_refused(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &Group,
    sender: &CapturedDevice,
    device: usize,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let host = group.host.device;
    world.lose_power(host)?;
    let call = world.start_device(host, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    settle_network(world, test)?;
    let announcements: Vec<Value> = world
        .sent_since(Participant::Device(host), 0)
        .iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT))
        .map(|envelope| json::hex(&envelope.bytes))
        .collect();
    let fields = [("device_key", json::hex(&group.host.key)), ("messages", Value::Array(announcements))];
    let evidence = bytes_of(&captured.command(world, sender, "evidence_of", fields)?, "bytes")?;
    let expected = "a group member discards copied key evidence about the key of its host made of two real \
                    announcements of the host, whose boot counts differ: CPB_STATUS_DISCARDED, nothing sent, stored \
                    or reported";
    let claim = discard_claim(test, &[], "format 7.3", expected);
    if !discards(world, claim, device, ANYONE_ADDRESS, evidence)? {
        failed.push(format!("{:?}: evidence about the uncaptured host was taken", group.suite));
    }
    Ok(())
}
