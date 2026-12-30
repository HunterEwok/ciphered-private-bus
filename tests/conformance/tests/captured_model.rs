// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs and properties of the bus model (`models/bus/`) in which the attacker holds a device, a
//! host or the network, played on the core through the interface: the group states a host makes for
//! the group owner to sign, read by a captured device; group state certificates its host did not sign; packets under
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

use cpb_conformance::announcements::{encapsulations_to, held_boot_count};
use cpb_conformance::captured::{
    BOOTSTRAPPING, Captured, CapturedDevice, Content, HEADER_OPEN, OTHER_GROUP, SENDER_ONLY,
    bootstrap_with_captured_code, bytes_change, bytes_of, captured_host_group, captured_host_with_members, flip,
    holds_pipe_with, join, owner_held_group, sealed, start_and_pair, supported_suites,
};
use cpb_conformance::group::{
    GROUP_NAME, Group, HOST_NAME, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code,
    event_kinds, group_with_members, hosted_group, new_device, next_group_state, reported, settle_network, state_of,
    step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{
    Change, FormerHost, approve_draft, approve_in_flight, group_closure, last_group_copy, move_host_to_captured,
};
use cpb_conformance::observe::{deliver_holding, devices_named, required};
use cpb_conformance::runs::{member_at, open_run_transfer, send_run_packet, transfer_goes_through, transfers_taken};
use cpb_conformance::states::{
    discard_claim, discards, discards_naming, discards_naming_one_of, message_kind, only_waits_for_owner_key_updates,
    snapshot, takes_nothing,
};
use cpb_conformance::{Claim, Failure, Strength, check, fail_if_any, life_cycle_suite, record};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_role, cpb_status, cpb_transfer_end_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x004d_4f44_454c_4341;
/// What the log may name for a packet under the keys of a session its sender has ended: no key opens
/// it, or it is from an earlier session (api.md A.5).
const SESSION_ENDED: [cpb_check; 2] = [cpb_check::CPB_CHECK_PACKET_KEY, cpb_check::CPB_CHECK_SESSION];
/// The exchange of the keys of a session its sender has ended, which the captured device keeps
/// (`tools/cpb_device/device.py`).
const ENDED: &str = "ended";
/// The transfer number the captured member uses again.
const FIRST_TRANSFER: u32 = 1;
/// The numbers of the transfers a sender would open after it.
const SECOND_TRANSFER: u32 = 2;
const THIRD_TRANSFER: u32 = 3;
/// The length of a transfer of the tests, in data packets.
const TRANSFER_LENGTH: u32 = 1;
/// The application protocol of a transfer of the tests.
const TRANSFER_PROTOCOL: u16 = 7;
/// The payload of a data packet of the tests.
const PAYLOAD: &[u8] = b"model";
/// How often a display name packet comes once the line is held.
const NAMES_GIVEN: usize = 2;
/// The display name of the group in the group state after the one two group members made their pipe in.
const NEXT_GROUP_NAME: &[u8] = b"next group state";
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
/// The line index of the host in the first group state of a group (format 11.2).
const FIRST_HOST_LINE: i128 = 0;

/// Every full group state a host makes for the group owner to sign names as host one of its lines,
/// its own device, gives that line no permissions, since the host sends to every member without them,
/// is numbered one above the one before it, and names no line by the value that stands for the
/// group, though a device is named as the group (format 6.1, 6.2, 6.4): a captured device reads each
/// one from the group copy the application saved, as the second reader of the format reads it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_makes_only_group_states_the_format_allows() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_model.rs::host_makes_only_group_states_the_format_allows";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let reader = captured.add_detached(&mut world, "reader", suite)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let mut copies = vec![last_group_copy(&world, &group)?];
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, GROUP_NAME)?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        copies.push(last_group_copy(&world, &group)?);
        next_group_state(&mut world, TEST, &group)?;
        copies.push(last_group_copy(&world, &group)?);
        let closure = group_closure(&mut world, TEST, &group)?;
        let mut findings = Vec::new();
        let mut last_number: Option<i128> = None;
        for copy in &copies {
            let read = captured.read(&mut world, &reader, copy)?;
            let full = read.value.get("full_group_state").ok_or("a group copy without a full group state")?;
            findings.extend(unlike_the_format(full));
            findings.extend(names_unlike_their_hashes(&mut world, &captured, &reader, full)?);
            let number =
                full.get("group_state").and_then(|state| state.get("group_state_number")).and_then(Value::as_number);
            if number.is_none_or(|number| last_number.is_some_and(|last| number != last.saturating_add(1))) {
                findings.push(format!("group state number {number:?} after {last_number:?}"));
            }
            last_number = number;
        }
        let closing = captured.read(&mut world, &reader, &closure)?.type_name;
        if closing != "GroupClosure" {
            findings.push(format!("the message for the application is a {closing}, not a GroupClosure"));
        }
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 6.1, 6.2, 6.4, 6.6, 11.3, 11.5",
            expected: "every full group state in the group copies of the host is numbered one above the one before \
                       and below 2^32 - 1, names as host a line it has and gives that line no permissions, and no \
                       line's display name hash is the group name hash, though a device is named as the group; its \
                       group name hash is the hash of the salted group name under the group name label, and the \
                       display name hash of each line the hash of that member's salted name under the display name \
                       label; the message signed to close the group is a group closure",
            strength: Strength::Required,
        };
        let observed = format!("{} full group states; {}", copies.len(), findings.join("; "));
        if record(&world, claim, &observed, findings.is_empty())? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What a full group state, as the second reader reads it, has that format 6.1 and 6.2 do not
/// allow.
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

/// Where the name hashes of a full group state, as the second reader reads it, are not those its
/// display names give: the group name hash over the salted group name with the group name label, and
/// the display name hash of each line over the salted name of the same index with the display name
/// label (format 6.1, 6.2). The captured device computes the hashes.
fn names_unlike_their_hashes(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    full: &Value,
) -> Result<Vec<String>, Failure> {
    let names = full.get("display_names").ok_or("a full group state without display names")?;
    let group_name = names.get("group_name").cloned().ok_or("display names without the group name")?;
    let member_names = names.get("member_names").cloned().ok_or("display names without member names")?;
    let hashes =
        captured.command(world, host, "name_hashes", [("group_name", group_name), ("member_names", member_names)])?;
    let mut findings = Vec::new();
    let written = full.get("group_state").and_then(|state| state.get("group_name_hash"));
    if written != hashes.get("group_name_hash") {
        findings.push("the group name hash is not the hash of the salted group name".to_owned());
    }
    let lines = full.get("lines").and_then(Value::as_array).unwrap_or_default();
    let computed = hashes.get("member_name_hashes").and_then(Value::as_array).unwrap_or_default();
    if lines.len() != computed.len() {
        findings.push(format!("{} lines and {} member names", lines.len(), computed.len()));
    }
    for (index, (line, hash)) in lines.iter().zip(computed).enumerate() {
        if line.get("display_name_hash") != Some(hash) {
            findings.push(format!("the display name hash of line {index} is not the hash of its salted name"));
        }
    }
    Ok(findings)
}

/// A group member takes a group state certificate only under the signature of its host, and none
/// that revokes the key of its host or suspends its host; the next certificate the host signs it
/// then takes (format 6.7).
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
        let the_host = json::object([("lines", Value::Array(vec![Value::Number(FIRST_HOST_LINE)]))]);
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
                json::object([("host_number", Value::Number(next)), ("revoked", the_host.clone())]),
                json::object([]),
            ),
            (
                "its host suspended",
                json::object([("host_number", Value::Number(next)), ("suspended", the_host)]),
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
                            with the key of its host, that revokes the key of its host or that suspends its \
                            host: nothing sent, stored or reported";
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
            if !discards_naming_one_of(&mut world, claim, device, &sender.address, packet, &SESSION_ENDED)? {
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
        if !discards_naming_one_of(&mut world, claim, device, &host.address, packet, &SESSION_ENDED)? {
            failed
                .push(format!("{suite:?}: a certificate packet under the keys of the host's ended session was taken"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A captured group member whose line the receiver holds in the group state both hold seals setup and
/// data packets that name the group state before it and the one after it: the receiver discards each
/// for its number alone, and takes the same packets under the number of the group state it holds
/// (format 9.5).
///
/// Requirement: R-046
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn setup_and_data_packets_name_the_group_state_the_receiver_holds() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::setup_and_data_packets_name_the_group_state_the_receiver_holds";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (_, sender, device, reference) = member_pair(&mut world, TEST, &captured, suite)?;
        let held = i128::from(state_of(&mut world, device)?.group_state_number);
        let expected = "a group member discards a setup packet, and a data packet of a transfer it took, whose \
                        group_state_number is one below or one above that of the group state it holds: \
                        CPB_STATUS_DISCARDED, the log names CPB_CHECK_GROUP_STATE_NUMBER, nothing sent, stored or \
                        reported";
        let claim = discard_claim(TEST, &["R-046"], "format 9.5, api.md A.5", expected);
        let mut taken = Vec::new();
        for (type_name, opened) in [("SetupPacketContent", true), ("DataPacketContent", false)] {
            let transfer = ("transfer_number", Value::Number(i128::from(FIRST_TRANSFER)));
            for number in [held.saturating_sub(1), held.saturating_add(1)] {
                let changes = json::object([transfer.clone(), ("group_state_number", Value::Number(number))]);
                let packet = sealed(&mut world, &captured, &sender, &reference, Content::honest(type_name, changes))?;
                let check = cpb_check::CPB_CHECK_GROUP_STATE_NUMBER;
                if !discards_naming(&mut world, claim, device, &sender.address, packet, check)? {
                    failed.push(format!("{suite:?}: {type_name} of group state {number}, while {held} is held"));
                }
            }
            let content = Content::honest(type_name, json::object([transfer]));
            let packet = sealed(&mut world, &captured, &sender, &reference, content)?;
            let mark = world.mark();
            world.inject(Participant::Device(device), &sender.address, packet)?;
            taken.push(if opened {
                opened_from(&world, device, mark, &sender.reference)
            } else {
                reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED)
            });
        }
        let claim = Claim {
            test: TEST,
            requirements: &["R-046"],
            section: "format 9.5; api.md A.2",
            expected: "the group member takes the same setup packet and the same data packet under the number of the \
                       group state it holds: CPB_EVENT_TRANSFER_OPENED, then CPB_EVENT_PACKET_ACCEPTED",
            strength: Strength::Required,
        };
        let observed = format!("setup packet taken, data packet taken: {taken:?}");
        if record(&world, claim, &observed, taken == [true, true])? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device that has forgotten a transfer of a sender takes a transfer under a number not above the
/// forgotten one once a new group state begins: the host after its next group state, and, as the former
/// host, from the new host after a group state that names it (run
/// `threshold_of_the_host_ends_with_its_group_state`); a group member that is not the host after the
/// next group state, through which it stays a member (run
/// `threshold_of_a_member_ends_with_its_group_state`) (format 9.5, 9.12; api.md 6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_forgotten_transfer_number_is_taken_again_in_a_new_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::a_forgotten_transfer_number_is_taken_again_in_a_new_group_state";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, _) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let host = group.host.clone();
        start_and_pair(&mut world, TEST, &captured, &sender, &host.reference)?;
        let first = setup_taken(&mut world, &captured, &sender, &host, FIRST_TRANSFER)?;
        let call = world.forget_transfers(host.device, &sender.reference, FIRST_TRANSFER)?;
        step_ok(&world, TEST, "api.md 6", call)?;
        next_group_state(&mut world, TEST, &group)?;
        let again = setup_taken(&mut world, &captured, &sender, &host, FIRST_TRANSFER)?;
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
        move_host_to_captured(&mut world, TEST, &mut group, &sender, FormerHost::Stays)?;
        let state = state_of(&mut world, host.device)?;
        step(
            &world,
            TEST,
            "format 7.4, 9.6, 11.6",
            "the former host takes the group state that names the captured member as host and its certificate: \
             CPB_ROLE_MEMBER, ready",
            &format!("role {:?}, ready {}", state.role, state.ready),
            state.role == cpb_role::CPB_ROLE_MEMBER && state.ready,
        )?;
        let from_new_host = setup_taken(&mut world, &captured, &sender, &host, FIRST_TRANSFER)?;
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
/// through the next group state, which the group owner approves on the same host: there it takes a
/// setup packet under the forgotten number (run `threshold_of_a_member_ends_with_its_group_state`).
/// Gives the observation if that did not hold.
fn a_member_takes_a_forgotten_number_again(
    test: &str,
    suite: cpb_sys::cpb_cipher_suite,
) -> Result<Option<String>, Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, sender, _, _) = member_pair(&mut world, test, &captured, suite)?;
    let receiver = group.members.first().cloned().ok_or("the group has no member")?;
    let before = state_of(&mut world, receiver.device)?;
    let first = setup_taken(&mut world, &captured, &sender, &receiver, FIRST_TRANSFER)?;
    let call = world.forget_transfers(receiver.device, &sender.reference, FIRST_TRANSFER)?;
    step_ok(&world, test, "api.md 6", call)?;
    next_group_state(&mut world, test, &group)?;
    let after = state_of(&mut world, receiver.device)?;
    let again = setup_taken(&mut world, &captured, &sender, &receiver, FIRST_TRANSFER)?;
    let stayed =
        after.role == cpb_role::CPB_ROLE_MEMBER && after.ready && after.group_state_number > before.group_state_number;
    let claim = Claim {
        test,
        requirements: &[],
        section: "models/bus/bus_traces.pyv.part, run threshold_of_a_member_ends_with_its_group_state; format 9.5, \
                  9.12; api.md 6",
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
/// the host's current session, here a captured host that says so though the member lacks no owner key
/// update: it waits, reports it once, and nothing else changes. A second packet in that session
/// changes nothing and is not reported; after a restart the member learns it again, and reports it
/// again (format 9.8, 15).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_waits_after_an_update_unavailable_packet_of_its_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::member_waits_after_an_update_unavailable_packet_of_its_host";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, 1)?;
        let member = group.members.first().ok_or("the group has no member")?;
        let (device, reference) = (member.device, member.reference.clone());
        for already_waits in [false, true] {
            tells_it_lacks_the_updates(&mut world, TEST, &captured, &host, (device, &reference), already_waits)?;
        }
        world.lose_power(device)?;
        let call = world.start_device(device, Start::default())?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        tells_it_lacks_the_updates(&mut world, TEST, &captured, &host, (device, &reference), false)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host tells two group members, which lack nothing, that it lacks the owner key updates they need
/// while a transfer between them is open: both wait, the transfer goes on to its end, and another goes
/// through (format 9.8).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_false_update_unavailable_packet_breaks_no_transfer() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::a_false_update_unavailable_packet_breaks_no_transfer";
    const TWO_PACKETS: u32 = 2;
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, host) = captured_host_with_members(&mut world, TEST, &captured, life_cycle_suite(), 2)?;
    let (sender, receiver) = (member_at(&group, 0)?, member_at(&group, 1)?);
    let mark = world.mark();
    let (opened, transfer) = open_run_transfer(&mut world, &sender, &receiver, TWO_PACKETS)?;
    let first = send_run_packet(&mut world, &sender, &receiver, transfer, FIRST_DATA_PACKET, false)?;
    settle_network(&mut world, TEST)?;
    for member in [&sender, &receiver] {
        tells_it_lacks_the_updates(&mut world, TEST, &captured, &host, (member.device, &member.reference), false)?;
    }
    let last = send_run_packet(&mut world, &sender, &receiver, transfer, TWO_PACKETS, true)?;
    settle_network(&mut world, TEST)?;
    let (_, taken) = transfers_taken(&world, receiver.device, mark, &sender.reference);
    let expected = "a transfer open between two group members goes on when both take an update unavailable packet of \
                    the host: the sender sends its last data packet and the receiver takes it";
    let observed = format!("open {opened:?}, first {first:?}, last {last:?}; data packets taken {taken:?}");
    let packets = [FIRST_DATA_PACKET, TWO_PACKETS].map(|packet| (transfer, u64::from(packet)));
    let held = last == cpb_status::CPB_STATUS_OK && taken == packets;
    check(&world, required(TEST, &[], "format 9.5, 9.8", expected), &observed, held)?;
    transfer_goes_through(&mut world, TEST, "format 9.5, 9.8", &sender, &receiver)
}

/// The captured `host` sends the group member an update unavailable packet; the member waits for
/// owner key updates, and reports it unless it waits already.
fn tells_it_lacks_the_updates(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    (device, reference): (usize, &[u8]),
    already_waits: bool,
) -> Result<(), Failure> {
    let content = Content::honest("UpdateUnavailablePacketContent", json::object([]));
    let packet = sealed(world, captured, host, reference, content)?;
    let before = snapshot(world, device)?;
    let mark = world.mark();
    world.inject(Participant::Device(device), &host.address, packet)?;
    only_waits_for_owner_key_updates(world, test, (device, mark), &before, !already_waits)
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
        step_ok(&world, TEST, "api.md 6.1, format 9.5", call)?;
        let call = world.send_data(sender.device, &receiver.reference, transfer, FIRST_DATA_PACKET, true, PAYLOAD)?;
        step_ok(&world, TEST, "api.md 6.1, format 9.5", call)?;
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
        // The members' names went to each member in its group state update and in the display name packets
        // of the host and between the two (format 9.7, 9.15).
        let sealed_only = [
            ("the payload", PAYLOAD),
            ("the group name", GROUP_NAME),
            ("the host's name", HOST_NAME),
            ("the sender's name", &sender.name),
            ("the receiver's name", &receiver.name),
        ];
        let open: Vec<&str> =
            sealed_only.into_iter().filter(|(_, bytes)| in_the_clear(&world, bytes)).map(|(what, _)| what).collect();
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
            if !discards_naming(&mut world, claim, device, &sender.address, packet, cpb_check::CPB_CHECK_PACKET_KEY)? {
                failed.push(format!("{suite:?}: a setup packet sealed as {variant} was taken"));
            }
        }
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let mark = world.mark();
        let taken = setup_taken(&mut world, &captured, &sender, &member, FIRST_TRANSFER)?;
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
/// group state certificate with the suspension discard its setup packets and the data packets of the
/// transfer it opened to each before the suspension; once the host ends the suspension, each takes a
/// setup packet of that member again (format 6.7, 9.5).
///
/// Requirement: F-026
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_discard_packets_of_a_suspended_captured_member() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::devices_discard_packets_of_a_suspended_captured_member";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, sender, device, _) = member_pair(&mut world, TEST, &captured, suite)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let receivers = [&member, &group.host];
        for receiver in receivers {
            let opened = setup_taken(&mut world, &captured, &sender, receiver, FIRST_TRANSFER)?;
            step(
                &world,
                TEST,
                "format 9.5; api.md A.2",
                "a group member and the host take a setup packet of the captured member before its suspension",
                &format!("opened {opened}"),
                opened,
            )?;
        }
        let mark = world.mark();
        let call = world.suspend_member(group.host.device, &sender.reference)?;
        step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 6.7, 9.6; api.md A.2",
            "the group member takes the certificate with the suspension: one CPB_EVENT_SUSPENSION_CHANGED, which \
             names the captured member as suspended",
            &event_kinds(&world, Participant::Device(device), mark),
            devices_named(&world, device, mark, cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED)
                == [(sender.reference.clone(), true)],
        )?;
        let expected = "the host that suspended a group member, and a group member whose certificate suspends it, \
                        discard its setup packet and a data packet of the transfer it opened before: \
                        CPB_STATUS_DISCARDED, the log names CPB_CHECK_SUSPENSION, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["F-026"], "format 6.7, 9.5; api.md A.5", expected);
        for receiver in receivers {
            for (type_name, transfer) in
                [("SetupPacketContent", SECOND_TRANSFER), ("DataPacketContent", FIRST_TRANSFER)]
            {
                let changes = json::object([("transfer_number", Value::Number(i128::from(transfer)))]);
                let content = Content::honest(type_name, changes);
                let packet = sealed(&mut world, &captured, &sender, &receiver.reference, content)?;
                let check = cpb_check::CPB_CHECK_SUSPENSION;
                if !discards_naming(&mut world, claim, receiver.device, &sender.address, packet, check)? {
                    failed.push(format!("F-026 {suite:?}: a {type_name} of the suspended member was taken"));
                }
            }
        }
        let call = world.cancel_suspension(group.host.device, &sender.reference)?;
        step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
        settle_network(&mut world, TEST)?;
        for receiver in receivers {
            let taken = setup_taken(&mut world, &captured, &sender, receiver, THIRD_TRANSFER)?;
            let claim = Claim {
                test: TEST,
                requirements: &["F-026"],
                section: "format 6.7, 9.5",
                expected: "once the host has ended the suspension, the host and a group member that holds the \
                           certificate without it take a setup packet of that member: CPB_EVENT_TRANSFER_OPENED",
                strength: Strength::Required,
            };
            let observed = format!("device {}: transfer opened {taken}", receiver.device);
            if record(&world, claim, &observed, taken)? == Outcome::Failed {
                failed.push(format!("F-026 {suite:?}: {observed}"));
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

/// A group state in which two sessions may no longer send to each other ends their pipe, and its
/// keys open nothing after it (format 7.2, 9.4): a data packet of a transfer the captured member
/// opened, sealed under the keys of that pipe before the change, the core member discards. A later
/// group state links the core member with both others again. Each of the three then begins a new session, in
/// which their pipes are made: a transfer to the other core member opens; to the captured one the core member
/// sends an addressed announcement with an encapsulation it did not send before, and takes a setup packet
/// under the keys of the new pipe.
///
/// Requirement: F-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_ended_pipe_opens_nothing_and_is_made_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_model.rs::an_ended_pipe_opens_nothing_and_is_made_again";
    const TWO_CORE_MEMBERS: usize = 2;
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, suite, TWO_CORE_MEMBERS)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let (Some(first), Some(second)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two core members"));
        };
        let sender_line = group.captured.first().ok_or("the captured member has no line")?.line;
        begin_member_sessions(&mut world, TEST, &group)?;
        start_and_pair(&mut world, TEST, &captured, &sender, &first.reference)?;
        let opened = setup_taken(&mut world, &captured, &sender, &first, FIRST_TRANSFER)?;
        step(
            &world,
            TEST,
            "format 9.5; api.md A.2",
            "a group member takes the captured member's setup packet",
            "",
            opened,
        )?;
        let changes = json::object([("transfer_number", Value::Number(i128::from(FIRST_TRANSFER)))]);
        let held =
            sealed(&mut world, &captured, &sender, &first.reference, Content::honest("DataPacketContent", changes))?;
        let encapsulations_before = encapsulations_to(&mut world, &captured, &sender, first.device, 0)?;
        let unlinked = [(sender_line, first.line), (first.line, second.line)];
        link(&mut world, TEST, &group, &unlinked, false)?;
        let expected = "a group member whose group state no longer lets it and another session send to each other \
                        discards a packet under the keys of their ended pipe, which it no longer has: \
                        CPB_STATUS_DISCARDED, the log names CPB_CHECK_PACKET_KEY, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["F-016"], "format 7.2, 9.3, 9.4; api.md A.5", expected);
        let check = cpb_check::CPB_CHECK_PACKET_KEY;
        if !discards_naming(&mut world, claim, first.device, &sender.address, held, check)? {
            failed.push(format!("{suite:?}: a packet under the keys of an ended pipe was taken"));
        }
        let relinked = world.mark();
        link(&mut world, TEST, &group, &unlinked, true)?;
        let encapsulations = encapsulations_to(&mut world, &captured, &sender, first.device, relinked)?;
        let fresh = !encapsulations.is_empty()
            && encapsulations.iter().all(|encapsulation| !encapsulations_before.contains(encapsulation));
        let taken = holds_pipe_with(&mut world, &captured, &sender, &first.reference)?
            && setup_taken(&mut world, &captured, &sender, &first, FIRST_TRANSFER)?;
        let claim = Claim {
            test: TEST,
            requirements: &["F-016"],
            section: "format 7.2, 9.4",
            expected: "a group member that a later group state links again with a session it held a pipe with makes a \
                       new pipe: its addressed announcement holds a new encapsulation, and it takes a setup packet \
                       under the keys of that pipe",
            strength: Strength::Required,
        };
        let observed = format!(
            "{} encapsulations before, {} after, all new: {fresh}; setup packet taken: {taken}",
            encapsulations_before.len(),
            encapsulations.len()
        );
        let held = !encapsulations_before.is_empty() && fresh && taken;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("F-016 {suite:?}: {observed}"));
        }
        let mark = world.mark();
        let (call, _) = world.open_transfer(first.device, &second.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
        settle_network(&mut world, TEST)?;
        let receiver = Participant::Device(second.device);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 7.2, 9.5",
            expected: "a later group state that links two group members again after an earlier one ended their pipe \
                       makes a new pipe between their new sessions: cpb_core_open_transfer returns CPB_STATUS_OK and the receiver reports \
                       CPB_EVENT_TRANSFER_OPENED",
            strength: Strength::Required,
        };
        let observed = format!("open transfer {:?}; receiver: {}", call.status, event_kinds(&world, receiver, mark));
        let again = call.is_ok() && reported(&world, receiver, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
        if record(&world, claim, &observed, again)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner approves the next group state with each pair of `lines` allowed, or not, to send to each
/// other both ways, and the network settles.
fn link(world: &mut World, test: &str, group: &Group, lines: &[(u16, u16)], allowed: bool) -> Result<(), Failure> {
    const ONE_RECEIVER: u16 = 1;
    let call = world.draft_begin(group.host.device)?;
    step_ok(world, test, "api.md 8.3", call)?;
    for (one, other) in lines {
        for (sender, receiver) in [(*one, *other), (*other, *one)] {
            let call = world.draft_set_permissions(group.host.device, sender, receiver, ONE_RECEIVER, allowed)?;
            step_ok(world, test, "api.md 8.3", call)?;
        }
    }
    let call = approve_draft(world, group, group.host.device)?;
    step_ok(world, test, "api.md 8.3, format 11.3", call)?;
    settle_network(world, test)
}

/// A group member takes a certificate packet of its host only under the keys of their pair pipe:
/// under the keys of the bootstrapping exchange that made it a member, the same packet with the next
/// group state certificate it discards. Under the pair pipe it then takes it: its host number moves
/// on (format 9.4, 9.6, 9.9).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_takes_host_packets_only_under_the_pair_pipe() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_model.rs::member_takes_host_packets_only_under_the_pair_pipe";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, GROUP_NAME)?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let reference = world.key_reference_of(device)?;
        let before = state_of(&mut world, device)?.host_number;
        let (_, under_the_pair_pipe) = captured.quietly(&mut world, &host, "certify", [])?;
        let content = Content::under("CertificatePacketContent", BOOTSTRAPPING, json::object([]));
        let packet = sealed(&mut world, &captured, &host, &reference, content)?;
        let expected = "a group member discards a certificate packet of its host sealed under the keys of the \
                        bootstrapping exchange that made it a member: CPB_STATUS_DISCARDED, nothing sent, stored or \
                        reported";
        let claim = discard_claim(TEST, &[], "format 9.4, 9.6, 9.9", expected);
        if !discards(&mut world, claim, device, &host.address, packet)? {
            failed.push(format!(
                "{suite:?}: a certificate packet under the keys of the bootstrapping exchange was taken"
            ));
        }
        let mark = world.mark();
        for bytes in under_the_pair_pipe {
            world.inject(Participant::Device(device), &host.address, bytes)?;
        }
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, device)?.host_number;
        step(
            &world,
            TEST,
            "format 9.6, 6.7",
            "the group member takes the same certificate sealed under the pair pipe: its host number moves on",
            &format!(
                "host number {before} then {after}; events: {}",
                event_kinds(&world, Participant::Device(device), mark)
            ),
            after > before,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member cut off while the group owner makes a captured member the host, with an owner key
/// update, takes the group state of the new epoch from a bare `HostLine` that anyone
/// brings: the new host makes it with the owner key update from the member's epoch on, and the test
/// gives it from another address, the new host taking no step towards the member. The member moves
/// to the next epoch, takes the group state that names the new host and stays a group member
/// (format 6.5, 7.4, 11.6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_takes_a_new_host_and_epoch_from_a_host_line_anyone_brings() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::a_member_takes_a_new_host_and_epoch_from_a_host_line_anyone_brings";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, _) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, GROUP_NAME)?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let new_host = join(&mut world, TEST, &captured, &mut group, "new host")?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let before = state_of(&mut world, member.device)?;
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        move_host_to_captured(&mut world, TEST, &mut group, &new_host, FormerHost::Stays)?;
        world.isolated.retain(|isolated| *isolated != participant);
        // The group state the group owner approved is read from the new host.
        let hosted = captured.command(&mut world, &new_host, "state", [])?;
        let number = |field| hosted.get(field).and_then(Value::as_number);
        let (Some(hosted_epoch), Some(hosted_number)) = (number("epoch"), number("group_state_number")) else {
            return Err(Failure::from("the new host shows no group state"));
        };
        let request = [
            ("peer", json::hex(&member.reference)),
            ("changes", json::object([])),
            ("carry_updates", Value::Bool(true)),
        ];
        let host_line = bytes_of(&captured.command(&mut world, &new_host, "host_line", request)?, "bytes")?;
        let mark = world.mark();
        world.inject(participant, ANYONE_ADDRESS, host_line)?;
        let after = state_of(&mut world, member.device)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 6.5, 7.4, 11.6",
            expected: "a group member of the earlier epoch takes a bare HostLine from anyone that carries the owner \
                       key update and the group state naming the new host: CPB_EVENT_GROUP_STATE_ACCEPTED; it \
                       holds the group state of that epoch the group \
                       owner approved on the new host, and stays a group member",
            strength: Strength::Required,
        };
        let observed = format!(
            "epoch {} then {}, group state {} then {} (new host: epoch {hosted_epoch}, group state {hosted_number}); role {:?}; events: {}",
            before.epoch,
            after.epoch,
            before.group_state_number,
            after.group_state_number,
            after.role,
            event_kinds(&world, participant, mark)
        );
        let held = reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED)
            && after.epoch == before.epoch.saturating_add(1)
            && i128::from(after.epoch) == hosted_epoch
            && i128::from(after.group_state_number) == hosted_number
            && after.role == cpb_role::CPB_ROLE_MEMBER;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A receiver reads the kind of a packet from its label alone. A data packet of an open transfer that
/// its sender sealed with the label of a setup packet, one byte of payload making it as long as a
/// setup packet, is right in all but the label: read as the setup packet it names, it opens a
/// transfer that is open. A setup packet of a transfer that is not open, sealed with the label of a
/// data packet, is right in all but the label too: read as a data packet, with the high byte of its
/// application protocol as the end of the transfer, it is of a transfer that is not open. Both are
/// discarded; the same two packets under their own labels the receiver takes (format 9.4, 9.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_packet_is_taken_only_as_the_kind_its_label_names() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_model.rs::a_packet_is_taken_only_as_the_kind_its_label_names";
    /// One byte of payload: a data packet then has the length of a setup packet.
    const ONE_BYTE_PAYLOAD: &[u8] = b"m";
    /// Its high byte is an end of transfer that a data packet may have, 1.
    const PROTOCOL_THAT_READS_AS_THE_END: i128 = 0x0101;
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, sender, _, _) = member_pair(&mut world, TEST, &captured, suite)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let opened = setup_taken(&mut world, &captured, &sender, &member, FIRST_TRANSFER)?;
        step(&world, TEST, "format 9.5; api.md A.2", "a group member takes the honest setup packet", "", opened)?;
        let participant = Participant::Device(member.device);
        let data = vec![
            ("transfer_number", Value::Number(i128::from(FIRST_TRANSFER))),
            ("payload", bytes_change(ONE_BYTE_PAYLOAD)),
        ];
        let setup = vec![
            ("transfer_number", Value::Number(i128::from(SECOND_TRANSFER))),
            ("application_protocol", Value::Number(PROTOCOL_THAT_READS_AS_THE_END)),
        ];
        let expected = "a group member takes a packet only as the kind its label names: a data packet of an open \
                        transfer sealed with the label of a setup packet, and a setup packet of a new transfer sealed \
                        with the label of a data packet, are discarded: CPB_STATUS_DISCARDED, nothing sent, stored or \
                        reported";
        let claim = discard_claim(TEST, &[], "format 9.4, 9.5", expected);
        for (type_name, changes, label, taken_as) in [
            ("DataPacketContent", data, "setup", cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED),
            ("SetupPacketContent", setup, "data", cpb_event_kind::CPB_EVENT_TRANSFER_OPENED),
        ] {
            let mut relabelled = changes.clone();
            relabelled.push(("packet_kind", Value::Text(label.to_owned())));
            let content = Content::honest(type_name, json::object(relabelled));
            let packet = sealed(&mut world, &captured, &sender, &member.reference, content)?;
            if !discards(&mut world, claim, member.device, &sender.address, packet)? {
                failed.push(format!("{suite:?}: a {type_name} with the label {label} was not discarded"));
            }
            let content = Content::honest(type_name, json::object(changes));
            let packet = sealed(&mut world, &captured, &sender, &member.reference, content)?;
            let mark = world.mark();
            world.inject(participant, &sender.address, packet)?;
            step(
                &world,
                TEST,
                "format 9.5; api.md A.2",
                "a group member takes the same packet under its own label: CPB_EVENT_PACKET_ACCEPTED for a data \
                 packet of an open transfer, CPB_EVENT_TRANSFER_OPENED for a setup packet of a new one",
                &format!("{type_name}: {}", event_kinds(&world, participant, mark)),
                reported(&world, participant, mark, taken_as),
            )?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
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

/// The captured member seals to `receiver` a setup packet under the transfer number `transfer` and gives
/// it; gives whether the receiver reported the transfer opened.
fn setup_taken(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    receiver: &Member,
    transfer: u32,
) -> Result<bool, Failure> {
    let changes = json::object([("transfer_number", Value::Number(i128::from(transfer)))]);
    let packet = sealed(world, captured, sender, &receiver.reference, Content::honest("SetupPacketContent", changes))?;
    let mark = world.mark();
    world.inject(Participant::Device(receiver.device), &sender.address, packet)?;
    Ok(opened_from(world, receiver.device, mark, &sender.reference))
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

/// The number of the group state a captured device holds.
fn number_held_by(world: &mut World, captured: &Captured, device: &CapturedDevice) -> Result<Option<i128>, Failure> {
    Ok(captured.command(world, device, "state", [])?.get("group_state_number").and_then(Value::as_number))
}

/// The group owner approves a group state with `changes`; the core member and the captured one take it, and of what
/// the captured one sends only that to the host arrives, with which it asks for the group state: the core member
/// does not hold its line in that group state.
fn takes_a_state_without_the_line_of(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &Group,
    pair: (&Member, &CapturedDevice),
    changes: &[Change<'_>],
) -> Result<(), Failure> {
    let (member, other) = pair;
    let before = state_of(world, member.device)?.group_state_number;
    approve_in_flight(world, test, group, changes)?;
    let host = &group.host.reference;
    deliver_holding(world, |envelope| {
        let is_to_the_host =
            matches!(&envelope.destination, Destination::Device { key_reference, .. } if key_reference == host);
        envelope.from == Participant::Captured(other.position) && !is_to_the_host
    })?;
    let after = state_of(world, member.device)?.group_state_number;
    let theirs = number_held_by(world, captured, other)?;
    step(
        world,
        test,
        "format 9.7",
        "both group members take the next group state",
        &format!("the core member from {before} to {after}, the captured one {theirs:?}"),
        after > before && theirs == Some(i128::from(after)),
    )
}

/// A setup packet of the captured member under the keys of its pipe with `peer`.
fn setup_packet(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    peer: &[u8],
    transfer: u32,
) -> Result<Vec<u8>, Failure> {
    let changes = json::object([("transfer_number", Value::Number(i128::from(transfer)))]);
    sealed(world, captured, sender, peer, Content::honest("SetupPacketContent", changes))
}

/// The captured devices, one of them that sends, and the device it sends to with its key reference.
type Pair<'a> = (&'a Captured, &'a CapturedDevice, (usize, &'a [u8]));

/// The display name packet of the captured device for the other.
fn name_packet(world: &mut World, (captured, sender, (_, peer)): Pair<'_>) -> Result<Vec<u8>, Failure> {
    let request = [("peer", json::hex(peer)), ("named_party", Value::Text("sender".to_owned()))];
    Ok(bytes_of(&captured.quietly(world, sender, "display_name_to", request)?.0, "packet")?)
}

/// The captured device sends its display name to a group member that does not hold its line; gives what is wrong.
fn name_before_the_line(world: &mut World, test: &str, pair: Pair<'_>) -> Result<Option<String>, Failure> {
    let (_, sender, (device, _)) = pair;
    let claim = discard_claim(
        test,
        &["R-107"],
        "format 9.15",
        "a group member that holds no line of another in the group state it holds discards its display name packet of \
         that group state: CPB_STATUS_DISCARDED, the log names CPB_CHECK_LINE_NOT_HELD, nothing sent, stored or \
         reported",
    );
    let packet = name_packet(world, pair)?;
    let named = cpb_check::CPB_CHECK_LINE_NOT_HELD;
    let is_discarded = discards_naming(world, claim, device, &sender.address, packet, named)?;
    Ok((!is_discarded).then(|| format!("a display name before the line was not discarded naming {named:?}")))
}

/// The captured device sends its display name again, to the group member that by now holds its line; gives what is
/// wrong.
fn name_after_the_line(world: &mut World, test: &str, pair: Pair<'_>) -> Result<Option<String>, Failure> {
    let (_, sender, (device, _)) = pair;
    let participant = Participant::Device(device);
    let mark = world.mark();
    let mut statuses = Vec::new();
    for _ in 0..NAMES_GIVEN {
        let packet = name_packet(world, pair)?;
        statuses.push(world.inject(participant, &sender.address, packet)?.status);
    }
    let events = world.events_since(participant, mark);
    let names = events.iter().filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PEER_DISPLAY_NAME).count();
    let peer = world.devices.get_mut(device).ok_or("no such device")?.peer_named(&sender.reference)?;
    let is_shown = peer.is_some_and(|peer| peer.display_name.length != 0);
    let claim = required(
        test,
        &["R-107", "T-145"],
        "format 9.15; api.md A.2, cpb_peer_state",
        "a display name packet that a group member discarded for want of the line is taken once the line is held, also \
         after a transfer: the group member shows the name of the other device and reports it at most once",
    );
    let observed = format!("display name packets after the line {statuses:?}; reported {names}, shown {is_shown}");
    let held = statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_OK) && names <= 1 && is_shown;
    record(world, claim, &observed, held)?;
    Ok((!held).then_some(observed))
}

/// Two group members hold a pipe and take the next group state, but the line of the one in it does not reach
/// the other. The other sends nothing in the pipe, not even a transfer it is told to open, and discards a setup
/// packet and a display name packet; the line packet it takes, and then a setup packet and the name. In the group state after it no permission links the
/// two: the pipe goes on until the line of the one arrives, which ends it, and a packet sealed in it before opens
/// no more.
///
/// Requirement: R-101
/// Requirement: R-107
/// Requirement: T-145
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_pipe_waits_for_the_line_of_the_other_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_model.rs::a_pipe_waits_for_the_line_of_the_other_device";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, other, device, reference) = member_pair(&mut world, TEST, &captured, suite)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let participant = Participant::Device(device);
        let mark = world.mark();
        let renamed = [Change::GroupName(NEXT_GROUP_NAME)];
        takes_a_state_without_the_line_of(&mut world, TEST, &captured, &group, (&member, &other), &renamed)?;
        let claim = discard_claim(
            TEST,
            &["R-101"],
            "format 7.2, 9.13",
            "a group member that holds no line of another in the group state it holds discards its setup packet of \
             that group state: CPB_STATUS_DISCARDED, nothing sent, stored or reported",
        );
        let early = setup_packet(&mut world, &captured, &other, &reference, FIRST_TRANSFER)?;
        if !discards(&mut world, claim, device, &other.address, early)? {
            failed.push(format!("{suite:?}: a setup packet before the line was taken, or something changed"));
        }
        let pair = (&captured, &other, (device, reference.as_slice()));
        failed.extend(name_before_the_line(&mut world, TEST, pair)?.map(|text| format!("{suite:?}: {text}")));
        let (open, _) = world.open_transfer(device, &other.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
        let sent = packets_for(&world, participant, mark, &other.reference);
        let claim = required(
            TEST,
            &["R-101"],
            "format 7.2, 9.13",
            "a group member that holds no line of another in the group state it holds sends that device no packet, \
             also when the application opens a transfer to it",
        );
        let observed = format!("cpb_core_open_transfer returned {:?}; packets sent to that device {sent}", open.status);
        if record(&world, claim, &observed, sent == 0)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }

        let (line, _) = captured.quietly(&mut world, &other, "line_packet_to", [("peer", json::hex(&reference))])?;
        let call = world.inject(participant, &other.address, bytes_of(&line, "packet")?)?;
        let taken = setup_taken(&mut world, &captured, &other, &member, SECOND_TRANSFER)?;
        let claim = required(
            TEST,
            &["R-101", "R-061"],
            "format 7.2, 9.13",
            "the group member takes the line packet of the other device in the same pipe, and then its setup packet: \
             CPB_EVENT_TRANSFER_OPENED",
        );
        let observed = format!("the line packet returned {:?}; setup packet after it taken {taken}", call.status);
        if record(&world, claim, &observed, call.is_ok() && taken)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        failed.extend(name_after_the_line(&mut world, TEST, pair)?.map(|text| format!("{suite:?}: {text}")));

        let sealed_before = setup_packet(&mut world, &captured, &other, &reference, THIRD_TRANSFER)?;
        let parted = [(&reference, &other.reference), (&other.reference, &reference)]
            .map(|(sender, receiver)| Change::Permission { sender, receiver, allowed: false });
        takes_a_state_without_the_line_of(&mut world, TEST, &captured, &group, (&member, &other), &parted)?;
        let without_line = held_boot_count(&mut world, device, &other.reference)?;
        let announcement = bytes_of(&captured.command(&mut world, &other, "announcement", [])?, "bytes")?;
        world.inject(participant, &other.address, announcement)?;
        let with_line = held_boot_count(&mut world, device, &other.reference)?;
        let claim = required(
            TEST,
            &["R-101"],
            "format 7.2, 7.5; api.md cpb_peer_state",
            "in a group state that links the two with no permission the group member holds the session of the other \
             device until it is shown the line of that device, and then holds it no more",
        );
        let observed =
            format!("boot count of the session held without the line {without_line:?}, with it {with_line:?}");
        if record(&world, claim, &observed, without_line.is_some() && with_line.is_none())? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        let claim = discard_claim(
            TEST,
            &["R-101"],
            "format 7.2, 9.3",
            "a packet sealed in the pipe before it ended opens under no key: CPB_STATUS_DISCARDED, the log names \
             CPB_CHECK_PACKET_KEY, nothing sent, stored or reported",
        );
        let named = cpb_check::CPB_CHECK_PACKET_KEY;
        if !discards_naming(&mut world, claim, device, &other.address, sealed_before, named)? {
            failed.push(format!("{suite:?}: a packet of the pipe that ended was not discarded naming {named:?}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// How many packets `sender` sent since `mark` to the device with `reference`.
fn packets_for(world: &World, sender: Participant, mark: usize, reference: &[u8]) -> usize {
    world
        .sent_since(sender, mark)
        .iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET))
        .filter(|envelope| {
            matches!(&envelope.destination, Destination::Device { key_reference, .. } if key_reference == reference)
        })
        .count()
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
        let taken = setup_taken(&mut world, &captured, &sender, &member, FIRST_TRANSFER)?;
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
        let evidence_about: Vec<Vec<u8>> =
            devices_named(&world, device, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE)
                .into_iter()
                .map(|(about, _)| about)
                .collect();
        let ended: Vec<(Vec<u8>, u32, Option<u64>)> = world
            .events_since(participant, mark)
            .iter()
            .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_ENDED)
            .filter_map(|event| match &event.detail {
                EventDetail::Transfer { peer, transfer_number, numbers, .. } => {
                    Some((peer.clone(), *transfer_number, numbers.first().copied()))
                }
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
            "the group member takes the honest evidence: one CPB_EVENT_COPIED_KEY_EVIDENCE, which names that device, \
             its one transfer ends once with CPB_TRANSFER_END_PEER_KEY_COPIED, cpb_core_get_peer gives it with key_copied, and the member \
             takes the next group state certificate of its host",
            &format!(
                "host number {host_number} then {later_number}; transfers that ended, with the reason: {ended:02x?}; \
                 the evidence is about {evidence_about:02x?}; key_copied in cpb_core_get_peer {:?}; events: {}",
                peer.map(|peer| peer.key_copied),
                event_kinds(&world, participant, mark)
            ),
            evidence_about == [sender.reference.clone()]
                && ended == [(sender.reference.clone(), FIRST_TRANSFER, Some(copied))]
                && held_as_copied
                && later_number > host_number,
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
    let binding = captured.group_of(world, group)?;
    captured.command(world, outsider, "bind_group", [("group", binding.clone())])?;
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
    let named = [cpb_check::CPB_CHECK_COPIED_KEY, cpb_check::CPB_CHECK_PACKET_KEY];
    if !discards_naming_one_of(world, claim, device, &sender.address, packet, &named)? {
        failed.push("a setup packet of a device whose key is copied was taken".to_owned());
    }
    let participant = Participant::Device(device);
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let (call, _) = world.open_transfer(device, &sender.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    let refused = [cpb_status::CPB_STATUS_PEER_KEY_COPIED, cpb_status::CPB_STATUS_PEER_KEY_REVOKED];
    let sent = world.sent_since(participant, mark).len();
    let events = world.events_since(participant, mark).len();
    let unchanged = snapshot(world, device)? == before;
    step(
        world,
        test,
        "format 7.3, 6.7; api.md 5.3",
        "a group member opens no transfer to a device whose key it holds as copied: CPB_STATUS_PEER_KEY_COPIED or \
         CPB_STATUS_PEER_KEY_REVOKED, nothing sent or reported, its snapshot and records as they were",
        &format!("{:?}, {sent} messages, {events} events, unchanged: {unchanged}", call.status),
        refused.contains(&call.status) && sent == 0 && events == 0 && unchanged,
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

/// A captured group member begins a session and makes its pipe with the host; what it seals in it, its line
/// packet with it, is held back by the network, and a setup packet overtakes it. The host takes the setup
/// packet: it holds every line of its group state and needs no line packet to know the permissions of the
/// sender (format 7.5, 9.13, C.3).
///
/// Requirement: R-061
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_takes_a_setup_packet_that_overtakes_the_line_packet() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_model.rs::a_host_takes_a_setup_packet_that_overtakes_the_line_packet";
    const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let of_the_sender = Participant::Captured(sender.position);
        captured.command(&mut world, &sender, "start_session", [])?;
        let held = deliver_holding(&mut world, |envelope| {
            envelope.from == of_the_sender && message_kind(&envelope.bytes) == Some(PACKET)
        })?;
        let paired = holds_pipe_with(&mut world, &captured, &sender, &group.host.reference)?;
        step(
            &world,
            TEST,
            "format 7.2, 9.13",
            "a group member that begins a session makes its pipe with the host and sends it its line packet, which is \
             held back",
            &format!("pipe {paired}, packets held back {}", held.len()),
            paired && !held.is_empty(),
        )?;
        let mark = world.mark();
        let taken = setup_taken(&mut world, &captured, &sender, &group.host, FIRST_TRANSFER)?;
        let observed =
            format!("taken {taken}; events: {}", { event_kinds(&world, Participant::Device(group.host.device), mark) });
        let expected = "the host takes the setup packet of a group member whose line permits it, though no line packet \
                        of that session has come: CPB_EVENT_TRANSFER_OPENED";
        let claim = required(TEST, &["R-061"], "format 7.5, 9.13, C.3", expected);
        if record(&world, claim, &observed, taken)? == Outcome::Failed {
            failed.push(format!("R-061 {suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
