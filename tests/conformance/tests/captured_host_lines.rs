// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Group states that a captured host brings to a core device in a `HostLine` or in a group state
//! update packet (format 7.4, 9.7). Two owner key updates behind, a group member is given each of
//! them with one check failing: it stays in the epoch it held, though the owner key updates before
//! the failing part are valid. A bootstrapped device and a host are given a `HostLine` that names
//! them, from anyone, and take it, but not one that names the device as host (format C.3).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, bootstrap_with_captured_code, bytes_of, captured_host_group,
    captured_host_with_members, flip, join, owner_held_group, sealed, supported_suites, took_step,
};
use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, approve_held_devices, bootstrap_with_host_code, event_kinds, new_device,
    next_group_state, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{Change, FormerHost, approve, group_closure, move_host_to_captured};
use cpb_conformance::observe::required;
use cpb_conformance::states::{
    discard_claim, discards, discards_naming, discards_naming_one_of, only_waits_for_owner_key_updates, snapshot,
};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_core_state, cpb_event_kind, cpb_role, cpb_status, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x0048_4f53_544c_494e;
/// The transport address of whoever brings a `HostLine`: it is of no device of the group.
const ANYONE_ADDRESS: &[u8] = b"anyone";
/// How many owner key updates the member misses: the second link is the one a test breaks.
const MISSED_UPDATES: u16 = 2;
/// The line of the one group member, beside the host's line 0.
const LINE_OF_THE_MEMBER: i128 = 1;
/// The lines of that group: the first index it does not have.
const LINES_OF_THE_GROUP: i128 = 2;
/// In a group of three lines, the index of the new host and that of the last line. The path of the last
/// line is one hash, which leads from there to the root of the group; in a group of two lines the same
/// hash would lead there from the index of the new host.
const LINE_OF_THE_NEW_HOST: i128 = 1;
/// See `LINE_OF_THE_NEW_HOST`.
const LAST_OF_THREE_LINES: i128 = 2;

/// How a captured host is asked for a message with one failing part: the part, the changes to the
/// honest message, and the members of the command beside them.
struct Fault {
    /// What fails, and the check of format 7.4 it fails.
    what: &'static str,
    changes: Value,
    /// A member of the command that puts another line or another proof in place of the receiver's.
    in_place: Option<(&'static str, Value)>,
    /// The checks one of which the log names (api.md A.5); empty where the text does not say which.
    named: &'static [cpb_check],
}

impl Fault {
    fn changing(what: &'static str, changes: Value) -> Self {
        Self { what, changes, in_place: None, named: &[] }
    }

    fn placing(what: &'static str, name: &'static str, device: &[u8]) -> Self {
        Self { what, changes: json::object([]), in_place: Some((name, json::hex(device))), named: &[] }
    }

    fn naming(self, named: &'static [cpb_check]) -> Self {
        Self { named, ..self }
    }
}

fn number(value: i128) -> Value {
    Value::Number(value)
}

fn broken_signature() -> Value {
    json::object([("owner_signature", flip())])
}

/// An inclusion proof of a group of two lines whose one hash is changed.
fn broken_path() -> Value {
    json::object([("path", Value::Array(vec![flip()]))])
}

/// The messages that fail one of the checks 1, 2, 4 and 5 of format 7.4, everything before the
/// failing part being right. `own_line_changes` lays changes to a proven line where the message
/// keeps the receiver's own.
fn faults(behind: &mut Behind, own_line_changes: impl Fn(Value) -> Value) -> Result<Vec<Fault>, Failure> {
    let Behind { world, captured, member, host, .. } = behind;
    let (line, proof) = captured.proven_line(world, host, &member.reference)?;
    let line_of_the_member = json::object([("line", line), ("proof", proof)]);
    let mut outsider = member.reference.clone();
    if let Some(first) = outsider.first_mut() {
        *first ^= u8::MAX;
    }
    let links = |first: Value, second: Value| json::object([("owner_key_updates", Value::Array(vec![first, second]))]);
    let host_line = |proof: Value| json::object([("host_line", json::object([("proof", proof)]))]);
    let own_line = json::object([("proof", broken_path())]);
    let beyond_the_group = json::object([("proof", json::object([("line_index", number(LINES_OF_THE_GROUP))]))]);
    Ok(vec![
        Fault::changing("the first owner key update not signed (check 1)", links(broken_signature(), json::object([])))
            .naming(&[cpb_check::CPB_CHECK_SIGNATURE]),
        Fault::changing(
            "the second owner key update not signed, the first valid (check 1)",
            links(json::object([]), broken_signature()),
        )
        .naming(&[cpb_check::CPB_CHECK_SIGNATURE]),
        Fault::changing(
            "the group state not signed by the group owner (check 2)",
            json::object([("group_state", broken_signature())]),
        )
        .naming(&[cpb_check::CPB_CHECK_SIGNATURE]),
        Fault::changing(
            "the host's line at another index (check 4)",
            host_line(json::object([("line_index", number(LINE_OF_THE_MEMBER))])),
        ),
        Fault::changing("the host's line with a broken inclusion proof (check 4)", host_line(broken_path()))
            .naming(&[cpb_check::CPB_CHECK_INCLUSION_PROOF]),
        Fault::changing(
            "the line of the member, with its right proof, as the host's (check 4)",
            json::object([("host_line", line_of_the_member)]),
        ),
        Fault::changing(
            "the host's line with the proof of a group of one line (check 4)",
            host_line(json::object([("path", Value::Array(Vec::new()))])),
        )
        .naming(&[cpb_check::CPB_CHECK_INCLUSION_PROOF]),
        Fault::changing(
            "the receiver's line at an index that only a longer group has (check 5)",
            json::object([("own_line", Value::Array(vec![own_line_changes(beyond_the_group)]))]),
        ),
        Fault::changing(
            "the receiver's line with a broken inclusion proof (check 5)",
            json::object([("own_line", Value::Array(vec![own_line_changes(own_line)]))]),
        )
        .naming(&[cpb_check::CPB_CHECK_INCLUSION_PROOF]),
        Fault::placing(
            "the line of the host, with its proof, as the receiver's (check 5)",
            "own_line_of",
            &host.reference,
        ),
        Fault::placing("no line, and the proof that another key is absent (check 5)", "absent", &outsider)
            .naming(&[cpb_check::CPB_CHECK_ABSENCE_PROOF]),
    ])
}

/// A captured host two epochs ahead of a core group member that heard nothing of either owner key
/// update; the captured host sends no group state of its own accord.
struct Behind {
    world: World,
    captured: Captured,
    group: Group,
    host: CapturedDevice,
    member: Member,
    /// The owner key updates the member missed, in order.
    updates: Vec<Vec<u8>>,
    /// The snapshot of the member in the epoch it is in.
    held: cpb_core_state,
}

fn member_two_epochs_behind(test: &str, suite: cpb_cipher_suite) -> Result<Behind, Failure> {
    const ONE_MEMBER: usize = 1;
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, host) = captured_host_with_members(&mut world, test, &captured, suite, ONE_MEMBER)?;
    let member = group.members.first().cloned().ok_or("the group has no member")?;
    for switch in ["send_updates", "send_host_lines"] {
        captured.set(&mut world, &host, switch, Value::Bool(false))?;
    }
    let held = state_of(&mut world, member.device)?;
    let participant = Participant::Device(member.device);
    world.isolated.push(participant);
    for _ in 0..MISSED_UPDATES {
        update_owner_key(&mut world, test, &group)?;
    }
    let updates = captured.updates_kept_by(&mut world, &host)?;
    next_group_state(&mut world, test, &group)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let state = captured.command(&mut world, &host, "state", [])?;
    let epoch = i128::from(held.epoch.saturating_add(MISSED_UPDATES));
    step(
        &world,
        test,
        "format 6.5, 11.3, 11.4",
        "the group owner updates the owner key twice on the host and approves a group state of the epoch reached",
        &state.to_text(),
        state.get("epoch").and_then(Value::as_number) == Some(epoch),
    )?;
    Ok(Behind { world, captured, group, host, member, updates, held })
}

/// Checks that the member moved over both links to the group state of the captured host and stays a
/// group member, which it does only when nothing given before changed what it holds.
fn moved_forward(
    test: &str,
    behind: &mut Behind,
    section: &str,
    mark: usize,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let after = state_of(&mut behind.world, behind.member.device)?;
    let participant = Participant::Device(behind.member.device);
    let claim = Claim {
        test,
        requirements: &["R-027", "R-028"],
        section,
        expected: "a group member two epochs behind takes the honest message, reads its owner key updates link by \
                   link and moves two epochs forward, to the group state in it: CPB_EVENT_GROUP_STATE_ACCEPTED, and \
                   it stays a group member",
        strength: Strength::Required,
    };
    let observed = format!(
        "epoch {} then {}; role {:?}; events: {}",
        behind.held.epoch,
        after.epoch,
        after.role,
        event_kinds(&behind.world, participant, mark)
    );
    let held = after.epoch == behind.held.epoch.saturating_add(MISSED_UPDATES)
        && after.role == cpb_role::CPB_ROLE_MEMBER
        && reported(&behind.world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
    if record(&behind.world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    Ok(())
}

/// A `HostLine` with two owner key updates fails one check at a time: a link, the first or the one
/// after it; the owner signature of the group state; the host's line; the receiver's own line, or
/// the proof in its place; and without the links, the owner signature again, since the group state
/// is of an epoch the receiver has not reached. The group member discards each whole: its epoch,
/// its owner key, its records and its session stay, though links before the failing part are valid.
/// The honest one then brings it both epochs forward (format 7.4).
///
/// Requirement: R-027
/// Requirement: R-028
/// Requirement: R-030
/// Requirement: R-031
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_line_that_fails_a_check_moves_the_member_nowhere() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_host_lines.rs::a_host_line_that_fails_a_check_moves_the_member_nowhere";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut behind = member_two_epochs_behind(TEST, suite)?;
        let mut cases: Vec<(&str, &[cpb_check], Vec<u8>)> = Vec::new();
        for fault in faults(&mut behind, |line| line)? {
            let mut fields = vec![("changes", fault.changes), ("carry_updates", Value::Bool(true))];
            fields.extend(fault.in_place);
            cases.push((fault.what, fault.named, host_line(&mut behind, fields)?));
        }
        let unlinked = vec![("changes", json::object([])), ("carry_updates", Value::Bool(false))];
        cases.push((
            "a group state of a later epoch without the owner key updates to it (check 2)",
            &[cpb_check::CPB_CHECK_SIGNATURE, cpb_check::CPB_CHECK_EPOCH],
            host_line(&mut behind, unlinked)?,
        ));
        for (what, named, bytes) in cases {
            let expected = format!(
                "a group member two epochs behind discards a HostLine with {what} and stays in its epoch: \
                 CPB_STATUS_DISCARDED, nothing sent, stored or reported"
            );
            let claim = discard_claim(TEST, &["R-027", "R-028", "R-030", "R-031"], "format 7.4", &expected);
            let device = behind.member.device;
            if !discards_naming_one_of(&mut behind.world, claim, device, ANYONE_ADDRESS, bytes, named)? {
                failed.push(format!("{suite:?}: a HostLine with {what} was not discarded whole"));
            }
        }
        let honest = host_line(&mut behind, vec![("changes", json::object([])), ("carry_updates", Value::Bool(true))])?;
        let mark = behind.world.mark();
        behind.world.inject(Participant::Device(behind.member.device), ANYONE_ADDRESS, honest)?;
        moved_forward(TEST, &mut behind, "format 7.4", mark, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A `HostLine` of the captured host for the member it left behind.
fn host_line(behind: &mut Behind, fields: Vec<(&str, Value)>) -> Result<Vec<u8>, Failure> {
    let mut request = vec![("peer", json::hex(&behind.member.reference))];
    request.extend(fields);
    let result = behind.captured.command(&mut behind.world, &behind.host, "host_line", request)?;
    Ok(bytes_of(&result, "bytes")?)
}

/// The group member two epochs behind begins a session, exchanges announcements with the captured host
/// and asks it for its group state, which the captured host does not give.
fn asks_the_host(test: &str, behind: &mut Behind) -> Result<(), Failure> {
    let mark = behind.world.mark();
    let call = behind.world.start_session(behind.member.device)?;
    step_ok(&behind.world, test, "api.md 3.1, 4.3", call)?;
    settle_network(&mut behind.world, test)?;
    step(
        &behind.world,
        test,
        "format 9.6, 9.11, 13.3",
        "a group member of an earlier epoch asks the host, whose certificate packet names a later one, for its \
         group state with a state request packet",
        &cpb_conformance::captured::steps_since(&behind.world, &behind.host, mark),
        took_step(&behind.world, &behind.host, mark, "state_request_taken"),
    )
}

/// The group member two epochs behind begins a session, in which it holds a pipe with the captured
/// host in its own epoch. A group state update packet under the key of that pipe, which opens and
/// reads to its end, fails one of the checks 1, 2, 4 and 5 of a `HostLine`: the group member discards
/// the whole packet, and stays in its epoch. The honest packet brings it both epochs forward
/// (format 9.7).
///
/// Requirement: R-054
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_update_packet_that_fails_a_check_moves_the_member_nowhere() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_host_lines.rs::an_update_packet_that_fails_a_check_moves_the_member_nowhere";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut behind = member_two_epochs_behind(TEST, suite)?;
        asks_the_host(TEST, &mut behind)?;
        for fault in faults(&mut behind, |line| json::object([("line", line)]))? {
            let mut fields = vec![("changes", fault.changes)];
            fields.extend(fault.in_place);
            let packet = update_packet(&mut behind, fields)?;
            let expected = format!(
                "a group member two epochs behind discards a group state update packet of its host with {}, and \
                 stays in its epoch: CPB_STATUS_DISCARDED, nothing sent, stored or reported",
                fault.what
            );
            let claim = discard_claim(TEST, &["R-054"], "format 9.7, 7.4", &expected);
            let device = behind.member.device;
            if !discards_naming_one_of(&mut behind.world, claim, device, &behind.host.address, packet, fault.named)? {
                failed.push(format!("R-054 {suite:?}: an update packet with {} was not discarded whole", fault.what));
            }
        }
        let honest = update_packet(&mut behind, vec![("changes", json::object([]))])?;
        let mark = behind.world.mark();
        behind.world.inject(Participant::Device(behind.member.device), &behind.host.address, honest)?;
        moved_forward(TEST, &mut behind, "format 9.7", mark, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group state update packet the captured host seals to the member it left behind.
fn update_packet(behind: &mut Behind, fields: Vec<(&str, Value)>) -> Result<Vec<u8>, Failure> {
    let mut request = vec![
        ("peer", json::hex(&behind.member.reference)),
        ("held_number", number(i128::from(behind.held.group_state_number))),
    ];
    request.extend(fields);
    let (result, _) = behind.captured.quietly(&mut behind.world, &behind.host, "update_to", request)?;
    Ok(bytes_of(&result, "packet")?)
}

/// How a group member that waits for owner key updates gets them.
#[derive(Clone, Copy, Debug)]
enum Missing {
    /// The first of them on its own.
    OneUpdateAlone,
    /// Both in a `HostLine`, from anyone.
    InHostLine,
    /// Both in a group state update packet of the host.
    InUpdatePacket,
}

/// The host tells the group member two epochs behind that it lacks the owner key updates the member
/// needs. The member waits and asks this host for nothing in that session: it discards a certificate
/// packet of the later epoch without a state request packet, and the group closure of the later
/// epoch. It takes the missing updates in every way they come, the first of them alone too, and waits
/// no more (format 9.8, 9.11).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_waiting_member_asks_its_host_for_nothing_and_takes_the_missing_updates() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_host_lines.rs::a_waiting_member_asks_its_host_for_nothing_and_takes_the_missing_updates";
    let mut failed = Vec::new();
    for missing in [Missing::OneUpdateAlone, Missing::InHostLine, Missing::InUpdatePacket] {
        let mut behind = member_two_epochs_behind(TEST, life_cycle_suite())?;
        asks_the_host(TEST, &mut behind)?;
        waits_and_asks_for_nothing(TEST, &mut behind, &mut failed)?;
        let device = behind.member.device;
        let (from, bytes, links) = match missing {
            Missing::OneUpdateAlone => {
                let first = behind.updates.first().cloned().ok_or("the host sent no owner key update")?;
                (ANYONE_ADDRESS.to_vec(), first, 1)
            }
            Missing::InHostLine => {
                let fields = vec![("changes", json::object([])), ("carry_updates", Value::Bool(true))];
                (ANYONE_ADDRESS.to_vec(), host_line(&mut behind, fields)?, MISSED_UPDATES)
            }
            Missing::InUpdatePacket => {
                let packet = update_packet(&mut behind, vec![("changes", json::object([]))])?;
                (behind.host.address.clone(), packet, MISSED_UPDATES)
            }
        };
        let mark = behind.world.mark();
        behind.world.inject(Participant::Device(device), &from, bytes)?;
        let after = state_of(&mut behind.world, device)?;
        let expected = "a group member that waits for owner key updates takes them on their own, in a HostLine or in a \
                        group state update packet: it moves over each it is given and waits no more";
        let observed = format!(
            "{missing:?}: epoch {} then {}, role {:?}, waits {}; events: {}",
            behind.held.epoch,
            after.epoch,
            after.role,
            after.waits_for_owner_key_updates,
            event_kinds(&behind.world, Participant::Device(device), mark)
        );
        let held = after.epoch == behind.held.epoch.saturating_add(links)
            && after.role == cpb_role::CPB_ROLE_MEMBER
            && !after.waits_for_owner_key_updates;
        if record(&behind.world, required(TEST, &[], "format 9.8; api.md 3.3", expected), &observed, held)?
            == Outcome::Failed
        {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group member takes an update unavailable packet of its host, then discards a certificate packet
/// and a group closure of the later epoch, and sends nothing.
fn waits_and_asks_for_nothing(test: &str, behind: &mut Behind, failed: &mut Vec<String>) -> Result<(), Failure> {
    let (device, reference) = (behind.member.device, behind.member.reference.clone());
    let content = Content::honest("UpdateUnavailablePacketContent", json::object([]));
    let packet = sealed(&mut behind.world, &behind.captured, &behind.host, &reference, content)?;
    let before = snapshot(&mut behind.world, device)?;
    let mark = behind.world.mark();
    behind.world.inject(Participant::Device(device), &behind.host.address, packet)?;
    only_waits_for_owner_key_updates(&mut behind.world, test, (device, mark), &before, true)?;

    let request = [("peer", json::hex(&reference))];
    let (result, _) = behind.captured.quietly(&mut behind.world, &behind.host, "certificate_to", request)?;
    let expected = "a group member that waits for owner key updates discards its host's certificate packet of a later \
                    epoch and sends no state request packet: CPB_STATUS_DISCARDED, the log names \
                    CPB_CHECK_GROUP_STATE_NUMBER, nothing sent, stored or reported";
    let claim = discard_claim(test, &[], "format 9.6, 9.8, 9.11; api.md A.5", expected);
    let check = cpb_check::CPB_CHECK_GROUP_STATE_NUMBER;
    let certificate = bytes_of(&result, "packet")?;
    if !discards_naming(&mut behind.world, claim, device, &behind.host.address, certificate, check)? {
        failed.push("a certificate packet of a later epoch was not discarded with nothing sent".to_owned());
    }
    let closure = group_closure(&mut behind.world, test, &behind.group)?;
    let expected = "a group member that waits for owner key updates discards the group closure of a later epoch: \
                    CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(test, &[], "format 6.6, 9.8", expected);
    if !discards(&mut behind.world, claim, device, ANYONE_ADDRESS, closure)? {
        failed.push("the group closure of a later epoch was not discarded".to_owned());
    }
    Ok(())
}

/// Gives `device` the honest `HostLine` of `host` for it, from anyone; then the host begins a session,
/// in which the two exchange packets whatever went before, since a state request packet needs a pipe
/// with the host of the new group state. Gives the mark from before the message and the status of
/// the call.
fn bring(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    device: usize,
) -> Result<(usize, cpb_status), Failure> {
    let reference = world.key_reference_of(device)?;
    let request =
        [("peer", json::hex(&reference)), ("changes", json::object([])), ("carry_updates", Value::Bool(true))];
    let bytes = bytes_of(&captured.command(world, host, "host_line", request)?, "bytes")?;
    let mark = world.mark();
    let call = world.inject(Participant::Device(device), ANYONE_ADDRESS, bytes)?;
    settle_network(world, test)?;
    captured.command(world, host, "start_session", [])?;
    settle_network(world, test)?;
    Ok((mark, call.status))
}

/// What a device that takes a `HostLine` naming it shows: the group state and the epoch of the
/// captured host, the role of a group member, and `CPB_EVENT_GROUP_STATE_ACCEPTED`; and the captured
/// host took the state request packet it then sends.
fn became_member(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    device: usize,
    mark: usize,
) -> Result<(String, bool), Failure> {
    let hosted = captured.command(world, host, "state", [])?;
    let after = state_of(world, device)?;
    let participant = Participant::Device(device);
    let asked = took_step(world, host, mark, "state_request_taken");
    let same = hosted.get("epoch").and_then(Value::as_number) == Some(i128::from(after.epoch))
        && hosted.get("group_state_number").and_then(Value::as_number) == Some(i128::from(after.group_state_number));
    let observed = format!(
        "role {:?}; epoch {}, group state {} (host: {}); state request taken: {asked}; events: {}",
        after.role,
        after.epoch,
        after.group_state_number,
        hosted.to_text(),
        event_kinds(world, participant, mark)
    );
    let held = after.role == cpb_role::CPB_ROLE_MEMBER
        && same
        && asked
        && reported(world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
    Ok((observed, held))
}

/// A bootstrapped device that the group owner admits while the network carries nothing to it, once in
/// the epoch it bootstrapped in and once with an owner key update and a further group state after the
/// admission, takes the
/// group state that names it from a `HostLine` anyone brings: it moves into the epoch reached, becomes
/// a group member and asks the host for the group state with a state request packet (format 7.4,
/// 9.11, C.3).
///
/// Requirement: T-025
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrapped_device_takes_a_host_line_that_names_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_host_lines.rs::a_bootstrapped_device_takes_a_host_line_that_names_it";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for later_epoch in [false, true] {
            let mut world = World::new(SEED);
            let captured = Captured::attach(&mut world)?;
            let (mut group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
            let device = new_device(&mut world, TEST, "new device", suite)?;
            bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, b"new device")?;
            let participant = Participant::Device(device);
            world.isolated.push(participant);
            approve_held_devices(&mut world, TEST, &mut group)?;
            if later_epoch {
                update_owner_key(&mut world, TEST, &group)?;
                next_group_state(&mut world, TEST, &group)?;
            }
            world.isolated.retain(|isolated| *isolated != participant);
            let before = state_of(&mut world, device)?;
            let (mark, status) = bring(&mut world, TEST, &captured, &host, device)?;
            let after = state_of(&mut world, device)?;
            let claim = Claim {
                test: TEST,
                requirements: &["T-025"],
                section: "format C.3, 7.4, 9.11",
                expected: "a bootstrapped device takes a HostLine whose own_line names it: it moves into the epoch \
                           reached, in a new session if that is a later one, holds the group state as a group member, \
                           reports CPB_EVENT_GROUP_STATE_ACCEPTED and sends the host a state request packet",
                strength: Strength::Required,
            };
            let (observed, held) = became_member(&mut world, &captured, &host, device, mark)?;
            let new_session = after.boot_count > before.boot_count;
            let observed = format!(
                "{status:?}; epoch {} before; boot count {} then {}; {observed}",
                before.epoch, before.boot_count, after.boot_count
            );
            let held = held && new_session == later_epoch && (after.epoch > before.epoch) == later_epoch;
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(format!("T-025 {suite:?}, later epoch {later_epoch}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner moves the host to a captured group member while the host is out of reach. Anyone
/// brings the former host the `HostLine` of the new one: it stops being the host at once, reports
/// `CPB_EVENT_HOST_LOST`, and is a group member of that group state if it has a line in it; without
/// one it stops as removed (format 7.4, 11.6, C.3).
///
/// Requirement: T-027
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_takes_a_host_line_that_names_another_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_host_lines.rs::a_host_takes_a_host_line_that_names_another_host";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for removed in [false, true] {
            let mut world = World::new(SEED);
            let captured = Captured::attach(&mut world)?;
            let (mut group, _) = owner_held_group(&mut world, TEST, &captured, suite)?;
            let new_host = join(&mut world, TEST, &captured, &mut group, "new host")?;
            let former = group.host.device;
            let participant = Participant::Device(former);
            world.isolated.push(participant);
            let place = if removed { FormerHost::Removed } else { FormerHost::Stays };
            move_host_to_captured(&mut world, TEST, &mut group, &new_host, place)?;
            world.isolated.retain(|isolated| *isolated != participant);
            let (mark, status) = bring(&mut world, TEST, &captured, &new_host, former)?;
            let after = state_of(&mut world, former)?;
            let lost = reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_HOST_LOST);
            let claim = Claim {
                test: TEST,
                requirements: &["T-027"],
                section: "format C.3, 7.4, 11.6",
                expected: "a host that takes a HostLine naming another host stops being the host at once and reports \
                           CPB_EVENT_HOST_LOST: it is a group member of that group state if own_line names it, and \
                           otherwise stops with CPB_STOP_REMOVED",
                strength: Strength::Required,
            };
            let events = event_kinds(&world, participant, mark);
            let (observed, held) = if removed {
                (
                    format!("role {:?}, stop reason {:?}; events: {events}", after.role, after.stop_reason),
                    after.role == cpb_role::CPB_ROLE_STOPPED && after.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED,
                )
            } else {
                became_member(&mut world, &captured, &new_host, former, mark)?
            };
            let observed = format!("{status:?}; {observed}");
            if record(&world, claim, &observed, held && lost)? == Outcome::Failed {
                failed.push(format!("T-027 {suite:?}, removed {removed}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner moves the host to the second of three lines while the former host is out of reach. Anyone
/// brings the former host the `HostLine` of the new one with the third line, that of another group member, in
/// place of the new host's: with its right proof; with that proof under the index of the new host, which
/// leads to the root of the group state in a group of two lines and in none of three; and with the proof of
/// the new host. The former host discards each and stays the host of its group state; the honest
/// `HostLine` it takes (format 6.2, 7.4, check 4).
///
/// Requirement: R-030
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_right_proof_of_another_line_names_no_host() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_host_lines.rs::a_right_proof_of_another_line_names_no_host";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, _) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let new_host = join(&mut world, TEST, &captured, &mut group, "new host")?;
        let third = join(&mut world, TEST, &captured, &mut group, "third")?;
        let (former, reference) = (group.host.device, group.host.reference.clone());
        // The line of a host permits nothing: without permissions the third line differs from it in its key alone.
        let silent = [&group.host.reference, &new_host.reference].map(|receiver| Change::Permission {
            sender: &third.reference,
            receiver,
            allowed: false,
        });
        approve(&mut world, TEST, &group, &silent)?;
        world.isolated.push(Participant::Device(former));
        move_host_to_captured(&mut world, TEST, &mut group, &new_host, FormerHost::Stays)?;
        world.isolated.retain(|isolated| *isolated != Participant::Device(former));
        let (_, proof_of_the_host) = captured.proven_line(&mut world, &new_host, &new_host.reference)?;
        let (line, proof) = captured.proven_line(&mut world, &new_host, &third.reference)?;
        let index_of = |of: &Value| of.get("line_index").and_then(Value::as_number);
        let indexes = (index_of(&proof_of_the_host), index_of(&proof));
        if indexes != (Some(LINE_OF_THE_NEW_HOST), Some(LAST_OF_THREE_LINES)) {
            return Err(Failure::from(format!("{TEST}: the lines of the new host and the third are at {indexes:?}")));
        }
        let path = proof.get("path").cloned().ok_or("the proof has no path")?;
        let moved = json::object([("line_index", number(LINE_OF_THE_NEW_HOST)), ("path", path)]);
        let cases: [(&str, Value, &[cpb_check]); 3] = [
            ("its right proof", proof, &[]),
            ("its path under the index of the host", moved, &[cpb_check::CPB_CHECK_INCLUSION_PROOF]),
            ("the proof of the host's line", proof_of_the_host, &[cpb_check::CPB_CHECK_INCLUSION_PROOF]),
        ];
        for (what, proof, named) in cases {
            let changes = json::object([("host_line", json::object([("line", line.clone()), ("proof", proof)]))]);
            let request = [("peer", json::hex(&reference)), ("changes", changes), ("carry_updates", Value::Bool(true))];
            let (result, _) = captured.quietly(&mut world, &new_host, "host_line", request)?;
            let expected = format!(
                "a device discards a HostLine that gives the line of a group member that is not the host as \
                 host_line, with {what}: CPB_STATUS_DISCARDED, nothing sent, stored or reported"
            );
            let claim = discard_claim(TEST, &["R-030"], "format 6.2, 7.4", &expected);
            let bytes = bytes_of(&result, "bytes")?;
            if !discards_naming_one_of(&mut world, claim, former, ANYONE_ADDRESS, bytes, named)? {
                failed.push(format!("R-030 {suite:?}: the line of another group member with {what} was not discarded"));
            }
        }
        let (mark, status) = bring(&mut world, TEST, &captured, &new_host, former)?;
        let (observed, held) = became_member(&mut world, &captured, &new_host, former, mark)?;
        let claim = Claim {
            test: TEST,
            requirements: &["R-030"],
            section: "format 7.4, 11.6",
            expected: "the former host takes the honest HostLine after them and is a group member of its group state",
            strength: Strength::Required,
        };
        let observed = format!("{status:?}; {observed}");
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("R-030 {suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner approves a later group state that names the same host. Anyone brings the host the
/// `HostLine` of it with the host's own line in it, right in every part: the host discards it, since
/// it takes such a group state only by an approval on it (format 11.3), and stays the host. A group
/// member takes the `HostLine` made in the same way for itself (format 7.4).
///
/// Requirement: R-032
/// Requirement: T-027
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_takes_no_host_line_that_names_it_as_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_host_lines.rs::a_host_takes_no_host_line_that_names_it_as_host";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let host = group.host.device;
        let bearer = captured.add(&mut world, "bearer", suite)?;
        let held = state_of(&mut world, host)?.group_state_number;
        let later = held.saturating_add(1);
        let state = captured.full_group_state(&mut world, &owner, &[&group.host, &member], later)?;
        let to_the_host = captured.host_line_of(&mut world, &bearer, &state, &group.host.reference, &[])?;
        let to_the_member = captured.host_line_of(&mut world, &bearer, &state, &member.reference, &[])?;
        let expected = "the host discards a HostLine of a later group state, approved by the group owner and with \
                        right proofs, that names it as host and gives its own line: CPB_STATUS_DISCARDED, nothing \
                        sent, stored or reported";
        let claim = discard_claim(TEST, &["R-032", "T-027"], "format 7.4, C.3", expected);
        if !discards(&mut world, claim, host, ANYONE_ADDRESS, to_the_host)? {
            failed.push(format!("R-032 {suite:?}: the host took a HostLine that names it as host"));
        }
        world.inject(Participant::Device(member.device), ANYONE_ADDRESS, to_the_member)?;
        let taken = state_of(&mut world, member.device)?;
        let hosted = state_of(&mut world, host)?;
        let claim = Claim {
            test: TEST,
            requirements: &["R-032", "T-027"],
            section: "format 7.4, C.3",
            expected: "a group member takes that group state from the HostLine made in the same way for itself, while \
                       the host stays the host of the group state it holds",
            strength: Strength::Required,
        };
        let observed = format!(
            "group state {later}: the host holds {}, role {:?}; the member holds {}, role {:?}",
            hosted.group_state_number, hosted.role, taken.group_state_number, taken.role
        );
        let kept = hosted.group_state_number == held
            && hosted.role == cpb_role::CPB_ROLE_HOST
            && taken.group_state_number == later
            && taken.role == cpb_role::CPB_ROLE_MEMBER;
        if record(&world, claim, &observed, kept)? == Outcome::Failed {
            failed.push(format!("R-032 {suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
