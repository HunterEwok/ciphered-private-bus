// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a device does with another group state than the one it holds under the same epoch and number, signed with
//! the owner key of the epoch (goal 2; format 6.1, 7.4, 9.7; api.md 5.3): it keeps what it holds, tells its
//! application once, and goes on. The owner keys stand in a key store of the captured devices, which signs two
//! group states with one number as no honest group owner does.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, OwnerKeys, bootstrap_with_captured_code, bytes_of, flip,
    owner_held_group_of_a_captured_host, owner_held_group_with_a_member, supported_suites,
};
use cpb_conformance::catalog::restart;
use cpb_conformance::group::{
    GROUP_NAME, Group, HOST_NAME, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code,
    event_kinds, new_device, new_device_with, next_group_state, reported, settle_network, state_of, step,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::life_cycle_suite;
use cpb_conformance::manage::last_group_copy;
use cpb_conformance::runs::{FIRST_DATA_PACKET, member_at, open_run_transfer, send_run_packet, transfers_taken};
use cpb_conformance::states::{
    ConflictingState, DeviceState, discard_claim, discards_naming, done_in_place_of_a_discard, expect_state,
    reports_conflicting_group_state, takes_nothing,
};
use cpb_conformance::{Failure, fail_if_any};
use cpb_simulator::device::DeviceConfig;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x434f_4e46_4c49_4354;
/// The name the group member proposes and the group owner admits it under.
const MEMBER_NAME: &[u8] = b"member";
/// The name of a second group member.
const SECOND_NAME: &[u8] = b"second";
/// The name another group state gives the host.
const ANOTHER_HOST_NAME: &[u8] = b"another host name";
/// The data packets of a transfer that a conflicting group state comes into the middle of.
const TRANSFER_LENGTH: u32 = 2;
/// Room for few events and messages, so that a test can fill it.
const FEW_OUTPUTS: u32 = 32;
/// More data packets than the events of which fit in it.
const PACKETS_TO_FILL_IT: u32 = 48;
/// The sections of the rules for the two messages.
const OF_HOST_LINE: &str = "goal 2; format 6.1, 7.4; api.md 5.3, A.2, A.5";
const OF_UPDATE_PACKET: &str = "goal 2; format 6.1, 7.4, 9.7; api.md 5.3, A.2, A.5";

/// A group whose owner keys stand in a key store, with a captured device outside it that brings messages.
struct Scene {
    test: &'static str,
    world: World,
    captured: Captured,
    group: Group,
    owner: OwnerKeys,
    member: Member,
    bearer: CapturedDevice,
    failed: Vec<String>,
}

/// One message of a scene: what it is in the words of the text, the device it is for, and what the device tells.
struct Given<'a> {
    what: &'a str,
    receiver: &'a Member,
    bytes: Vec<u8>,
    is_first: bool,
    names: Option<(&'a [u8], &'a [u8])>,
}

impl Scene {
    /// A core host with one core group member.
    fn new(test: &'static str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner, member) = owner_held_group_with_a_member(&mut world, test, &captured, suite)?;
        let bearer = captured.add(&mut world, "bearer", suite)?;
        Ok(Self { test, world, captured, group, owner, member, bearer, failed: Vec::new() })
    }

    /// The number of the group state `device` holds.
    fn number_held_by(&mut self, device: usize) -> Result<u32, Failure> {
        Ok(state_of(&mut self.world, device)?.group_state_number)
    }

    /// The host under another name than the one the group owner approved.
    fn renamed_host(&self) -> Member {
        Member { name: ANOTHER_HOST_NAME.to_vec(), ..self.group.host.clone() }
    }

    /// The `HostLine` for `receiver` of a group state with `lines`, the first as host, under `number`.
    fn host_line(&mut self, receiver: &Member, lines: &[&Member], number: u32) -> Result<Vec<u8>, Failure> {
        let full = self.captured.full_group_state(&mut self.world, &self.owner, lines, number)?;
        self.captured.host_line_of(&mut self.world, &self.bearer, &full, &receiver.reference, &[])
    }

    /// As `host_line`, of a group state changed by `changes` after its signature.
    fn changed_host_line(
        &mut self,
        receiver: &Member,
        lines: &[&Member],
        number: u32,
        changes: Value,
    ) -> Result<Vec<u8>, Failure> {
        self.captured.owner_signed(&mut self.world, &self.owner, number)?;
        let fields = vec![("full_changes", changes)];
        let full = self.captured.full_group_state_with(&self.owner, lines, number, fields)?;
        self.captured.host_line_of(&mut self.world, &self.bearer, &full, &receiver.reference, &[])
    }

    /// Another group state for `receiver` under the number it holds, right in all but the name of the host.
    fn conflicting_line(&mut self, receiver: &Member) -> Result<Vec<u8>, Failure> {
        let number = self.number_held_by(receiver.device)?;
        let renamed = self.renamed_host();
        let member = self.member.clone();
        self.host_line(receiver, &[&renamed, &member], number)
    }

    /// Gives a device a `HostLine` with another group state under the number it holds, from the address of the
    /// bearer, and notes in `failed` if it did not report it as the text says.
    fn reports(&mut self, given: Given<'_>) -> Result<(), Failure> {
        let from_address = self.bearer.address.clone();
        let failed = reports(&mut self.world, self.test, (OF_HOST_LINE, &["F-048", "R-029"]), &from_address, given)?;
        self.failed.extend(failed);
        Ok(())
    }
}

/// Gives a device a message with another group state under the number it holds; gives what failed.
fn reports(
    world: &mut World,
    test: &str,
    (section, requirements): (&str, &[&str]),
    from_address: &[u8],
    given: Given<'_>,
) -> Result<Option<String>, Failure> {
    let Given { what, receiver, bytes, is_first, names } = given;
    let told = if is_first {
        "the device reports CPB_EVENT_CONFLICTING_GROUP_STATE with the group state it holds, and nothing else"
    } else {
        "the device, which has reported a conflict with the group state it holds, reports nothing"
    };
    let expected = format!(
        "a device discards {what}, whose owner signature is right and which is another group state under the epoch \
         and number of the one it holds: CPB_STATUS_DISCARDED, the log names CPB_CHECK_CONFLICTING_GROUP_STATE, \
         nothing sent or stored; {told}"
    );
    let claim = discard_claim(test, requirements, section, &expected);
    let message = ConflictingState { from_address, bytes, is_first, names };
    let found = reports_conflicting_group_state(world, claim, receiver.device, message)?;
    Ok(found.map(|found| format!("{what}, first since the start or the last group state taken: {is_first}: {found}")))
}

/// A group member tells its application of another group state under the number it holds the first time one comes
/// and not again, whichever comes; after a restart it tells it once more, and after it has taken the next group
/// state it tells it of another one under that number. The group state it holds stays until it takes the next one.
///
/// Requirement: F-048
/// Requirement: R-029
/// Requirement: T-026
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_reports_another_group_state_once_until_a_restart_or_the_next() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/conflicting_group_states.rs::a_member_reports_another_group_state_once_until_a_restart_or_the_next";
    let mut scene = Scene::new(TEST, life_cycle_suite())?;
    let member = scene.member.clone();
    let names = Some((MEMBER_NAME, GROUP_NAME));
    let bytes = scene.conflicting_line(&member)?;
    scene.reports(Given { what: "a HostLine", receiver: &member, bytes: bytes.clone(), is_first: true, names })?;
    scene.reports(Given { what: "the same HostLine", receiver: &member, bytes, is_first: false, names })?;
    let bytes = scene.conflicting_line(&member)?;
    let what = "a HostLine with a third group state";
    scene.reports(Given { what, receiver: &member, bytes: bytes.clone(), is_first: false, names })?;

    restart(&mut scene.world, TEST, member.device)?;
    // api.md A.3 names no record of the display name of the group, so the report may lack it here.
    let what = "after a restart, a HostLine";
    scene.reports(Given { what, receiver: &member, bytes: bytes.clone(), is_first: true, names: None })?;
    let what = "after a restart, the same HostLine";
    scene.reports(Given { what, receiver: &member, bytes, is_first: false, names: None })?;

    let next = scene.number_held_by(member.device)?.saturating_add(1);
    let renamed = scene.renamed_host();
    let line = scene.host_line(&member, &[&renamed, &member], next)?;
    let mark = scene.world.mark();
    let participant = Participant::Device(member.device);
    scene.world.inject(participant, &scene.bearer.address, line)?;
    step(
        &scene.world,
        TEST,
        "format 7.4",
        "the group member takes a group state under the next number: CPB_EVENT_GROUP_STATE_ACCEPTED",
        &event_kinds(&scene.world, participant, mark),
        reported(&scene.world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
    )?;
    let host = scene.group.host.clone();
    let bytes = scene.host_line(&member, &[&host, &member], next)?;
    let what = "after the next group state, a HostLine";
    scene.reports(Given { what, receiver: &member, bytes: bytes.clone(), is_first: true, names: None })?;
    let what = "after the next group state, the same HostLine";
    scene.reports(Given { what, receiver: &member, bytes, is_first: false, names: None })?;
    fail_if_any(TEST, SEED, &scene.failed)
}

/// A group member reports another group state under the number it holds whatever the rest of the `HostLine`
/// holds: a proof that the member is absent, which does not remove it, the line of another host, or lines that
/// do not lead to the root of the group state. It reports nothing for a group state whose owner
/// signature is wrong, for one under an earlier number and for the very group state it holds.
///
/// Requirement: F-048
/// Requirement: R-029
/// Requirement: T-026
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_rest_of_a_host_line_does_not_matter_to_the_report() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/conflicting_group_states.rs::the_rest_of_a_host_line_does_not_matter_to_the_report";
    let mut scene = Scene::new(TEST, life_cycle_suite())?;
    let member = scene.member.clone();
    let host = scene.group.host.clone();
    let renamed = scene.renamed_host();
    let held = scene.number_held_by(member.device)?;
    let absent = scene.host_line(&member, &[&renamed], held)?;
    let other_host = scene.host_line(&member, &[&member, &host], held)?;
    let line_change = json::object([("display_name_hash", flip())]);
    let lines_changed = json::object([("lines", Value::Array(vec![line_change, json::object([])]))]);
    let unproven = scene.changed_host_line(&member, &[&renamed, &member], held, lines_changed)?;
    for (what, bytes) in [
        ("a HostLine that shows the member absent", absent),
        ("a HostLine that names another host", other_host),
        ("a HostLine whose lines do not lead to its root", unproven),
    ] {
        scene.reports(Given { what, receiver: &member, bytes, is_first: true, names: None })?;
        restart(&mut scene.world, TEST, member.device)?;
        expect_state(&mut scene.world, TEST, member.device, DeviceState::Member)?;
    }

    let signature = json::object([("group_state", json::object([("owner_signature", flip())]))]);
    let unsigned = scene.changed_host_line(&member, &[&renamed, &member], held, signature)?;
    let expected = "a group member discards a HostLine with another group state under the number it holds whose owner \
                    signature does not verify: CPB_STATUS_DISCARDED, the log names CPB_CHECK_SIGNATURE, nothing sent, \
                    stored or reported";
    let claim = discard_claim(TEST, &["F-048"], OF_HOST_LINE, expected);
    let (from, check) = (scene.bearer.address.clone(), cpb_check::CPB_CHECK_SIGNATURE);
    if !discards_naming(&mut scene.world, claim, member.device, &from, unsigned, check)? {
        scene.failed.push("a group state with a wrong owner signature was not discarded under it".to_owned());
    }
    let earlier = scene.host_line(&member, &[&renamed, &member], held.saturating_sub(1))?;
    let copy = last_group_copy(&scene.world, &scene.group)?;
    let same = scene.captured.host_line_of_copy(&mut scene.world, &scene.bearer, &copy, &member.reference)?;
    for (what, bytes) in [("another group state under an earlier number", earlier), ("the group state it holds", same)]
    {
        let expected = format!(
            "a group member takes nothing from a HostLine with {what}, and reports nothing: nothing sent or stored"
        );
        let claim = discard_claim(TEST, &["R-029"], OF_HOST_LINE, &expected);
        if !takes_nothing(&mut scene.world, claim, member.device, &from, bytes)? {
            scene.failed.push(format!("a HostLine with {what} changed something or was reported"));
        }
    }
    let bytes = scene.conflicting_line(&member)?;
    scene.reports(Given { what: "a HostLine", receiver: &member, bytes, is_first: true, names: None })?;
    fail_if_any(TEST, SEED, &scene.failed)
}

/// The host reports another group state under the number of the one it hosts, whether that one names it or
/// another device as host, and goes on as the host: the group owner approves the next group state on it.
///
/// Requirement: F-048
/// Requirement: T-027
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_reports_another_group_state_under_the_number_it_hosts() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/conflicting_group_states.rs::a_host_reports_another_group_state_under_the_number_it_hosts";
    let mut scene = Scene::new(TEST, life_cycle_suite())?;
    let member = scene.member.clone();
    let host = scene.group.host.clone();
    let renamed = scene.renamed_host();
    let held = scene.number_held_by(host.device)?;
    let names = Some((HOST_NAME, GROUP_NAME));
    let itself = scene.host_line(&host, &[&renamed, &member], held)?;
    let other = scene.host_line(&host, &[&member, &host], held)?;
    let absent = scene.host_line(&host, &[&member], held)?;
    let what = "a HostLine that names it as host";
    scene.reports(Given { what, receiver: &host, bytes: itself.clone(), is_first: true, names })?;
    let what = "a HostLine that names another host";
    scene.reports(Given { what, receiver: &host, bytes: other.clone(), is_first: false, names })?;
    for (what, bytes) in [
        ("after a restart, a HostLine that names another host", other),
        ("after a restart, a HostLine that shows it absent", absent),
        ("after a restart, a HostLine that names it as host", itself),
    ] {
        restart(&mut scene.world, TEST, host.device)?;
        scene.reports(Given { what, receiver: &host, bytes, is_first: true, names: None })?;
    }
    expect_state(&mut scene.world, TEST, host.device, DeviceState::Host)?;
    next_group_state(&mut scene.world, TEST, &scene.group)?;
    let bytes = scene.conflicting_line(&host)?;
    let what = "after the next group state, a HostLine";
    scene.reports(Given { what, receiver: &host, bytes, is_first: true, names })?;
    fail_if_any(TEST, SEED, &scene.failed)
}

/// A group whose host is a captured device that seals group states of a thief of the owner key.
struct CapturedHostScene {
    world: World,
    captured: Captured,
    group: Group,
    host: CapturedDevice,
    owner: OwnerKeys,
}

impl CapturedHostScene {
    fn new(test: &str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host, owner) = owner_held_group_of_a_captured_host(&mut world, test, &captured, suite)?;
        Ok(Self { world, captured, group, host, owner })
    }

    /// Bootstraps a core device, which then holds the group state the captured host gave it.
    fn bootstrap(&mut self, test: &str) -> Result<Member, Failure> {
        let device = new_device(&mut self.world, test, "member", self.group.suite)?;
        bootstrap_with_captured_code(&mut self.world, test, &self.captured, &self.host, device, MEMBER_NAME)?;
        let (key, reference) = (self.world.device_key(device)?, self.world.key_reference_of(device)?);
        Ok(Member { device, key, reference, line: 1, name: MEMBER_NAME.to_vec() })
    }

    /// A device outside the group with a key of its own, which a group state may name.
    fn outsider(&mut self, test: &str) -> Result<Member, Failure> {
        let device = new_device(&mut self.world, test, "outsider", self.group.suite)?;
        let (key, reference) = (self.world.device_key(device)?, self.world.key_reference_of(device)?);
        Ok(Member { device, key, reference, line: 0, name: ANOTHER_HOST_NAME.to_vec() })
    }

    /// Another group state with `lines`, the first as host, under the number `receiver` holds, in a group state
    /// update packet and in a `HostLine`. `changes` are made after the signature.
    fn messages(
        &mut self,
        receiver: &Member,
        lines: &[&Member],
        changes: Value,
    ) -> Result<(Vec<u8>, Vec<u8>), Failure> {
        let held = state_of(&mut self.world, receiver.device)?.group_state_number;
        self.captured.owner_signed(&mut self.world, &self.owner, held)?;
        let fields = vec![("full_changes", changes)];
        let full = self.captured.full_group_state_with(&self.owner, lines, held, fields)?;
        let request = [
            ("full_group_state", json::hex(&full)),
            ("peer", json::hex(&receiver.reference)),
            ("held_number", Value::Number(i128::from(held))),
        ];
        let (sealed, _) = self.captured.quietly(&mut self.world, &self.host, "update_of", request)?;
        let line = self.captured.host_line_of(&mut self.world, &self.host, &full, &receiver.reference, &[])?;
        Ok((bytes_of(&sealed, "packet")?, line))
    }

    /// As `reports`, with the rows of the message `given` is: a group state update packet if `is_packet`.
    fn reports(
        &mut self,
        test: &str,
        is_packet: bool,
        given: Given<'_>,
        failed: &mut Vec<String>,
    ) -> Result<(), Failure> {
        let rules: (&str, &[&str]) =
            if is_packet { (OF_UPDATE_PACKET, &["F-049"]) } else { (OF_HOST_LINE, &["F-048", "R-029"]) };
        let suite = self.group.suite;
        let found = reports(&mut self.world, test, rules, &self.host.address, given)?;
        failed.extend(found.map(|what| format!("{suite:?}: {what}")));
        Ok(())
    }
}

/// A group member reports another group state under the number it holds that comes in a group state update packet
/// of its host, whatever `group_name`, `own_line` and `own_absence` hold: names that do not match their hashes, a
/// proof that the member is absent. A `HostLine` and a packet with it share one report. A packet whose group state
/// names another host holds the line of that host and not of its sender: the member discards it before it compares
/// the group states, and reports nothing. If that host is the member itself, the packet has two lines with its key
/// and is malformed.
///
/// Requirement: F-048
/// Requirement: F-049
/// Requirement: R-014
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_reports_another_group_state_in_an_update_packet() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/conflicting_group_states.rs::a_member_reports_another_group_state_in_an_update_packet";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut scene = CapturedHostScene::new(TEST, suite)?;
        let member = scene.bootstrap(TEST)?;
        admit_held_devices(&mut scene.world, TEST, &mut scene.group)?;
        begin_member_sessions(&mut scene.world, TEST, &scene.group)?;
        let host = scene.group.host.clone();
        let renamed = Member { name: ANOTHER_HOST_NAME.to_vec(), ..host.clone() };
        let names = Some((MEMBER_NAME, GROUP_NAME));
        let (packet, line) = scene.messages(&member, &[&renamed, &member], json::object([]))?;
        let what = "a group state update packet";
        let given = Given { what, receiver: &member, bytes: packet, is_first: true, names };
        scene.reports(TEST, true, given, &mut failed)?;
        let what = "a HostLine after the packet";
        let given = Given { what, receiver: &member, bytes: line, is_first: false, names };
        scene.reports(TEST, false, given, &mut failed)?;

        let salt = json::object([("group_name", json::object([("salt", flip())]))]);
        let salted = json::object([("display_names", salt)]);
        let cases: [(&str, Vec<&Member>, Value); 2] = [
            ("a group state update packet that shows the member absent", vec![&renamed], json::object([])),
            ("a group state update packet with another salt of the group name", vec![&host, &member], salted),
        ];
        for (what, lines, changes) in cases {
            restart(&mut scene.world, TEST, member.device)?;
            let (packet, _) = scene.messages(&member, &lines, changes)?;
            let given = Given { what, receiver: &member, bytes: packet, is_first: true, names: None };
            scene.reports(TEST, true, given, &mut failed)?;
        }
        restart(&mut scene.world, TEST, member.device)?;
        let other = scene.outsider(TEST)?;
        let cases: [(&str, &[&Member], &str, cpb_check); 2] = [
            (
                "a third device as host, whose line is not that of the sender",
                &[&other, &member, &host],
                "F-049",
                cpb_check::CPB_CHECK_HOST,
            ),
            (
                "the member as host, whose line it holds twice",
                &[&member, &host],
                "R-014",
                cpb_check::CPB_CHECK_MALFORMED,
            ),
        ];
        for (names, lines, rule, check) in cases {
            let (packet, _) = scene.messages(&member, lines, json::object([]))?;
            let expected = format!(
                "a group member discards a group state update packet with another group state under the number it \
                 holds that names {names}: CPB_STATUS_DISCARDED, the log names {check:?}, nothing sent, stored or \
                 reported"
            );
            let rules = [rule];
            let claim = discard_claim(TEST, &rules, OF_UPDATE_PACKET, &expected);
            let message = (scene.host.address.as_slice(), packet);
            let found = done_in_place_of_a_discard(&mut scene.world, claim, member.device, message, check)?;
            failed.extend(found.map(|found| format!("{suite:?}: a packet that names {names}: {found}")));
        }
        expect_state(&mut scene.world, TEST, member.device, DeviceState::Member)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device that no group state has named yet holds the group state of its bootstrap packet, and reports another
/// one under its number, whether a group state update packet or a `HostLine` brings it first, and once for both.
///
/// Requirement: F-048
/// Requirement: F-049
/// Requirement: T-025
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrapped_device_reports_another_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/conflicting_group_states.rs::a_bootstrapped_device_reports_another_group_state";
    let mut failed = Vec::new();
    for packet_first in [true, false] {
        let mut scene = CapturedHostScene::new(TEST, life_cycle_suite())?;
        let device = scene.bootstrap(TEST)?;
        let renamed = Member { name: ANOTHER_HOST_NAME.to_vec(), ..scene.group.host.clone() };
        let (packet, line) = scene.messages(&device, &[&renamed, &device], json::object([]))?;
        let mut messages = [
            (true, "a group state update packet to a bootstrapped device", packet),
            (false, "a HostLine to a bootstrapped device", line.clone()),
        ];
        if !packet_first {
            messages.reverse();
        }
        let mut is_first = true;
        for (is_packet, what, bytes) in messages {
            let given = Given { what, receiver: &device, bytes, is_first, names: None };
            scene.reports(TEST, is_packet, given, &mut failed)?;
            is_first = false;
        }
        restart(&mut scene.world, TEST, device.device)?;
        let what = "after a restart, a HostLine to a bootstrapped device";
        let given = Given { what, receiver: &device, bytes: line, is_first: true, names: None };
        scene.reports(TEST, false, given, &mut failed)?;
        expect_state(&mut scene.world, TEST, device.device, DeviceState::Bootstrapped)?;
        // The group owner's own next group state, which names the device, it takes.
        admit_held_devices(&mut scene.world, TEST, &mut scene.group)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Another group state under the number held stops nothing: a transfer whose sender, receiver and host each
/// report one in the middle of it goes on in the same sessions to its end.
///
/// Requirement: F-048
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn sessions_and_transfers_go_on_beside_another_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/conflicting_group_states.rs::sessions_and_transfers_go_on_beside_another_group_state";
    let suite = life_cycle_suite();
    let mut scene = Scene::new(TEST, suite)?;
    let second = new_device(&mut scene.world, TEST, "second", suite)?;
    bootstrap_with_host_code(&mut scene.world, TEST, &scene.group, second, SECOND_NAME)?;
    admit_held_devices(&mut scene.world, TEST, &mut scene.group)?;
    begin_member_sessions(&mut scene.world, TEST, &scene.group)?;
    let (sender, receiver) = (member_at(&scene.group, 0)?, member_at(&scene.group, 1)?);
    let host = scene.group.host.clone();

    let mark = scene.world.mark();
    let (opened, transfer) = open_run_transfer(&mut scene.world, &sender, &receiver, TRANSFER_LENGTH)?;
    let first = send_run_packet(&mut scene.world, &sender, &receiver, transfer, FIRST_DATA_PACKET, false)?;
    settle_network(&mut scene.world, TEST)?;
    let held = scene.number_held_by(host.device)?;
    let renamed = scene.renamed_host();
    for (what, device, name) in [
        ("a HostLine to the receiver of a transfer", &receiver, SECOND_NAME),
        ("a HostLine to the sender of a transfer", &sender, MEMBER_NAME),
        ("a HostLine to the host", &host, HOST_NAME),
    ] {
        let bytes = scene.host_line(device, &[&renamed, &sender, &receiver], held)?;
        scene.reports(Given { what, receiver: device, bytes, is_first: true, names: Some((name, GROUP_NAME)) })?;
    }
    let last = send_run_packet(&mut scene.world, &sender, &receiver, transfer, TRANSFER_LENGTH, true)?;
    settle_network(&mut scene.world, TEST)?;
    let (setup, packets) = transfers_taken(&scene.world, receiver.device, mark, &sender.reference);
    let wanted: Vec<(u32, u64)> =
        (FIRST_DATA_PACKET..=TRANSFER_LENGTH).map(|packet| (transfer, u64::from(packet))).collect();
    let began: Vec<bool> = [&host, &sender, &receiver]
        .iter()
        .map(|device| {
            let participant = Participant::Device(device.device);
            reported(&scene.world, participant, mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED)
        })
        .collect();
    let ok = cpb_status::CPB_STATUS_OK;
    step(
        &scene.world,
        TEST,
        OF_HOST_LINE,
        "a transfer goes on to its end beside another group state under the number that its sender, its receiver and \
         the host hold: the receiver takes its setup packet and both data packets, and none of the three begins a \
         new session",
        &format!(
            "opened {opened:?}, sent {first:?} and {last:?}; the receiver took setup packets {setup:?} and data packets \
             {packets:?}; new sessions of host, sender, receiver: {began:?}"
        ),
        [opened, first, last] == [ok; 3] && setup == [transfer] && packets == wanted && began == [false; 3],
    )?;
    fail_if_any(TEST, SEED, &scene.failed)
}

/// A group member whose queue of events has no room for the report discards another group state under the number
/// it holds all the same, with a log record; it reports the next one that comes once there is room, and one in
/// all. A core that keeps room for such a report may give it for the first.
///
/// Requirement: F-048
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_report_there_is_no_room_for_comes_with_the_next_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/conflicting_group_states.rs::a_report_there_is_no_room_for_comes_with_the_next_group_state";
    let suite = life_cycle_suite();
    let mut scene = Scene::new(TEST, suite)?;
    let mut config = DeviceConfig::new(suite);
    config.limits.max_queued_outputs = FEW_OUTPUTS;
    let second = new_device_with(&mut scene.world, TEST, "second", config)?;
    bootstrap_with_host_code(&mut scene.world, TEST, &scene.group, second, SECOND_NAME)?;
    admit_held_devices(&mut scene.world, TEST, &mut scene.group)?;
    begin_member_sessions(&mut scene.world, TEST, &scene.group)?;
    let (sender, receiver) = (member_at(&scene.group, 0)?, member_at(&scene.group, 1)?);
    let (_, transfer) = open_run_transfer(&mut scene.world, &sender, &receiver, PACKETS_TO_FILL_IT)?;
    settle_network(&mut scene.world, TEST)?;
    let held = scene.number_held_by(receiver.device)?;
    let renamed = scene.renamed_host();
    let line = scene.host_line(&receiver, &[&renamed, &sender, &receiver], held)?;

    let participant = Participant::Device(receiver.device);
    for packet in FIRST_DATA_PACKET..=PACKETS_TO_FILL_IT {
        send_run_packet(&mut scene.world, &sender, &receiver, transfer, packet, false)?;
    }
    let packets = scene.world.take_in_flight();
    let mark = scene.world.mark();
    scene.world.unpolled.push(participant);
    let mut is_full = false;
    for packet in &packets {
        is_full = scene.world.deliver_to(packet, participant)?.status != cpb_status::CPB_STATUS_OK;
        if is_full {
            break;
        }
    }
    let from = scene.bearer.address.clone();
    let mut statuses = vec![scene.world.inject(participant, &from, line.clone())?.status];
    scene.world.unpolled.retain(|unpolled| *unpolled != participant);
    scene.world.settle(participant)?;
    let mut told = vec![conflicts_told(&scene.world, participant, mark)];
    for _ in 0..2 {
        statuses.push(scene.world.inject(participant, &from, line.clone())?.status);
        told.push(conflicts_told(&scene.world, participant, mark));
    }
    let logged = scene
        .world
        .logs_since(participant, mark)
        .iter()
        .filter(|log| log.check == cpb_check::CPB_CHECK_CONFLICTING_GROUP_STATE)
        .count();
    let is_discarded = statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_DISCARDED);
    let after = scene.number_held_by(receiver.device)?;
    step(
        &scene.world,
        TEST,
        OF_HOST_LINE,
        "a group member whose queue of events is full discards another group state under the number it holds, and two \
         more once the queue has room: each time CPB_STATUS_DISCARDED and a log record that names \
         CPB_CHECK_CONFLICTING_GROUP_STATE; CPB_EVENT_CONFLICTING_GROUP_STATE comes once, for the second at the latest",
        &format!(
            "the queue was full: {is_full}; statuses {statuses:?}; log records {logged}; events after each: {told:?}; \
             group state {held}, then {after}"
        ),
        is_full
            && is_discarded
            && logged == statuses.len()
            && matches!(told.as_slice(), [0 | 1, 1, 1])
            && after == held,
    )
}

/// How many conflicting group states the device reported since `mark`.
fn conflicts_told(world: &World, participant: Participant, mark: usize) -> usize {
    let kind = cpb_event_kind::CPB_EVENT_CONFLICTING_GROUP_STATE;
    world.events_since(participant, mark).iter().filter(|event| event.kind == kind).count()
}
