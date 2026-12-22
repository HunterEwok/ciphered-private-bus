// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a group member does with a key revocation of its host and with copied key evidence, when a
//! captured host revokes keys at the moments the test chooses (format 6.7, 7.3, 9.14): it sends a
//! revoked device the newer session announcement it holds, deals with the device again once a later
//! certificate drops the revocation, takes no certificate of a host whose key it holds as copied,
//! and stops on evidence about its own key. The captured devices of `cpb_conformance::captured`
//! make the messages.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, bootstrap_with_captured_code, bytes_change, bytes_of, captured_host_group,
    captured_host_with_members, device_with_held_key, group_value, supported_suites,
};
use cpb_conformance::group::{
    Group, Member, admit_held_devices, event_kinds, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{held_announcements, suite_lengths};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{cpb_event_kind, cpb_message_kind, cpb_role, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x0052_4556_4f4b_4544;
/// The address copied key evidence comes from in the clear: anyone may deliver it.
const ANYONE_ADDRESS: &[u8] = b"anyone";
/// Two core group members: the one whose key the host revokes and the one that holds the revocation.
const TWO_MEMBERS: usize = 2;
/// One core group member.
const ONE_MEMBER: usize = 1;
/// How many times the revoked member restarts after its records are copied, so that the copy
/// announces a lower boot count than the member's last.
const RESTARTS_AFTER_THE_COPY: usize = 2;

/// The two core group members of a group of the captured host: the one whose key the host will
/// revoke, and the one that holds the revocation.
fn revoked_and_holder(group: &Group) -> Result<(Member, Member), Failure> {
    let revoked = group.members.first().cloned().ok_or("the group has no first member")?;
    let holder = group.members.get(1).cloned().ok_or("the group has no second member")?;
    Ok((revoked, holder))
}

/// The captured host issues its next group state certificate, revoking the keys of `revoked`, and
/// sends it to every group member it holds a pipe with; the network settles.
fn certify_revoking(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    revoked: &[&[u8]],
) -> Result<(), Failure> {
    let devices = Value::Array(revoked.iter().map(|reference| bytes_change(reference)).collect());
    let changes = json::object([("revoked", json::object([("devices", devices)]))]);
    captured.command(world, host, "certify", [("changes", changes)])?;
    settle_network(world, test)
}

/// `device` loses power and starts again, in a new session; the network settles.
fn restart(world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
    world.lose_power(device)?;
    let call = world.start_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    settle_network(world, test)
}

/// Whether `device` reported `kind` since `mark`, as a step of the run.
fn reported_step(
    world: &World,
    test: &str,
    section: &str,
    expected: &str,
    device: usize,
    mark: usize,
    kind: cpb_event_kind,
) -> Result<(), Failure> {
    let participant = Participant::Device(device);
    step(
        world,
        test,
        section,
        expected,
        &event_kinds(world, participant, mark),
        reported(world, participant, mark, kind),
    )
}

/// A group member holds a group state certificate that revokes the key of another member, and the
/// last session of that member. A copy of that member, started from its records before its last two
/// restarts, announces a session under a lower boot count: the group member takes no announcement of
/// a device whose key is revoked (format 7.5) but sends the copy the announcement it holds, as it is
/// (format 7.3: only a key kept as copied stops that, and a revocation holds back packets, format
/// 6.7), and the copy takes it and stops with its key copied.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_sends_back_the_newer_announcement_of_a_member_whose_key_is_revoked() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_revocations.rs::member_sends_back_the_newer_announcement_of_a_member_whose_key_is_revoked";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, TWO_MEMBERS)?;
        let (revoked, holder) = revoked_and_holder(&group)?;
        let copied = world.devices.get(revoked.device).ok_or("no such device")?;
        let (config, records) = (copied.config.clone(), copied.store.clone());
        for _ in 0..RESTARTS_AFTER_THE_COPY {
            restart(&mut world, TEST, revoked.device)?;
        }
        let last_boot_count = state_of(&mut world, revoked.device)?.boot_count;
        let mark = world.mark();
        certify_revoking(&mut world, TEST, &captured, &host, &[&revoked.reference])?;
        reported_step(
            &world,
            TEST,
            "format 6.7; api.md A.2",
            "the group member takes the certificate that revokes the key of the other member: \
             CPB_EVENT_KEY_REVOCATION_CHANGED",
            holder.device,
            mark,
            cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED,
        )?;
        let lengths = suite_lengths(suite).ok_or("the library gives no lengths of the suite")?;
        let held_of_revoked = held_announcements(&mut world, revoked.device, holder.device, &lengths);
        world.isolated.push(Participant::Device(revoked.device));
        let copy = world.add_device("copy of the revoked member", config);
        world.restore_records(copy, &records)?;
        let mark = world.mark();
        let call = world.start_device(copy, Start::default())?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let announced: Vec<Vec<u8>> = world
            .sent_since(Participant::Device(holder.device), mark)
            .iter()
            .map(|envelope| envelope.bytes.clone())
            .filter(|bytes| {
                matches!(
                    message_kind(bytes),
                    Some(
                        cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT
                            | cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT
                    )
                )
            })
            .collect();
        let sent_back = matches!(announced.as_slice(), [only] if held_of_revoked.contains(only));
        let taken =
            reported(&world, Participant::Device(holder.device), mark, cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED);
        let after = state_of(&mut world, copy)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 7.3, 7.5, 6.7",
            expected: "a group member that holds a revocation of the key of a device, but no evidence about it, takes \
                       no announcement of that device and sends it the announcement of the newer session it holds, \
                       as it is and once, when the device announces a lower boot count; the copy that takes it stops with \
                       CPB_STOP_OWN_KEY_COPIED",
            strength: Strength::Required,
        };
        let observed = format!(
            "the group member took the copy's announcement: {taken}; sent back the announcement it holds: {sent_back}; the \
             copy: role {:?}, stop reason {:?}, boot count {} (the member's last {last_boot_count})",
            after.role, after.stop_reason, after.boot_count
        );
        let held = !taken
            && sent_back
            && after.role == cpb_role::CPB_ROLE_STOPPED
            && after.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group state certificate a group member holds revokes the key of another member, about which
/// it holds no evidence; a later certificate no longer revokes it, and the group member takes the
/// announcement of that member's next session (format 6.7: a revocation lasts as long as it stands).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_takes_again_a_device_whose_key_revocation_is_dropped() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_revocations.rs::member_takes_again_a_device_whose_key_revocation_is_dropped";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, TWO_MEMBERS)?;
        let (revoked, holder) = revoked_and_holder(&group)?;
        for (devices, what) in [(vec![revoked.reference.as_slice()], "revokes"), (Vec::new(), "no longer revokes")] {
            let mark = world.mark();
            certify_revoking(&mut world, TEST, &captured, &host, &devices)?;
            reported_step(
                &world,
                TEST,
                "format 6.7; api.md A.2",
                &format!(
                    "the group member takes the certificate that {what} the key of the other member: \
                     CPB_EVENT_KEY_REVOCATION_CHANGED"
                ),
                holder.device,
                mark,
                cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED,
            )?;
        }
        let mark = world.mark();
        restart(&mut world, TEST, revoked.device)?;
        reported_step(
            &world,
            TEST,
            "format 6.7, 7.5; api.md A.2",
            "once no certificate revokes the key, the group member takes the announcement of the next session \
             of that member: CPB_EVENT_PEER_SESSION_STARTED",
            holder.device,
            mark,
            cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member takes copied key evidence about the key of its host, which the captured host
/// makes about itself; afterwards it takes no group state certificate that host signs (format 7.3:
/// it accepts nothing from a device whose key it keeps as copied).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_takes_no_certificate_of_a_host_whose_key_it_holds_as_copied() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_revocations.rs::member_takes_no_certificate_of_a_host_whose_key_it_holds_as_copied";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, ONE_MEMBER)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let evidence = bytes_of(&captured.command(&mut world, &host, "evidence", [])?, "bytes")?;
        let mark = world.mark();
        world.inject(Participant::Device(member.device), ANYONE_ADDRESS, evidence)?;
        settle_network(&mut world, TEST)?;
        reported_step(
            &world,
            TEST,
            "format 7.3; api.md A.2",
            "the group member takes copied key evidence about the key of its host: CPB_EVENT_COPIED_KEY_EVIDENCE",
            member.device,
            mark,
            cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE,
        )?;
        let host_number = state_of(&mut world, member.device)?.host_number;
        certify_revoking(&mut world, TEST, &captured, &host, &[])?;
        let later_number = state_of(&mut world, member.device)?.host_number;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 7.3, 6.7",
            expected: "a group member takes no group state certificate of a host whose key it keeps as copied: its \
                       host number stays",
            strength: Strength::Required,
        };
        let observed = format!("host number {host_number} then {later_number}");
        if record(&world, claim, &observed, later_number == host_number)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The attacker holds the device key of a core group member. The captured host certifies a group
/// state certificate that revokes that key and sends it to the member, which takes it; then the
/// member takes the evidence the attacker makes about its key, which travels in the clear apart from
/// the certificate, and stops with its own key copied (format 6.7, 7.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_stops_on_evidence_about_its_own_key_after_a_certificate_revoking_it() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_revocations.rs::member_stops_on_evidence_about_its_own_key_after_a_certificate_revoking_it";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let (device, key_holder) = device_with_held_key(&mut world, TEST, &captured, "member", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, b"member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let binding = world.group_of_tool(group.tool)?;
        captured.command(&mut world, &key_holder, "bind_group", [("group", group_value(&binding))])?;
        captured.quietly(&mut world, &key_holder, "start_session", [])?;
        let evidence = bytes_of(&captured.command(&mut world, &key_holder, "evidence", [])?, "bytes")?;
        let reference = world.key_reference_of(device)?;
        let host_number = state_of(&mut world, device)?.host_number;
        certify_revoking(&mut world, TEST, &captured, &host, &[&reference])?;
        let later_number = state_of(&mut world, device)?.host_number;
        step(
            &world,
            TEST,
            "format 6.7, 9.6",
            "the group member takes the certificate packet of its host whose certificate revokes its own key: its \
             host number rises",
            &format!("host number {host_number} then {later_number}"),
            later_number > host_number,
        )?;
        let mark = world.mark();
        world.inject(Participant::Device(device), ANYONE_ADDRESS, evidence)?;
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, device)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 7.3, 9.8",
            expected: "a group member that takes copied key evidence about its own key stops with \
                       CPB_STOP_OWN_KEY_COPIED and reports CPB_EVENT_STOPPED",
            strength: Strength::Required,
        };
        let observed = format!(
            "role {:?}, stop reason {:?}; events: {}",
            after.role,
            after.stop_reason,
            event_kinds(&world, Participant::Device(device), mark)
        );
        let held = after.role == cpb_role::CPB_ROLE_STOPPED
            && after.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED
            && reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_STOPPED);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
