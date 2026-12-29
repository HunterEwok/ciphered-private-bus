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
    Captured, CapturedDevice, Content, bootstrap_with_captured_code, bytes_change, bytes_of, captured_host_group,
    captured_host_with_members, device_with_held_key, join, join_captured_host, sealed, start_and_pair, steps_named,
    supported_suites,
};
use cpb_conformance::catalog::restart;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, event_kinds, group_with_members, reported,
    settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{FormerHost, move_host};
use cpb_conformance::observe::{first_of_kind, held_announcements, holds_record, required, sent_kinds, suite_lengths};
use cpb_conformance::states::message_kind;
use cpb_conformance::states::{discard_claim, discards, discards_naming};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status,
    cpb_stop_reason,
};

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
        let allowed = [cpb_check::CPB_CHECK_KEY_REVOKED, cpb_check::CPB_CHECK_SESSION];
        let named = world
            .logs_since(Participant::Device(holder.device), mark)
            .iter()
            .any(|log| log.status == cpb_status::CPB_STATUS_DISCARDED && allowed.contains(&log.check));
        let after = state_of(&mut world, copy)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 7.3, 7.5, 6.7",
            expected: "a group member that holds a revocation of the key of a device, but no evidence about it, takes \
                       no announcement of that device and sends it the announcement of the newer session it holds, \
                       as it is and once, when the device announces a lower boot count; the copy that takes it stops with \
                       CPB_STOP_OWN_KEY_COPIED; the log of the group member names CPB_CHECK_KEY_REVOKED or \
                       CPB_CHECK_SESSION",
            strength: Strength::Required,
        };
        let observed = format!(
            "the group member took the copy's announcement: {taken}; sent back the announcement it holds: {sent_back}; its log \
             named the check: {named}; the copy: role {:?}, stop reason {:?}, boot count {} (the member's last {last_boot_count})",
            after.role, after.stop_reason, after.boot_count
        );
        let held = !taken
            && sent_back
            && named
            && after.role == cpb_role::CPB_ROLE_STOPPED
            && after.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// As above, but the answer to the lower boot count waits in the core of the group member while it takes the
/// certificate that revokes the key: the certificate says that the host has evidence, the group member has none of its
/// own, so its answer still goes to the copy (format 7.3; api.md 5.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_answer_that_waits_is_given_for_a_revoked_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_revocations.rs::an_answer_that_waits_is_given_for_a_revoked_key";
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
        let lengths = suite_lengths(suite).ok_or("the library gives no lengths of the suite")?;
        let held_of_revoked = held_announcements(&mut world, revoked.device, holder.device, &lengths);
        world.isolated.push(Participant::Device(revoked.device));
        let copy = world.add_device("copy of the revoked member", config);
        world.restore_records(copy, &records)?;
        let call = world.start_device(copy, Start::default())?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let announcement = first_of_kind(world.take_in_flight(), cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE)
            .ok_or("the copy announced no session")?;
        let participant = Participant::Device(holder.device);
        world.unpolled.push(participant);
        let mark = world.mark();
        let lower = world.inject(participant, &announcement.from_address, announcement.bytes)?.status;
        certify_revoking(&mut world, TEST, &captured, &host, &[&revoked.reference])?;
        world.unpolled.clear();
        world.answer_held_stores(holder.device)?;
        let is_revoked = reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED);
        let sent = world.sent_since(participant, mark);
        let given = sent.iter().filter(|envelope| held_of_revoked.contains(&envelope.bytes)).count();
        let claim = required(
            TEST,
            &[],
            "format 7.3, 6.7; api.md 5.3",
            "a group member that answered a lower boot count with the announcement it holds, and takes a revocation of \
             the key of that device before its application has taken the answer, gives the answer: it has no evidence \
             of its own",
        );
        let observed = format!(
            "the lower boot count {lower:?}; the revocation reported {is_revoked}; the announcement held was given \
             {given} times"
        );
        if record(&world, claim, &observed, is_revoked && given == 1)? == Outcome::Failed {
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
/// makes about itself; afterwards it takes no group state certificate that host signs and no
/// announcement of a new session of that host (format 7.3: it accepts nothing from a device whose key
/// it keeps as copied).
///
/// Requirement: R-034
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
        let (_, sent) = captured.quietly(&mut world, &host, "start_session", [])?;
        let announcement = sent.into_iter().next().ok_or("the captured host announced no session")?;
        let expected = "a group member discards the announcement of a new session of a device whose key it keeps as \
                        copied: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-034"], "format 7.3", expected);
        let named = cpb_check::CPB_CHECK_COPIED_KEY;
        if !discards_naming(&mut world, claim, member.device, &host.address, announcement, named)? {
            failed.push(format!("R-034 {suite:?}: the announcement of a key held as copied was taken"));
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
        let binding = captured.group_of(&mut world, &group)?;
        captured.command(&mut world, &key_holder, "bind_group", [("group", binding.clone())])?;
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
            section: "format 7.3",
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

/// The lines each group state certificate the captured device took since `mark` revokes, in the
/// order it took them.
fn revoked_lines_taken(world: &World, device: &CapturedDevice, mark: usize) -> Vec<Vec<i128>> {
    steps_named(world, device, mark, "certificate_taken")
        .iter()
        .map(|step| {
            step.get("revoked")
                .and_then(Value::as_array)
                .map(|lines| lines.iter().filter_map(Value::as_number).collect())
                .unwrap_or_default()
        })
        .collect()
}

/// How many evidence packets the captured device took since `mark`.
fn evidence_packets_taken(world: &World, device: &CapturedDevice, mark: usize) -> usize {
    const EVIDENCE: &str = "evidence";
    steps_named(world, device, mark, "packet_taken")
        .iter()
        .filter(|step| step.get("kind").and_then(Value::as_text) == Some(EVIDENCE))
        .count()
}

/// A core group member takes evidence that the key of a captured member is copied while its host is
/// out of reach, so that nobody else holds it: a group member keeps only the key reference (format
/// 7.3). The group owner then makes it the host, at once or after a restart in between. Every group
/// state certificate it issues, the first included, lists the line of that key in `revoked`, and it
/// sends no evidence, which it does not hold. Given the evidence again, it holds it whole and sends
/// the other captured member an evidence packet, although the key is revoked already.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_host_revokes_a_key_it_keeps_only_by_reference() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_revocations.rs::a_new_host_revokes_a_key_it_keeps_only_by_reference";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for restarted in [false, true] {
            revokes_by_reference(TEST, suite, restarted, &mut failed)?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

fn revokes_by_reference(
    test: &str,
    suite: cpb_cipher_suite,
    restarted: bool,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let mut group = group_with_members(&mut world, test, suite, ONE_MEMBER)?;
    let copied = join(&mut world, test, &captured, &mut group, "copied member")?;
    let witness = join(&mut world, test, &captured, &mut group, "witness")?;
    begin_member_sessions(&mut world, test, &group)?;
    for device in [&copied, &witness] {
        captured.command(&mut world, device, "start_session", [])?;
        settle_network(&mut world, test)?;
    }
    let new_host = group.members.first().cloned().ok_or("the group has no member")?;
    let copied_line = group
        .captured
        .iter()
        .find(|member| member.reference == copied.reference)
        .map(|member| i128::from(member.line))
        .ok_or("the group names no copied member")?;
    let participant = Participant::Device(new_host.device);
    let evidence = bytes_of(&captured.command(&mut world, &copied, "evidence", [])?, "bytes")?;
    let mark = world.mark();
    let _ = world.inject(participant, &copied.address, evidence.clone())?;
    // What it sends its host of the evidence is lost: nobody else learns of the copy.
    let _ = world.take_in_flight();
    let kept = holds_record(&world, new_host.device, cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE);
    step(
        &world,
        test,
        "format 7.3",
        "a group member takes the evidence about a device whose session it holds and keeps the key reference: \
         CPB_EVENT_COPIED_KEY_EVIDENCE, CPB_RECORD_COPIED_KEY_REFERENCE",
        &format!("reference kept {kept}; events: {}", event_kinds(&world, participant, mark)),
        kept && reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE),
    )?;
    if restarted {
        restart(&mut world, test, new_host.device)?;
    }
    let mark = world.mark();
    move_host(&mut world, test, &mut group, &new_host, FormerHost::Stays)?;
    let certificates = revoked_lines_taken(&world, &witness, mark);
    let spread = evidence_packets_taken(&world, &witness, mark);
    let bare = sent_kinds(&world, new_host.device, mark)
        .iter()
        .filter(|kind| **kind == cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE)
        .count();
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 6.7, 7.3, 9.14",
        expected: "a device that keeps a copied key only by its reference and becomes the host lists the line of that \
                   key in revoked of every group state certificate it issues, from the first on, and sends no \
                   evidence",
        strength: Strength::Required,
    };
    let observed = format!(
        "{suite:?}, restarted {restarted}: line of the copied key {copied_line}; revoked in the certificates another \
         member took {certificates:?}; evidence packets {spread}, evidence messages {bare}"
    );
    let revokes = !certificates.is_empty() && certificates.iter().all(|lines| *lines == [copied_line]);
    if record(&world, claim, &observed, revokes && spread == 0 && bare == 0)? == Outcome::Failed {
        failed.push(observed);
    }
    let mark = world.mark();
    let _ = world.inject(participant, &copied.address, evidence)?;
    settle_network(&mut world, test)?;
    let spread = evidence_packets_taken(&world, &witness, mark);
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 7.3, 9.14",
        expected: "a host that revoked a key it kept only by its reference takes the evidence when it is given it, \
                   and sends evidence packets to the group members that exchange packets with that device",
        strength: Strength::Required,
    };
    let observed = format!("{suite:?}, restarted {restarted}: evidence packets to another member {spread}");
    if record(&world, claim, &observed, spread > 0)? == Outcome::Failed {
        failed.push(observed);
    }
    Ok(())
}

/// A captured group member has opened a transfer to a core group member, which took the setup packet and a
/// data packet that is not the last. The host revokes the key of the captured one, without evidence, and the
/// transfer ends; its next certificate no longer revokes it. The same setup packet and the same data packet,
/// given again, are discarded: a device takes a packet at most once (axiom 6; format 6.7, 9.5).
///
/// Requirement: R-047
/// Requirement: R-049
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_dropped_revocation_lets_no_packet_be_taken_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_revocations.rs::a_dropped_revocation_lets_no_packet_be_taken_again";
    /// The length of the transfer in data packets: the first is not the last.
    const LENGTH: i128 = 2;
    /// What `end_of_transfer` holds in a data packet that is not the last.
    const NOT_THE_LAST: i128 = 0;
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, ONE_MEMBER)?;
        let sender = join_captured_host(&mut world, TEST, &captured, &mut group, &host, "sender")?;
        let receiver = group.members.first().cloned().ok_or("the group has no member")?;
        let participant = Participant::Device(receiver.device);
        start_and_pair(&mut world, TEST, &captured, &sender, &receiver.reference)?;
        let mut packets = Vec::new();
        for (type_name, field, value, taken_as) in [
            ("SetupPacketContent", "max_transfer_length", LENGTH, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED),
            ("DataPacketContent", "end_of_transfer", NOT_THE_LAST, cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED),
        ] {
            let content = Content::honest(type_name, json::object([(field, Value::Number(value))]));
            let packet = sealed(&mut world, &captured, &sender, &receiver.reference, content)?;
            let mark = world.mark();
            let _ = world.inject(participant, &sender.address, packet.clone())?;
            reported_step(
                &world,
                TEST,
                "format 9.5; api.md A.2",
                "a group member takes the setup packet and then a data packet of a captured group member: \
                 CPB_EVENT_TRANSFER_OPENED, CPB_EVENT_PACKET_ACCEPTED",
                receiver.device,
                mark,
                taken_as,
            )?;
            packets.push((type_name, packet));
        }
        for (devices, reported_as) in [
            (vec![sender.reference.as_slice()], cpb_event_kind::CPB_EVENT_TRANSFER_ENDED),
            (Vec::new(), cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED),
        ] {
            let mark = world.mark();
            certify_revoking(&mut world, TEST, &captured, &host, &devices)?;
            reported_step(
                &world,
                TEST,
                "format 6.7; api.md A.2",
                "a certificate that revokes the key of the sender ends its transfer, CPB_EVENT_TRANSFER_ENDED; the next \
                 one no longer revokes it, CPB_EVENT_KEY_REVOCATION_CHANGED",
                receiver.device,
                mark,
                reported_as,
            )?;
        }
        let expected = "once a key revocation is dropped, a group member discards the setup packet and the data packet it \
                        took before the revocation: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-047", "R-049"], "goals, axiom 6; format 6.7, 9.5", expected);
        for (type_name, packet) in packets {
            if !discards(&mut world, claim, receiver.device, &sender.address, packet)? {
                failed.push(format!("{suite:?}: {type_name} was taken again after the revocation was dropped"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
