// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a device does with packets and announcements that a device whose keys the attacker holds
//! makes under its own keys, where no honest device would send them (goals, Outside the Bus): the
//! captured device of `cpb_conformance::captured` joins a group as any device does and then seals
//! to the device under test a packet of a kind its key does not carry, an announcement with a
//! session public key or an encapsulation that the KEM rejects, or an announcement of the device's own key
//! under the largest boot count.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    BOOTSTRAPPING, Captured, CapturedDevice, Content, PAIR, SECOND_ANNOUNCEMENT, bootstrap_with_captured_code,
    bytes_change, bytes_of, captured_host_group, captured_host_with_members, device_with_held_key, flip, join, sealed,
    supported_suites,
};
use cpb_conformance::group::{
    Group, Member, admit_held_devices, bootstrap_with_host_code, event_kinds, group_with_members, hosted_group,
    new_device, next_group_state, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::CERTIFICATE;
use cpb_conformance::states::{
    DeviceState, PacketAgain, discard_claim, discards, discards_and_sends_again, discards_naming, expect_state,
    message_kind,
};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{Record, RecordName};
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{
    cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x0043_4150_5455_5245;
/// How many sessions a device whose boot count comes near the largest one may still start: enough to
/// bootstrap, to be admitted and to start one more.
const STARTS_LEFT: u32 = 8;
/// The index of a record of a kind that has one record.
const ONLY_RECORD_INDEX: u32 = 0;
/// Two group members in the core besides the host: the one an announcement is signed for and the
/// one it is then readdressed to.
const TWO_CORE_MEMBERS: usize = 2;

/// The packet contents a bootstrapped device discards under any key (format C.3, T-053).
const NOT_FOR_A_BOOTSTRAPPED_DEVICE: [&str; 7] = [
    "SetupPacketContent",
    "DataPacketContent",
    "CertificatePacketContent",
    "UpdateUnavailablePacketContent",
    "StateRequestPacketContent",
    "EvidencePacketContent",
    "BootstrapAckPacketContent",
];
/// The packet of the host that a bootstrapped device has taken already (T-053).
const TAKEN_ALREADY: &str = "BootstrapPacketContent";
/// The bootstrap acknowledgement it may send once more for it.
const ONE_PACKET: usize = 1;
/// The packet contents a group member discards under the pair key of its host (T-064, T-065).
const NOT_FOR_A_MEMBER: [&str; 3] =
    ["BootstrapPacketContent", "BootstrapAckPacketContent", "StateRequestPacketContent"];
/// The packet contents that go only from the host, which the host discards (T-068, T-074).
const ONLY_FROM_THE_HOST: [&str; 5] = [
    "CertificatePacketContent",
    "GroupStateUpdatePacketContent",
    "UpdateUnavailablePacketContent",
    "EvidencePacketContent",
    "BootstrapPacketContent",
];

/// Seals each content of `type_names` under the key of `exchange` from `sender` to the device and
/// checks that the device discards it and changes nothing.
#[expect(clippy::too_many_arguments, reason = "one check of a row: who sends what to whom, under which key")]
fn each_discarded(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    device: usize,
    exchange: &str,
    type_names: &[&str],
    claim: Claim<'_>,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let reference = world.key_reference_of(device)?;
    for type_name in type_names {
        let packet = sealed(world, captured, sender, &reference, Content::sample(type_name, exchange))?;
        if !discards(world, claim, device, &sender.address, packet)? {
            failed.push(format!(
                "{}: {type_name} under the {exchange} key was not discarded",
                claim.requirements.join(", ")
            ));
        }
    }
    Ok(())
}

/// A bootstrapped device takes from its host nothing but the group state update packet that names
/// it: every other packet, under the key of the bootstrapping exchange or of the pair exchange
/// that follows it, it discards; for another bootstrap packet of that exchange it may send its
/// bootstrap acknowledgement once more, which may have been lost (format C.3, 9.4, 9.9).
/// Requirement: F-024
/// Requirement: T-053
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn bootstrapped_device_discards_every_packet_but_its_group_state_update() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_sender.rs::bootstrapped_device_discards_every_packet_but_its_group_state_update";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (_, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "bootstrapped device", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, b"bootstrapped device")?;
        let expected = "a bootstrapped device discards setup, data, certificate, update unavailable, state request, \
                        evidence and bootstrap acknowledgement packets of its host under either key, and a bootstrap \
                        packet under the key of their pipe: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["T-053", "F-024"], "format C.3, 9.4, 9.9", expected);
        for exchange in [BOOTSTRAPPING, PAIR] {
            each_discarded(
                &mut world,
                &captured,
                &host,
                device,
                exchange,
                &NOT_FOR_A_BOOTSTRAPPED_DEVICE,
                claim,
                &mut failed,
            )?;
        }
        each_discarded(&mut world, &captured, &host, device, PAIR, &[TAKEN_ALREADY], claim, &mut failed)?;
        let expected = "a bootstrapped device discards another bootstrap packet of the exchange in which it took one: \
                        CPB_STATUS_DISCARDED, nothing stored or reported; while it holds the key of the exchange \
                        it may send its bootstrap acknowledgement once more, and it sends nothing else";
        let claim = discard_claim(TEST, &["T-053"], "format C.3, 9.9", expected);
        let reference = world.key_reference_of(device)?;
        let packet = sealed(&mut world, &captured, &host, &reference, Content::sample(TAKEN_ALREADY, BOOTSTRAPPING))?;
        let again = PacketAgain { to: &host.reference, count: 0..=ONE_PACKET };
        if !discards_and_sends_again(&mut world, claim, device, (&host.address, packet), &[], &again)? {
            failed.push(format!("T-053 {suite:?}: another bootstrap packet was not discarded"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member discards a bootstrap packet, a bootstrap acknowledgement and a state request
/// under the pair key of its host, with a group state certificate and without one (format C.3,
/// 9.4).
/// Requirement: F-024
/// Requirement: T-064
/// Requirement: T-065
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_bootstrap_and_state_request_packets_of_its_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_sender.rs::member_discards_bootstrap_and_state_request_packets_of_its_host";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, 1)?;
        let member = group.members.first().ok_or("the group has no member")?.device;
        let expected = "a group member discards a bootstrap packet, a bootstrap acknowledgement and a state request \
                        of its host: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["T-064", "T-065", "F-024"], "format C.3, 9.4", expected);
        each_discarded(&mut world, &captured, &host, member, PAIR, &NOT_FOR_A_MEMBER, claim, &mut failed)?;
        captured.command(
            &mut world,
            &host,
            "set",
            [("name", Value::Text("send_certificates".to_owned())), ("value", Value::Bool(false))],
        )?;
        let call = world.start_session(member)?;
        step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
        settle_network(&mut world, TEST)?;
        let state = state_of(&mut world, member)?;
        step(
            &world,
            TEST,
            "format 9.5, 9.6; api.md 5.3",
            "a group member in a new session whose host sends no group state certificate shows CPB_ROLE_MEMBER, not ready",
            &format!("role {:?}, ready {}", state.role, state.ready),
            state.role == cpb_role::CPB_ROLE_MEMBER && !state.ready,
        )?;
        each_discarded(&mut world, &captured, &host, member, PAIR, &NOT_FOR_A_MEMBER, claim, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host discards the packets that go only from the host to a group member, with a group state
/// certificate and without one; without one it also discards a state request, since it holds no
/// group state certificate to answer with (format C.3, 9.4, 6.7).
/// Requirement: F-024
/// Requirement: T-068
/// Requirement: T-070
/// Requirement: T-074
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_discards_packets_that_only_a_host_sends() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_sender.rs::host_discards_packets_that_only_a_host_sends";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let member = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let expected = "the host discards certificate, group state update, update unavailable, evidence and bootstrap \
                        packets of a group member: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["T-068", "T-074", "F-024"], "format C.3, 9.4", expected);
        each_discarded(
            &mut world,
            &captured,
            &member,
            group.host.device,
            PAIR,
            &ONLY_FROM_THE_HOST,
            claim,
            &mut failed,
        )?;

        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let member = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        world.left_unconfirmed.push((group.host.device, CERTIFICATE));
        next_group_state(&mut world, TEST, &group)?;
        expect_state(&mut world, TEST, group.host.device, DeviceState::HostWithoutCertificate)?;
        let claim = discard_claim(TEST, &["T-068", "T-074", "F-024"], "format C.3, 9.4", expected);
        each_discarded(
            &mut world,
            &captured,
            &member,
            group.host.device,
            PAIR,
            &ONLY_FROM_THE_HOST,
            claim,
            &mut failed,
        )?;
        let expected = "a host without a group state certificate discards a state request: it holds no group state \
                        certificate to put in a group state update packet";
        let claim = discard_claim(TEST, &["T-070"], "format C.3, 6.7, 9.7, 9.11", expected);
        each_discarded(
            &mut world,
            &captured,
            &member,
            group.host.device,
            PAIR,
            &["StateRequestPacketContent"],
            claim,
            &mut failed,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The largest boot count (format 13.2) is reached the one way a run reaches it: a device takes a
/// session announcement signed with its own device key under the largest boot count, raises its
/// boot count to it, announces a session with it and stops (format 7.3, C.3). It announces that
/// session with that count, and after a restart it starts no other session.
/// Requirement: F-033
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn device_raised_to_the_largest_boot_count_starts_no_other_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_sender.rs::device_raised_to_the_largest_boot_count_starts_no_other_session";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let (device, holder) = device_with_held_key(&mut world, TEST, &captured, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let binding = captured.group_of(&mut world, &group)?;
        captured.command(&mut world, &holder, "bind_group", [("group", binding.clone())])?;
        let largest = Value::Number(i128::from(u32::MAX - 1));
        captured.command(
            &mut world,
            &holder,
            "set",
            [("name", Value::Text("boot_count".to_owned())), ("value", largest)],
        )?;
        let (_, sent) = captured.quietly(&mut world, &holder, "start_session", [])?;
        let announcement = sent.into_iter().next().ok_or("the key holder announced no session")?;
        let mark = world.mark();
        let participant = Participant::Device(device);
        world.inject(participant, &holder.address, announcement)?;
        settle_network(&mut world, TEST)?;
        let counts = announced_boot_counts(&mut world, &captured, &holder, participant, mark)?;
        let claim = Claim {
            test: TEST,
            requirements: &["F-033"],
            section: "format 13.2, 7.3",
            expected: "a device that takes an announcement of its own key under the largest boot count raises its boot \
                       count to it, announces its session with that count and reports CPB_EVENT_STOPPED",
            strength: Strength::Required,
        };
        let observed = format!("announced boot counts {counts:?}; events: {}", event_kinds(&world, participant, mark));
        let held = counts.contains(&u32::MAX) && reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_STOPPED);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("F-033 {suite:?}: {observed}"));
        }
        world.lose_power(device)?;
        let mark = world.mark();
        let call = world.start_device(device, Start::default())?;
        let counts = announced_boot_counts(&mut world, &captured, &holder, participant, mark)?;
        let claim = Claim {
            expected: "after a restart, a device whose session was under the largest boot count starts no other \
                       session: it sends no session announcement",
            ..claim
        };
        let observed = format!("{} returned {:?}; announced boot counts {counts:?}", call.function, call.status);
        if record(&world, claim, &observed, counts.is_empty())? == Outcome::Failed {
            failed.push(format!("F-033 {suite:?} after the restart: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The boot count and random seed record that `device` keeps.
fn boot_count_record(world: &World, device: usize) -> Option<(RecordName, Record)> {
    let name = RecordName { kind: cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0, index: ONLY_RECORD_INDEX };
    world.devices.get(device)?.store.get(name).cloned().map(|record| (name, record))
}

/// The device `raised`, whose key a captured device holds too, takes an announcement of its own key
/// under a boot count `STARTS_LEFT` below the largest one, and so keeps that count (format 7.3); gives
/// the record it keeps it in.
fn record_near_the_largest_boot_count(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &mut Group,
    suite: cpb_cipher_suite,
) -> Result<(RecordName, Record), Failure> {
    let (raised, holder) = device_with_held_key(world, test, captured, "raised device", suite)?;
    bootstrap_with_host_code(world, test, group, raised, b"raised device")?;
    admit_held_devices(world, test, group)?;
    let binding = captured.group_of(world, group)?;
    captured.command(world, &holder, "bind_group", [("group", binding.clone())])?;
    let before = u32::MAX.saturating_sub(STARTS_LEFT).saturating_sub(1);
    captured.set(world, &holder, "boot_count", Value::Number(i128::from(before)))?;
    let (_, sent) = captured.quietly(world, &holder, "start_session", [])?;
    let announcement = sent.into_iter().next().ok_or("the key holder announced no session")?;
    let participant = Participant::Device(raised);
    let mark = world.mark();
    world.inject(participant, &holder.address, announcement)?;
    settle_network(world, test)?;
    let counts = announced_boot_counts(world, captured, &holder, participant, mark)?;
    step(
        world,
        test,
        "format 7.3",
        "a device that takes an announcement of its own key under a higher boot count raises its own to it and \
         announces its session with it",
        &format!("announced boot counts {counts:?}"),
        counts.contains(&u32::MAX.saturating_sub(STARTS_LEFT)),
    )?;
    Ok(boot_count_record(world, raised).ok_or("the device keeps no boot count")?)
}

/// A device reaches the largest boot count by its own start (format 13.2). It has a device key of its
/// own and, as its maker could write it, a boot count near the largest one: the record of another
/// device, which `record_near_the_largest_boot_count` makes. As a group member it announces the
/// session it starts under the largest boot count, and is no less a group member in it; it starts no
/// other session after it, and stops with `CPB_STOP_BOOT_COUNT_EXHAUSTED` when that session ends.
///
/// Requirement: F-033
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn device_that_starts_under_the_largest_boot_count_stops_after_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_sender.rs::device_that_starts_under_the_largest_boot_count_stops_after_it";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let (name, boot_count) = record_near_the_largest_boot_count(&mut world, TEST, &captured, &mut group, suite)?;
        let reader = captured.add_detached(&mut world, "reader", suite)?;
        let device = world.add_device("member", DeviceConfig::new(suite));
        world.devices.get_mut(device).ok_or("no such device")?.store.put(name, boot_count);
        let call = world.prepare_device(device, Start::default())?;
        step_ok(&world, TEST, "api.md 3.1, 5.2", call)?;
        let call = world.make_device_key(device, suite)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let call = world.start_session(device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let participant = Participant::Device(device);
        let mut mark = world.mark();
        for _ in 0..STARTS_LEFT {
            if state_of(&mut world, device)?.boot_count == u32::MAX {
                break;
            }
            mark = world.mark();
            let call = world.start_session(device)?;
            step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
            settle_network(&mut world, TEST)?;
        }
        let counts = announced_boot_counts(&mut world, &captured, &reader, participant, mark)?;
        let state = state_of(&mut world, device)?;
        let claim = Claim {
            test: TEST,
            requirements: &["F-033"],
            section: "format 13.2",
            expected: "a group member that reaches the largest boot count by its own start announces its session with \
                       that count and goes on in it: CPB_ROLE_MEMBER, ready, no CPB_EVENT_STOPPED",
            strength: Strength::Required,
        };
        let observed = format!(
            "announced boot counts {counts:?}; boot count {}, role {:?}, ready {}; events: {}",
            state.boot_count,
            state.role,
            state.ready,
            event_kinds(&world, participant, mark)
        );
        let held = counts.contains(&u32::MAX)
            && state.boot_count == u32::MAX
            && state.role == cpb_role::CPB_ROLE_MEMBER
            && state.ready
            && !reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_STOPPED);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("F-033 {suite:?}: {observed}"));
        }
        if let Some(observed) = starts_nothing_and_stops(&mut world, &captured, &reader, device, claim)? {
            failed.push(format!("F-033 {suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device in a session under the largest boot count is asked for another session, and then told
/// the last time its type holds, at which its session has ended. Gives what was observed unless it
/// started none and stopped at the end.
fn starts_nothing_and_stops(
    world: &mut World,
    captured: &Captured,
    reader: &CapturedDevice,
    device: usize,
    claim: Claim<'_>,
) -> Result<Option<String>, Failure> {
    let participant = Participant::Device(device);
    let mark = world.mark();
    let call = world.start_session(device)?;
    let counts = announced_boot_counts(world, captured, reader, participant, mark)?;
    let boot_count = state_of(world, device)?.boot_count;
    let none_started = Claim {
        expected: "asked for another session, a device whose session is under the largest boot count begins none: it \
                   sends no session announcement and its boot count does not wrap",
        ..claim
    };
    let started = format!("{:?}; announced boot counts {counts:?}; boot count {boot_count}", call.status);
    let first = record(world, none_started, &started, counts.is_empty() && boot_count == u32::MAX)?;
    let _ = world.tell_time(device, u64::MAX)?;
    let counts = announced_boot_counts(world, captured, reader, participant, mark)?;
    let state = state_of(world, device)?;
    let stops = Claim {
        expected: "when its session under the largest boot count ends, a device stops: CPB_ROLE_STOPPED with \
                   CPB_STOP_BOOT_COUNT_EXHAUSTED and CPB_EVENT_STOPPED, and no session announcement",
        ..claim
    };
    let ended = format!(
        "role {:?}, stop reason {:?}; announced boot counts {counts:?}; events: {}",
        state.role,
        state.stop_reason,
        event_kinds(world, participant, mark)
    );
    let held = state.role == cpb_role::CPB_ROLE_STOPPED
        && state.stop_reason == cpb_stop_reason::CPB_STOP_BOOT_COUNT_EXHAUSTED
        && counts.is_empty()
        && reported(world, participant, mark, cpb_event_kind::CPB_EVENT_STOPPED);
    let second = record(world, stops, &ended, held)?;
    Ok([first, second].contains(&Outcome::Failed).then(|| format!("{started}; then {ended}")))
}

/// The suites whose `Decap` rejects no encapsulation of the right length: ML-KEM, alone or inside
/// X-Wing, rejects implicitly (format 4.9).
const SUITES_WHOSE_DECAP_REJECTS_IMPLICITLY: [cpb_cipher_suite; 3] = [
    cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA44_SLHDSA192S_XWING,
    cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING,
    cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384,
];

/// A group member discards a session announcement whose session public key `Encap` of the suite rejects
/// (format 4.9: in ML-KEM, a key that fails the check of FIPS 203, 7.2; on a curve, a point that
/// is not on it), when it receives it and naming `CPB_CHECK_MALFORMED`, keeping the session of the
/// sender it held, and an addressed session announcement whose encapsulation `Decap` rejects; in
/// the suites whose `Decap` rejects none of the right length (ML-KEM and X-Wing reject
/// implicitly), only the first. An honest addressed announcement after them it takes.
/// Requirement: R-009
/// Requirement: R-011
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_announcements_whose_key_or_encapsulation_the_kem_rejects() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_sender.rs::member_discards_announcements_whose_key_or_encapsulation_the_kem_rejects";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, suite, 1)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let member = group.members.first().ok_or("the group has no member")?.device;
        let reference = world.key_reference_of(member)?;
        captured.command(
            &mut world,
            &sender,
            "set",
            [("name", Value::Text("answer_announcements".to_owned())), ("value", Value::Bool(false))],
        )?;
        let call = world.start_session(member)?;
        step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
        settle_network(&mut world, TEST)?;

        let members = [("peer", json::hex(&reference)), ("changes", json::object([]))];
        let honest = captured.command(&mut world, &sender, "announcement", members)?;
        let call = world.inject(Participant::Device(member), &sender.address, bytes_of(&honest, "bytes")?)?;
        step_ok(&world, TEST, "format 7.2, 10.2", call)?;
        let held_before = held_session(&mut world, member, &sender.reference)?;
        let _ = captured.quietly(&mut world, &sender, "start_session", [])?;
        let rejected = captured.command(&mut world, &sender, "rejected_session_key", [])?;
        let changes = json::object([("session_key", bytes_change(&bytes_of(&rejected, "key")?))]);
        let announcement = captured.command(&mut world, &sender, "announcement", [("changes", changes)])?;
        let expected = "a group member discards a session announcement whose session public key Encap rejects, \
                        when it receives it: CPB_STATUS_DISCARDED, the log names CPB_CHECK_MALFORMED, nothing sent, \
                        stored or reported";
        let claim = discard_claim(TEST, &["R-011"], "format 4.9, 3.5", expected);
        let bytes = bytes_of(&announcement, "bytes")?;
        if !discards_naming(&mut world, claim, member, &sender.address, bytes, cpb_check::CPB_CHECK_MALFORMED)? {
            failed.push(format!("R-011 {suite:?}: not discarded naming CPB_CHECK_MALFORMED, or something changed"));
        }
        let held_after = held_session(&mut world, member, &sender.reference)?;
        let claim = Claim {
            test: TEST,
            requirements: &["R-011"],
            section: "format 4.9, 7.2, 7.3; api.md 5.3",
            expected: "the group member keeps the session of the sender it held before: cpb_core_get_peer gives the \
                       same boot count",
            strength: Strength::Required,
        };
        let observed = format!("boot count held before {held_before:?}, after {held_after:?}");
        if record(&world, claim, &observed, held_before.is_some() && held_after == held_before)? == Outcome::Failed {
            failed.push(format!("R-011 {suite:?}: {observed}"));
        }

        let rejected = captured.command(&mut world, &sender, "rejected_encapsulation", [])?;
        let rejects_implicitly = SUITES_WHOSE_DECAP_REJECTS_IMPLICITLY.contains(&suite);
        if rejected.get("encapsulation") == Some(&Value::Null) && !rejects_implicitly {
            failed.push(format!(
                "R-009 {suite:?}: the reference device made no encapsulation that Decap rejects, while Decap of \
                 the suite rejects one of the right length (format 4.9), so the case was not given"
            ));
        }
        if rejected.get("encapsulation") != Some(&Value::Null) {
            let changes = json::object([("encapsulation", bytes_change(&bytes_of(&rejected, "encapsulation")?))]);
            let members = [("peer", json::hex(&reference)), ("changes", changes)];
            let announcement = captured.command(&mut world, &sender, "announcement", members)?;
            let expected = "a group member discards an addressed session announcement whose encapsulation Decap \
                            rejects: CPB_STATUS_DISCARDED, the log names CPB_CHECK_DECAPSULATION, nothing sent, \
                            stored or reported";
            let claim = discard_claim(TEST, &["R-009"], "format 4.9, 3.5; api.md A.5", expected);
            let bytes = bytes_of(&announcement, "bytes")?;
            let named = cpb_check::CPB_CHECK_DECAPSULATION;
            if !discards_naming(&mut world, claim, member, &sender.address, bytes, named)? {
                failed.push(format!("R-009 {suite:?}: not discarded naming {named:?}, or something changed"));
            }
        }
        let members = [("peer", json::hex(&reference)), ("changes", json::object([]))];
        let announcement = captured.command(&mut world, &sender, "announcement", members)?;
        let call = world.inject(Participant::Device(member), &sender.address, bytes_of(&announcement, "bytes")?)?;
        step_ok(&world, TEST, "format 7.2, 10.2", call)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The boot count of the session of `peer` that `device` holds, if it holds one (api.md 5.3).
fn held_session(world: &mut World, device: usize, peer: &[u8]) -> Result<Option<u32>, Failure> {
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    Ok(holder.peer_named(peer)?.map(|state| state.boot_count))
}

/// The boot counts of the session announcements a device sent since `mark`, alone or with a line
/// around them, as the second reader of the format reads them.
fn announced_boot_counts(
    world: &mut World,
    captured: &Captured,
    reader: &CapturedDevice,
    participant: Participant,
    mark: usize,
) -> Result<Vec<u32>, Failure> {
    let sent: Vec<Vec<u8>> =
        world.sent_since(participant, mark).iter().map(|envelope| envelope.bytes.clone()).collect();
    let mut counts = Vec::new();
    for bytes in sent {
        let mut message = captured.read(world, reader, &bytes)?;
        if message.type_name == "AnnouncementWithLine" {
            let inner = bytes_of(&message.value, "announcement")?;
            message = captured.read(world, reader, &inner)?;
        }
        if message.type_name == "SessionAnnouncement" || message.type_name == "AddressedSessionAnnouncement" {
            let count = message
                .value
                .get("boot_count")
                .and_then(Value::as_number)
                .ok_or("an announcement without a boot count")?;
            counts.push(u32::try_from(count).map_err(|_| "a boot count beyond its field")?);
        }
    }
    Ok(counts)
}

/// A group member discards a session announcement whose fields differ from what the device signed
/// in one field only: the boot count, raised after the signature, and the addressee of an addressed
/// session announcement, made after the signature the group member it now names, with that member's
/// session and an encapsulation to it (format 7.1, 7.2, 3.4: the signature covers both). An honest
/// addressed announcement to the same member after them it takes, and a setup packet under the keys
/// of that pipe; a second addressed announcement of the same session, with a new encapsulation, it
/// does not take into that pipe: a setup packet under the keys of the second encapsulation it does not
/// take, and one under the keys of the pipe it still does (format 7.2: one addressed announcement for
/// each pipe).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_announcements_changed_after_their_signature() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_sender.rs::member_discards_announcements_changed_after_their_signature";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, suite, TWO_CORE_MEMBERS)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let (Some(first), Some(second)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        captured.set(&mut world, &sender, "answer_announcements", Value::Bool(false))?;
        for member in [&first, &second] {
            let call = world.start_session(member.device)?;
            step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
        }
        settle_network(&mut world, TEST)?;
        let state = captured.command(&mut world, &sender, "state", [])?;
        let boot_count = state.get("boot_count").and_then(Value::as_number).ok_or("no boot count")?;
        let raised = json::object([("boot_count", Value::Number(boot_count.saturating_add(1)))]);
        let announcement = captured.command(&mut world, &sender, "announcement", [("signed_changes", raised)])?;
        let expected = "a group member discards a session announcement whose boot count was raised after the device \
                        signed it: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 7.1, 3.4", expected);
        let (bytes, named) = (bytes_of(&announcement, "bytes")?, cpb_check::CPB_CHECK_SIGNATURE);
        if !discards_naming(&mut world, claim, first.device, &sender.address, bytes, named)? {
            failed.push(format!("{suite:?}: an announcement with a boot count it was not signed with was taken"));
        }
        let members = [
            ("peer", json::hex(&second.reference)),
            ("changes", json::object([("addressee", bytes_change(&first.reference))])),
            ("signed_changes", json::object([("addressee", bytes_change(&second.reference))])),
        ];
        let announcement = captured.command(&mut world, &sender, "announcement", members)?;
        let expected = "a group member discards an addressed session announcement that names it as addressee, with \
                        its session and an encapsulation to it, where the device signed another addressee: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 7.2, 3.4", expected);
        let bytes = bytes_of(&announcement, "bytes")?;
        if !discards_naming(&mut world, claim, second.device, &sender.address, bytes, named)? {
            failed.push(format!("{suite:?}: an announcement readdressed after its signature was taken"));
        }
        if let Some(observed) = one_addressed_announcement_for_each_pipe(&mut world, TEST, &captured, &sender, &second)?
        {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Gives `member` a setup packet of the captured member sealed as `variant` says; gives whether it
/// opened the transfer.
fn setup_taken(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    member: &Member,
    variant: &str,
) -> Result<bool, Failure> {
    let content = Content::honest("SetupPacketContent", json::object([])).with_variant(variant);
    let setup = sealed(world, captured, sender, &member.reference, content)?;
    let participant = Participant::Device(member.device);
    let mark = world.mark();
    world.inject(participant, &sender.address, setup)?;
    Ok(reported(world, participant, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED))
}

/// The captured member gives `member` an honest addressed announcement, then a setup packet under
/// the keys of that pipe, then a second addressed announcement of the same session with a new
/// encapsulation, then a setup packet under the keys the second one would give and one under the keys
/// of the pipe. Gives the observation unless the member took the first and the last alone.
fn one_addressed_announcement_for_each_pipe(
    world: &mut World,
    test: &str,
    captured: &Captured,
    sender: &CapturedDevice,
    member: &Member,
) -> Result<Option<String>, Failure> {
    let participant = Participant::Device(member.device);
    let addressed = [("peer", json::hex(&member.reference)), ("changes", json::object([]))];
    let announcement = captured.command(world, sender, "announcement", addressed.clone())?;
    let call = world.inject(participant, &sender.address, bytes_of(&announcement, "bytes")?)?;
    step_ok(world, test, "format 7.2, 10.2", call)?;
    settle_network(world, test)?;
    let first_taken = setup_taken(world, captured, sender, member, "")?;
    let again = captured.command(world, sender, "announcement", addressed)?;
    let again_call = world.inject(participant, &sender.address, bytes_of(&again, "bytes")?)?;
    settle_network(world, test)?;
    let second_taken = setup_taken(world, captured, sender, member, SECOND_ANNOUNCEMENT)?;
    let kept_taken = setup_taken(world, captured, sender, member, "")?;
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 7.2, 10.2",
        expected: "a group member takes one addressed session announcement for each pipe: after an honest one it \
                   takes a setup packet under the keys of that pipe; a second one of the same session, with a new \
                   encapsulation, does not change the keys: a setup packet under the keys it would give is not \
                   taken, and one under the keys of the pipe still is",
        strength: Strength::Required,
    };
    let observed = format!(
        "setup packet under the pipe's keys taken: {first_taken}; second addressed announcement {:?}; setup packet \
         under its keys taken: {second_taken}; then one under the pipe's keys: {kept_taken}",
        again_call.status
    );
    let held = first_taken && !second_taken && kept_taken;
    Ok((record(world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// A group member discards an addressed session announcement addressed to another device or to
/// another session of its own before anything that answers it, naming `CPB_CHECK_ADDRESSEE`
/// (format 7.2): it does not send the announcement of the sender it holds, which a lower boot count
/// would call for (format 7.3). One whose device is not the one of the line around it fails that check
/// too (format 7.5), so the test names no check for it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_announcements_addressed_elsewhere_before_answering() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_sender.rs::member_discards_announcements_addressed_elsewhere_before_answering";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, suite, 2)?;
        let (Some(member), Some(other)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let reference = world.key_reference_of(member.device)?;
        captured.command(
            &mut world,
            &sender,
            "set",
            [("name", Value::Text("answer_announcements".to_owned())), ("value", Value::Bool(false))],
        )?;
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
        settle_network(&mut world, TEST)?;
        let _ = captured.quietly(&mut world, &sender, "start_session", [])?;
        let members = [("peer", json::hex(&reference)), ("changes", json::object([]))];
        let honest = captured.command(&mut world, &sender, "announcement", members)?;
        let call = world.inject(Participant::Device(member.device), &sender.address, bytes_of(&honest, "bytes")?)?;
        step_ok(&world, TEST, "format 7.2, 10.2", call)?;
        let held = held_session(&mut world, member.device, &sender.reference)?.ok_or("the member holds no session")?;
        let lower = Value::Number(i128::from(held.saturating_sub(1)));
        let elsewhere = || ("addressee", bytes_change(&other.reference));
        let cases = [
            ("to another device", json::object([elsewhere()]), Some(cpb_check::CPB_CHECK_ADDRESSEE)),
            (
                "to another session of the receiver",
                json::object([("addressee_session", flip())]),
                Some(cpb_check::CPB_CHECK_ADDRESSEE),
            ),
            (
                "to another device, with a boot count below the one held",
                json::object([elsewhere(), ("boot_count", lower)]),
                Some(cpb_check::CPB_CHECK_ADDRESSEE),
            ),
            ("to another device, with a line of another key", json::object([elsewhere(), ("device", flip())]), None),
        ];
        for (what, changes, check) in cases {
            let members = [("peer", json::hex(&reference)), ("changes", changes)];
            let announcement = captured.command(&mut world, &sender, "announcement", members)?;
            let expected = format!(
                "a group member discards an addressed session announcement {what}: CPB_STATUS_DISCARDED, {}nothing \
                 sent, stored or reported",
                check.map_or_else(String::new, |check| format!("the log names {check:?}, "))
            );
            let claim = discard_claim(TEST, &[], "format 7.2, 7.3, 7.5; api.md A.5", &expected);
            let bytes = bytes_of(&announcement, "bytes")?;
            let discarded = match check {
                Some(check) => discards_naming(&mut world, claim, member.device, &sender.address, bytes, check)?,
                None => discards(&mut world, claim, member.device, &sender.address, bytes)?,
            };
            if !discarded {
                failed.push(format!("{suite:?} {what}: not discarded as {check:?} says, or answered"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host answers the session announcement of a key its group state does not name with
/// `KeyNotInGroup` (format 7.6), but an addressed session announcement of that key that is addressed
/// to another device or to another session it discards first, naming `CPB_CHECK_ADDRESSEE`, and sends
/// nothing (format 7.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_discards_announcements_of_strangers_addressed_elsewhere_before_answering() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_sender.rs::host_discards_announcements_of_strangers_addressed_elsewhere_before_answering";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let stranger = captured.add(&mut world, "stranger", suite)?;
        let binding = captured.group_of(&mut world, &group)?;
        captured.command(&mut world, &stranger, "bind_group", [("group", binding.clone())])?;
        let _ = captured.quietly(&mut world, &stranger, "start_session", [])?;
        let call = world.start_session(group.host.device)?;
        step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
        settle_network(&mut world, TEST)?;
        let host = Participant::Device(group.host.device);
        for (what, changes) in [
            ("to another device", json::object([("addressee", bytes_change(&member.reference))])),
            ("to another session of the host", json::object([("addressee_session", flip())])),
        ] {
            let members = [("peer", json::hex(&group.host.reference)), ("changes", changes)];
            let (announcement, _) = captured.quietly(&mut world, &stranger, "announcement", members)?;
            let expected = format!(
                "the host discards the addressed session announcement {what} of a device its group state does not \
                 name: CPB_STATUS_DISCARDED, the log names CPB_CHECK_ADDRESSEE, no KeyNotInGroup, nothing sent, \
                 stored or reported"
            );
            let claim = discard_claim(TEST, &[], "format 7.2, 7.6; api.md A.5", &expected);
            let bytes = bytes_of(&announcement, "bytes")?;
            let check = cpb_check::CPB_CHECK_ADDRESSEE;
            if !discards_naming(&mut world, claim, group.host.device, &stranger.address, bytes, check)? {
                failed.push(format!("{suite:?} {what}: not discarded naming CPB_CHECK_ADDRESSEE, or answered"));
            }
        }
        let (plain, _) = captured.quietly(&mut world, &stranger, "announcement", [])?;
        let mark = world.mark();
        world.inject(host, &stranger.address, bytes_of(&plain, "bytes")?)?;
        let answers: Vec<_> =
            world.sent_since(host, mark).iter().filter_map(|envelope| message_kind(&envelope.bytes)).collect();
        step(
            &world,
            TEST,
            "format 7.6",
            "the host answers the session announcement of the same device, which is addressed to nobody, with one \
             KeyNotInGroup",
            &format!("sent {answers:?}"),
            answers == [cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP],
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}
